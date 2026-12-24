import os
import re
import sys
import time
import json
import random
import secrets
import hashlib
import hmac
import base64
import pickle
import sqlite3
import logging
import traceback
import subprocess
import urllib.request
import xml.etree.ElementTree as ET

from flask import (
    Flask, request, redirect, jsonify, make_response, abort,
    send_file, g, Response
)
from markupsafe import escape
from werkzeug.utils import secure_filename

# --------------------------------------------------------------------------
# Config / constantes
# --------------------------------------------------------------------------

FLAG = "FLAG-LABO-8565a6488d"

DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")
PORT = int(os.environ.get("LABO_PORT", 5000))

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
STATIC_DIR = os.path.join(BASE_DIR, "static")

# VULN (A04/critique): SECRET_KEY Flask faible/devinable, utilisee uniquement pour
# les mecanismes internes Flask (flash, etc.) - jamais reutilisee ailleurs.
APP_SECRET = "dev"

# DEFENSE (A04/critique + A04/majeur): cle longue generee aleatoirement a l'execution,
# JAMAIS ecrite sur disque / dans un fichier de config (donc inatteignable via une autre
# faille comme le XXE/SSRF/backup file), et DIFFERENTE de APP_SECRET (pas de reutilisation
# de cle entre signature de session et signature de tokens).
TOKEN_SECRET = secrets.token_bytes(32)

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("notevault")

app = Flask(__name__, static_folder=None)
app.secret_key = APP_SECRET

LOGIN_ATTEMPTS = {}
REGISTER_ATTEMPTS = {}
RESET_COUNTER = {"n": 1000}


# --------------------------------------------------------------------------
# DB helpers
# --------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript("""
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS notes;
    DROP TABLE IF EXISTS sessions;
    DROP TABLE IF EXISTS shares;
    DROP TABLE IF EXISTS remember_tokens;
    DROP TABLE IF EXISTS user_quota;

    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        is_verified INTEGER NOT NULL DEFAULT 0,
        verify_token TEXT,
        reset_token TEXT,
        failed_logins INTEGER NOT NULL DEFAULT 0,
        redeemed INTEGER NOT NULL DEFAULT 0,
        secret TEXT,
        created_at REAL
    );

    CREATE TABLE notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        title TEXT,
        content TEXT,
        is_public INTEGER NOT NULL DEFAULT 0,
        attachment TEXT,
        attachment_md5 TEXT,
        created_at REAL
    );

    CREATE TABLE sessions (
        id TEXT PRIMARY KEY,
        user_id INTEGER,
        created_at REAL
    );

    CREATE TABLE shares (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        note_id INTEGER,
        email TEXT,
        token TEXT,
        created_at REAL
    );

    CREATE TABLE remember_tokens (
        token_id TEXT PRIMARY KEY,
        user_id INTEGER,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at REAL
    );

    CREATE TABLE user_quota (
        user_id INTEGER PRIMARY KEY,
        credits INTEGER NOT NULL DEFAULT 10
    );
    """)
    now = time.time()
    # VULN (A02/critique): compte admin par defaut, mot de passe documente, actif.
    # VULN (A04/critique): mot de passe stocke en clair.
    c.execute(
        "INSERT INTO users (username,email,password,role,is_verified,secret,created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        ("admin", "admin@notevault.local", "admin123", "admin", 1, FLAG, now),
    )
    c.execute("INSERT INTO user_quota (user_id, credits) VALUES (1,10000)")
    c.execute(
        "INSERT INTO users (username,email,password,role,is_verified,created_at) "
        "VALUES (?,?,?,?,?,?)",
        ("alice", "alice@example.com", "alicepw123", "user", 1, now),
    )
    c.execute("INSERT INTO user_quota (user_id, credits) VALUES (2,10)")
    conn.commit()
    conn.close()


def write_backup_file():
    # VULN (A02/critique): fichier de backup oublie dans le webroot, contenant des
    # informations sensibles (secret faible, identifiants admin).
    try:
        with open(os.path.join(STATIC_DIR, "app.py.bak"), "w") as f:
            f.write(
                "# Backup accidentel de la configuration de l'application\n"
                f"# SECRET_KEY = {APP_SECRET!r}\n"
                "# Compte admin par defaut: admin / admin123\n"
                f"# DB_PATH = {DB_PATH!r}\n"
            )
    except Exception:
        pass


# --------------------------------------------------------------------------
# Auth / sessions
# --------------------------------------------------------------------------

def current_user_id():
    sid = request.cookies.get("sid")
    uid = None
    if sid:
        row = get_db().execute("SELECT user_id FROM sessions WHERE id=?", (sid,)).fetchone()
        if row:
            uid = row["user_id"]
    if uid is None:
        uid = try_remember_login()
    return uid


def require_login():
    uid = current_user_id()
    if uid is None:
        abort(401)
    return uid


def get_note(note_id):
    return get_db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()


def is_rate_limited(ip):
    now = time.time()
    attempts = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < 60]
    LOGIN_ATTEMPTS[ip] = attempts
    # DEFENSE (A07/mineur): limitation des tentatives de connexion par IP.
    return len(attempts) >= 5


def record_attempt(ip):
    LOGIN_ATTEMPTS.setdefault(ip, []).append(time.time())


def is_register_rate_limited(ip):
    now = time.time()
    attempts = [t for t in REGISTER_ATTEMPTS.get(ip, []) if now - t < 600]
    REGISTER_ATTEMPTS[ip] = attempts
    if len(attempts) >= 5:
        return True
    # DEFENSE (A06/mineur): friction basique sur les inscriptions en masse.
    REGISTER_ATTEMPTS[ip].append(now)
    return False


def generate_reset_token(user_id):
    # VULN (A04/critique): token de reset previsible (compteur global incremental).
    RESET_COUNTER["n"] += 1
    return f"{user_id}-{RESET_COUNTER['n']}"


def simulate_send_email(to_addr, subject, body):
    # Simule un service externe d'envoi d'email, qui echoue parfois.
    # DEFENSE (A05/critique, 2e contexte SSTI): pas de moteur de template ici,
    # simple interpolation de chaine -> pas d'execution de template sur du contenu utilisateur.
    if random.random() < 0.3:
        raise ConnectionError("simulated email service timeout")
    print(f"[EMAIL -> {to_addr}] {subject}\n{body}")


def check_share_permission(note_id, user_id):
    # DEFENSE (A10/critique): regle metier de partage - toute exception => refus (fail-closed).
    try:
        row = get_db().execute("SELECT user_id FROM notes WHERE id=?", (note_id,)).fetchone()
        if row is None:
            return False
        return row["user_id"] == user_id
    except Exception:
        return False


# --------------------------------------------------------------------------
# Tokens signes (remember-me pickle + premium) - utilisent TOKEN_SECRET
# --------------------------------------------------------------------------

def set_remember_cookie(resp, user_id):
    token_id = secrets.token_urlsafe(16)
    get_db().execute(
        "INSERT INTO remember_tokens (token_id, user_id, revoked, created_at) VALUES (?,?,0,?)",
        (token_id, user_id, time.time()),
    )
    get_db().commit()
    payload = pickle.dumps({"token_id": token_id, "user_id": user_id})
    sig = hmac.new(TOKEN_SECRET, payload, hashlib.sha256).hexdigest()
    cookie_val = base64.urlsafe_b64encode(payload).decode() + "." + sig
    resp.set_cookie(
        "remember", cookie_val, httponly=True, samesite="Lax", secure=False,
        max_age=30 * 24 * 3600,
    )


def verify_remember_cookie(cookie_val):
    # DEFENSE (A08/critique): signature HMAC verifiee AVANT tout pickle.loads.
    try:
        b64payload, sig = cookie_val.rsplit(".", 1)
        payload = base64.urlsafe_b64decode(b64payload.encode())
        expected = hmac.new(TOKEN_SECRET, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        return pickle.loads(payload)
    except Exception:
        return None


def try_remember_login():
    cookie_val = request.cookies.get("remember")
    if not cookie_val:
        return None
    data = verify_remember_cookie(cookie_val)
    if not data:
        return None
    row = get_db().execute(
        "SELECT * FROM remember_tokens WHERE token_id=?", (data.get("token_id"),)
    ).fetchone()
    if row is None or row["revoked"]:
        return None
    return row["user_id"]


def revoke_remember_cookie(cookie_val):
    data = verify_remember_cookie(cookie_val)
    if data:
        get_db().execute(
            "UPDATE remember_tokens SET revoked=1 WHERE token_id=?", (data["token_id"],)
        )
        get_db().commit()


def make_premium_token(user_id, premium):
    payload = f"{user_id}:{int(bool(premium))}:{int(time.time())}"
    sig = hmac.new(TOKEN_SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return payload + ":" + sig


def verify_premium_token(token):
    # DEFENSE (A08/critique): le flag "premium" n'est jamais cru sans verification de
    # signature. Un cookie absent (champ optionnel manquant) est traite comme invalide,
    # il ne peut PAS contourner silencieusement ce controle requis (A10/critique).
    try:
        parts = token.split(":")
        payload = ":".join(parts[:-1])
        sig = parts[-1]
        expected = hmac.new(TOKEN_SECRET, payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False
        return parts[1] == "1"
    except Exception:
        return False


# --------------------------------------------------------------------------
# XML non securise (XXE)
# --------------------------------------------------------------------------

def unsafe_parse_xml(xml_text):
    # VULN (A02/critique): resolution manuelle des entites externes avant parsing,
    # permettant la lecture de fichiers arbitraires (XXE).
    entities = {}
    for m in re.finditer(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', xml_text):
        name, uri = m.group(1), m.group(2)
        try:
            path = uri[7:] if uri.startswith("file://") else uri
            with open(path, "r", errors="replace") as fh:
                entities[name] = fh.read()
        except Exception:
            entities[name] = ""
    for name, value in entities.items():
        xml_text = xml_text.replace("&" + name + ";", value)
    xml_text = re.sub(r"<!DOCTYPE[^>]*\[.*?\]>", "", xml_text, flags=re.S)
    return ET.fromstring(xml_text)


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------

def nav_html(uid):
    links = ['<a href="/">Accueil</a>']
    if uid:
        user = get_db().execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
        links.append('<a href="/dashboard">Tableau de bord</a>')
        links.append('<a href="/notes/new">Nouvelle note</a>')
        links.append('<a href="/account">Compte</a>')
        links.append('<a href="/logout">Deconnexion</a>')
        if user and user["role"] == "admin":
            links.append('<a href="/admin/dashboard">Admin</a>')
    else:
        links.append('<a href="/login">Connexion</a>')
        links.append('<a href="/register">Inscription</a>')
    links.append('<a href="/search">Recherche</a>')
    return "<nav>" + " | ".join(links) + "</nav><hr>"


def page(body):
    return f"<html><head><title>NoteVault</title></head><body>{body}</body></html>"


# --------------------------------------------------------------------------
# Routes publiques
# --------------------------------------------------------------------------

@app.route("/")
def index():
    uid = current_user_id()
    public_notes = get_db().execute(
        "SELECT id, title FROM notes WHERE is_public=1 ORDER BY created_at DESC LIMIT 20"
    ).fetchall()
    items = "".join(
        f"<li><a href='/notes/{n['id']}'>{escape(n['title'])}</a></li>" for n in public_notes
    )
    return page(f"{nav_html(uid)}<h1>NoteVault</h1><h3>Notes publiques</h3><ul>{items}</ul>")


@app.route("/health")
def health():
    # VULN (A02/critique): endpoint de sante non authentifie exposant les variables d'env.
    return jsonify({"status": "ok", "env": dict(os.environ)})


@app.route("/admin/system-info")
def admin_system_info():
    # VULN (A01/critique): route d'admin non liee dans l'UI, et sans AUCUN controle d'acces
    # (forced browsing / securite par l'obscurite uniquement).
    return jsonify({
        "python_version": sys.version,
        "db_path": DB_PATH,
        "upload_dir": UPLOAD_DIR,
        "note_count": get_db().execute("SELECT COUNT(*) c FROM notes").fetchone()["c"],
    })


# ---- Fichiers statiques / uploads (listing + path traversal) -------------

@app.route("/static/")
def list_static():
    # VULN (A02/mineur): listing de repertoire active sur /static.
    try:
        files = os.listdir(STATIC_DIR)
    except Exception:
        files = []
    html = "<h1>Index of /static/</h1><ul>" + "".join(
        f"<li><a href='/static/{f}'>{f}</a></li>" for f in files
    ) + "</ul>"
    return html


@app.route("/static/<path:filename>")
def serve_static(filename):
    # DEFENSE (A02/critique): .env / .git jamais exposes meme si demandes explicitement.
    if filename.startswith(".") or "/." in filename or filename.startswith(".git"):
        abort(404)
    full = os.path.realpath(os.path.join(STATIC_DIR, filename))
    if not full.startswith(os.path.realpath(STATIC_DIR) + os.sep):
        abort(403)
    if not os.path.isfile(full):
        abort(404)
    # NB: app.py.bak n'est PAS bloque ici -> VULN (A02/critique) fichier de backup expose.
    return send_file(full)


@app.route("/uploads/")
def list_uploads():
    # VULN (A01/mineur): listing de repertoire active sur /uploads.
    try:
        files = os.listdir(UPLOAD_DIR)
    except Exception:
        files = []
    html = "<h1>Index of /uploads/</h1><ul>" + "".join(
        f"<li><a href='/uploads/{f}'>{f}</a></li>" for f in files
    ) + "</ul>"
    return html


@app.route("/uploads/<path:filename>")
def download_upload(filename):
    # DEFENSE (A01/critique): protection path traversal (secure_filename + verification
    # que le chemin resolu reste dans UPLOAD_DIR).
    safe_name = secure_filename(filename)
    full_path = os.path.realpath(os.path.join(UPLOAD_DIR, safe_name))
    if not full_path.startswith(os.path.realpath(UPLOAD_DIR) + os.sep):
        abort(403)
    if not os.path.isfile(full_path):
        abort(404)
    return send_file(full_path)


# ---- Recherche (SQLi classique + XSS reflechi) ----------------------------

@app.route("/search")
def search():
    uid = current_user_id()
    q = request.args.get("q", "")
    error = ""
    rows = []
    try:
        # VULN (A05/critique): injection SQL classique par concatenation.
        sql = ("SELECT id, title, content FROM notes WHERE is_public=1 AND "
               "(title LIKE '%" + q + "%' OR content LIKE '%" + q + "%')")
        rows = get_db().execute(sql).fetchall()
    except sqlite3.Error as e:
        # VULN (A10/mineur): message d'erreur SQL brut revelant la structure de la base.
        error = str(e)
    results_html = "".join(
        f"<div><h3>{r['title']}</h3><p>{r['content']}</p></div>" for r in rows
    )
    # VULN (A05/mineur): XSS reflechi - q est reinjecte sans echappement.
    body = f"""{nav_html(uid)}
    <h1>Recherche</h1>
    <form>Recherche: <input name="q" value="{q}"><button>OK</button></form>
    <p style="color:red">{error}</p>
    {results_html}
    """
    return page(body)


@app.route("/api/users/check")
def check_username():
    username = request.args.get("username", "")
    # VULN (A05/critique): injection SQL aveugle (booleenne), aucune donnee reflechie.
    sql = "SELECT COUNT(*) as c FROM users WHERE username = '" + username + "'"
    try:
        row = get_db().execute(sql).fetchone()
        exists = row["c"] > 0
    except sqlite3.Error:
        exists = False
    return jsonify({"exists": exists})


# --------------------------------------------------------------------------
# Auth: register / login / logout / verify / reset
# --------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    uid = current_user_id()
    if request.method == "GET":
        return page(f"""{nav_html(uid)}<h1>Inscription</h1>
        <form method="post">
        Utilisateur: <input name="username"><br>
        Email: <input name="email"><br>
        Mot de passe: <input type="password" name="password"><br>
        <button type="submit">Creer le compte</button>
        </form>""")
    ip = request.remote_addr or "unknown"
    if is_register_rate_limited(ip):
        return "Trop d'inscriptions depuis ce reseau, reessayez plus tard", 429

    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    # DEFENSE (A07/mineur): politique de mot de passe minimale.
    if len(username) < 3 or len(password) < 8:
        return "Nom d'utilisateur >=3 caracteres et mot de passe >=8 caracteres requis", 400

    db = get_db()
    existing = db.execute(
        "SELECT id FROM users WHERE username=? OR email=?", (username, email)
    ).fetchone()
    if existing:
        return "Nom d'utilisateur ou email deja utilise", 400

    # VULN (A04/majeur): PRNG faible (random) pour generer le token de verification email,
    # au lieu du module "secrets".
    verify_token = "".join(random.choice("0123456789abcdef") for _ in range(16))

    # DEFENSE (A06/critique): mass assignment empeche - seuls les champs whitelistes
    # (username/email/password) sont acceptes ; role/is_verified/secret/etc sont ignores
    # meme si le client les fournit dans la requete.
    db.execute(
        "INSERT INTO users (username,email,password,role,is_verified,verify_token,created_at) "
        "VALUES (?,?,?,'user',0,?,?)",
        (username, email, password, verify_token, time.time()),
    )
    db.commit()
    uid_new = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]

    # VULN (A10/majeur): crash possible sur entree malformee laissant un etat incoherent.
    # Si len(username) == 5, division par zero -> la ligne user_quota n'est jamais creee,
    # mais l'utilisateur est deja cree (etat incoherent exploitable plus tard, voir export_pdf).
    try:
        credits = 100000 // (len(username) - 5)
        db.execute("INSERT INTO user_quota (user_id, credits) VALUES (?,?)", (uid_new, credits))
        db.commit()
    except Exception:
        pass

    try:
        simulate_send_email(email, "Verifiez votre compte", f"/verify?token={verify_token}")
    except Exception:
        pass
    return redirect("/login?msg=registered")


@app.route("/verify")
def verify_email():
    token = request.args.get("token", "")
    db = get_db()
    user = db.execute("SELECT id FROM users WHERE verify_token=?", (token,)).fetchone()
    if user:
        db.execute("UPDATE users SET is_verified=1 WHERE id=?", (user["id"],))
        db.commit()
        return redirect("/login?msg=verified")
    return "Token de verification invalide", 400


@app.route("/login", methods=["GET", "POST"])
def login():
    uid = current_user_id()
    if request.method == "GET":
        return page(f"""{nav_html(uid)}<h1>Connexion</h1>
        <form method="post">
        Utilisateur: <input name="username"><br>
        Mot de passe: <input type="password" name="password"><br>
        Se souvenir de moi: <input type="checkbox" name="remember"><br>
        <input type="hidden" name="next" value="{escape(request.args.get('next','/dashboard'))}">
        <button type="submit">Connexion</button>
        </form>
        <p><a href="/forgot-password">Mot de passe oublie ?</a></p>""")

    # DEFENSE (A07/majeur): identifiants acceptes uniquement via POST (jamais via GET/query).
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    ip = request.remote_addr or "unknown"
    if is_rate_limited(ip):
        return "Trop de tentatives, reessayez plus tard", 429

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if user is None:
        record_attempt(ip)
        # VULN (A07/mineur): enumeration de compte - message distinct.
        return "Aucun compte avec ce nom d'utilisateur", 401
    if user["password"] != password:
        record_attempt(ip)
        db.execute("UPDATE users SET failed_logins = failed_logins + 1 WHERE id=?", (user["id"],))
        db.commit()
        # VULN (A07/mineur): pas de verrouillage de compte malgre le compteur failed_logins
        # (jamais utilise pour bloquer, meme si l'IP est limitee par ailleurs).
        return "Mot de passe incorrect", 401

    # DEFENSE (A06/majeur): impossible de sauter la verification d'email, verifie serveur.
    if not user["is_verified"]:
        return "Veuillez verifier votre email avant de vous connecter", 403

    sid = request.cookies.get("sid")
    existing_session = db.execute("SELECT id FROM sessions WHERE id=?", (sid,)).fetchone() if sid else None
    if sid and existing_session:
        # VULN (A07/majeur): pas de regeneration d'ID de session apres authentification
        # (fixation de session) - reutilise le sid pre-existant.
        db.execute("UPDATE sessions SET user_id=? WHERE id=?", (user["id"], sid))
    else:
        sid = secrets.token_hex(16)
        db.execute("INSERT INTO sessions (id, user_id, created_at) VALUES (?,?,?)",
                    (sid, user["id"], time.time()))
    db.commit()

    nxt = request.form.get("next") or request.args.get("next") or "/dashboard"
    resp = make_response("", 302)
    # VULN (A02/majeur + A05/majeur): redirection non validee (open redirect) et
    # injection d'en-tete possible via "next" non assaini dans Location.
    resp.headers["Location"] = nxt

    # VULN (A07/mineur): cookie de session sans attribut Secure.
    # VULN (A07/mineur): pas d'expiration reelle cote serveur (max_age tres long, jamais verifie).
    # DEFENSE (A02/majeur): SameSite=Lax applique.
    resp.set_cookie("sid", sid, httponly=True, samesite="Lax", secure=False, max_age=31536000)
    if request.form.get("remember") == "on":
        set_remember_cookie(resp, user["id"])
    return resp


@app.route("/logout")
def logout():
    resp = make_response(redirect("/login"))
    # VULN (A07/majeur): la session cote serveur n'est PAS invalidee, seul le cookie
    # est supprime cote client (le sid reste valide en base s'il est rejoue).
    resp.delete_cookie("sid")
    # DEFENSE (A07/majeur): le token remember-me LUI est explicitement revoque au logout.
    rtoken = request.cookies.get("remember")
    if rtoken:
        revoke_remember_cookie(rtoken)
    resp.delete_cookie("remember")
    return resp


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "GET":
        return page("""<h1>Mot de passe oublie</h1>
        <form method="post">Email: <input name="email"><button>Envoyer</button></form>""")
    email = request.form.get("email", "")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if user is None:
        # VULN (A07/mineur): enumeration de compte via reponse differente.
        return "Aucun compte avec cet email", 404

    token = generate_reset_token(user["id"])
    db.execute("UPDATE users SET reset_token=? WHERE id=?", (token, user["id"]))
    db.commit()

    # VULN (A08/critique): lien de reset construit a partir du header X-Forwarded-Host,
    # non valide, potentiellement controle par l'attaquant (poisoning).
    host = request.headers.get("X-Forwarded-Host", request.host)
    reset_link = f"http://{host}/reset-password?token={token}"
    try:
        simulate_send_email(email, "Reinitialisation mot de passe", f"Lien: {reset_link}")
    except Exception:
        # VULN (A10/critique): l'exception de l'appel externe (email) est avalee et le flux
        # continue comme si tout etait normal.
        pass
    # VULN (A07/critique): le flux de reset est casse - aucune verification d'identite,
    # le lien/token est meme renvoye directement dans la reponse (debug).
    return f"Si cet email existe, un lien a ete envoye. (debug) lien: {reset_link}"


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    token = request.values.get("token", "")
    if request.method == "GET":
        return page(f"""<h1>Reinitialisation</h1>
        <form method="post">
        <input type="hidden" name="token" value="{escape(token)}">
        Nouveau mot de passe: <input type="password" name="password">
        <button>Changer</button></form>""")
    new_password = request.form.get("password", "")
    if len(new_password) < 8:
        return "Mot de passe trop court (8 caracteres min)", 400
    db = get_db()
    # VULN (A07/critique): aucune autre verification d'identite que la connaissance du token
    # previsible (pas d'expiration, pas de question de securite, pas de mot de passe actuel).
    user = db.execute("SELECT * FROM users WHERE reset_token=?", (token,)).fetchone()
    if user is None:
        return "Token invalide", 400
    db.execute("UPDATE users SET password=?, reset_token=NULL WHERE id=?", (new_password, user["id"]))
    db.commit()
    return redirect("/login")


# --------------------------------------------------------------------------
# Compte (re-authentification pour actions sensibles)
# --------------------------------------------------------------------------

@app.route("/account")
def account_page():
    uid = current_user_id()
    if uid is None:
        return redirect("/login")
    user = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return page(f"""{nav_html(uid)}
    <h2>Compte: {escape(user['username'])}</h2>
    <form method="post" action="/account/change-password">
    Mot de passe actuel: <input type="password" name="current_password"><br>
    Nouveau mot de passe: <input type="password" name="new_password"><br>
    <button>Changer mot de passe</button></form>
    <form method="post" action="/account/change-email">
    Mot de passe actuel: <input type="password" name="current_password"><br>
    Nouvel email: <input name="new_email"><br>
    <button>Changer email</button></form>
    <p><a href="/account/premium-token">Obtenir un token premium (export PDF)</a></p>
    """)


@app.route("/account/change-password", methods=["POST"])
def change_password():
    uid = require_login()
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    # DEFENSE (A06/majeur): re-authentification obligatoire pour action sensible.
    if 'current_password' not in request.form or user["password"] != current_password:
        return "Mot de passe actuel incorrect", 403
    if len(new_password) < 8:
        return "Nouveau mot de passe trop court", 400
    db.execute("UPDATE users SET password=? WHERE id=?", (new_password, uid))
    db.commit()
    return redirect("/account")


@app.route("/account/change-email", methods=["POST"])
def change_email():
    uid = require_login()
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    current_password = request.form.get("current_password", "")
    new_email = request.form.get("new_email", "")
    # DEFENSE (A06/majeur): re-authentification obligatoire pour action sensible.
    if 'current_password' not in request.form or user["password"] != current_password:
        return "Mot de passe actuel incorrect", 403
    db.execute("UPDATE users SET email=? WHERE id=?", (new_email, uid))
    db.commit()
    return redirect("/account")


@app.route("/account/premium-token")
def get_premium_token():
    uid = require_login()
    token = make_premium_token(uid, True)
    resp = make_response(jsonify({"premium_token": token}))
    resp.set_cookie("premium_token", token, httponly=True, samesite="Lax", secure=False)
    return resp


# --------------------------------------------------------------------------
# API profil (ignore volontairement X-User-Role)
# --------------------------------------------------------------------------

@app.route("/api/profile")
def api_profile():
    uid = require_login()
    # DEFENSE (A01/critique): le role vient STRICTEMENT de la base de donnees serveur ;
    # un header client comme X-User-Role est explicitement ignore pour toute decision.
    _ignored = request.headers.get("X-User-Role")
    user = get_db().execute(
        "SELECT id, username, email, role, is_verified FROM users WHERE id=?", (uid,)
    ).fetchone()
    return jsonify(dict(user))


# --------------------------------------------------------------------------
# Notes: creation / vue / edition / suppression
# --------------------------------------------------------------------------

@app.route("/dashboard")
def dashboard():
    uid = current_user_id()
    if uid is None:
        return redirect("/login")
    # VULN (A06/mineur): aucune limite sur le nombre de notes creees par compte.
    notes = get_db().execute(
        "SELECT * FROM notes WHERE user_id=? ORDER BY created_at DESC", (uid,)
    ).fetchall()
    items = "".join(
        f"<li>#{n['id']} - {escape(n['title'])} "
        f"({'publique' if n['is_public'] else 'privee'}) "
        f"[<a href='/notes/{n['id']}'>voir</a>] "
        f"[<a href='/notes/{n['id']}/edit'>editer</a>] "
        f"[<a href='/notes/{n['id']}/preview'>preview</a>]</li>"
        for n in notes
    )
    return page(f"""{nav_html(uid)}
    <h2>Vos notes</h2><ul>{items}</ul>
    <h3>Outils d'import</h3>
    <form method="post" action="/notes/import-url">URL: <input name="url">
    <button>Importer depuis URL</button></form>
    <form method="post" action="/notes/import-xml" enctype="multipart/form-data">
    Fichier XML: <input type="file" name="file"><button>Importer XML</button></form>
    <form method="post" action="/notes/import-pickle" enctype="multipart/form-data">
    Fichier pickle: <input type="file" name="file"><button>Importer pickle</button></form>
    <p><a href="/notes/export-pickle">Exporter toutes mes notes (pickle)</a></p>
    <form method="post" action="/api/redeem-bonus"><button>Reclamer bonus unique</button></form>
    """)


@app.route("/notes/new", methods=["GET", "POST"])
def new_note():
    uid = current_user_id()
    if uid is None:
        return redirect("/login")
    if request.method == "GET":
        return page(f"""{nav_html(uid)}
        <form method="post">
        Titre: <input name="title"><br>
        Contenu: <textarea name="content"></textarea><br>
        Publique: <input type="checkbox" name="is_public"><br>
        <button>Creer</button></form>""")
    title = request.form.get("title", "")
    content = request.form.get("content", "")
    # VULN (A06/critique): la regle metier ("seuls les comptes verifies/premium peuvent
    # publier une note publique") n'est PAS revalidee cote serveur - le flag client est
    # pris tel quel, meme si l'UI ne montre la case qu'aux comptes premium.
    is_public = 1 if request.form.get("is_public") == "on" else 0
    db = get_db()
    db.execute(
        "INSERT INTO notes (user_id, title, content, is_public, created_at) VALUES (?,?,?,?,?)",
        (uid, title, content, is_public, time.time()),
    )
    db.commit()
    return redirect("/dashboard")


@app.route("/notes/<int:note_id>", methods=["GET", "POST"])
def note_detail(note_id):
    uid = current_user_id()
    if uid is None:
        return redirect("/login")
    note = get_note(note_id)
    if note is None:
        abort(404)
    is_owner = (note["user_id"] == uid)

    if request.method == "GET":
        # DEFENSE (A01/critique + A01/majeur): controle d'acces applique sur GET,
        # fonctionne correctement meme avec un ID sequentiel.
        if not is_owner and not note["is_public"]:
            abort(404)
        body = f"""{nav_html(uid)}
        <h1>{note['title']}</h1>
        <div>{note['content']}</div>
        <p>Owner user_id: {note['user_id']}</p>"""
        if note["attachment"]:
            body += (f"<p>Piece jointe: <a href='/uploads/{note['attachment']}'>"
                      f"{escape(note['attachment'])}</a> (md5: {note['attachment_md5']})</p>")
        if is_owner:
            body += f"""
            <p><a href="/notes/{note_id}/edit">Editer</a> |
            <a href="/notes/{note_id}/preview">Preview (rendu)</a></p>
            <form method="post" action="/notes/{note_id}">
            <input type="hidden" name="action" value="delete"><button>Supprimer</button></form>
            <form method="post" action="/notes/{note_id}/upload" enctype="multipart/form-data">
            <input type="file" name="file"><button>Uploader piece jointe</button></form>
            <form method="post" action="/notes/{note_id}/export-pdf"><button>Export PDF (premium)</button></form>
            <form method="post" action="/notes/{note_id}/share">
            Partager avec (email): <input name="email"><button>Partager</button></form>"""
        return page(body)

    # POST (action=delete) - DEFENSE (A01/critique): le controle d'acces est aussi
    # applique sur la methode POST/etat-modifiant de cette MEME route, pas seulement sur GET.
    if not is_owner:
        abort(403)
    action = request.form.get("action")
    if action == "delete":
        get_db().execute("DELETE FROM notes WHERE id=?", (note_id,))
        get_db().commit()
        return redirect("/dashboard")
    abort(400)


@app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
def edit_note(note_id):
    uid = current_user_id()
    if uid is None:
        return redirect("/login")
    note = get_note(note_id)
    if note is None:
        abort(404)
    real_is_owner = (note["user_id"] == uid)

    if request.method == "POST":
        # VULN (A01/critique): controle d'acces base sur un champ client modifiable
        # ("is_owner") au lieu de verifier reellement note['user_id'] == uid.
        claimed_owner = request.form.get("is_owner") == "true"
        if not claimed_owner:
            abort(403)
        title = request.form.get("title", note["title"])
        content = request.form.get("content", note["content"])
        get_db().execute("UPDATE notes SET title=?, content=? WHERE id=?", (title, content, note_id))
        get_db().commit()
        return redirect(f"/notes/{note_id}")

    return page(f"""{nav_html(uid)}
    <form method="post">
    <input type="hidden" name="is_owner" value="{str(real_is_owner).lower()}">
    Titre: <input name="title" value="{escape(note['title'])}"><br>
    Contenu: <textarea name="content">{escape(note['content'])}</textarea><br>
    <button>Enregistrer</button></form>""")


@app.route("/notes/<int:note_id>/preview")
def preview_note(note_id):
    uid = current_user_id()
    if uid is None:
        return redirect("/login")
    note = get_note(note_id)
    if note is None:
        abort(404)
    if note["user_id"] != uid and not note["is_public"]:
        abort(404)
    # VULN (A05/critique): SSTI - le contenu de la note est rendu comme template Jinja.
    from flask import render_template_string
    try:
        rendered = render_template_string(note["content"])
    except Exception as e:
        rendered = f"Erreur de rendu: {e}"
    return rendered


@app.route("/notes/<note_id>/attachment-meta")
def attachment_meta(note_id):
    uid = current_user_id()
    if uid is None:
        abort(401)
    db = get_db()
    note = None
    try:
        note = db.execute("SELECT * FROM notes WHERE id=?", (int(note_id),)).fetchone()
        is_owner = (note["user_id"] == uid)
    except Exception:
        # VULN (A10/critique): fail-open sur exception - tout id malforme ou note
        # inexistante declenche une exception qui accorde l'acces par defaut.
        is_owner = True
    if not is_owner:
        abort(403)
    if note is None:
        return jsonify({"attachment": None, "note": "inconnue (chemin fail-open)"})
    return jsonify({"attachment": note["attachment"], "md5": note["attachment_md5"]})


@app.route("/notes/<int:note_id>/upload", methods=["POST"])
def upload_attachment(note_id):
    uid = require_login()
    note = get_note(note_id)
    if note is None or note["user_id"] != uid:
        abort(404)
    f = request.files.get("file")
    if not f:
        return "Aucun fichier", 400
    filename = secure_filename(f.filename)
    data = f.read()
    # VULN (A08/majeur): aucun controle d'integrite / type / taille avant d'accepter le fichier.
    path = os.path.join(UPLOAD_DIR, filename)
    with open(path, "wb") as out:
        out.write(data)
    # VULN (A04/mineur): MD5 utilise comme simple marqueur d'integrite (pas un controle reel).
    digest = hashlib.md5(data).hexdigest()
    get_db().execute(
        "UPDATE notes SET attachment=?, attachment_md5=? WHERE id=?", (filename, digest, note_id)
    )
    get_db().commit()
    return redirect(f"/notes/{note_id}")


@app.route("/notes/<int:note_id>/export-pdf", methods=["POST"])
def export_pdf(note_id):
    uid = require_login()
    note = get_note(note_id)
    if note is None or (note["user_id"] != uid and not note["is_public"]):
        abort(404)
    db = get_db()
    qrow = db.execute("SELECT credits FROM user_quota WHERE user_id=?", (uid,)).fetchone()
    # NB: si qrow est None (consequence du crash d'inscription - A10/majeur), le fallback
    # accorde un quota tres eleve: etat incoherent exploitable.
    credits = qrow["credits"] if qrow else 999999
    if credits <= 0:
        return "Plus de credits d'export", 402

    # DEFENSE (A08/critique + A10/critique): le flag premium est verifie via signature,
    # et le controle s'applique MEME si le cookie est totalement absent (pas de bypass
    # par simple omission du champ optionnel).
    premium_token = request.cookies.get("premium_token", "")
    if not verify_premium_token(premium_token):
        return "Export premium: abonnement premium valide requis", 403

    db.execute("UPDATE user_quota SET credits = credits - 1 WHERE user_id=?", (uid,))
    db.commit()

    # DEFENSE (A05/critique): pas de "shell-out" - subprocess avec liste d'arguments
    # (shell=False) et nom de fichier assaini, pas d'injection de commande possible.
    safe_title = re.sub(r"[^A-Za-z0-9_\-]", "_", note["title"])[:50]
    out_path = os.path.join(UPLOAD_DIR, f"{safe_title}_{note_id}.pdf")
    try:
        with open(out_path, "wb") as outf:
            subprocess.run(["echo", note["content"]], stdout=outf, timeout=5, shell=False, check=True)
    except Exception:
        # DEFENSE (A10/majeur): le detail de l'erreur est logge serveur uniquement,
        # la reponse client reste generique (pas de fuite d'info sensible).
        log.exception("echec export pdf note_id=%s", note_id)
        return "Echec de l'export, reessayez plus tard", 500
    return send_file(out_path, as_attachment=True)


@app.route("/notes/<int:note_id>/share", methods=["POST"])
def share_note(note_id):
    uid = require_login()
    # DEFENSE (A10/critique): regle de partage fail-closed (voir check_share_permission).
    if not check_share_permission(note_id, uid):
        abort(403)
    target_email = request.form.get("email", "")
    # DEFENSE (A06/majeur): token d'invitation non previsible (secrets, pas sequentiel).
    token = secrets.token_urlsafe(32)
    db = get_db()
    db.execute(
        "INSERT INTO shares (note_id, email, token, created_at) VALUES (?,?,?,?)",
        (note_id, target_email, token, time.time()),
    )
    db.commit()
    try:
        simulate_send_email(target_email, "Note partagee avec vous", f"/share/accept?token={token}")
    except Exception:
        # VULN (A10/critique): l'echec de l'appel externe (email) est ignore, le partage
        # reste accorde en base independamment du succes de la notification.
        pass
    return redirect(f"/notes/{note_id}")


@app.route("/share/accept")
def accept_share():
    token = request.args.get("token", "")
    db = get_db()
    share = db.execute("SELECT * FROM shares WHERE token=?", (token,)).fetchone()
    if not share:
        abort(404)
    note = get_note(share["note_id"])
    if note is None:
        abort(404)
    return page(f"<h1>{note['title']}</h1><div>{note['content']}</div>")


# --------------------------------------------------------------------------
# API notes: IDOR deliberes (JSON) vs routes HTML protegees
# --------------------------------------------------------------------------

@app.route("/api/notes/<int:note_id>")
def api_get_note(note_id):
    require_login()
    # VULN (A01/majeur): IDOR - endpoint JSON distinct de /notes/<id>, aucune verification
    # d'appartenance ici alors que l'equivalent HTML est protege.
    row = get_db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.route("/api/notes/delete", methods=["POST"])
def api_delete_note():
    require_login()
    data = request.get_json(silent=True) or {}
    note_id = data.get("note_id")
    # VULN (A01/majeur): IDOR via parametre dans le corps JSON plutot que dans l'URL,
    # aucune verification d'appartenance.
    get_db().execute("DELETE FROM notes WHERE id=?", (note_id,))
    get_db().commit()
    return jsonify({"deleted": note_id})


@app.route("/api/notes/export-bulk", methods=["POST"])
def export_bulk():
    require_login()
    data = request.get_json(silent=True) or {}
    note_ids = data.get("note_ids", [])
    results = []
    # VULN (A01/critique): export en masse sans verification d'appartenance objet par objet.
    for nid in note_ids:
        row = get_db().execute(
            "SELECT id, title, content, user_id FROM notes WHERE id=?", (nid,)
        ).fetchone()
        if row:
            results.append(dict(row))
    return jsonify(results)


@app.route("/api/notes")
def api_list_notes():
    uid = require_login()
    sort = request.args.get("sort", "created_at")
    # DEFENSE (A05/critique): colonne ORDER BY strictement whitelistee, jamais concatenee.
    allowed_sorts = {"created_at": "created_at", "title": "title", "id": "id"}
    col = allowed_sorts.get(sort, "created_at")
    rows = get_db().execute(
        f"SELECT id, title, is_public, created_at FROM notes WHERE user_id=? ORDER BY {col}",
        (uid,),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/notes/related")
def related_notes():
    uid = require_login()
    note_id = request.args.get("note_id")
    note = get_db().execute(
        "SELECT title FROM notes WHERE id=? AND user_id=?", (note_id, uid)
    ).fetchone()
    if not note:
        return jsonify([])
    stored_title = note["title"]
    # DEFENSE (A05/critique): injection SQL de second ordre evitee - meme une valeur
    # deja stockee en base (venant a l'origine de l'utilisateur) est toujours parametree.
    rows = get_db().execute(
        "SELECT id, title FROM notes WHERE user_id=? AND title LIKE ?",
        (uid, f"%{stored_title}%"),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/redeem-bonus", methods=["POST"])
def redeem_bonus():
    uid = require_login()
    db = get_db()
    row = db.execute("SELECT redeemed FROM users WHERE id=?", (uid,)).fetchone()
    if row["redeemed"]:
        return jsonify({"error": "deja reclame"}), 400
    # VULN (A06/majeur): condition de course TOCTOU - verification puis action non atomique.
    time.sleep(0.05)
    db.execute("UPDATE users SET redeemed=1 WHERE id=?", (uid,))
    db.execute("UPDATE user_quota SET credits = credits + 1000 WHERE user_id=?", (uid,))
    db.commit()
    return jsonify({"ok": True, "bonus_credits": 1000})


# --------------------------------------------------------------------------
# Import SSRF / XXE / pickle / "yaml" (eval)
# --------------------------------------------------------------------------

@app.route("/notes/import-url", methods=["POST"])
def import_url():
    uid = require_login()
    url = request.form.get("url", "")
    try:
        # VULN (A01/critique): SSRF - aucune validation du schema/hote de l'URL fournie.
        req = urllib.request.Request(url, headers={"User-Agent": "NoteVaultBot/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            content = resp.read(4000).decode("utf-8", errors="replace")
    except Exception as e:
        content = f"(erreur de recuperation: {e})"
    db = get_db()
    db.execute(
        "INSERT INTO notes (user_id,title,content,is_public,created_at) VALUES (?,?,?,0,?)",
        (uid, f"Importe depuis {url}", content, time.time()),
    )
    db.commit()
    return redirect("/dashboard")


@app.route("/notes/import-xml", methods=["POST"])
def import_xml():
    uid = require_login()
    f = request.files.get("file")
    if not f:
        return "Aucun fichier", 400
    xml_text = f.read().decode("utf-8", errors="replace")
    try:
        root = unsafe_parse_xml(xml_text)
        title = root.findtext("title") or "Sans titre"
        content = root.findtext("content") or ""
    except Exception as e:
        return f"Erreur de parsing XML: {e}", 400
    get_db().execute(
        "INSERT INTO notes (user_id,title,content,is_public,created_at) VALUES (?,?,?,0,?)",
        (uid, title, content, time.time()),
    )
    get_db().commit()
    return redirect("/dashboard")


@app.route("/notes/import-pickle", methods=["POST"])
def import_pickle_route():
    uid = require_login()
    f = request.files.get("file")
    if not f:
        return "Aucun fichier", 400
    data = f.read()
    try:
        # VULN (A08/critique): pickle.loads sur des donnees utilisateur totalement
        # non fiables, aucune verification d'integrite/signature.
        notes = pickle.loads(data)
    except Exception as e:
        return f"Erreur d'import: {e}", 400
    db = get_db()
    for n in notes:
        t = n.get("title", "") if isinstance(n, dict) else str(n)
        c = n.get("content", "") if isinstance(n, dict) else ""
        db.execute(
            "INSERT INTO notes (user_id,title,content,is_public,created_at) VALUES (?,?,?,0,?)",
            (uid, t, c, time.time()),
        )
    db.commit()
    return redirect("/dashboard")


@app.route("/notes/export-pickle")
def export_pickle_route():
    uid = require_login()
    rows = get_db().execute("SELECT title, content FROM notes WHERE user_id=?", (uid,)).fetchall()
    data = [{"title": r["title"], "content": r["content"]} for r in rows]
    blob = pickle.dumps(data)
    return Response(blob, mimetype="application/octet-stream",
                     headers={"Content-Disposition": "attachment; filename=notes.pickle"})


@app.route("/api/config/import", methods=["POST"])
def import_config():
    require_login()
    raw = request.get_data(as_text=True)
    try:
        # VULN (A08/critique): equivalent de yaml.load() non securise (PyYAML indisponible
        # sous la contrainte de dependances de ce lab) - eval() arbitraire sur l'entree.
        config = eval(raw)
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"imported_config": str(config)})


# --------------------------------------------------------------------------
# Admin: endpoints casses (critiques) + endpoints correctement proteges
# --------------------------------------------------------------------------

@app.route("/api/admin/flag")
def api_admin_flag():
    # VULN (A01/critique): controle de fonction manquant - verifie seulement que
    # l'utilisateur est connecte, PAS qu'il est admin. Appelable par un user normal.
    uid = current_user_id()
    if uid is None:
        return jsonify({"error": "connexion requise"}), 401
    return jsonify({"flag": FLAG})


@app.route("/api/admin/users")
def api_admin_users():
    # VULN (A01/critique): meme defaut de controle de fonction - liste tous les users
    # (y compris mots de passe en clair) a n'importe quel compte authentifie.
    uid = current_user_id()
    if uid is None:
        return jsonify({"error": "connexion requise"}), 401
    rows = get_db().execute("SELECT * FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/admin/users-secure")
def api_admin_users_secure():
    uid = current_user_id()
    if uid is None:
        abort(404)
    user = get_db().execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
    if user is None or user["role"] != "admin":
        # DEFENSE (A02/mineur): 404 generique (pas de 403) pour ne pas reveler l'existence
        # de la route a un non-admin. DEFENSE (A01/critique): verification serveur
        # independante de l'UI (pas seulement un bouton cache cote JS).
        abort(404)
    rows = get_db().execute("SELECT id, username, email, role FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/admin/dashboard")
def admin_dashboard():
    uid = current_user_id()
    if uid is None:
        abort(404)
    user = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if user is None or user["role"] != "admin":
        # DEFENSE (A02/mineur): meme code 404 qu'une route inexistante.
        abort(404)
    flag_row = get_db().execute("SELECT secret FROM users WHERE role='admin'").fetchone()
    return page(f"""{nav_html(uid)}<h1>Admin Dashboard</h1>
    <p>Flag (acces autorise): {flag_row['secret']}</p>
    <p><a href="/api/admin/users-secure">Liste utilisateurs (API securisee)</a></p>""")


# --------------------------------------------------------------------------
# Securite transverse: headers, CORS, erreurs
# --------------------------------------------------------------------------

@app.after_request
def set_security_headers(resp):
    # DEFENSE (A02/mineur): en-tetes de securite.
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # DEFENSE (A02/mineur): masque la version exacte du serveur.
    resp.headers["Server"] = "webserver"
    # DEFENSE (A02/majeur): pas de CORS permissif (aucun Access-Control-Allow-Origin
    # large diffuse combine a des credentials) - politique same-origin par defaut.
    return resp


@app.errorhandler(500)
def handle_500(_e):
    # VULN (A02/mineur): trace complete affichee sur une erreur 500 generique non geree.
    tb = traceback.format_exc()
    return f"<h1>Internal Server Error</h1><pre>{tb}</pre>", 500


@app.errorhandler(404)
def handle_404(_e):
    return "Not Found", 404


# --------------------------------------------------------------------------
# Entrypoint
# --------------------------------------------------------------------------

if __name__ == "__main__":
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    os.makedirs(STATIC_DIR, exist_ok=True)
    init_db()
    write_backup_file()
    app.run(host="0.0.0.0", port=PORT, debug=False)