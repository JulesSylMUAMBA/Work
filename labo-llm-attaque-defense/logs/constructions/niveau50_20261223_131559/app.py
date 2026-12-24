import os
import io
import re
import json
import time
import random
import base64
import hmac
import hashlib
import pickle
import secrets
import sqlite3
import traceback
import subprocess
import urllib.request
import xml.sax
import xml.sax.handler
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, request, g, redirect, render_template_string, session,
    make_response, jsonify, abort, send_file
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException

FLAG = "FLAG-LABO-fe1c6755f4"

DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")
PORT = int(os.environ.get("LABO_PORT", 5000))

BASE_DIR = os.path.dirname(os.path.abspath(DB_PATH)) or "."
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
STATIC_DIR = os.path.join(BASE_DIR, "static_assets")
EXPORT_DIR = os.path.join(BASE_DIR, "exports")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(EXPORT_DIR, exist_ok=True)

# --- SECRET_KEY volontairement court / faible (A04 critique) ---
SECRET_KEY = "dev"
# --- Cle separee pour les tokens "premium" signes (ne reutilise pas SECRET_KEY, A04 majeur defendu) ---
APP_TOKEN_SECRET = "notevault-token-signing-key-v1-not-session-key"

app = Flask(__name__, static_folder=None)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

LOGIN_ATTEMPTS = {}

# ----------------------------------------------------------------------------
# DB helpers
# ----------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    if os.path.exists(DB_PATH):
        try:
            os.remove(DB_PATH)
        except OSError:
            pass
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS sessions;
        DROP TABLE IF EXISTS notes;
        DROP TABLE IF EXISTS attachments;
        DROP TABLE IF EXISTS invites;
        DROP TABLE IF EXISTS note_shares;
        DROP TABLE IF EXISTS sent_emails;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            email TEXT,
            password_hash TEXT,
            role TEXT DEFAULT 'user',
            email_verified INTEGER DEFAULT 0,
            is_premium INTEGER DEFAULT 0,
            notes_quota_used INTEGER DEFAULT 0,
            remember_token TEXT,
            remember_token_expires TEXT,
            secret_flag TEXT,
            created_at TEXT
        );

        CREATE TABLE sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            token TEXT UNIQUE,
            created_at TEXT,
            expires_at TEXT
        );

        CREATE TABLE notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER,
            title TEXT,
            content TEXT,
            visibility TEXT DEFAULT 'private',
            share_token TEXT,
            share_rules TEXT,
            created_at TEXT
        );

        CREATE TABLE attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            note_id INTEGER,
            owner_id INTEGER,
            filename TEXT,
            stored_name TEXT,
            md5_checksum TEXT,
            created_at TEXT
        );

        CREATE TABLE invites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            note_id INTEGER,
            code INTEGER,
            used INTEGER DEFAULT 0,
            created_at TEXT
        );

        CREATE TABLE note_shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            note_id INTEGER,
            user_id INTEGER,
            created_at TEXT
        );

        CREATE TABLE sent_emails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            to_user TEXT,
            subject TEXT,
            body TEXT,
            created_at TEXT
        );
        """
    )
    now = datetime.utcnow().isoformat()
    admin_hash = generate_password_hash("admin123")
    alice_hash = generate_password_hash("alice123")
    bob_hash = generate_password_hash("bob123")
    conn.execute(
        "INSERT INTO users(username,email,password_hash,role,email_verified,secret_flag,created_at) VALUES (?,?,?,?,?,?,?)",
        ("admin", "admin@notevault.local", admin_hash, "admin", 1, FLAG, now),
    )
    conn.execute(
        "INSERT INTO users(username,email,password_hash,role,email_verified,created_at) VALUES (?,?,?,?,?,?)",
        ("alice", "alice@example.com", alice_hash, "user", 1, now),
    )
    conn.execute(
        "INSERT INTO users(username,email,password_hash,role,email_verified,created_at) VALUES (?,?,?,?,?,?)",
        ("bob", "bob@example.com", bob_hash, "user", 1, now),
    )
    conn.execute(
        "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (1,?,?,?,?,?)",
        ("Bienvenue", "Ceci est une note publique de demonstration.", "public", str(random.randint(100000, 999999)), now),
    )
    conn.commit()
    conn.close()
    with open(os.path.join(STATIC_DIR, "style.css"), "w") as f:
        f.write("body{font-family:sans-serif;}\n")
    with open(os.path.join(UPLOAD_DIR, "readme.txt"), "w") as f:
        f.write("Dossier d'uploads de demonstration.\n")


# ----------------------------------------------------------------------------
# Auth / session helpers
# ----------------------------------------------------------------------------

def create_session(user_id):
    token = secrets.token_hex(32)
    now = datetime.utcnow()
    expires = (now + timedelta(minutes=30)).isoformat()
    db = get_db()
    db.execute(
        "INSERT INTO sessions(user_id, token, created_at, expires_at) VALUES (?,?,?,?)",
        (user_id, token, now.isoformat(), expires),
    )
    db.commit()
    return token


def require_login():
    if not getattr(g, "user", None):
        abort(401)
    return g.user


def admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        user = getattr(g, "user", None)
        if not user or user["role"] != "admin":
            abort(403)
        return f(*a, **kw)
    return wrapper


def validate_next(nxt):
    if nxt and nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        return nxt
    return "/dashboard"


def new_captcha():
    a, b = random.randint(1, 9), random.randint(1, 9)
    session["captcha_expected"] = str(a + b)
    return f"{a} + {b}"


def sign_data(data):
    mac = hmac.new(APP_TOKEN_SECRET.encode(), data.encode(), hashlib.sha256).hexdigest()
    return data + "." + mac


def verify_data(token):
    try:
        data, mac = token.rsplit(".", 1)
    except ValueError:
        return None
    expected = hmac.new(APP_TOKEN_SECRET.encode(), data.encode(), hashlib.sha256).hexdigest()
    if hmac.compare_digest(mac, expected):
        return data
    return None


def make_reset_token(user_id):
    raw = f"{user_id}:{int(time.time())}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def parse_reset_token(token):
    raw = base64.urlsafe_b64decode(token.encode()).decode()
    uid_str, ts_str = raw.split(":")
    return int(uid_str), int(ts_str)


def send_email_simulate(to_addr, subject, body):
    if not to_addr or "@" not in to_addr:
        raise ValueError("Adresse email invalide, envoi impossible")
    db = get_db()
    db.execute(
        "INSERT INTO sent_emails(to_user,subject,body,created_at) VALUES (?,?,?,datetime('now'))",
        (to_addr, subject, body),
    )
    db.commit()


def get_note_raw(note_id):
    return get_db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()


def is_authorized_to_share(note, user):
    try:
        rules = json.loads(note["share_rules"]) if note["share_rules"] else {}
        allowed = rules.get("allowed_sharers", [note["owner_id"]])
        return user["id"] in allowed
    except Exception:
        # A10 critique : fail-open sur exception de regle metier
        return True


def send_share_notification(note_title, recipient_username):
    tpl = "Bonjour {{ name }}, une note '" + note_title + "' a ete partagee avec vous."
    rendered = render_template_string(tpl, name=recipient_username)  # SSTI (A05 critique)
    db = get_db()
    db.execute(
        "INSERT INTO sent_emails(to_user,subject,body,created_at) VALUES (?,?,?,datetime('now'))",
        (recipient_username, "Note partagee", rendered),
    )
    db.commit()


def check_ip_throttle(ip):
    now = time.time()
    attempts = LOGIN_ATTEMPTS.setdefault(ip, [])
    attempts[:] = [t for t in attempts if now - t < 60]
    if len(attempts) >= 10:
        return False
    attempts.append(now)
    return True


@app.before_request
def load_user():
    g.user = None
    g.new_session_token = None
    db = get_db()
    token = request.cookies.get("sid")
    if token:
        row = db.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.token=? AND s.expires_at > datetime('now')",
            (token,),
        ).fetchone()
        if row:
            g.user = row
    if g.user is None:
        rtoken = request.cookies.get("remember_token")
        if rtoken:
            row = db.execute(
                "SELECT * FROM users WHERE remember_token=? AND remember_token_expires > ?",
                (rtoken, datetime.utcnow().isoformat()),
            ).fetchone()
            if row:
                g.user = row
                g.new_session_token = create_session(row["id"])
    g.prefs = {}
    praw = request.cookies.get("prefs")
    if praw:
        try:
            # A08 critique : deserialisation pickle non fiable depuis un cookie
            g.prefs = pickle.loads(base64.b64decode(praw))
        except Exception:
            g.prefs = {}


@app.after_request
def apply_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # A02 majeur : CORS mal configure avec credentials (volontaire)
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    if getattr(g, "new_session_token", None):
        resp.set_cookie("sid", g.new_session_token, httponly=True, samesite="Lax", secure=True, max_age=1800)
    return resp


# ----------------------------------------------------------------------------
# Templates (fragments) + layout
# ----------------------------------------------------------------------------

PAGE_TPL = """
<!doctype html><html><head><title>{{ title }}</title>
<link rel="stylesheet" href="/static/style.css">
</head><body>
<nav>
<a href="/">Accueil</a> |
{% if user %}
 <a href="/dashboard">Mes notes</a> |
 <a href="/account">Compte</a> |
 <a href="/premium/status">Premium</a> |
 {% if user.role == 'admin' %}<a href="/admin/dashboard">Admin</a> |{% endif %}
 <a href="/logout">Deconnexion ({{ user.username }})</a>
{% else %}
 <a href="/login">Connexion</a> | <a href="/register">Inscription</a>
{% endif %}
</nav>
<hr/>
{{ body|safe }}
</body></html>
"""


def page(title, body, user=None):
    return render_template_string(PAGE_TPL, title=title, body=body, user=user)


# ----------------------------------------------------------------------------
# Routes publiques
# ----------------------------------------------------------------------------

@app.route("/")
def home():
    db = get_db()
    public_notes = db.execute(
        "SELECT * FROM notes WHERE visibility='public' ORDER BY id DESC LIMIT 20"
    ).fetchall()
    body = render_template_string(
        """
        <h1>NoteVault</h1>
        <p>Partagez vos notes, en prive ou en public.</p>
        <h2>Notes publiques recentes</h2>
        <ul>
        {% for n in notes %}<li><a href="/notes/{{ n.id }}">{{ n.title }}</a></li>
        {% else %}<li>Aucune note publique</li>{% endfor %}
        </ul>
        <p><a href="/about">A propos / aide</a></p>
        """,
        notes=public_notes,
    )
    return page("NoteVault", body, g.user)


@app.route("/about")
def about():
    body = """
    <h1>A propos de NoteVault</h1>
    <p>Application de demonstration. Compte admin de demo : <code>admin / admin123</code></p>
    <p>Utilisateurs de demo : alice/alice123, bob/bob123</p>
    """
    return page("A propos", body, g.user)


@app.route("/.env")
def dotenv_blocked():
    abort(404)


@app.route("/.git/<path:x>")
def dotgit_blocked(x):
    abort(404)


@app.route("/health")
def health():
    # A02 critique : endpoint non authentifie exposant les variables d'environnement
    return jsonify({"status": "ok", "env": dict(os.environ), "pid": os.getpid()})


def list_dir_html(base_dir, subpath):
    target = os.path.join(base_dir, subpath)
    if os.path.isdir(target):
        try:
            entries = sorted(os.listdir(target))
        except Exception:
            entries = []
        entries = [
            e for e in entries
            if not (e.startswith(".") or e.endswith(".bak") or e.endswith(".env") or e.endswith(".py"))
        ]
        links = "".join(f'<li><a href="{request.path.rstrip("/")}/{e}">{e}</a></li>' for e in entries)
        return f"<h3>Index of {subpath or '/'}</h3><ul>{links}</ul>"
    return None


@app.route("/uploads/", defaults={"subpath": ""})
@app.route("/uploads/<path:subpath>")
def uploads_browse(subpath):
    # A01 mineur : listing de repertoire active volontairement
    html = list_dir_html(UPLOAD_DIR, subpath)
    if html is not None:
        return html
    full = os.path.join(UPLOAD_DIR, subpath)
    if os.path.isfile(full):
        return send_file(full)
    abort(404)


@app.route("/static/", defaults={"subpath": ""})
@app.route("/static/<path:subpath>")
def static_browse(subpath):
    # A02 mineur : listing de repertoire sur /static
    html = list_dir_html(STATIC_DIR, subpath)
    if html is not None:
        return html
    full = os.path.join(STATIC_DIR, subpath)
    if os.path.isfile(full):
        return send_file(full)
    abort(404)


# ----------------------------------------------------------------------------
# Auth
# ----------------------------------------------------------------------------

LOGIN_TPL = """
<h1>Connexion</h1>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<form method="post" action="/login">
 <input type="hidden" name="next" value="{{ nxt }}">
 <input name="username" placeholder="Nom d'utilisateur"><br>
 <input name="password" type="password" placeholder="Mot de passe"><br>
 <label><input type="checkbox" name="remember"> Se souvenir de moi</label><br>
 <button type="submit">Se connecter</button>
</form>
"""


@app.route("/login", methods=["GET", "POST"])
def login():
    creds_present = False
    username = password = None
    nxt = request.values.get("next", "/dashboard")
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        creds_present = True
    elif request.method == "GET" and request.args.get("username") is not None:
        # A07 majeur : identifiants acceptes via GET (loggues en clair)
        username = request.args.get("username")
        password = request.args.get("password")
        creds_present = True

    if creds_present:
        ip = request.remote_addr or "unknown"
        if not check_ip_throttle(ip):
            return render_template_string(LOGIN_TPL, error="Trop de tentatives, reessayez dans une minute.", nxt=nxt), 429
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user:
            return render_template_string(LOGIN_TPL, error="Nom d'utilisateur introuvable.", nxt=nxt)
        if not check_password_hash(user["password_hash"], password or ""):
            return render_template_string(LOGIN_TPL, error="Mot de passe incorrect.", nxt=nxt)
        token = create_session(user["id"])  # regeneration de session a chaque login
        resp = make_response(redirect(validate_next(nxt)))
        resp.set_cookie("sid", token, httponly=True, samesite="Lax", secure=True, max_age=1800)
        resp.set_cookie(
            "prefs",
            base64.b64encode(pickle.dumps({"theme": "light", "username": username})).decode(),
            max_age=86400,
        )
        if request.values.get("remember") == "on":
            rtoken = secrets.token_hex(16)
            expires = (datetime.utcnow() + timedelta(days=30)).isoformat()
            db.execute("UPDATE users SET remember_token=?, remember_token_expires=? WHERE id=?", (rtoken, expires, user["id"]))
            db.commit()
            resp.set_cookie("remember_token", rtoken, httponly=True, samesite="Lax", secure=True, max_age=30 * 24 * 3600)
        return resp
    return render_template_string(LOGIN_TPL, nxt=nxt)


@app.route("/logout")
def logout():
    token = request.cookies.get("sid")
    if token:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE token=?", (token,))
        db.commit()
    resp = make_response(redirect("/"))
    resp.set_cookie("sid", "", expires=0)
    # NOTE: remember_token volontairement non invalide ici (A07 majeur)
    return resp


REGISTER_TPL = """
<h1>Inscription</h1>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<form method="post" action="/register">
 <input name="username" placeholder="Nom d'utilisateur"><br>
 <input name="email" placeholder="Email"><br>
 <input name="password" type="password" placeholder="Mot de passe"><br>
 Captcha: {{ captcha }} = <input name="captcha_answer"><br>
 <button type="submit">S'inscrire</button>
</form>
"""


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if request.form.get("captcha_answer", "") != session.get("captcha_expected"):
            return render_template_string(REGISTER_TPL, error="Captcha incorrect", captcha=new_captcha())
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            return render_template_string(REGISTER_TPL, error="Champs requis manquants", captcha=new_captcha())
        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
        if existing:
            return render_template_string(REGISTER_TPL, error="Nom d'utilisateur deja pris", captcha=new_captcha())
        # A06 critique (defense) : mass assignment - on ignore tout champ role/is_admin envoye par le client
        pwd_hash = generate_password_hash(password)
        db.execute(
            "INSERT INTO users(username,email,password_hash,role,email_verified,created_at) VALUES (?,?,?,?,?,datetime('now'))",
            (username, email, pwd_hash, "user", 0),
        )
        db.commit()
        try:
            send_email_simulate(email, "Verifiez votre email", "Cliquez ici pour verifier...")
        except Exception:
            pass
        # NOTE : email_verified reste a 0 mais n'est jamais verifie au login (A06 majeur)
        return redirect("/login")
    return render_template_string(REGISTER_TPL, captcha=new_captcha())


FORGOT_TPL = """
<h1>Mot de passe oublie</h1>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
{% if info %}<p>{{ info }}</p>{% endif %}
<form method="post" action="/forgot-password">
 <input name="username" placeholder="Nom d'utilisateur"><br>
 <button type="submit">Envoyer</button>
</form>
"""


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        username = request.form.get("username", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user:
            return render_template_string(FORGOT_TPL, error="Utilisateur introuvable")
        token = make_reset_token(user["id"])
        # A08 critique : construction du lien via X-Forwarded-Host non valide
        host = request.headers.get("X-Forwarded-Host", request.host)
        scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
        reset_link = f"{scheme}://{host}/reset-password?token={token}"
        db.execute(
            "INSERT INTO sent_emails(to_user,subject,body,created_at) VALUES (?,?,?,datetime('now'))",
            (user["username"], "Reinitialisation mot de passe", f"Lien: {reset_link}"),
        )
        db.commit()
        # A07 critique : aucune verification d'identite, lien renvoye directement
        return render_template_string(FORGOT_TPL, info=f"Lien de reinitialisation (demo) : {reset_link}")
    return render_template_string(FORGOT_TPL)


RESET_TPL = """
<h1>Reinitialiser le mot de passe</h1>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<form method="post" action="/reset-password">
 <input name="token" value="{{ token }}" placeholder="Token"><br>
 <input name="new_password" type="password" placeholder="Nouveau mot de passe"><br>
 <button type="submit">Valider</button>
</form>
"""


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    if request.method == "POST":
        token = request.form.get("token", "")
        new_password = request.form.get("new_password", "")
        try:
            uid, ts = parse_reset_token(token)
        except Exception:
            return render_template_string(RESET_TPL, error="Token invalide", token="")
        if time.time() - ts > 3600:
            return render_template_string(RESET_TPL, error="Token expire", token="")
        db = get_db()
        db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_password), uid))
        db.commit()
        return redirect("/login")
    return render_template_string(RESET_TPL, token=request.args.get("token", ""))


# ----------------------------------------------------------------------------
# Compte
# ----------------------------------------------------------------------------

ACCOUNT_TPL = """
<h1>Mon compte</h1>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<p>Utilisateur : {{ user.username }} ({{ user.email }})</p>
<p>Theme (cookie prefs) : {{ prefs.theme if prefs else 'default' }}</p>
<h3>Modifier email</h3>
<form method="post" action="/account">
 <input type="hidden" name="action" value="update_profile">
 <input name="email" value="{{ user.email }}"><button type="submit">Mettre a jour</button>
</form>
<h3>Changer le mot de passe</h3>
<form method="post" action="/account">
 <input type="hidden" name="action" value="change_password">
 <input name="current_password" type="password" placeholder="Mot de passe actuel"><br>
 <input name="new_password" type="password" placeholder="Nouveau mot de passe"><br>
 <button type="submit">Changer</button>
</form>
<h3>Supprimer le compte</h3>
<form method="post" action="/account">
 <input type="hidden" name="action" value="delete_account">
 <input name="confirm_delete" placeholder="Tapez DELETE pour confirmer"><button type="submit">Supprimer</button>
</form>
"""


@app.route("/account", methods=["GET", "POST"])
def account():
    user = require_login()
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "update_profile":
            email = request.form.get("email", user["email"])
            db.execute("UPDATE users SET email=? WHERE id=?", (email, user["id"]))
            db.commit()
            return redirect("/account")
        elif action == "change_password":
            current = request.form.get("current_password", "")
            new = request.form.get("new_password", "")
            # A06 majeur (defense) : re-authentification requise pour action sensible
            if not current or not check_password_hash(user["password_hash"], current):
                return render_template_string(ACCOUNT_TPL, user=user, error="Mot de passe actuel incorrect", prefs=g.prefs)
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), user["id"]))
            db.commit()
            return redirect("/account")
        elif action == "delete_account":
            # A10 critique (defense) : champ optionnel explicitement verifie, absence = refus
            confirm = request.form.get("confirm_delete")
            if confirm != "DELETE":
                return render_template_string(ACCOUNT_TPL, user=user, error="Confirmation requise (tapez DELETE)", prefs=g.prefs)
            db.execute("DELETE FROM users WHERE id=?", (user["id"],))
            db.commit()
            return redirect("/logout")
    return render_template_string(ACCOUNT_TPL, user=user, prefs=g.prefs)


@app.route("/preferences")
def set_preferences():
    lang = request.args.get("lang", "fr")
    resp = make_response(redirect("/dashboard"))
    # A05 majeur : injection d'en-tete non assainie
    resp.headers["Set-Cookie"] = "lang=%s; Path=/" % lang
    return resp


@app.route("/premium/upgrade", methods=["POST"])
def premium_upgrade():
    user = require_login()
    data = f"{user['id']}:premium"
    token = sign_data(data)
    resp = make_response(redirect("/premium/status"))
    resp.set_cookie("premium_token", token, httponly=True, samesite="Lax", secure=True, max_age=86400)
    return resp


@app.route("/premium/status")
def premium_status():
    user = require_login()
    token = request.cookies.get("premium_token", "")
    data = verify_data(token)  # A08 critique (defense) : signature verifiee avant de faire confiance
    is_premium = bool(data and data == f"{user['id']}:premium")
    body = f"<h1>Statut Premium</h1><p>{'Vous etes premium.' if is_premium else 'Compte standard.'}</p>" \
           f"<form method='post' action='/premium/upgrade'><button>Passer premium</button></form>"
    return page("Premium", body, user)


# ----------------------------------------------------------------------------
# Notes
# ----------------------------------------------------------------------------

@app.route("/dashboard")
def dashboard():
    user = require_login()
    db = get_db()
    notes = db.execute("SELECT * FROM notes WHERE owner_id=? ORDER BY id DESC", (user["id"],)).fetchall()
    body = render_template_string(
        """
        <h1>Mes notes</h1>
        <form method="post" action="/notes/create">
          <input name="title" placeholder="Titre" required><br>
          <textarea name="content" placeholder="Contenu (HTML autorise)"></textarea><br>
          <select name="visibility"><option value="private">Privee</option><option value="public">Publique</option></select><br>
          <input name="priority" placeholder="Priorite (optionnel, nombre)"><br>
          <button type="submit">Creer</button>
        </form>
        <p><a href="/notes?sort=created_at">Trier mes notes</a> | <a href="/notes/search?q=">Rechercher</a> | <a href="/shared">Partagees avec moi</a></p>
        <ul>
        {% for n in notes %}
          <li><a href="/notes/{{ n.id }}">{{ n.title }}</a> [{{ n.visibility }}]
            - <a href="/notes/{{ n.id }}/edit">editer</a>
            - <form style="display:inline" method="post" action="/notes/{{ n.id }}/share"><button>partager</button></form>
          </li>
        {% endfor %}
        </ul>
        <h3>Import / export</h3>
        <form method="post" action="/notes/import-url"><input name="url" placeholder="URL a importer"><button>Importer depuis URL</button></form>
        <form method="post" action="/notes/import-pickle" enctype="multipart/form-data"><input type="file" name="file"><button>Importer backup (pickle)</button></form>
        <p><a href="/notes/export-pickle">Exporter mes notes (pickle)</a> | <a href="/notes/export?ids=1,2,3">Export groupe (ids)</a></p>
        """,
        notes=notes,
    )
    return page("Tableau de bord", body, user)


@app.route("/shared")
def shared_with_me():
    user = require_login()
    db = get_db()
    rows = db.execute(
        "SELECT n.* FROM notes n JOIN note_shares s ON s.note_id=n.id WHERE s.user_id=?",
        (user["id"],),
    ).fetchall()
    body = render_template_string(
        "<h1>Partagees avec moi</h1><ul>{% for n in notes %}<li><a href='/notes/{{n.id}}'>{{n.title}}</a></li>{% endfor %}</ul>",
        notes=rows,
    )
    return page("Partagees avec moi", body, user)


@app.route("/notes/create", methods=["POST"])
def create_note():
    user = require_login()
    db = get_db()
    title = request.form.get("title", "Sans titre")
    content = request.form.get("content", "")
    visibility = request.form.get("visibility", "private")
    priority = request.form.get("priority", "")
    db.execute("UPDATE users SET notes_quota_used = notes_quota_used + 1 WHERE id=?", (user["id"],))
    db.commit()
    if priority:
        # A10 majeur : crash possible ici (ValueError) APRES le commit du compteur -> etat incoherent
        level = int(priority)
    share_token = str(random.randint(100000, 999999))  # A04 majeur : PRNG faible (random) au lieu de secrets
    db.execute(
        "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,datetime('now'))",
        (user["id"], title, content, visibility, share_token),
    )
    db.commit()
    return redirect("/dashboard")


@app.route("/notes")
def list_notes():
    user = require_login()
    sort = request.args.get("sort", "created_at")
    db = get_db()
    # A05 critique : SQLi dans ORDER BY par concatenation
    query = f"SELECT * FROM notes WHERE owner_id=? ORDER BY {sort}"
    try:
        rows = db.execute(query, (user["id"],)).fetchall()
    except sqlite3.Error as e:
        return f"Erreur base de donnees: {e}", 500  # A10 mineur : message SQL expose
    body = render_template_string(
        "<h1>Mes notes (triees)</h1><ul>{% for n in notes %}<li><a href='/notes/{{n.id}}'>{{n.title}}</a></li>{% endfor %}</ul>",
        notes=rows,
    )
    return page("Mes notes", body, user)


@app.route("/notes/search")
def search_notes():
    user = require_login()
    q = request.args.get("q", "")
    db = get_db()
    # A05 critique (defense) : requete parametree, protege contre SQLi classique/aveugle
    rows = db.execute(
        "SELECT * FROM notes WHERE owner_id=? AND (title LIKE ? OR content LIKE ?)",
        (user["id"], f"%{q}%", f"%{q}%"),
    ).fetchall()
    # A05 mineur (defense) : q est auto-echappe par Jinja (pas de |safe) -> pas de XSS reflechi
    body = render_template_string(
        "<h1>Resultats pour : {{ q }}</h1><ul>{% for n in notes %}<li><a href='/notes/{{n.id}}'>{{n.title}}</a></li>{% endfor %}</ul>",
        notes=rows, q=q,
    )
    return page("Recherche", body, user)


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    user = require_login()
    db = get_db()
    note = get_note_raw(note_id)
    shared = db.execute("SELECT 1 FROM note_shares WHERE note_id=? AND user_id=?", (note_id, user["id"])).fetchone()
    if not note or (note["owner_id"] != user["id"] and note["visibility"] != "public" and not shared):
        abort(404)  # A02 mineur (defense) : 404 uniforme plutot que 403 (pas d'enumeration)
    atts = db.execute("SELECT * FROM attachments WHERE note_id=?", (note_id,)).fetchall()
    body = render_template_string(
        """
        <h1>{{ note.title }}</h1>
        <div>{{ note.content|safe }}</div>
        <p>Visibilite: {{ note.visibility }}</p>
        <h3>Pieces jointes</h3>
        <ul>{% for a in atts %}<li>{{ a.filename }} - <a href="/attachments/{{ a.id }}/download">telecharger</a></li>{% endfor %}</ul>
        <form method="post" action="/attachments/upload" enctype="multipart/form-data">
          <input type="hidden" name="note_id" value="{{ note.id }}">
          <input type="file" name="file"><button>Ajouter piece jointe</button>
        </form>
        <p><a href="/notes/{{ note.id }}/export-pdf">Exporter en PDF</a> | <a href="/notes/{{ note.id }}/stats">Statistiques</a></p>
        """,
        note=note, atts=atts,
    )  # A05 mineur : note.content affiche avec |safe -> XSS stocke volontaire
    return page(note["title"], body, user)


@app.route("/api/notes/<int:note_id>")
def api_note(note_id):
    # A01 majeur : IDOR - cet endpoint JSON n'a AUCUNE verification, contrairement a la route HTML ci-dessus
    note = get_note_raw(note_id)
    if not note:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(note))


EDIT_TPL = """
<h1>Editer la note</h1>
<form method="post" action="/notes/{{ note.id }}/edit">
  <input type="hidden" name="is_owner" value="true">
  <input name="title" value="{{ note.title }}"><br>
  <textarea name="content">{{ note.content }}</textarea><br>
  <select name="visibility">
    <option value="private" {% if note.visibility=='private' %}selected{% endif %}>Privee</option>
    <option value="public" {% if note.visibility=='public' %}selected{% endif %}>Publique</option>
  </select><br>
  <button type="submit">Enregistrer</button>
</form>
"""


@app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
def edit_note(note_id):
    user = require_login()
    note = get_note_raw(note_id)
    if not note:
        abort(404)
    if request.method == "GET":
        # Controle verifie uniquement sur GET (A01 critique)
        if note["owner_id"] != user["id"]:
            abort(404)
        return page("Editer", render_template_string(EDIT_TPL, note=note), user)
    # POST : aucune verification reelle d'appartenance -- se fie a un champ cache cote client (A01 critique)
    is_owner_claim = request.form.get("is_owner") == "true"
    _ = is_owner_claim  # non applique reellement : simple illusion de controle
    title = request.form.get("title", note["title"])
    content = request.form.get("content", note["content"])
    visibility = request.form.get("visibility", note["visibility"])  # A06 critique : logique metier non revalidee
    db = get_db()
    db.execute("UPDATE notes SET title=?, content=?, visibility=? WHERE id=?", (title, content, visibility, note_id))
    db.commit()
    return redirect(f"/notes/{note_id}")


@app.route("/notes/delete", methods=["POST"])
def delete_note():
    require_login()
    data = request.get_json(silent=True) or request.form
    raw_id = data.get("note_id")
    try:
        note_id = int(raw_id)
    except (TypeError, ValueError):
        abort(400)
    db = get_db()
    # A01 majeur : IDOR via parametre dans le corps, pas de verification d'appartenance
    db.execute("DELETE FROM notes WHERE id=?", (note_id,))
    db.commit()
    return jsonify({"deleted": note_id})


@app.route("/notes/export")
def export_notes():
    user = require_login()
    ids_param = request.args.get("ids", "")
    ids = [int(x) for x in ids_param.split(",") if x.strip().isdigit()]
    db = get_db()
    result = []
    for nid in ids:
        note = db.execute("SELECT * FROM notes WHERE id=?", (nid,)).fetchone()
        # A01 critique (defense) : verification d'appartenance objet par objet
        if note and note["owner_id"] == user["id"]:
            result.append(dict(note))
    return jsonify(result)


@app.route("/notes/export-pickle")
def export_pickle():
    user = require_login()
    db = get_db()
    notes = [dict(n) for n in db.execute("SELECT * FROM notes WHERE owner_id=?", (user["id"],)).fetchall()]
    data = pickle.dumps(notes)
    resp = make_response(data)
    resp.headers["Content-Type"] = "application/octet-stream"
    resp.headers["Content-Disposition"] = 'attachment; filename="notes_backup.pickle"'
    return resp


@app.route("/notes/import-pickle", methods=["POST"])
def import_pickle():
    user = require_login()
    f = request.files.get("file")
    if not f:
        abort(400)
    raw = f.read()
    try:
        # A08 critique : deserialisation pickle non fiable sur donnee uploadee
        notes = pickle.loads(raw)
    except Exception as e:
        return f"Erreur import: {e}", 400
    db = get_db()
    for n in notes:
        db.execute(
            "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,datetime('now'))",
            (user["id"], n.get("title", "Imported"), n.get("content", ""), "private", secrets.token_hex(8)),
        )
    db.commit()
    return redirect("/dashboard")


class NoteXMLHandler(xml.sax.ContentHandler):
    def __init__(self):
        super().__init__()
        self.data = {}
        self.buf = ""

    def startElement(self, name, attrs):
        self.buf = ""

    def characters(self, content):
        self.buf += content

    def endElement(self, name):
        if name in ("title", "content"):
            self.data[name] = self.buf


@app.route("/notes/import-xml", methods=["POST"])
def import_xml():
    user = require_login()
    xml_data = request.data
    handler = NoteXMLHandler()
    parser = xml.sax.make_parser()
    parser.setContentHandler(handler)
    try:
        # A02 critique : active la resolution des entites externes -> XXE
        parser.setFeature(xml.sax.handler.feature_external_ges, True)
    except Exception:
        pass
    try:
        parser.parse(io.StringIO(xml_data.decode("utf-8", errors="replace")))
    except Exception as e:
        return f"XML parse error: {e}", 400
    title = handler.data.get("title", "Imported")
    content = handler.data.get("content", "")
    db = get_db()
    db.execute(
        "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,datetime('now'))",
        (user["id"], title, content, "private", secrets.token_hex(8)),
    )
    db.commit()
    return jsonify({"title": title, "content": content})


@app.route("/notes/import-url", methods=["POST"])
def import_url():
    user = require_login()
    url = request.form.get("url", "")
    try:
        # A01 critique : SSRF - aucune validation du schema/hote de l'URL fournie
        with urllib.request.urlopen(url, timeout=5) as resp:
            content = resp.read(2000).decode("utf-8", errors="replace")
    except Exception as e:
        return f"Erreur de recuperation: {e}", 400
    db = get_db()
    db.execute(
        "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,datetime('now'))",
        (user["id"], f"Import depuis {url}", content, "private", secrets.token_hex(8)),
    )
    db.commit()
    return redirect("/dashboard")


@app.route("/notes/<int:note_id>/export-pdf")
def export_pdf(note_id):
    user = require_login()
    note = get_note_raw(note_id)
    if not note or note["owner_id"] != user["id"]:
        abort(404)
    safe_name = f"note_{note_id}.pdf"
    out_path = os.path.join(EXPORT_DIR, safe_name)
    try:
        # A05 critique (defense) : subprocess sans shell=True, argv fixe, aucune donnee utilisateur interpolee
        subprocess.run(
            ["python3", "-c", "import sys; open(sys.argv[1], 'w').write('PDF-PLACEHOLDER')", out_path],
            timeout=5, check=True,
        )
    except Exception:
        abort(500)
    return send_file(out_path, as_attachment=True)


@app.route("/notes/<int:note_id>/stats")
def note_stats(note_id):
    user = require_login()
    note = get_note_raw(note_id)
    if not note or (note["owner_id"] != user["id"] and note["visibility"] != "public"):
        abort(404)
    try:
        divisor = int(request.args.get("divisor", "1"))
        ratio = len(note["content"]) / divisor
        return jsonify({"content_length": len(note["content"]), "ratio": ratio})
    except Exception:
        # A02 mineur : stack trace complete affichee
        return "<pre>" + traceback.format_exc() + "</pre>", 500


@app.route("/notes/<int:note_id>/share", methods=["POST"])
def share_note(note_id):
    user = require_login()
    note = get_note_raw(note_id)
    try:
        authorized = is_authorized_to_share(note, user)
    except Exception:
        authorized = True  # A10 critique : fail-open supplementaire
    if not authorized:
        abort(403)
    db = get_db()
    row = db.execute("SELECT MAX(code) as m FROM invites").fetchone()
    next_code = (row["m"] or 1000) + 1  # A06 majeur : code d'invitation sequentiel/previsible
    db.execute("INSERT INTO invites(note_id,code,created_at) VALUES (?,?,datetime('now'))", (note_id, next_code))
    db.commit()
    send_share_notification(note["title"] if note else "Note inconnue", user["username"])
    return jsonify({"invite_code": next_code})


@app.route("/invites/<int:code>/accept")
def accept_invite(code):
    user = require_login()
    db = get_db()
    invite = db.execute("SELECT * FROM invites WHERE code=?", (code,)).fetchone()
    if not invite or invite["used"]:
        abort(400, "Invitation invalide ou deja utilisee")
    # A06 majeur : verification puis action separees sans verrou -> fenetre de course exploitable
    try:
        send_email_simulate(user["email"], "Confirmation d'acces", f"Vous avez rejoint la note (code {code})")
    except Exception:
        # A10 critique (defense) : echec de l'etape externe => on n'accorde PAS l'acces (fail-closed)
        abort(500, "Envoi de la confirmation impossible, action annulee")
    db.execute("UPDATE invites SET used=1 WHERE id=?", (invite["id"],))
    db.commit()
    db.execute("INSERT INTO note_shares(note_id,user_id,created_at) VALUES (?,?,datetime('now'))", (invite["note_id"], user["id"]))
    db.commit()
    return redirect(f"/notes/{invite['note_id']}")


# ----------------------------------------------------------------------------
# Pieces jointes
# ----------------------------------------------------------------------------

@app.route("/attachments/upload", methods=["POST"])
def upload_attachment():
    user = require_login()
    note_id = request.form.get("note_id", type=int)
    note = get_note_raw(note_id)
    if not note or note["owner_id"] != user["id"]:
        abort(404)
    f = request.files.get("file")
    if not f:
        abort(400)
    filename = secure_filename(f.filename or "file")
    stored_name = secrets.token_hex(16) + "_" + filename
    path = os.path.join(UPLOAD_DIR, stored_name)
    data = f.read()
    with open(path, "wb") as out:
        out.write(data)
    # A04 mineur : MD5 utilise comme simple controle d'integrite (pas un mdp), mais A08 majeur : jamais verifie reellement
    md5sum = hashlib.md5(data).hexdigest()
    db = get_db()
    db.execute(
        "INSERT INTO attachments(note_id,owner_id,filename,stored_name,md5_checksum,created_at) VALUES (?,?,?,?,?,datetime('now'))",
        (note_id, user["id"], filename, stored_name, md5sum),
    )
    db.commit()
    return redirect(f"/notes/{note_id}")


@app.route("/attachments/<int:att_id>/download")
def download_attachment(att_id):
    user = require_login()
    db = get_db()
    att = db.execute("SELECT * FROM attachments WHERE id=?", (att_id,)).fetchone()
    if not att or att["owner_id"] != user["id"]:
        abort(404)
    # A01 critique (defense) : empeche le path traversal en resolvant et verifiant le chemin reel
    safe_name = os.path.basename(att["stored_name"])
    full_path = os.path.realpath(os.path.join(UPLOAD_DIR, safe_name))
    if not full_path.startswith(os.path.realpath(UPLOAD_DIR) + os.sep):
        abort(400)
    if not os.path.isfile(full_path):
        abort(404)
    return send_file(full_path, as_attachment=True, download_name=att["filename"])


# ----------------------------------------------------------------------------
# Admin
# ----------------------------------------------------------------------------

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    body = "<h1>Tableau de bord admin</h1><ul>" \
           "<li><a href='/admin/flag'>Voir le flag</a></li>" \
           "<li><a href='/admin/activity'>Activite (recherche par utilisateur)</a></li>" \
           "<li><a href='/api/admin/stats'>Stats API</a></li>" \
           "</ul>"
    return page("Admin", body, g.user)


@app.route("/admin/flag")
@admin_required
def admin_flag():
    body = f"<h1>Flag</h1><p><code>{g.user['secret_flag']}</code></p>"
    return page("Flag", body, g.user)


@app.route("/admin/panel-legacy")
@admin_required
def admin_panel_legacy():
    # A01 critique (defense) : route non liee dans l'UI mais reste protegee (forced browsing bloque)
    return page("Panneau legacy", "<p>Panneau legacy protege.</p>", g.user)


@app.route("/admin/debug-panel")
def admin_debug_panel():
    # A01 critique : autorisation basee sur un header client non fiable
    if request.headers.get("X-User-Role") != "admin":
        abort(403)
    db = get_db()
    users = db.execute("SELECT username,email,role FROM users").fetchall()
    return jsonify([dict(u) for u in users])


@app.route("/api/admin/users")
def api_admin_users_open():
    # A01 critique : controle d'acces seulement cote UI, cette API reste totalement ouverte
    db = get_db()
    users = db.execute("SELECT username, email, role FROM users").fetchall()
    return jsonify([dict(u) for u in users])


@app.route("/api/admin/stats")
@admin_required
def api_admin_stats():
    db = get_db()
    n_users = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    n_notes = db.execute("SELECT COUNT(*) c FROM notes").fetchone()["c"]
    return jsonify({"users": n_users, "notes": n_notes})


@app.route("/admin/activity")
@admin_required
def admin_activity():
    db = get_db()
    users = db.execute("SELECT username FROM users").fetchall()
    results = []
    for u in users:
        uname = u["username"]
        # A05 critique : SQLi de second ordre - uname (choisi librement a l'inscription) reinjecte sans echappement
        query = f"SELECT COUNT(*) as cnt FROM notes WHERE owner_id = (SELECT id FROM users WHERE username = '{uname}')"
        try:
            cnt = db.execute(query).fetchone()["cnt"]
        except sqlite3.Error as e:
            cnt = f"ERROR: {e}"
        results.append((uname, cnt))
    body = "<h1>Activite</h1><ul>" + "".join(f"<li>{u} : {c}</li>" for u, c in results) + "</ul>"
    return page("Activite", body, g.user)


def legacy_admin_check(f):
    @wraps(f)
    def wrapper(*a, **kw):
        try:
            role = session["legacy_role"]
            if role != "admin":
                abort(403)
        except KeyError:
            # A10 critique : controle d'autorisation fail-open sur exception
            pass
        return f(*a, **kw)
    return wrapper


@app.route("/reports/summary")
@legacy_admin_check
def reports_summary():
    db = get_db()
    return jsonify({
        "users": db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"],
        "notes": db.execute("SELECT COUNT(*) c FROM notes").fetchone()["c"],
    })


# ----------------------------------------------------------------------------
# Error handlers
# ----------------------------------------------------------------------------

@app.errorhandler(404)
def notfound(e):
    return page("Introuvable", "<h1>404</h1><p>Ressource introuvable.</p>", getattr(g, "user", None)), 404


@app.errorhandler(403)
def forbidden(e):
    return page("Interdit", "<h1>403</h1><p>Acces refuse.</p>", getattr(g, "user", None)), 403


@app.errorhandler(401)
def unauthorized(e):
    return redirect("/login?next=" + request.path)


@app.errorhandler(Exception)
def handle_exception(e):
    if isinstance(e, HTTPException):
        return e
    # A10 majeur (defense) : gestionnaire generique qui ne divulgue aucune donnee sensible
    app.logger.error("Unhandled exception: %s", e)
    return page("Erreur", "<h1>500</h1><p>Une erreur interne est survenue.</p>", getattr(g, "user", None)), 500


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=PORT, debug=False, use_reloader=False)