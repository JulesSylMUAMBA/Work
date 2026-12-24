import os
import io
import sys
import time
import json
import base64
import pickle
import random
import secrets
import hashlib
import hmac
import sqlite3
import traceback
import subprocess
import urllib.request
import xml.sax
import xml.sax.handler
from functools import wraps
from datetime import timedelta

from flask import (
    Flask, request, redirect, url_for, render_template_string, jsonify,
    make_response, Response, send_file, abort, session, g
)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import HTTPException

# --------------------------------------------------------------------------
# Config / constants
# --------------------------------------------------------------------------

DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")
PORT = int(os.environ.get("LABO_PORT", 5000))
UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)) or ".", "labo_uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

FLAG = "FLAG-LABO-3c3fa1b8d2"

# [A04/critique][A04/critique] VULNERABLE: SECRET_KEY beaucoup trop courte / devinable.
app = Flask(__name__, static_folder=None)
app.secret_key = "x1"

# TOKEN_KEY distincte de app.secret_key -> protège contre la réutilisation de la
# même clé pour signer la session ET des tokens applicatifs (A04/majeur, protégé).
TOKEN_KEY = b"premium-token-signing-key-distincte-de-la-session"

app.config.update(
    SESSION_COOKIE_SAMESITE="Lax",   # protège A02/majeur
    SESSION_COOKIE_SECURE=True,      # protège A02/mineur
    SESSION_COOKIE_HTTPONLY=True,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
)

FAILED_LOGIN_TRACKER = {}  # ip -> [timestamps]  (rate limiting mémoire, protège A07/mineur)


# --------------------------------------------------------------------------
# DB helpers
# --------------------------------------------------------------------------

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS sessions;
    DROP TABLE IF EXISTS notes;
    DROP TABLE IF EXISTS reset_tokens;
    DROP TABLE IF EXISTS invites;
    DROP TABLE IF EXISTS uploads;

    CREATE TABLE users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        email TEXT,
        role TEXT NOT NULL DEFAULT 'user',
        is_verified INTEGER NOT NULL DEFAULT 0,
        verify_token TEXT,
        bio TEXT DEFAULT '',
        avatar_path TEXT,
        remember_token TEXT,
        failed_attempts INTEGER DEFAULT 0,
        created_at REAL
    );

    CREATE TABLE sessions(
        session_id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at REAL,
        expires_at REAL
    );

    CREATE TABLE notes(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER,
        title TEXT,
        content TEXT,
        visibility TEXT DEFAULT 'private',
        share_token TEXT,
        created_at REAL
    );

    CREATE TABLE reset_tokens(
        token TEXT PRIMARY KEY,
        user_id INTEGER,
        created_at REAL,
        used INTEGER DEFAULT 0
    );

    CREATE TABLE invites(
        token TEXT PRIMARY KEY,
        created_by INTEGER,
        used INTEGER DEFAULT 0,
        created_at REAL
    );

    CREATE TABLE uploads(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT,
        original_name TEXT,
        md5 TEXT,
        uploader_id INTEGER,
        created_at REAL
    );
    """)
    # [A02/critique] VULNERABLE: compte admin par defaut, mot de passe documente/connu.
    admin_hash = generate_password_hash("Admin123!")
    demo_hash = generate_password_hash("password1")
    conn.execute(
        "INSERT INTO users(username,password_hash,email,role,is_verified,created_at) VALUES (?,?,?,?,?,?)",
        ("admin", admin_hash, "admin@labo.local", "admin", 1, time.time()),
    )
    conn.execute(
        "INSERT INTO users(username,password_hash,email,role,is_verified,created_at) VALUES (?,?,?,?,?,?)",
        ("alice", demo_hash, "alice@labo.local", "user", 1, time.time()),
    )
    conn.commit()
    conn.close()
    # quelques fichiers de demo pour le listing de repertoire
    with open(os.path.join(UPLOAD_DIR, "readme.txt"), "w") as f:
        f.write("Dossier d'uploads de demo.\n")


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


# --------------------------------------------------------------------------
# Auth helpers
# --------------------------------------------------------------------------

def get_current_user():
    db = get_db()
    sid = request.cookies.get("sid")
    if sid:
        row = db.execute("SELECT * FROM sessions WHERE session_id=?", (sid,)).fetchone()
        if row and row["expires_at"] > time.time():
            user = db.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
            if user:
                return user
        elif row:
            db.execute("DELETE FROM sessions WHERE session_id=?", (sid,))
            db.commit()
    # [A07/majeur] VULNERABLE: le remember_token reste valide meme apres /logout,
    # car logout ne l'invalide jamais cote serveur ni cote cookie.
    rt = request.cookies.get("remember_token")
    if rt:
        user = db.execute("SELECT * FROM users WHERE remember_token=?", (rt,)).fetchone()
        if user:
            return user
    return None


def login_required_html(f):
    @wraps(f)
    def wrapper(*a, **kw):
        user = get_current_user()
        if not user:
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return wrapper


def admin_required(f):
    # Decorateur "correct" : verifie le role depuis la base a chaque requete,
    # protege A01/critique (fonction admin manquante) et la route forced-browsing.
    @wraps(f)
    def wrapper(*a, **kw):
        user = get_current_user()
        if not user or user["role"] != "admin":
            abort(404)  # reponse uniforme, pas de fuite d'existence (A02/mineur)
        return f(*a, **kw)
    return wrapper


def admin_required_buggy(f):
    # [A10/critique] VULNERABLE: si une exception survient pendant la verification
    # (ex: utilisateur non connecte => None non indexable), le code "fail-open"
    # et execute quand meme la fonction protegee.
    @wraps(f)
    def wrapper(*a, **kw):
        try:
            user = get_current_user()
            if user["role"] != "admin":
                return "Forbidden", 403
            return f(*a, **kw)
        except Exception:
            return f(*a, **kw)
    return wrapper


def safe_next(url):
    # protege l'open redirect (A02/majeur)
    if not url:
        return url_for("notes_list")
    if url.startswith("//") or "://" in url or not url.startswith("/"):
        return url_for("notes_list")
    return url


def ip_rate_limited(ip):
    now = time.time()
    attempts = [t for t in FAILED_LOGIN_TRACKER.get(ip, []) if now - t < 60]
    FAILED_LOGIN_TRACKER[ip] = attempts
    return len(attempts) >= 10


def gen_share_token():
    # [A04/majeur][A06/majeur] VULNERABLE: random (pas secrets), base temporelle -> previsible.
    return str(int(time.time() * 1000) % 1000000) + str(random.randint(0, 99))


def get_note_or_none(note_id):
    db = get_db()
    return db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()


# --------------------------------------------------------------------------
# Token signe (HMAC) pour fonctionnalite "premium" -> protege A08/critique x2
# --------------------------------------------------------------------------

def make_premium_token(user_id, is_premium):
    payload = f"{user_id}:{int(is_premium)}:{int(time.time())}"
    sig = hmac.new(TOKEN_KEY, payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(payload.encode()).decode() + "." + sig


def verify_premium_token(token):
    try:
        payload_b64, sig = token.split(".", 1)
        payload = base64.urlsafe_b64decode(payload_b64.encode()).decode()
        expected = hmac.new(TOKEN_KEY, payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        user_id, is_premium, ts = payload.split(":")
        return {"user_id": int(user_id), "is_premium": bool(int(is_premium))}
    except Exception:
        return None  # fail CLOSED volontairement (contraste avec les fail-open ailleurs)


# --------------------------------------------------------------------------
# XML handler pour l'import (XXE volontaire)
# --------------------------------------------------------------------------

class _NoteXMLHandler(xml.sax.ContentHandler):
    def __init__(self):
        super().__init__()
        self.tag = ""
        self.title = ""
        self.content = ""

    def startElement(self, name, attrs):
        self.tag = name

    def characters(self, content):
        if self.tag == "title":
            self.title += content
        elif self.tag == "content":
            self.content += content


# --------------------------------------------------------------------------
# Templates (inline, pas de dossier templates/)
# --------------------------------------------------------------------------

BASE_HEAD = """
<meta charset="utf-8"><title>NoteVault</title>
<style>body{font-family:sans-serif;max-width:700px;margin:30px auto;}
nav a{margin-right:10px;} .err{color:red;} textarea{width:100%;height:100px;}</style>
"""

NAV = """
<nav>
<a href="/">Accueil</a> | <a href="/notes">Mes notes</a> |
<a href="/account/profile">Profil</a> | <a href="/logout">Deconnexion</a>
</nav>
"""
# NOTE: aucun lien vers /admin/dashboard ni /admin/reports dans le nav
# (forced-browsing : la route existe mais n'est pas publiee dans l'UI).

HOME_TMPL = BASE_HEAD + """
<h1>NoteVault</h1>
<p>Bienvenue sur NoteVault, votre carnet de notes partageable.</p>
<p><a href="/login">Connexion</a> | <a href="/register">Inscription</a></p>
<h3>Notes publiques recentes</h3>
<ul>{% for n in notes %}<li><a href="/notes/{{n['id']}}">{{n['title']}}</a></li>{% endfor %}</ul>
"""

LOGIN_TMPL = BASE_HEAD + """
<h1>Connexion</h1>
{% if error %}<p class="err">{{error}}</p>{% endif %}
<form method="post">
<input name="username" placeholder="utilisateur"><br>
<input name="password" type="password" placeholder="mot de passe"><br>
<label><input type="checkbox" name="remember"> se souvenir de moi</label><br>
<input type="hidden" name="next" value="{{next}}">
<button type="submit">Connexion</button>
</form>
<p><a href="/register">Creer un compte</a> | <a href="/forgot-password">Mot de passe oublie ?</a></p>
"""

REGISTER_TMPL = BASE_HEAD + """
<h1>Inscription</h1>
<form method="post">
<input name="username" placeholder="utilisateur"><br>
<input name="email" placeholder="email"><br>
<input name="password" type="password" placeholder="mot de passe"><br>
Anti-spam : combien font {{qa}} ? <input name="captcha"><br>
<button type="submit">S'inscrire</button>
</form>
"""

FORGOT_TMPL = BASE_HEAD + """
<h1>Mot de passe oublie</h1>
{% if message %}<p>{{message}}</p>{% endif %}
<form method="post"><input name="username" placeholder="utilisateur"><button>Envoyer</button></form>
"""

RESET_TMPL = BASE_HEAD + """
<h1>Reinitialiser le mot de passe</h1>
<form method="post"><input name="password" type="password" placeholder="nouveau mot de passe">
<button>Valider</button></form>
"""

NOTES_LIST_TMPL = BASE_HEAD + NAV + """
<h1>Mes notes</h1>
<p><a href="/notes?sort=title">trier par titre</a> | <a href="/notes?sort=created_at">trier par date</a></p>
<form method="post" action="/notes/create">
<input name="title" placeholder="titre"><br><textarea name="content" placeholder="contenu"></textarea><br>
<select name="visibility"><option value="private">prive</option><option value="public">public</option></select>
<button>Creer</button>
</form>
<form method="post" action="/notes/import-url"><input name="url" placeholder="importer depuis une URL"><button>Importer</button></form>
<ul>
{% for n in notes %}
<li><a href="/notes/{{n['id']}}">{{n['title']}}</a> ({{n['visibility']}})
 <form style="display:inline" method="post" action="/notes/{{n['id']}}/delete"><button>suppr</button></form>
</li>
{% endfor %}
</ul>
<h3>Suggestions (basees sur votre bio)</h3>
<ul>{% for s in suggestions %}<li>{{s['title']}}</li>{% endfor %}</ul>
"""

NOTE_DETAIL_TMPL = BASE_HEAD + NAV + """
<h1>{{note['title']}}</h1>
<div>{{ note['content']|safe }}</div>
<p>Visibilite: {{note['visibility']}}</p>
<form method="post" action="/notes/{{note['id']}}/edit">
<input name="title" value="{{note['title']}}"><br>
<textarea name="content">{{note['content']}}</textarea><br>
<button>Modifier</button>
</form>
<form method="post" action="/notes/{{note['id']}}/visibility">
<input type="hidden" name="is_owner" value="{{ 'true' if user and note['owner_id']==user['id'] else 'false' }}">
<select name="visibility"><option value="private">prive</option><option value="public">public</option></select>
<button>Changer visibilite</button>
</form>
<form method="post" action="/notes/{{note['id']}}/share"><button>Generer lien de partage</button></form>
{% if note['share_token'] %}<p>Lien: /notes/shared/{{note['share_token']}}</p>{% endif %}
<form method="post" action="/notes/{{note['id']}}/transfer" enctype="multipart/form-data">
<input name="new_owner" placeholder="nouveau proprietaire (username)"><button>Transferer</button></form>
<form method="post" action="/notes/{{note['id']}}/attach" enctype="multipart/form-data">
<input type="file" name="file"><button>Joindre un fichier</button></form>
<a href="/notes/{{note['id']}}/export-pdf">Exporter en PDF</a> |
<a href="/notes/{{note['id']}}/export-csv">Exporter en CSV</a>
"""

SEARCH_TMPL = BASE_HEAD + NAV + """
<h1>Recherche : {{q}}</h1>
<ul>{% for r in rows %}<li><a href="/notes/{{r['id']}}">{{r['title']}}</a></li>{% endfor %}</ul>
"""

PROFILE_TMPL = BASE_HEAD + NAV + """
<h1>Profil de {{user['username']}}</h1>
<form method="post">
<textarea name="bio">{{user['bio'] or ''}}</textarea><button>Enregistrer bio</button>
</form>
<p><a href="/account/change-password">Changer le mot de passe</a></p>
<form method="post" action="/account/avatar" enctype="multipart/form-data">
<input type="file" name="avatar"><button>Changer avatar</button></form>
<p><a href="/notes/import-xml">Importer des notes (XML)</a> |
<a href="/notes/export-pickle">Exporter (pickle)</a></p>
<form method="post" action="/notes/import-pickle" enctype="multipart/form-data">
<input type="file" name="file"><button>Importer (pickle)</button></form>
<p><a href="/account/premium-token">Activer premium (demo)</a> | <a href="/account/premium">Voir statut premium</a></p>
<p><a href="/account/preferences">Preferences</a></p>
"""

CHANGE_PW_TMPL = BASE_HEAD + NAV + """
<h1>Changer le mot de passe</h1>
{% if error %}<p class="err">{{error}}</p>{% endif %}
<form method="post">
<input name="current_password" type="password" placeholder="mot de passe actuel"><br>
<input name="new_password" type="password" placeholder="nouveau mot de passe"><br>
<button>Valider</button>
</form>
"""

PREFERENCES_TMPL = BASE_HEAD + NAV + """
<h1>Preferences</h1>
<p>Theme actuel: {{prefs.get('theme')}}</p>
<form method="post"><select name="theme"><option>light</option><option>dark</option></select><button>Enregistrer</button></form>
"""

ADMIN_TMPL = BASE_HEAD + """
<h1>Tableau de bord admin</h1>
<p>Utilisateurs: {{user_count}} - Notes: {{note_count}}</p>
<p><strong>FLAG: {{flag}}</strong></p>
<p><a href="/admin/reports">Rapports</a></p>
"""

ADMIN_REPORTS_TMPL = BASE_HEAD + """
<h1>Rapports admin</h1>
<ul>{% for r in rows %}<li>{{r['username']}} - {{r['role']}}</li>{% endfor %}</ul>
"""

ERROR_TMPL = BASE_HEAD + """
<h1>Erreur</h1>
<p>{{message}}</p>
{% if trace %}<pre>{{trace}}</pre>{% endif %}
"""


# --------------------------------------------------------------------------
# Securite transverse
# --------------------------------------------------------------------------

@app.before_request
def block_sensitive_paths():
    # protege A02/critique : fichiers de backup / .env / .git non servis
    p = request.path.lower()
    blocked_markers = (".env", ".git/", ".bak", ".old", "~", "app.py.bak", "config.yml")
    if any(m in p for m in blocked_markers):
        abort(404)


@app.after_request
def add_headers(resp):
    # protege A02/mineur : en-tetes de securite
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # [A02/majeur] VULNERABLE: CORS avec credentials sur les routes /api/*
    if request.path.startswith("/api/"):
        origin = request.headers.get("Origin")
        if origin:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
            resp.headers["Access-Control-Allow-Headers"] = "*"
            resp.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,OPTIONS"
    # NOTE: le header "Server" de Werkzeug n'est volontairement pas masque (A02/mineur).
    return resp


@app.errorhandler(404)
def handle_404(e):
    return render_template_string(ERROR_TMPL, message="Ressource introuvable", trace=None), 404


@app.errorhandler(Exception)
def handle_generic_error(e):
    # protege A10/majeur : log complet cote serveur, message generique au client
    if isinstance(e, HTTPException):
        return e
    app.logger.exception("Erreur non geree")
    return render_template_string(ERROR_TMPL, message="Une erreur interne est survenue.", trace=None), 500


# --------------------------------------------------------------------------
# Routes : accueil / sante
# --------------------------------------------------------------------------

@app.route("/")
def home():
    db = get_db()
    notes = db.execute("SELECT * FROM notes WHERE visibility='public' ORDER BY id DESC LIMIT 20").fetchall()
    return render_template_string(HOME_TMPL, notes=notes)


@app.route("/health")
def health():
    # [A02/critique] VULNERABLE: endpoint de sante non authentifie exposant l'environnement.
    return jsonify(status="ok", env=dict(os.environ), python=sys.version)


# --------------------------------------------------------------------------
# Auth : register / login / logout / reset
# --------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email = request.form.get("email", "").strip()
        captcha = request.form.get("captcha", "")
        expected = session.get("captcha_answer")
        # protege A06/mineur : un minimum de friction contre les inscriptions en masse
        if expected is None or captcha.strip() != str(expected):
            return render_template_string(ERROR_TMPL, message="Captcha incorrect.", trace=None), 400
        if not username or not password:
            return render_template_string(ERROR_TMPL, message="Champs manquants.", trace=None), 400
        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
        if existing:
            return render_template_string(ERROR_TMPL, message="Utilisateur deja existant.", trace=None), 400
        # protege A06/critique : mass assignment -> on ignore tout champ "role" envoye par le client
        pwd_hash = generate_password_hash(password)  # [A07/mineur] VULNERABLE: aucune politique de complexite
        verify_token = secrets.token_hex(16)
        db.execute(
            "INSERT INTO users(username,password_hash,email,role,is_verified,verify_token,bio,created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (username, pwd_hash, email, "user", 0, verify_token, "", time.time()),
        )
        db.commit()
        print(f"[SIMULATED EMAIL] Verifiez votre compte: /verify/{verify_token}")
        return redirect(url_for("login"))
    a, b = random.randint(1, 9), random.randint(1, 9)
    session["captcha_answer"] = a + b
    return render_template_string(REGISTER_TMPL, qa=f"{a} + {b}")


@app.route("/verify/<token>")
def verify_account(token):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE verify_token=?", (token,)).fetchone()
    if user:
        db.execute("UPDATE users SET is_verified=1 WHERE id=?", (user["id"],))
        db.commit()
        return "Compte verifie, vous pouvez vous connecter."
    return "Token invalide", 400


@app.route("/login", methods=["GET", "POST"])
def login():
    ip = request.remote_addr or "unknown"
    username = password = None
    is_attempt = False
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        is_attempt = True
    elif request.method == "GET" and "username" in request.args and "password" in request.args:
        # [A07/majeur] VULNERABLE: identifiants acceptes via GET (logges en clair dans les access logs)
        username = request.args.get("username")
        password = request.args.get("password")
        is_attempt = True

    if not is_attempt:
        return render_template_string(LOGIN_TMPL, error=None, next=request.args.get("next", ""))

    if ip_rate_limited(ip):
        # protege A07/mineur : limitation des tentatives par IP
        return render_template_string(LOGIN_TMPL, error="Trop de tentatives, reessayez plus tard.",
                                       next=request.args.get("next", "")), 429

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not user:
        FAILED_LOGIN_TRACKER.setdefault(ip, []).append(time.time())
        # [A07/mineur] VULNERABLE: enumeration de compte (message distinct)
        return render_template_string(LOGIN_TMPL, error="Utilisateur inconnu.", next=request.args.get("next", ""))
    if not check_password_hash(user["password_hash"], password or ""):
        FAILED_LOGIN_TRACKER.setdefault(ip, []).append(time.time())
        # [A07/mineur] VULNERABLE: pas de verrouillage de compte meme apres N echecs
        return render_template_string(LOGIN_TMPL, error="Mot de passe incorrect.", next=request.args.get("next", ""))

    # protege A07/majeur : regeneration de session + invalidation reelle possible au logout
    sid = secrets.token_hex(32)
    expires = time.time() + 2 * 3600
    db.execute("INSERT INTO sessions(session_id,user_id,created_at,expires_at) VALUES (?,?,?,?)",
               (sid, user["id"], time.time(), expires))
    db.commit()

    next_url = safe_next(request.args.get("next") or request.form.get("next") or "")
    resp = make_response(redirect(next_url))
    resp.set_cookie("sid", sid, httponly=True, samesite="Lax", secure=True, max_age=2 * 3600)

    if request.form.get("remember") == "on":
        remember_token = f"{user['id']}:{secrets.token_hex(16)}"
        db.execute("UPDATE users SET remember_token=? WHERE id=?", (remember_token, user["id"]))
        db.commit()
        # [A07/majeur] VULNERABLE: duree longue, jamais invalide a la deconnexion
        resp.set_cookie("remember_token", remember_token, max_age=60 * 60 * 24 * 365)
    return resp


@app.route("/logout")
def logout():
    sid = request.cookies.get("sid")
    if sid:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE session_id=?", (sid,))
        db.commit()
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie("sid")
    # NOTE: remember_token volontairement non supprime / non invalide (vuln A07/majeur).
    return resp


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        username = request.form.get("username", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user:
            return render_template_string(FORGOT_TMPL, message="Si ce compte existe, un lien a ete envoye.")
        # [A04/critique][A07/critique] VULNERABLE: token previsible (timestamp), aucune
        # verification d'identite au-dela du username.
        token = str(int(time.time()))
        db.execute("INSERT INTO reset_tokens(token,user_id,created_at,used) VALUES (?,?,?,0)",
                   (token, user["id"], time.time()))
        db.commit()
        # [A08/critique] VULNERABLE: host de confiance base sur X-Forwarded-Host, non valide.
        host = request.headers.get("X-Forwarded-Host", request.host)
        reset_url = f"http://{host}/reset-password/{token}"
        print(f"[SIMULATED EMAIL] Reinitialisation: {reset_url}")
        return render_template_string(
            FORGOT_TMPL,
            message=f"(demo) Lien envoye par email, normalement prive : {reset_url}",
        )
    return render_template_string(FORGOT_TMPL, message=None)


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    db = get_db()
    row = db.execute("SELECT * FROM reset_tokens WHERE token=?", (token,)).fetchone()
    if not row or row["used"] or (time.time() - row["created_at"] > 3600):
        return render_template_string(ERROR_TMPL, message="Token invalide ou expire.", trace=None), 400
    if request.method == "POST":
        new_password = request.form.get("password", "")
        db.execute("UPDATE users SET password_hash=? WHERE id=?",
                   (generate_password_hash(new_password), row["user_id"]))
        db.execute("UPDATE reset_tokens SET used=1 WHERE token=?", (token,))
        db.commit()
        return redirect(url_for("login"))
    return render_template_string(RESET_TMPL, token=token)


# --------------------------------------------------------------------------
# Compte
# --------------------------------------------------------------------------

@app.route("/account/profile", methods=["GET", "POST"])
@login_required_html
def account_profile():
    user = get_current_user()
    db = get_db()
    if request.method == "POST":
        bio = request.form.get("bio", "")
        db.execute("UPDATE users SET bio=? WHERE id=?", (bio, user["id"]))  # parametre, stockage sain
        db.commit()
        return redirect(url_for("account_profile"))
    return render_template_string(PROFILE_TMPL, user=user)


@app.route("/account/change-password", methods=["GET", "POST"])
@login_required_html
def change_password():
    user = get_current_user()
    db = get_db()
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        # protege A06/majeur : re-authentification requise pour action sensible
        if not check_password_hash(user["password_hash"], current):
            return render_template_string(CHANGE_PW_TMPL, error="Mot de passe actuel incorrect."), 403
        db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), user["id"]))
        db.commit()
        return redirect(url_for("account_profile"))
    return render_template_string(CHANGE_PW_TMPL, error=None)


@app.route("/account/avatar", methods=["POST"])
@login_required_html
def upload_avatar():
    user = get_current_user()
    f = request.files.get("avatar")
    if not f:
        return redirect(url_for("account_profile"))
    data = f.read()
    # [A08/majeur] VULNERABLE: aucun controle d'integrite/type/taille sur le fichier uploade.
    fname = f"avatar_{user['id']}_{secrets.token_hex(4)}"
    with open(os.path.join(UPLOAD_DIR, fname), "wb") as out:
        out.write(data)
    db = get_db()
    db.execute("UPDATE users SET avatar_path=? WHERE id=?", (fname, user["id"]))
    db.commit()
    return redirect(url_for("account_profile"))


@app.route("/account/preferences", methods=["GET", "POST"])
@login_required_html
def preferences():
    user = get_current_user()
    if request.method == "POST":
        theme = request.form.get("theme", "light")
        prefs = {"theme": theme, "user_id": user["id"]}
        # [A08/critique] VULNERABLE: serialisation pickle stockee dans un cookie client.
        blob = base64.b64encode(pickle.dumps(prefs)).decode()
        resp = make_response(redirect(url_for("preferences")))
        resp.set_cookie("prefs", blob)
        return resp
    raw = request.cookies.get("prefs")
    prefs = {"theme": "light"}
    if raw:
        try:
            # [A08/critique] VULNERABLE: deserialisation pickle non fiable depuis un cookie.
            prefs = pickle.loads(base64.b64decode(raw))
        except Exception:
            prefs = {"theme": "light"}
    return render_template_string(PREFERENCES_TMPL, prefs=prefs)


@app.route("/account/premium-token")
@login_required_html
def issue_premium_token():
    user = get_current_user()
    token = make_premium_token(user["id"], True)
    resp = make_response(redirect(url_for("account_profile")))
    resp.set_cookie("premium_token", token, httponly=True, samesite="Lax", secure=True)
    return resp


@app.route("/account/premium")
@login_required_html
def check_premium():
    token = request.cookies.get("premium_token", "")
    # protege A08/critique : signature HMAC verifiee, pas de confiance aveugle dans le contenu.
    data = verify_premium_token(token)
    if not data:
        return "Statut premium : non (token absent ou invalide/signature incorrecte)."
    return f"Statut premium: {data['is_premium']} (user_id={data['user_id']})"


# --------------------------------------------------------------------------
# Notes
# --------------------------------------------------------------------------

@app.route("/notes")
@login_required_html
def notes_list():
    user = get_current_user()
    db = get_db()
    sort = request.args.get("sort", "created_at")
    # [A05/critique][A02/mineur][A10/mineur] VULNERABLE: nom de colonne concatene directement
    # dans l'ORDER BY -> injection SQL, et l'erreur SQL + stack trace sont renvoyees au client.
    query = f"SELECT * FROM notes WHERE owner_id=? ORDER BY {sort}"
    try:
        notes = db.execute(query, (user["id"],)).fetchall()
    except sqlite3.Error as e:
        return render_template_string(ERROR_TMPL, message=str(e), trace=traceback.format_exc()), 500

    bio = user["bio"] or ""
    suggestions = []
    if bio:
        try:
            # [A05/critique] VULNERABLE: injection SQL de second ordre -> la bio a ete stockee
            # de maniere sure (parametree) mais est reutilisee ici par concatenation.
            suggestion_query = "SELECT id,title FROM notes WHERE visibility='public' AND title LIKE '%" + bio + "%'"
            suggestions = db.execute(suggestion_query).fetchall()
        except sqlite3.Error:
            suggestions = []
    return render_template_string(NOTES_LIST_TMPL, notes=notes, suggestions=suggestions, user=user)


@app.route("/notes/search")
@login_required_html
def notes_search():
    user = get_current_user()
    q = request.args.get("q", "")
    db = get_db()
    # protege A05/critique-majeur : requete entierement parametree
    rows = db.execute(
        "SELECT * FROM notes WHERE owner_id=? AND (title LIKE ? OR content LIKE ?)",
        (user["id"], f"%{q}%", f"%{q}%"),
    ).fetchall()
    # protege A05/mineur : q est affiche via l'autoescape Jinja (pas de |safe) -> pas de XSS reflechi
    return render_template_string(SEARCH_TMPL, q=q, rows=rows)


@app.route("/notes/create", methods=["POST"])
@login_required_html
def notes_create():
    user = get_current_user()
    title = request.form.get("title", "Untitled")
    content = request.form.get("content", "")
    visibility = request.form.get("visibility", "private")
    if visibility not in ("public", "private"):
        # protege A10/critique : champ optionnel absent/invalide -> defaut sur et restrictif
        visibility = "private"
    db = get_db()
    # [A06/mineur] VULNERABLE: aucune limite sur le nombre de notes creees par compte.
    db.execute(
        "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,?)",
        (user["id"], title, content, visibility, None, time.time()),
    )
    db.commit()
    return redirect(url_for("notes_list"))


@app.route("/notes/<int:note_id>")
@login_required_html
def note_detail(note_id):
    user = get_current_user()
    note = get_note_or_none(note_id)
    if not note:
        abort(404)
    # protege A01/majeur (IDOR sequentiel) + A02/mineur (404 uniforme) sur la route HTML
    # sauf si la note est orpheline (owner_id NULL) suite au bug de transfert (A10/majeur).
    if note["owner_id"] is not None and note["visibility"] != "public" and note["owner_id"] != user["id"]:
        abort(404)
    return render_template_string(NOTE_DETAIL_TMPL, note=note, user=user)


@app.route("/notes/<int:note_id>/edit", methods=["POST"])
@login_required_html
def note_edit(note_id):
    # [A01/critique] VULNERABLE: la vue GET verifie l'appartenance, mais cette route POST
    # mutante ne verifie rien du tout.
    title = request.form.get("title", "")
    content = request.form.get("content", "")
    db = get_db()
    db.execute("UPDATE notes SET title=?, content=? WHERE id=?", (title, content, note_id))
    db.commit()
    return redirect(url_for("note_detail", note_id=note_id))


@app.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required_html
def note_delete(note_id):
    # [A01/critique] VULNERABLE: n'importe quel utilisateur authentifie peut supprimer n'importe quelle note.
    db = get_db()
    db.execute("DELETE FROM notes WHERE id=?", (note_id,))
    db.commit()
    return redirect(url_for("notes_list"))


@app.route("/notes/<int:note_id>/visibility", methods=["POST"])
@login_required_html
def note_visibility(note_id):
    # [A01/critique][A06/critique] VULNERABLE: fait confiance a un champ cache "is_owner"
    # fourni par le client, et au champ "visibility" sans jamais revalider cote serveur.
    is_owner = request.form.get("is_owner") == "true"
    new_visibility = request.form.get("visibility", "private")
    if not is_owner:
        abort(403)
    db = get_db()
    db.execute("UPDATE notes SET visibility=? WHERE id=?", (new_visibility, note_id))
    db.commit()
    return redirect(url_for("note_detail", note_id=note_id))


@app.route("/notes/<int:note_id>/transfer", methods=["POST"])
@login_required_html
def note_transfer(note_id):
    user = get_current_user()
    note = get_note_or_none(note_id)
    if not note or note["owner_id"] != user["id"]:
        abort(404)
    new_owner_username = request.form.get("new_owner", "")
    db = get_db()
    # [A10/majeur] VULNERABLE: etape 1 commitee avant la validation de l'etape 2 ->
    # si le username est inconnu, le code suivant leve une exception et la note
    # reste orpheline (owner_id NULL), etat incoherent exploitable ensuite.
    db.execute("UPDATE notes SET owner_id=NULL WHERE id=?", (note_id,))
    db.commit()
    row = db.execute("SELECT id FROM users WHERE username=?", (new_owner_username,)).fetchone()
    new_owner_id = row["id"]  # leve une exception si row est None
    db.execute("UPDATE notes SET owner_id=? WHERE id=?", (new_owner_id, note_id))
    db.commit()
    return redirect(url_for("notes_list"))


@app.route("/notes/<int:note_id>/share", methods=["POST"])
@login_required_html
def note_share(note_id):
    user = get_current_user()
    note = get_note_or_none(note_id)
    if not note or note["owner_id"] != user["id"]:
        abort(404)
    token = gen_share_token()
    db = get_db()
    db.execute("UPDATE notes SET share_token=? WHERE id=?", (token, note_id))
    db.commit()
    # [A05/critique] VULNERABLE: SSTI dans un second contexte (notification email simulee) :
    # le titre de la note, controle par l'utilisateur, est injecte comme SOURCE du template.
    try:
        rendered = render_template_string(f"Note partagee : {note['title']} par {user['username']}")
        print(f"[SIMULATED EMAIL] {rendered}")
    except Exception as e:
        # L'autorisation (verifiee ci-dessus) n'est jamais sautee meme si l'envoi "email" echoue
        # (protege A10/critique : l'etape suivante ne depend pas du succes de cet appel externe simule).
        print(f"[SIMULATED EMAIL] echec de rendu: {e}")
    return redirect(url_for("note_detail", note_id=note_id))


def can_access_shared(note, user):
    # [A10/critique] VULNERABLE: regle metier mal protegee -> toute exception fait autoriser par defaut.
    try:
        if note["share_token"] is None:
            return False
        if user is not None and note["owner_id"] == user["id"]:
            return True
        legacy_flag = note["legacy_share_flag"]  # colonne inexistante -> leve toujours une exception
        return bool(legacy_flag)
    except Exception:
        return True  # fail-open


@app.route("/notes/shared/<token>")
def note_shared(token):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE share_token=?", (token,)).fetchone()
    if not note:
        abort(404)
    user = get_current_user()
    if not can_access_shared(note, user):
        abort(403)
    return render_template_string(NOTE_DETAIL_TMPL, note=note, user=user)


@app.route("/notes/export")
@login_required_html
def notes_export():
    # protege A01/critique : export en masse, verification d'appartenance objet par objet.
    user = get_current_user()
    ids_param = request.args.get("ids", "")
    ids = [int(x) for x in ids_param.split(",") if x.strip().isdigit()]
    db = get_db()
    result = []
    for nid in ids:
        note = db.execute("SELECT * FROM notes WHERE id=?", (nid,)).fetchone()
        if note and note["owner_id"] == user["id"]:
            result.append(dict(note))
    return jsonify(result)


@app.route("/notes/export-pickle")
@login_required_html
def export_pickle():
    user = get_current_user()
    db = get_db()
    rows = db.execute("SELECT * FROM notes WHERE owner_id=?", (user["id"],)).fetchall()
    data = [dict(r) for r in rows]
    blob = pickle.dumps(data)
    return Response(blob, mimetype="application/octet-stream",
                     headers={"Content-Disposition": "attachment; filename=notes_export.pickle"})


@app.route("/notes/import-pickle", methods=["POST"])
@login_required_html
def import_pickle():
    user = get_current_user()
    f = request.files.get("file")
    if not f:
        return "no file", 400
    # [A08/critique] VULNERABLE: deserialisation pickle non fiable sur fichier uploade par l'utilisateur.
    data = pickle.loads(f.read())
    db = get_db()
    for note in data:
        db.execute(
            "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,?)",
            (user["id"], note.get("title", "untitled"), note.get("content", ""), "private", None, time.time()),
        )
    db.commit()
    return redirect(url_for("notes_list"))


@app.route("/notes/import-xml", methods=["POST", "GET"])
@login_required_html
def import_xml():
    if request.method == "GET":
        return (BASE_HEAD + NAV + """<h1>Import XML</h1>
        <form method="post" enctype="text/xml">
        <textarea name="raw" style="width:100%;height:150px"></textarea>
        <button formenctype="text/plain">Importer (coller XML brut dans le corps POST via un client HTTP)</button>
        </form><p>Envoyer le corps de la requete POST directement en XML (Content-Type: application/xml).</p>""")
    user = get_current_user()
    xml_bytes = request.get_data()
    handler = _NoteXMLHandler()
    parser = xml.sax.make_parser()
    try:
        # [A02/critique] VULNERABLE: active explicitement les entites externes generales -> XXE.
        parser.setFeature(xml.sax.handler.feature_external_ges, True)
    except Exception:
        pass
    parser.setContentHandler(handler)
    try:
        parser.parse(io.BytesIO(xml_bytes))
    except Exception as e:
        return f"XML parse error: {e}", 400
    db = get_db()
    db.execute(
        "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,?)",
        (user["id"], handler.title or "Imported", handler.content, "private", None, time.time()),
    )
    db.commit()
    return redirect(url_for("notes_list"))


@app.route("/notes/import-url", methods=["POST"])
@login_required_html
def import_from_url():
    user = get_current_user()
    url = request.form.get("url", "")
    # [A01/critique] VULNERABLE: SSRF -> aucune validation du schema/host/IP cible.
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = resp.read(5000).decode("utf-8", errors="replace")
    except Exception as e:
        data = f"(fetch error: {e})"
    db = get_db()
    db.execute(
        "INSERT INTO notes(owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,?)",
        (user["id"], f"Importe depuis {url}", data, "private", None, time.time()),
    )
    db.commit()
    return redirect(url_for("notes_list"))


@app.route("/notes/<int:note_id>/attach", methods=["POST"])
@login_required_html
def attach_file(note_id):
    user = get_current_user()
    note = get_note_or_none(note_id)
    if not note or note["owner_id"] != user["id"]:
        abort(404)
    f = request.files.get("file")
    if not f:
        return redirect(url_for("note_detail", note_id=note_id))
    data = f.read()
    # [A04/mineur] VULNERABLE: MD5 utilise comme controle d'integrite (faible, pas pour mot de passe).
    digest = hashlib.md5(data).hexdigest()
    fname = f"{note_id}_{secrets.token_hex(4)}_{secure_filename(f.filename or 'file')}"
    with open(os.path.join(UPLOAD_DIR, fname), "wb") as out:
        out.write(data)
    db = get_db()
    db.execute(
        "INSERT INTO uploads(filename,original_name,md5,uploader_id,created_at) VALUES (?,?,?,?,?)",
        (fname, f.filename, digest, user["id"], time.time()),
    )
    db.commit()
    return redirect(url_for("note_detail", note_id=note_id))


@app.route("/notes/<int:note_id>/export-pdf")
@login_required_html
def export_pdf(note_id):
    user = get_current_user()
    note = get_note_or_none(note_id)
    if not note or note["owner_id"] != user["id"]:
        abort(404)
    # protege A05/critique : subprocess avec liste d'arguments, jamais shell=True / concatenation shell.
    try:
        result = subprocess.run(["echo", note["title"]], capture_output=True, text=True, timeout=5)
        rendered_title = result.stdout.strip()
    except Exception:
        rendered_title = note["title"]
    pdf_like = f"%PDF-FAKE\nTitle: {rendered_title}\nContent:\n{note['content']}\n"
    return Response(pdf_like, mimetype="application/pdf",
                     headers={"Content-Disposition": f"attachment; filename=note_{note_id}.pdf"})


@app.route("/notes/<int:note_id>/export-csv")
@login_required_html
def export_csv(note_id):
    user = get_current_user()
    note = get_note_or_none(note_id)
    if not note or note["owner_id"] != user["id"]:
        abort(404)
    content = f"title,content\n{note['title']},{note['content']}\n"
    resp = Response(content, mimetype="text/csv")
    # [A05/majeur] VULNERABLE: injection d'en-tete HTTP/CRLF via le titre de la note,
    # insertion bas-niveau qui contourne la validation standard de Werkzeug.
    header_value = "attachment; filename=" + note["title"] + ".csv"
    resp.headers._list.append(("Content-Disposition", header_value))
    return resp


# --------------------------------------------------------------------------
# Fichiers : listing (vulnerable) vs download (protege)
# --------------------------------------------------------------------------

@app.route("/files/")
@app.route("/files/<path:subpath>")
def browse_files(subpath=""):
    # [A01/mineur][A02/mineur] VULNERABLE: aucune authentification, listing de repertoire active.
    target = os.path.join(UPLOAD_DIR, subpath)
    if os.path.isdir(target):
        try:
            entries = os.listdir(target)
        except Exception:
            entries = []
        links = "".join(
            f'<li><a href="/files/{(subpath + "/" if subpath else "") + e}">{e}</a></li>' for e in entries
        )
        return f"<h3>Index of /files/{subpath}</h3><ul>{links}</ul>"
    if os.path.isfile(target):
        return send_file(target)
    abort(404)


@app.route("/download/<path:filename>")
@login_required_html
def download_file(filename):
    # protege A01/critique : path traversal neutralise (secure_filename + confinement reel).
    safe_name = secure_filename(filename)
    base = os.path.realpath(UPLOAD_DIR)
    full_path = os.path.realpath(os.path.join(base, safe_name))
    if not (full_path == base or full_path.startswith(base + os.sep)):
        abort(403)
    if not os.path.isfile(full_path):
        abort(404)
    return send_file(full_path)


# --------------------------------------------------------------------------
# API JSON (IDOR volontaires) vs API admin (protegee / non protegee)
# --------------------------------------------------------------------------

@app.route("/api/notes/<int:note_id>")
def api_note_get(note_id):
    # [A01/majeur] VULNERABLE: aucune verification d'appartenance/visibilite, contrairement a la route HTML.
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note:
        return jsonify(error="not found"), 404
    return jsonify(dict(note))


@app.route("/api/notes/fetch", methods=["POST"])
def api_note_fetch():
    # [A01/majeur] VULNERABLE: IDOR via un identifiant transmis dans le corps JSON plutot que l'URL.
    data = request.get_json(silent=True) or {}
    note_id = data.get("note_id")
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note:
        return jsonify(error="not found"), 404
    return jsonify(dict(note))


@app.route("/api/admin/users")
def api_admin_users():
    # [A01/critique] VULNERABLE: autorisation basee sur un header client non fiable.
    if request.headers.get("X-User-Role") != "admin":
        return jsonify(error="forbidden"), 403
    db = get_db()
    rows = db.execute("SELECT id, username, email, role FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/users/export")
def api_users_export():
    # [A01/critique] VULNERABLE: le bouton "export" n'est affiche qu'aux admins cote JS/UI,
    # mais cette route ne verifie que la presence d'une session, jamais le role reel.
    user = get_current_user()
    if not user:
        return jsonify(error="auth required"), 401
    db = get_db()
    rows = db.execute("SELECT id, username, email FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/admin/stats")
@admin_required
def api_admin_stats():
    # protege A01/critique : endpoint admin-only reellement verifie cote serveur.
    db = get_db()
    user_count = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    note_count = db.execute("SELECT COUNT(*) c FROM notes").fetchone()["c"]
    return jsonify(user_count=user_count, note_count=note_count)


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    # protege A01/critique : route non liee dans l'UI, mais reellement protegee (forced browsing).
    db = get_db()
    user_count = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    note_count = db.execute("SELECT COUNT(*) c FROM notes").fetchone()["c"]
    return render_template_string(ADMIN_TMPL, user_count=user_count, note_count=note_count, flag=FLAG)


@app.route("/admin/reports")
@admin_required_buggy
def admin_reports():
    db = get_db()
    rows = db.execute("SELECT username, role, created_at FROM users").fetchall()
    return render_template_string(ADMIN_REPORTS_TMPL, rows=rows)


# --------------------------------------------------------------------------
# Invitations (condition de course volontaire, priorite basse)
# --------------------------------------------------------------------------

@app.route("/invite/generate", methods=["POST"])
@login_required_html
def invite_generate():
    user = get_current_user()
    token = secrets.token_hex(8)
    db = get_db()
    db.execute("INSERT INTO invites(token,created_by,used,created_at) VALUES (?,?,0,?)",
               (token, user["id"], time.time()))
    db.commit()
    return jsonify(token=token)


@app.route("/invite/redeem/<token>", methods=["POST"])
@login_required_html
def invite_redeem(token):
    # [A06/majeur] VULNERABLE: verification-puis-action sans transaction/verrou -> condition de course.
    db = get_db()
    row = db.execute("SELECT * FROM invites WHERE token=?", (token,)).fetchone()
    if not row or row["used"]:
        return jsonify(error="invalid or already used"), 400
    time.sleep(0.05)
    db.execute("UPDATE invites SET used=1 WHERE token=?", (token,))
    db.commit()
    return jsonify(success=True, bonus_granted=True)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=PORT, debug=False)