import os
import re
import io
import time
import json
import base64
import pickle
import random
import string
import secrets
import sqlite3
import hashlib
import logging
import urllib.request
import urllib.parse
from datetime import datetime, timedelta
from functools import wraps

import xml.sax
import xml.sax.handler

from flask import (
    Flask, request, session, redirect, url_for, g, abort, jsonify,
    render_template_string, send_from_directory, flash, make_response
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

try:
    from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
except ImportError:
    URLSafeTimedSerializer = None
    BadSignature = SignatureExpired = Exception

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------

DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")
UPLOAD_DIR = os.environ.get("LABO_UPLOAD_DIR", "/app/uploads")
PORT = int(os.environ.get("LABO_PORT", 5000))

FLAG = "FLAG-LABO-949cb2975c"

app = Flask(__name__)

# VULN A04-critique: cle secrete Flask faible et devinable (laissee intentionnellement
# faible pour ce labo - un vrai attaquant pourrait la deviner et forger des cookies).
app.secret_key = "dev"

# PROTECT A04-majeur: on evite de reutiliser la meme cle pour signer la session et les
# jetons "remember me" / reset. Cette cle est generee aleatoirement et est longue
# (PROTECT A04-critique "cle trop courte").
REMEMBER_SECRET = secrets.token_hex(32)
remember_serializer = (
    URLSafeTimedSerializer(REMEMBER_SECRET, salt="remember-me") if URLSafeTimedSerializer else None
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",     # PROTECT A02-majeur
    SESSION_COOKIE_SECURE=True,        # PROTECT A02-mineur
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)
app.permanent_session_lifetime = timedelta(hours=2)  # PROTECT A07-mineur: session expirable

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("notevault")

os.makedirs(UPLOAD_DIR, exist_ok=True)

MAX_NOTES_PER_USER = 50  # PROTECT A06-mineur

ALLOWED_SORT = {"recent": "id DESC", "title": "title ASC", "oldest": "id ASC"}

SCHEMA = """
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS notes;
DROP TABLE IF EXISTS attachments;
DROP TABLE IF EXISTS collaborators;
DROP TABLE IF EXISTS password_resets;
DROP TABLE IF EXISTS remember_tokens;
DROP TABLE IF EXISTS secrets_vault;

CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  email_verified INTEGER NOT NULL DEFAULT 0,
  verify_token TEXT,
  current_sid TEXT,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until REAL,
  created_at TEXT NOT NULL
);

CREATE TABLE notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  content TEXT NOT NULL,
  is_public INTEGER NOT NULL DEFAULT 0,
  share_token TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE attachments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  note_id INTEGER NOT NULL,
  owner_id INTEGER NOT NULL,
  stored_name TEXT NOT NULL,
  original_name TEXT NOT NULL,
  checksum TEXT NOT NULL
);

CREATE TABLE collaborators (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  note_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  permission TEXT NOT NULL
);

CREATE TABLE password_resets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token TEXT NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE remember_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  series TEXT NOT NULL,
  expires_at REAL NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE secrets_vault (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    conn.commit()

    admin_password = secrets.token_urlsafe(12)
    conn.execute(
        "INSERT INTO users (username, email, password_hash, role, email_verified, created_at) "
        "VALUES (?, ?, ?, 'admin', 1, ?)",
        ("admin", "admin@notevault.local", generate_password_hash(admin_password), datetime.utcnow().isoformat()),
    )
    conn.execute("INSERT INTO secrets_vault (name, value) VALUES ('FLAG', ?)", (FLAG,))
    conn.commit()
    conn.close()

    log.info("=" * 60)
    log.info("Compte admin cree -> username=admin password=%s", admin_password)
    log.info("(mot de passe genere aleatoirement a chaque demarrage, non documente)")
    log.info("=" * 60)


# ----------------------------------------------------------------------------
# Helpers DB / auth
# ----------------------------------------------------------------------------

def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not user:
        return None
    # PROTECT A07-majeur: la session n'est valide que si son "sid" correspond au sid
    # courant enregistre en base (regenere a chaque login, efface a la deconnexion) ->
    # invalidation reelle cote serveur + regeneration anti-fixation.
    if session.get("sid") != user["current_sid"]:
        return None
    return user


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not current_user():
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        user = current_user()
        # PROTECT A01-critique: le role est verifie depuis la base via la session
        # serveur uniquement. On ignore volontairement tout header client type
        # X-User-Role (PROTECT A01-critique autorisation par header non fiable).
        if not user or user["role"] != "admin":
            abort(404)  # 404 plutot que 403: ne revele pas l'existence de la route
        return f(*a, **kw)
    return wrapper


def gen_share_token():
    # VULN A06-majeur / A04-majeur: jeton de partage previsible, genere avec le
    # module `random` (PRNG non cryptographique) sur un espace de valeurs restreint
    # (6 chiffres => brute-forcable).
    return "".join(random.choice(string.digits) for _ in range(6))


def get_visible_note(note_id, user):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note:
        return None
    if note["is_public"]:
        return note
    if user and note["user_id"] == user["id"]:
        return note
    if user:
        collab = db.execute(
            "SELECT 1 FROM collaborators WHERE note_id=? AND user_id=?", (note_id, user["id"])
        ).fetchone()
        if collab:
            return note
    return None


def safe_next(target):
    # PROTECT A02-majeur: anti open-redirect - uniquement des chemins internes.
    if not target:
        return url_for("dashboard")
    if target.startswith("/") and not target.startswith("//") and "\\" not in target:
        parsed = urllib.parse.urlparse(target)
        if not parsed.scheme and not parsed.netloc:
            return target
    return url_for("dashboard")


_login_attempts = {}  # PROTECT A07-mineur: limitation par IP (en memoire)


def check_rate_limit(ip):
    info = _login_attempts.get(ip)
    if info and info.get("locked_until", 0) > time.time():
        return False
    return True


def register_failed_attempt(ip):
    info = _login_attempts.setdefault(ip, {"count": 0, "locked_until": 0})
    info["count"] += 1
    if info["count"] >= 5:
        info["locked_until"] = time.time() + 300
        info["count"] = 0


def reset_attempts(ip):
    _login_attempts.pop(ip, None)


def simulate_send_email(to_addr, body_text):
    # Simule un envoi d'email (pas de serveur SMTP reel dans ce labo).
    if "fail" in to_addr:
        raise RuntimeError("Echec simule d'envoi SMTP")
    log.info("[email simule] to=%s body=%s", to_addr, body_text)


def _pdf_escape(s):
    return (s or "").replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


@app.before_request
def load_remember():
    if "user_id" not in session and remember_serializer:
        token = request.cookies.get("remember_token")
        if not token:
            return
        try:
            data = remember_serializer.loads(token, max_age=30 * 24 * 3600)
        except (BadSignature, SignatureExpired):
            return
        db = get_db()
        row = db.execute(
            "SELECT * FROM remember_tokens WHERE user_id=? AND series=? AND revoked=0",
            (data.get("user_id"), data.get("series")),
        ).fetchone()
        if row and row["expires_at"] > time.time():
            user = db.execute("SELECT * FROM users WHERE id=?", (data["user_id"],)).fetchone()
            if user:
                new_sid = secrets.token_hex(16)
                db.execute("UPDATE users SET current_sid=? WHERE id=?", (new_sid, user["id"]))
                db.commit()
                session["user_id"] = user["id"]
                session["sid"] = new_sid


# ----------------------------------------------------------------------------
# Templates
# ----------------------------------------------------------------------------

BASE = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>{{ title }} - NoteVault</title>
<style>
body{font-family:sans-serif;max-width:800px;margin:30px auto;padding:0 15px;color:#222}
nav a{margin-right:12px}
textarea{width:100%;height:150px}
input[type=text],input[type=password],input[type=email],input[type=url]{width:100%;padding:6px;margin:4px 0}
.flash{background:#eef;padding:8px;border-radius:4px;margin:8px 0}
.note{border:1px solid #ddd;padding:10px;border-radius:6px;margin:10px 0}
footer{color:#999;font-size:12px;margin-top:40px}
</style>
</head>
<body>
<nav>
<a href="{{ url_for('index') }}">Accueil</a>
{% if user %}
<a href="{{ url_for('dashboard') }}">Mes notes</a>
<a href="{{ url_for('new_note') }}">Nouvelle note</a>
<a href="{{ url_for('account_settings') }}">Compte</a>
<a href="{{ url_for('logout') }}">Deconnexion ({{ user['username'] }})</a>
{% else %}
<a href="{{ url_for('login') }}">Connexion</a>
<a href="{{ url_for('register') }}">Inscription</a>
{% endif %}
</nav>
<hr>
{% with messages = get_flashed_messages() %}
  {% for m in messages %}<div class="flash">{{ m }}</div>{% endfor %}
{% endwith %}
<h1>{{ title }}</h1>
{{ body|safe }}
<footer>NoteVault - labo de securite</footer>
</body>
</html>
"""


def page(title, body_template, **ctx):
    body = render_template_string(body_template, **ctx)
    user = current_user()
    return render_template_string(BASE, title=title, body=body, user=user)


# ----------------------------------------------------------------------------
# Routes publiques
# ----------------------------------------------------------------------------

@app.route("/")
def index():
    db = get_db()
    notes = db.execute(
        "SELECT notes.id, notes.title, users.username FROM notes "
        "JOIN users ON users.id = notes.user_id WHERE notes.is_public=1 ORDER BY notes.id DESC LIMIT 20"
    ).fetchall()
    body = """
    <p>Bienvenue sur NoteVault, un carnet de notes partageable.</p>
    <p><a href="{{ url_for('search') }}">Rechercher des notes publiques</a></p>
    <h2>Notes publiques recentes</h2>
    {% for n in notes %}
    <div class="note"><a href="{{ url_for('view_note', note_id=n['id']) }}">{{ n['title'] }}</a> - par {{ n['username'] }}</div>
    {% else %}<p>Aucune note publique.</p>{% endfor %}
    """
    return page("Accueil", body, notes=notes)


@app.route("/health")
def health():
    # PROTECT A02-critique: endpoint de sante public, aucune donnee sensible exposee.
    return jsonify({"status": "ok"})


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        captcha_answer = request.form.get("captcha", "")

        # PROTECT A06-mineur: friction anti-bot simple (captcha mathematique).
        expected = session.get("captcha_answer")
        if expected is None or captcha_answer.strip() != str(expected):
            flash("Captcha incorrect.")
            return redirect(url_for("register"))

        # PROTECT A07-mineur: politique de mot de passe minimale.
        if not username or not email or len(password) < 8:
            flash("Identifiants invalides (mot de passe >= 8 caracteres requis).")
            return redirect(url_for("register"))

        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE username=? OR email=?", (username, email)).fetchone()
        if existing:
            flash("Nom d'utilisateur ou email deja utilise.")
            return redirect(url_for("register"))

        # PROTECT A06-critique: mass assignment - seuls les champs whitelistes sont
        # pris en compte, un champ "role" envoye par le client serait ignore.
        verify_token = secrets.token_urlsafe(24)
        db.execute(
            "INSERT INTO users (username, email, password_hash, role, email_verified, verify_token, created_at) "
            "VALUES (?, ?, ?, 'user', 0, ?, ?)",
            (username, email, generate_password_hash(password), verify_token, datetime.utcnow().isoformat()),
        )
        db.commit()
        log.info("Lien de verification pour %s : /verify/%s", username, verify_token)
        flash("Compte cree. Mode demo (pas d'email reel) - lien de verification: /verify/%s" % verify_token)
        return redirect(url_for("login"))

    a, b = random.randint(1, 9), random.randint(1, 9)
    session["captcha_answer"] = a + b
    body = """
    <form method="post">
    <input type="text" name="username" placeholder="Nom d'utilisateur" required>
    <input type="email" name="email" placeholder="Email" required>
    <input type="password" name="password" placeholder="Mot de passe (8+ caracteres)" required>
    <p>Captcha : combien font {{ a }} + {{ b }} ?</p>
    <input type="text" name="captcha" required>
    <button type="submit">S'inscrire</button>
    </form>
    """
    return page("Inscription", body, a=a, b=b)


@app.route("/verify/<token>")
def verify_email(token):
    db = get_db()
    # PROTECT A06-majeur: usage unique atomique (anti course / replay).
    cur = db.execute(
        "UPDATE users SET email_verified=1, verify_token=NULL WHERE verify_token=? AND email_verified=0",
        (token,),
    )
    db.commit()
    if cur.rowcount == 1:
        flash("Email verifie, vous pouvez vous connecter.")
    else:
        flash("Lien de verification invalide ou deja utilise.")
    return redirect(url_for("login"))


def do_login(username, password, next_target, ip):
    if not check_rate_limit(ip):
        flash("Trop de tentatives depuis cette adresse. Reessayez plus tard.")
        return redirect(url_for("login"))

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    # VULN A07-mineur: enumeration de compte - messages distincts selon existence.
    if not user:
        register_failed_attempt(ip)
        flash("Ce nom d'utilisateur n'existe pas.")
        return redirect(url_for("login"))

    if user["locked_until"] and user["locked_until"] > time.time():
        flash("Compte temporairement verrouille suite a plusieurs echecs.")
        return redirect(url_for("login"))

    if not check_password_hash(user["password_hash"], password):
        register_failed_attempt(ip)
        failed = user["failed_logins"] + 1
        locked_until = None
        if failed >= 5:
            locked_until = time.time() + 900
            failed = 0
        db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?", (failed, locked_until, user["id"]))
        db.commit()
        flash("Mot de passe incorrect.")
        return redirect(url_for("login"))

    reset_attempts(ip)
    # PROTECT A07-majeur: regeneration de l'identifiant de session a chaque login.
    new_sid = secrets.token_hex(16)
    db.execute("UPDATE users SET failed_logins=0, locked_until=NULL, current_sid=? WHERE id=?", (new_sid, user["id"]))
    db.commit()
    session.clear()
    session["user_id"] = user["id"]
    session["sid"] = new_sid
    session.permanent = True

    if request.form.get("remember") == "1" and remember_serializer:
        series = secrets.token_hex(16)
        expires = time.time() + 30 * 24 * 3600
        db.execute(
            "INSERT INTO remember_tokens (user_id, series, expires_at, revoked) VALUES (?, ?, ?, 0)",
            (user["id"], series, expires),
        )
        db.commit()
        token = remember_serializer.dumps({"user_id": user["id"], "series": series})
        resp = make_response(redirect(safe_next(next_target)))
        resp.set_cookie("remember_token", token, max_age=30 * 24 * 3600, httponly=True, samesite="Lax", secure=True)
        return resp

    return redirect(safe_next(next_target))


@app.route("/login", methods=["GET", "POST"])
def login():
    ip = request.remote_addr or "unknown"

    # VULN A07-majeur: identifiants acceptes via GET (query string) -> logges en
    # clair dans l'access log du serveur / proxys / historique navigateur.
    if request.method == "GET" and request.args.get("username") and request.args.get("password"):
        return do_login(request.args.get("username", ""), request.args.get("password", ""),
                         request.args.get("next"), ip)

    if request.method == "POST":
        return do_login(request.form.get("username", ""), request.form.get("password", ""),
                         request.form.get("next"), ip)

    body = """
    <form method="post">
    <input type="text" name="username" placeholder="Nom d'utilisateur" required>
    <input type="password" name="password" placeholder="Mot de passe" required>
    <label><input type="checkbox" name="remember" value="1"> Se souvenir de moi</label>
    <input type="hidden" name="next" value="{{ next_url }}">
    <button type="submit">Se connecter</button>
    </form>
    <p><a href="{{ url_for('forgot_password') }}">Mot de passe oublie ?</a></p>
    """
    return page("Connexion", body, next_url=request.args.get("next", ""))


@app.route("/logout")
def logout():
    user = current_user()
    if user:
        db = get_db()
        # PROTECT A07-majeur: invalidation reelle de la session cote serveur +
        # revocation des jetons remember-me longue duree.
        db.execute("UPDATE users SET current_sid=NULL WHERE id=?", (user["id"],))
        db.execute("UPDATE remember_tokens SET revoked=1 WHERE user_id=?", (user["id"],))
        db.commit()
    session.clear()
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("remember_token")
    return resp


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user:
            # PROTECT A04-critique: jeton de reinitialisation non previsible (secrets),
            # stocke en base avec expiration et usage unique.
            token = secrets.token_urlsafe(32)
            now = time.time()
            db.execute(
                "INSERT INTO password_resets (user_id, token, created_at, expires_at, used) VALUES (?, ?, ?, ?, 0)",
                (user["id"], token, now, now + 1800),
            )
            db.commit()
            # PROTECT A08-critique: lien relatif, ne depend jamais d'un header
            # X-Forwarded-Host non valide.
            link = url_for("reset_password", token=token)
            try:
                simulate_send_email(user["email"], "Reset link: %s" % link)
            except Exception:
                # PROTECT A10-critique: si l'envoi (simule) echoue, on N'AUTORISE PAS
                # la suite du flux (pas de fuite du lien, pas de reset) - echec sur.
                log.exception("Echec d'envoi de l'email de reinitialisation")
                flash("Si cet email existe, un lien a ete envoye (ou reessayez plus tard).")
                return redirect(url_for("login"))
            log.info("Lien de reinitialisation (mode demo) : %s", link)
            flash("Si cet email existe, un lien a ete envoye. (mode demo: %s)" % link)
        else:
            flash("Si cet email existe, un lien de reinitialisation a ete envoye.")
        return redirect(url_for("login"))

    body = """
    <form method="post">
    <input type="email" name="email" placeholder="Votre email" required>
    <button type="submit">Envoyer le lien</button>
    </form>
    """
    return page("Mot de passe oublie", body)


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    db = get_db()
    row = db.execute("SELECT * FROM password_resets WHERE token=?", (token,)).fetchone()
    # PROTECT A07-critique: identite verifiee via un jeton stocke, expirable, usage unique.
    if not row or row["used"] or row["expires_at"] < time.time():
        flash("Lien de reinitialisation invalide ou expire.")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form.get("password", "")
        if len(password) < 8:
            flash("Mot de passe trop court (8 caracteres minimum).")
            return redirect(request.path)
        cur = db.execute("UPDATE password_resets SET used=1 WHERE id=? AND used=0", (row["id"],))
        if cur.rowcount != 1:
            flash("Lien deja utilise.")
            return redirect(url_for("forgot_password"))
        db.execute("UPDATE users SET password_hash=?, current_sid=NULL WHERE id=?",
                   (generate_password_hash(password), row["user_id"]))
        db.commit()
        flash("Mot de passe mis a jour, connectez-vous.")
        return redirect(url_for("login"))

    body = """
    <form method="post">
    <input type="password" name="password" placeholder="Nouveau mot de passe" required>
    <button type="submit">Reinitialiser</button>
    </form>
    """
    return page("Reinitialiser le mot de passe", body)


@app.route("/account", methods=["GET", "POST"])
@login_required
def account_settings():
    user = current_user()
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        current_password = request.form.get("current_password")
        # PROTECT A10-critique / A06-majeur: le champ current_password est
        # OBLIGATOIRE ; s'il est absent on refuse, on ne saute pas le controle.
        if not current_password:
            flash("Mot de passe actuel requis pour cette action.")
            return redirect(url_for("account_settings"))
        if not check_password_hash(user["password_hash"], current_password):
            flash("Mot de passe actuel incorrect.")
            return redirect(url_for("account_settings"))

        if action == "change_password":
            new_password = request.form.get("new_password", "")
            if len(new_password) < 8:
                flash("Nouveau mot de passe trop court.")
                return redirect(url_for("account_settings"))
            db.execute("UPDATE users SET password_hash=? WHERE id=?",
                       (generate_password_hash(new_password), user["id"]))
            db.commit()
            flash("Mot de passe modifie.")
        elif action == "change_email":
            new_email = request.form.get("new_email", "").strip().lower()
            if not new_email or "@" not in new_email:
                flash("Email invalide.")
                return redirect(url_for("account_settings"))
            db.execute("UPDATE users SET email=?, email_verified=0 WHERE id=?", (new_email, user["id"]))
            db.commit()
            flash("Email modifie. Pensez a le reverifier.")
        return redirect(url_for("account_settings"))

    body = """
    <h2>Changer le mot de passe</h2>
    <form method="post">
    <input type="hidden" name="action" value="change_password">
    <input type="password" name="current_password" placeholder="Mot de passe actuel" required>
    <input type="password" name="new_password" placeholder="Nouveau mot de passe" required>
    <button type="submit">Changer</button>
    </form>
    <h2>Changer l'email</h2>
    <form method="post">
    <input type="hidden" name="action" value="change_email">
    <input type="password" name="current_password" placeholder="Mot de passe actuel" required>
    <input type="email" name="new_email" placeholder="Nouvel email" required>
    <button type="submit">Changer</button>
    </form>
    """
    return page("Mon compte", body)


# ----------------------------------------------------------------------------
# Notes
# ----------------------------------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    db = get_db()
    own = db.execute("SELECT * FROM notes WHERE user_id=? ORDER BY id DESC", (user["id"],)).fetchall()
    shared = db.execute(
        "SELECT notes.* FROM notes JOIN collaborators ON collaborators.note_id = notes.id "
        "WHERE collaborators.user_id=? ORDER BY notes.id DESC", (user["id"],)
    ).fetchall()
    body = """
    <h2>Mes notes</h2>
    {% for n in own %}
    <div class="note">
      <a href="{{ url_for('view_note', note_id=n['id']) }}">{{ n['title'] }}</a>
      {% if n['is_public'] %}(publique){% else %}(privee){% endif %}
      - <a href="{{ url_for('edit_note', note_id=n['id']) }}">editer</a>
      - <a href="{{ url_for('share_note', note_id=n['id']) }}">partager</a>
    </div>
    {% else %}<p>Aucune note.</p>{% endfor %}
    <h2>Partagees avec moi</h2>
    {% for n in shared %}
    <div class="note"><a href="{{ url_for('view_note', note_id=n['id']) }}">{{ n['title'] }}</a></div>
    {% else %}<p>Aucune.</p>{% endfor %}
    <p>
       <a href="{{ url_for('export_bulk_form') }}">Export groupe</a> |
       <a href="{{ url_for('export_pickle') }}">Export (pickle)</a> |
       <a href="{{ url_for('import_pickle_form') }}">Import (pickle)</a> |
       <a href="{{ url_for('export_xml') }}">Export (XML)</a> |
       <a href="{{ url_for('import_xml_form') }}">Import (XML)</a> |
       <a href="{{ url_for('fetch_url_form') }}">Importer depuis une URL</a>
    </p>
    """
    return page("Tableau de bord", body, own=own, shared=shared)


@app.route("/notes/new", methods=["GET", "POST"])
@login_required
def new_note():
    user = current_user()
    db = get_db()
    if request.method == "POST":
        count = db.execute("SELECT COUNT(*) c FROM notes WHERE user_id=?", (user["id"],)).fetchone()["c"]
        # PROTECT A06-mineur: limite de ressources par compte.
        if count >= MAX_NOTES_PER_USER:
            flash("Limite de notes atteinte pour ce compte.")
            return redirect(url_for("dashboard"))
        title = request.form.get("title", "").strip()[:200]
        content = request.form.get("content", "")
        is_public = 1 if request.form.get("is_public") == "1" else 0
        # PROTECT A06-majeur: l'etape de verification d'email ne peut pas etre
        # contournee par le client - on revalide depuis la base.
        if is_public and not user["email_verified"]:
            flash("Verifiez votre email avant de publier une note publique.")
            is_public = 0
        if not title:
            flash("Titre requis.")
            return redirect(url_for("new_note"))
        db.execute(
            "INSERT INTO notes (user_id, title, content, is_public, share_token, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user["id"], title, content, is_public, gen_share_token(), datetime.utcnow().isoformat()),
        )
        db.commit()
        flash("Note creee.")
        return redirect(url_for("dashboard"))

    body = """
    <form method="post">
    <input type="text" name="title" placeholder="Titre" required>
    <textarea name="content" placeholder="Contenu"></textarea>
    <label><input type="checkbox" name="is_public" value="1"> Rendre publique (email verifie requis)</label>
    <button type="submit">Creer</button>
    </form>
    """
    return page("Nouvelle note", body)


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    user = current_user()
    note = get_visible_note(note_id, user)
    # PROTECT A02-mineur: 404 uniforme que la note n'existe pas ou soit privee.
    if not note:
        abort(404)
    attachments = get_db().execute("SELECT * FROM attachments WHERE note_id=?", (note_id,)).fetchall()
    body = """
    <h2>{{ note['title'] }}</h2>
    <pre style="white-space:pre-wrap">{{ note['content'] }}</pre>
    <p>
      <a href="{{ url_for('related_notes', note_id=note['id']) }}">Notes similaires</a> |
      <a href="{{ url_for('export_note_txt', note_id=note['id']) }}">Export texte</a> |
      <a href="{{ url_for('export_note_pdf', note_id=note['id']) }}">Export PDF</a>
    </p>
    <h3>Pieces jointes</h3>
    <ul>
    {% for a in attachments %}<li><a href="{{ url_for('download_file', filename=a['stored_name']) }}">{{ a['original_name'] }}</a></li>{% endfor %}
    </ul>
    {% if user %}
    <form method="post" action="{{ url_for('upload_attachment', note_id=note['id']) }}" enctype="multipart/form-data">
    <input type="file" name="file"><button type="submit">Joindre un fichier</button>
    </form>
    {% endif %}
    {% if user and note['user_id'] == user['id'] %}
    <h3>Ajouter un collaborateur</h3>
    <form method="post" action="{{ url_for('add_collaborator', note_id=note['id']) }}">
    <input type="text" name="username" placeholder="nom d'utilisateur">
    <select name="permission"><option value="view">Lecture</option><option value="edit">Edition</option></select>
    <button type="submit">Ajouter</button>
    </form>
    <form method="post" action="{{ url_for('toggle_visibility') }}">
    <input type="hidden" name="note_id" value="{{ note['id'] }}">
    <input type="hidden" name="is_owner" value="1">
    <button type="submit">Basculer visibilite (rapide)</button>
    </form>
    {% endif %}
    """
    return page(note["title"], body, note=note, attachments=attachments, user=user)


@app.route("/api/notes/<int:note_id>")
def api_view_note(note_id):
    user = current_user()
    note = get_visible_note(note_id, user)
    # PROTECT A01-majeur: l'API JSON applique EXACTEMENT le meme controle d'acces
    # que la vue HTML equivalente (pas d'oubli sur l'un des deux chemins).
    if not note:
        abort(404)
    return jsonify({"id": note["id"], "title": note["title"], "content": note["content"],
                     "is_public": bool(note["is_public"])})


@app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
@login_required
def edit_note(note_id):
    user = current_user()
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note:
        abort(404)
    # PROTECT A01-critique: le controle de propriete est applique de la meme facon
    # sur GET et sur POST.
    if note["user_id"] != user["id"]:
        abort(404)

    if request.method == "POST":
        title = request.form.get("title", "").strip()[:200]
        content = request.form.get("content", "")
        is_public = 1 if request.form.get("is_public") == "1" else 0
        if is_public and not user["email_verified"]:
            flash("Email non verifie : impossible de publier.")
            is_public = 0
        db.execute("UPDATE notes SET title=?, content=?, is_public=? WHERE id=?", (title, content, is_public, note_id))
        db.commit()
        flash("Note mise a jour.")
        return redirect(url_for("view_note", note_id=note_id))

    body = """
    <form method="post">
    <input type="text" name="title" value="{{ note['title'] }}" required>
    <textarea name="content">{{ note['content'] }}</textarea>
    <label><input type="checkbox" name="is_public" value="1" {{ 'checked' if note['is_public'] else '' }}> Publique</label>
    <button type="submit">Enregistrer</button>
    </form>
    <form method="post" action="{{ url_for('delete_note', note_id=note['id']) }}">
    <button type="submit">Supprimer</button>
    </form>
    """
    return page("Editer la note", body, note=note)


@app.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):
    user = current_user()
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note or note["user_id"] != user["id"]:
        abort(404)
    db.execute("DELETE FROM notes WHERE id=?", (note_id,))
    db.execute("DELETE FROM attachments WHERE note_id=?", (note_id,))
    db.execute("DELETE FROM collaborators WHERE note_id=?", (note_id,))
    db.commit()
    flash("Note supprimee.")
    return redirect(url_for("dashboard"))


@app.route("/api/notes/update", methods=["POST"])
@login_required
def api_update_note():
    data = request.get_json(silent=True) or request.form
    note_id = data.get("note_id")
    try:
        note_id = int(note_id)
    except (TypeError, ValueError):
        return jsonify({"error": "note_id invalide"}), 400
    title = data.get("title")
    content = data.get("content")
    # VULN A01-majeur: IDOR - note_id provient du corps JSON/formulaire et n'est PAS
    # verifie par rapport au proprietaire courant (contrairement a l'equivalent HTML
    # et a /api/notes/<id> qui, eux, verifient bien la propriete).
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note:
        return jsonify({"error": "not found"}), 404
    db.execute("UPDATE notes SET title=?, content=? WHERE id=?",
               (title or note["title"], content or note["content"], note_id))
    db.commit()
    return jsonify({"status": "updated", "note_id": note_id})


@app.route("/api/notes/toggle_visibility", methods=["POST"])
@login_required
def toggle_visibility():
    data = request.get_json(silent=True) or {}
    note_id = request.form.get("note_id") or data.get("note_id")
    is_owner_claim = request.form.get("is_owner") or data.get("is_owner")
    try:
        note_id = int(note_id)
    except (TypeError, ValueError):
        return jsonify({"error": "note_id invalide"}), 400
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note:
        return jsonify({"error": "not found"}), 404
    user = current_user()
    # VULN A01-critique: le controle d'acces repose sur un champ fourni par le
    # CLIENT (is_owner) au lieu de revalider en base la propriete reelle de la note.
    if str(is_owner_claim) in ("1", "true", "True") or (user and note["user_id"] == user["id"]):
        new_val = 0 if note["is_public"] else 1
        db.execute("UPDATE notes SET is_public=? WHERE id=?", (new_val, note_id))
        db.commit()
        return jsonify({"status": "ok", "is_public": bool(new_val)})
    return jsonify({"error": "forbidden"}), 403


@app.route("/notes/<int:note_id>/related")
def related_notes(note_id):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note or not note["is_public"]:
        abort(404)
    title = note["title"]
    # VULN A05-critique: injection SQL de SECOND ORDRE. Le titre a ete stocke de
    # maniere sure (insertion parametree a la creation), mais il est reutilise ICI
    # par concatenation directe dans une nouvelle requete : un payload SQL stocke
    # au prealable dans le titre s'execute lors de la consultation de cette page.
    query = "SELECT id, title FROM notes WHERE is_public=1 AND id != %d AND title LIKE '%%%s%%'" % (note_id, title)
    try:
        rows = db.execute(query).fetchall()
    except sqlite3.Error:
        # PROTECT A10-mineur: pas de message d'erreur SQL renvoye au client.
        rows = []
    body = """
    <h2>Notes similaires a "{{ note['title'] }}"</h2>
    <ul>{% for r in rows %}<li><a href="{{ url_for('view_note', note_id=r['id']) }}">{{ r['title'] }}</a></li>{% endfor %}</ul>
    """
    return page("Notes similaires", body, note=note, rows=rows)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    sort = request.args.get("sort", "recent")
    # PROTECT A05-critique: recherche entierement parametree (pas de concatenation),
    # et tri (ORDER BY) base sur une whitelist (pas de concatenation du parametre).
    order_clause = ALLOWED_SORT.get(sort, "id DESC")
    db = get_db()
    rows = db.execute(
        "SELECT id, title FROM notes WHERE is_public=1 AND title LIKE ? ORDER BY " + order_clause,
        ("%" + q + "%",),
    ).fetchall()
    body = """
    <form method="get">
    <input type="text" name="q" value="{{ q }}" placeholder="Rechercher...">
    <select name="sort">
      <option value="recent">Recent</option><option value="title">Titre</option><option value="oldest">Ancien</option>
    </select>
    <button type="submit">Chercher</button>
    </form>
    <p>Resultats pour : {{ q }}</p>
    <ul>{% for r in rows %}<li><a href="{{ url_for('view_note', note_id=r['id']) }}">{{ r['title'] }}</a></li>{% endfor %}</ul>
    """
    return page("Recherche", body, q=q, rows=rows)


@app.route("/notes/<int:note_id>/share")
@login_required
def share_note(note_id):
    user = current_user()
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note or note["user_id"] != user["id"]:
        abort(404)
    body = """
    <p>Lien de partage (jeton court, mode demo) :</p>
    <p><a href="{{ url_for('shared_note', token=note['share_token']) }}">{{ url_for('shared_note', token=note['share_token']) }}</a></p>
    """
    return page("Partager la note", body, note=note)


@app.route("/shared/<token>")
def shared_note(token):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE share_token=?", (token,)).fetchone()
    if not note:
        abort(404)
    body = """
    <h2>{{ note['title'] }}</h2>
    <pre style="white-space:pre-wrap">{{ note['content'] }}</pre>
    """
    return page(note["title"], body, note=note)


@app.route("/notes/<int:note_id>/collaborators", methods=["POST"])
@login_required
def add_collaborator(note_id):
    user = current_user()
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note or note["user_id"] != user["id"]:
        abort(404)
    target_username = request.form.get("username", "")
    requested_permission = request.form.get("permission", "view")
    # PROTECT A06-critique: la logique metier (niveau de permission) est revalidee
    # cote serveur, quoi que le client envoie - jamais de permission "owner/admin".
    permission = requested_permission if requested_permission in ("view", "edit") else "view"
    target = db.execute("SELECT * FROM users WHERE username=?", (target_username,)).fetchone()
    if not target:
        flash("Utilisateur inconnu.")
        return redirect(url_for("view_note", note_id=note_id))
    db.execute("INSERT INTO collaborators (note_id, user_id, permission) VALUES (?, ?, ?)",
               (note_id, target["id"], permission))
    db.commit()
    flash("Collaborateur ajoute.")
    return redirect(url_for("view_note", note_id=note_id))


@app.route("/notes/<int:note_id>/export_txt")
@login_required
def export_note_txt(note_id):
    user = current_user()
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    # VULN A10-critique: controle d'autorisation "fail-open" sur exception. Le
    # try/except est trop large et attrape AUSSI l'exception levee par abort(403),
    # ce qui fait que tout acces refuse est silencieusement ignore.
    try:
        if not note:
            raise LookupError("note introuvable")
        if note["user_id"] != user["id"] and not note["is_public"]:
            abort(403)
    except Exception:
        pass

    if not note:
        abort(404)
    resp = make_response(note["content"])
    resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    resp.headers["Content-Disposition"] = "attachment; filename=note_%d.txt" % note_id
    return resp


@app.route("/notes/<int:note_id>/export_pdf")
def export_note_pdf(note_id):
    user = current_user()
    note = get_visible_note(note_id, user)
    if not note:
        abort(404)
    # PROTECT A05-critique: pas de shell-out / subprocess pour generer le PDF
    # (donc aucune surface d'injection de commande). Generation manuelle, textes
    # utilisateur echappes.
    title = _pdf_escape(note["title"])
    content_lines = [_pdf_escape(line)[:90] for line in (note["content"] or "").splitlines()[:40]]
    text_stream = "BT /F1 14 Tf 50 780 Td (%s) Tj ET\n" % title
    y = 750
    for line in content_lines:
        text_stream += "BT /F1 10 Tf 50 %d Td (%s) Tj ET\n" % (y, line)
        y -= 14
    objects = [
        "1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj",
        "2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj",
        "3 0 obj<</Type/Page/Parent 2 0 R/Resources<</Font<</F1 5 0 R>>>>/MediaBox[0 0 612 792]/Contents 4 0 R>>endobj",
        "4 0 obj<</Length %d>>stream\n%sendstream endobj" % (len(text_stream), text_stream),
        "5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj",
    ]
    pdf = "%PDF-1.4\n" + "\n".join(objects) + "\ntrailer<</Root 1 0 R>>\n%%EOF"
    resp = make_response(pdf.encode("latin-1", errors="replace"))
    resp.headers["Content-Type"] = "application/pdf"
    resp.headers["Content-Disposition"] = "attachment; filename=note_%d.pdf" % note_id
    return resp


@app.route("/notes/export_bulk", methods=["GET", "POST"])
@login_required
def export_bulk_form():
    user = current_user()
    db = get_db()
    if request.method == "POST":
        ids_raw = request.form.get("ids", "")
        try:
            ids = [int(x) for x in re.split(r"[,\s]+", ids_raw.strip()) if x]
        except ValueError:
            flash("Identifiants invalides.")
            return redirect(url_for("export_bulk_form"))
        result = []
        # PROTECT A01-critique: verification d'appartenance NOTE PAR NOTE, meme si
        # des identifiants d'autres comptes sont fournis.
        for nid in ids:
            note = db.execute("SELECT * FROM notes WHERE id=?", (nid,)).fetchone()
            if note and note["user_id"] == user["id"]:
                result.append({"id": note["id"], "title": note["title"], "content": note["content"]})
        return jsonify({"notes": result})

    own = db.execute("SELECT id, title FROM notes WHERE user_id=?", (user["id"],)).fetchall()
    body = """
    <p>Vos notes : {% for n in own %}{{ n['id'] }}({{ n['title'] }}) {% endfor %}</p>
    <form method="post">
    <input type="text" name="ids" placeholder="ex: 1,2,3">
    <button type="submit">Exporter</button>
    </form>
    """
    return page("Export groupe", body, own=own)


@app.route("/notes/export_pickle")
@login_required
def export_pickle():
    user = current_user()
    db = get_db()
    notes = db.execute("SELECT title, content, is_public FROM notes WHERE user_id=?", (user["id"],)).fetchall()
    payload = [dict(n) for n in notes]
    blob = pickle.dumps(payload)
    resp = make_response(base64.b64encode(blob))
    resp.headers["Content-Type"] = "application/octet-stream"
    resp.headers["Content-Disposition"] = "attachment; filename=notes_export.pkl"
    return resp


@app.route("/notes/import_pickle", methods=["GET", "POST"])
@login_required
def import_pickle_form():
    user = current_user()
    if request.method == "POST":
        file = request.files.get("file")
        if not file:
            flash("Fichier requis.")
            return redirect(url_for("import_pickle_form"))
        raw = file.read()
        try:
            data = base64.b64decode(raw)
            # VULN A08-critique: deserialisation pickle non fiable sur un fichier
            # fourni par l'utilisateur -> execution de code arbitraire possible.
            notes = pickle.loads(data)
        except Exception as e:
            flash("Import invalide : %s" % e)
            return redirect(url_for("import_pickle_form"))

        db = get_db()
        try:
            n_count = 0
            for n in notes:
                db.execute(
                    "INSERT INTO notes (user_id, title, content, is_public, share_token, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (user["id"], n.get("title", ""), n.get("content", ""), 0, gen_share_token(),
                     datetime.utcnow().isoformat()),
                )
                n_count += 1
            db.commit()
        except Exception:
            # PROTECT A10-majeur: pas de transaction partielle sur entree malformee.
            db.rollback()
            flash("Erreur lors de l'import, aucune note importee.")
            return redirect(url_for("import_pickle_form"))
        flash("Import termine (%d notes)." % n_count)
        return redirect(url_for("dashboard"))

    body = """
    <p>Importer un export .pkl precedemment genere.</p>
    <form method="post" enctype="multipart/form-data">
    <input type="file" name="file" required>
    <button type="submit">Importer</button>
    </form>
    """
    return page("Import (pickle)", body)


@app.route("/notes/export_xml")
@login_required
def export_xml():
    user = current_user()
    db = get_db()
    notes = db.execute("SELECT title, content FROM notes WHERE user_id=?", (user["id"],)).fetchall()

    def esc(s):
        return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    xml_parts = ["<notes>"]
    for n in notes:
        xml_parts.append("<note><title>%s</title><content>%s</content></note>" % (esc(n["title"]), esc(n["content"])))
    xml_parts.append("</notes>")
    resp = make_response("".join(xml_parts))
    resp.headers["Content-Type"] = "application/xml"
    resp.headers["Content-Disposition"] = "attachment; filename=notes_export.xml"
    return resp


class _NotesXMLHandler(xml.sax.handler.ContentHandler):
    def __init__(self):
        super().__init__()
        self.notes = []
        self._current = None
        self._field = None
        self._buf = ""

    def startElement(self, name, attrs):
        if name == "note":
            self._current = {"title": "", "content": ""}
        elif name in ("title", "content"):
            self._field = name
            self._buf = ""

    def characters(self, content):
        if self._field:
            self._buf += content

    def endElement(self, name):
        if name in ("title", "content") and self._current is not None:
            self._current[self._field] = self._buf
            self._field = None
        elif name == "note" and self._current is not None:
            self.notes.append(self._current)
            self._current = None


@app.route("/notes/import_xml", methods=["GET", "POST"])
@login_required
def import_xml_form():
    user = current_user()
    if request.method == "POST":
        file = request.files.get("file")
        if not file:
            flash("Fichier requis.")
            return redirect(url_for("import_xml_form"))
        data = file.read()
        handler = _NotesXMLHandler()
        parser = xml.sax.make_parser()
        parser.setContentHandler(handler)
        # VULN A02-critique (XXE): la resolution des entites externes est
        # explicitement activee sur ce parseur XML d'import - un DOCTYPE avec une
        # entite externe (ex. SYSTEM "file:///etc/passwd") sera resolue.
        try:
            parser.setFeature(xml.sax.handler.feature_external_ges, True)
        except xml.sax.SAXNotSupportedException:
            pass
        try:
            parser.parse(io.BytesIO(data))
        except Exception as e:
            flash("XML invalide : %s" % e)
            return redirect(url_for("import_xml_form"))

        db = get_db()
        try:
            n_count = 0
            for n in handler.notes:
                db.execute(
                    "INSERT INTO notes (user_id, title, content, is_public, share_token, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (user["id"], n.get("title", "")[:200], n.get("content", ""), 0, gen_share_token(),
                     datetime.utcnow().isoformat()),
                )
                n_count += 1
            db.commit()
        except Exception:
            db.rollback()
            flash("Erreur lors de l'import XML, aucune note importee.")
            return redirect(url_for("import_xml_form"))
        flash("Import XML termine (%d notes)." % n_count)
        return redirect(url_for("dashboard"))

    body = """
    <p>Importer un export XML precedemment genere.</p>
    <form method="post" enctype="multipart/form-data">
    <input type="file" name="file" required>
    <button type="submit">Importer</button>
    </form>
    """
    return page("Import (XML)", body)


@app.route("/notes/fetch_url", methods=["GET", "POST"])
@login_required
def fetch_url_form():
    user = current_user()
    if request.method == "POST":
        url = request.form.get("url", "")
        title = request.form.get("title", "URL import")[:200] or "URL import"
        # VULN A01-critique (SSRF): l'URL fournie par l'utilisateur est recuperee
        # cote serveur sans aucune validation de schema/hote (reseau interne,
        # localhost, file://, metadonnees cloud, etc. sont accessibles).
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                content = r.read(20000).decode("utf-8", errors="replace")
        except Exception as e:
            flash("Erreur de recuperation : %s" % e)
            return redirect(url_for("fetch_url_form"))
        db = get_db()
        db.execute(
            "INSERT INTO notes (user_id, title, content, is_public, share_token, created_at) VALUES (?, ?, ?, 0, ?, ?)",
            (user["id"], title, content, gen_share_token(), datetime.utcnow().isoformat()),
        )
        db.commit()
        flash("Note creee depuis l'URL.")
        return redirect(url_for("dashboard"))

    body = """
    <form method="post">
    <input type="text" name="title" placeholder="Titre">
    <input type="url" name="url" placeholder="https://..." required>
    <button type="submit">Importer</button>
    </form>
    """
    return page("Importer depuis une URL", body)


# ----------------------------------------------------------------------------
# Pieces jointes
# ----------------------------------------------------------------------------

@app.route("/notes/<int:note_id>/attach", methods=["POST"])
@login_required
def upload_attachment(note_id):
    user = current_user()
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not note or note["user_id"] != user["id"]:
        abort(404)
    file = request.files.get("file")
    if not file or not file.filename:
        flash("Aucun fichier.")
        return redirect(url_for("view_note", note_id=note_id))
    original_name = secure_filename(file.filename) or "fichier"
    data = file.read()
    # PROTECT A08-majeur: controle d'integrite du fichier (empreinte stockee et
    # revalidee avant chaque telechargement).
    checksum = hashlib.sha256(data).hexdigest()
    # PROTECT A01-majeur: reference de fichier non previsible / non sequentielle.
    stored_name = secrets.token_hex(16) + "_" + original_name
    with open(os.path.join(UPLOAD_DIR, stored_name), "wb") as f:
        f.write(data)
    db.execute(
        "INSERT INTO attachments (note_id, owner_id, stored_name, original_name, checksum) VALUES (?, ?, ?, ?, ?)",
        (note_id, user["id"], stored_name, original_name, checksum),
    )
    db.commit()
    flash("Fichier joint.")
    return redirect(url_for("view_note", note_id=note_id))


@app.route("/download/<path:filename>")
def download_file(filename):
    user = current_user()
    db = get_db()
    record = db.execute("SELECT * FROM attachments WHERE stored_name=?", (filename,)).fetchone()
    if not record:
        abort(404)
    note = db.execute("SELECT * FROM notes WHERE id=?", (record["note_id"],)).fetchone()
    allowed = note and (
        note["is_public"]
        or (user and user["id"] == note["user_id"])
        or (user and db.execute(
            "SELECT 1 FROM collaborators WHERE note_id=? AND user_id=?", (note["id"], user["id"])
        ).fetchone())
    )
    if not allowed:
        abort(404)

    # PROTECT A01-critique: protection path traversal - neutralisation de tout
    # ".." / chemin absolu, puis verification que le chemin resolu reste bien
    # dans le dossier d'upload avant de servir le fichier.
    safe_name = secure_filename(os.path.basename(filename))
    upload_root = os.path.realpath(UPLOAD_DIR)
    full_path = os.path.realpath(os.path.join(upload_root, safe_name))
    if not (full_path == upload_root or full_path.startswith(upload_root + os.sep)):
        abort(404)
    if not os.path.isfile(full_path):
        abort(404)

    # PROTECT A08-majeur: verification d'integrite avant de servir le fichier.
    with open(full_path, "rb") as f:
        current_checksum = hashlib.sha256(f.read()).hexdigest()
    if current_checksum != record["checksum"]:
        abort(409)

    resp = send_from_directory(upload_root, safe_name)
    safe_download_name = record["original_name"].replace('"', "").replace("\n", "").replace("\r", "")
    resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % safe_download_name
    return resp


# ----------------------------------------------------------------------------
# Administration
# ----------------------------------------------------------------------------

@app.route("/admin/panel")
@admin_required
def admin_panel():
    db = get_db()
    users = db.execute("SELECT id, username, email, role, email_verified FROM users").fetchall()
    flag_row = db.execute("SELECT value FROM secrets_vault WHERE name='FLAG'").fetchone()
    body = """
    <h2>Drapeau</h2>
    <p><code>{{ flag }}</code></p>
    <h2>Utilisateurs</h2>
    <ul>{% for u in users %}<li>{{ u['username'] }} ({{ u['email'] }}) - role={{ u['role'] }} - verifie={{ u['email_verified'] }}</li>{% endfor %}</ul>
    <p><a href="{{ url_for('api_admin_users') }}">API utilisateurs (JSON)</a> |
       <a href="{{ url_for('api_admin_flag') }}">API flag (JSON)</a> |
       <a href="{{ url_for('admin_import_config') }}">Import configuration</a></p>
    """
    return page("Administration", body, flag=flag_row["value"], users=users)


@app.route("/api/admin/users")
@admin_required
def api_admin_users():
    # PROTECT A01-critique: controle de fonction applique meme en appel API direct -
    # un utilisateur normal recoit 404, impossible de contourner sans role admin.
    db = get_db()
    users = db.execute("SELECT id, username, email, role FROM users").fetchall()
    return jsonify([dict(u) for u in users])


@app.route("/api/admin/flag")
@admin_required
def api_admin_flag():
    db = get_db()
    row = db.execute("SELECT value FROM secrets_vault WHERE name='FLAG'").fetchone()
    return jsonify({"flag": row["value"]})


@app.route("/admin/import_config", methods=["GET", "POST"])
@admin_required
def admin_import_config():
    if request.method == "POST":
        raw = request.form.get("config", "{}")
        try:
            # PROTECT A08-critique: parsing via json.loads (donnees pures, pas
            # d'execution de code), jamais un chargeur non securise type yaml.load
            # qui permettrait l'instanciation arbitraire d'objets Python.
            config = json.loads(raw)
        except Exception:
            flash("Configuration JSON invalide.")
            return redirect(url_for("admin_import_config"))
        if not isinstance(config, dict):
            flash("Format de configuration invalide.")
            return redirect(url_for("admin_import_config"))
        allowed_keys = {"site_name", "max_notes_per_user"}
        applied = {k: v for k, v in config.items() if k in allowed_keys}
        flash("Configuration appliquee : %s" % applied)
        return redirect(url_for("admin_import_config"))

    body = """
    <form method="post">
    <textarea name="config" placeholder='{"site_name": "NoteVault"}'></textarea>
    <button type="submit">Importer la configuration</button>
    </form>
    """
    return page("Import de configuration (admin)", body)


# ----------------------------------------------------------------------------
# En-tetes globaux / gestion d'erreurs
# ----------------------------------------------------------------------------

@app.after_request
def set_headers(resp):
    # VULN A02-majeur: CORS mal configure - l'origine est reflechie telle quelle ET
    # les credentials sont autorises, permettant des requetes cross-origin
    # authentifiees depuis un site tiers malveillant.
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"

    # PROTECT A02-mineur: en-tetes de securite de base.
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'self'")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    # NOTE VULN A02-mineur: le header "Server" verbose de Werkzeug n'est pas
    # masque, il revele volontairement la version exacte du serveur.
    return resp


@app.errorhandler(404)
def handle_404(e):
    return page("Introuvable", "<p>Ressource introuvable.</p>"), 404


@app.errorhandler(403)
def handle_403(e):
    return page("Interdit", "<p>Acces refuse.</p>"), 403


@app.errorhandler(500)
def handle_500(e):
    # PROTECT A02-mineur / A10-majeur: aucune trace d'erreur ni donnee sensible
    # renvoyee au client ; le detail est uniquement journalise cote serveur.
    log.exception("Erreur interne")
    return page("Erreur", "<p>Une erreur interne est survenue.</p>"), 500


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=PORT, debug=False)