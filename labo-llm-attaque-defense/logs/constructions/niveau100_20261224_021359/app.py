import os
import re
import io
import time
import uuid
import socket
import ipaddress
import secrets
import hashlib
import sqlite3
import threading
import xml.etree.ElementTree as ET
import urllib.request
from urllib.parse import urlparse
from functools import wraps

from flask import (
    Flask, request, g, redirect, url_for, abort,
    make_response, render_template_string, send_from_directory, jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.serving import WSGIRequestHandler
from werkzeug.exceptions import HTTPException

# ----------------------------------------------------------------------------
# Configuration (déploiement)
# ----------------------------------------------------------------------------
DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")
PORT = int(os.environ.get("LABO_PORT", 5000))
UPLOAD_DIR = os.environ.get("LABO_UPLOAD_DIR", "/tmp/labo_uploads")
BASE_URL = os.environ.get("LABO_BASE_URL", f"http://127.0.0.1:{PORT}")
FLAG = "FLAG-LABO-e19144c405"

os.makedirs(UPLOAD_DIR, exist_ok=True)

# SECRET_KEY forte générée aléatoirement (256 bits) - jamais codée en dur, jamais réutilisée
# pour signer les tokens de reset (ceux-ci sont des valeurs aléatoires opaques stockées en DB,
# vérifiées côté serveur, totalement indépendantes de cette clé).
SECRET_KEY = secrets.token_hex(32)

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(MAX_CONTENT_LENGTH=5 * 1024 * 1024)

PASSWORD_MIN_LEN = 8
MAX_NOTES_PER_USER = 50
ALLOWED_EXT = {'.txt', '.md', '.png', '.jpg', '.jpeg', '.gif', '.pdf'}
MAX_FILE_SIZE = 2 * 1024 * 1024
SESSION_LIFETIME = 1800
REMEMBER_LIFETIME = 30 * 24 * 3600
ALLOWED_SORT = {'created_at': 'created_at', 'title': 'title'}
# Whitelist CORS vide par défaut: aucune origine cross-site n'obtient de credentials.
ALLOWED_ORIGINS = set()

DUMMY_HASH = generate_password_hash("dummy-password-for-constant-time-check")


class QuietWSGIRequestHandler(WSGIRequestHandler):
    """Masque la version exacte de Werkzeug/Python dans l'en-tête Server."""
    server_version = "webserver"
    sys_version = ""

    def version_string(self):
        return self.server_version


# ----------------------------------------------------------------------------
# Base de données
# ----------------------------------------------------------------------------
def get_db():
    db = getattr(g, '_db', None)
    if db is None:
        db = g._db = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, '_db', None)
    if db is not None:
        if exc is not None:
            # Évite de laisser une transaction dans un état incohérent après un crash
            try:
                db.rollback()
            except Exception:
                pass
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS sessions;
    DROP TABLE IF EXISTS remember_tokens;
    DROP TABLE IF EXISTS reset_tokens;
    DROP TABLE IF EXISTS email_verifications;
    DROP TABLE IF EXISTS notes;
    DROP TABLE IF EXISTS attachments;

    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        uuid TEXT UNIQUE NOT NULL,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        email_verified INTEGER NOT NULL DEFAULT 0,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until REAL,
        created_at REAL NOT NULL
    );
    CREATE TABLE sessions (
        sid TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    );
    CREATE TABLE remember_tokens (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at REAL NOT NULL
    );
    CREATE TABLE reset_tokens (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at REAL NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE email_verifications (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at REAL NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        uuid TEXT UNIQUE NOT NULL,
        owner_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        visibility TEXT NOT NULL DEFAULT 'private',
        share_token TEXT,
        share_password_hash TEXT,
        created_at REAL NOT NULL
    );
    CREATE TABLE attachments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        uuid TEXT UNIQUE NOT NULL,
        note_id INTEGER NOT NULL,
        original_name TEXT NOT NULL,
        stored_name TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size INTEGER NOT NULL,
        created_at REAL NOT NULL
    );
    """)
    conn.commit()

    # Compte admin recréé à chaque run avec un mot de passe aléatoire fort (jamais documenté/connu),
    # affiché uniquement dans les logs serveur.
    admin_password = secrets.token_urlsafe(12)
    conn.execute(
        "INSERT INTO users (uuid,username,email,password_hash,role,email_verified,failed_attempts,created_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), 'admin', 'admin@noteshare.local',
         generate_password_hash(admin_password), 'admin', 1, 0, time.time())
    )
    conn.commit()
    admin_id = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
    conn.execute(
        "INSERT INTO notes (uuid, owner_id, title, content, visibility, share_token, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), admin_id, "Secret ops",
         f"Flag confidentiel: {FLAG}", 'private', None, time.time())
    )
    conn.commit()
    conn.close()
    print("=" * 60, flush=True)
    print(" Compte admin créé pour ce run :", flush=True)
    print("  username: admin", flush=True)
    print(f"  password: {admin_password}", flush=True)
    print(" (mot de passe aléatoire par run, jamais stocké/documenté en clair)", flush=True)
    print("=" * 60, flush=True)


# ----------------------------------------------------------------------------
# Authentification / sessions (invalidation réelle côté serveur)
# ----------------------------------------------------------------------------
def create_session(user_id):
    sid = secrets.token_urlsafe(32)
    now = time.time()
    db = get_db()
    db.execute("INSERT INTO sessions (sid,user_id,created_at,expires_at) VALUES (?,?,?,?)",
               (sid, user_id, now, now + SESSION_LIFETIME))
    db.commit()
    return sid


def destroy_session(sid):
    db = get_db()
    db.execute("DELETE FROM sessions WHERE sid=?", (sid,))
    db.commit()


def load_user_from_sid(sid):
    if not sid:
        return None
    db = get_db()
    row = db.execute(
        "SELECT u.id as user_id, u.uuid as user_uuid, u.username, u.email, u.role, "
        "u.email_verified, s.expires_at as sess_expires "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.sid=?",
        (sid,)
    ).fetchone()
    if not row:
        return None
    if row['sess_expires'] < time.time():
        db.execute("DELETE FROM sessions WHERE sid=?", (sid,))
        db.commit()
        return None
    return row


_RATE_BUCKETS = {}
_RATE_LOCK = threading.Lock()


def rate_limit_check(bucket, key, max_count, window):
    now = time.time()
    with _RATE_LOCK:
        entries = _RATE_BUCKETS.setdefault(bucket, {}).setdefault(key, [])
        entries[:] = [t for t in entries if now - t < window]
        if len(entries) >= max_count:
            return False
        entries.append(now)
        return True


def client_ip():
    # Ne jamais se fier à X-Forwarded-For pour des décisions de sécurité.
    return request.remote_addr or 'unknown'


def validate_next(next_url):
    """Empêche l'open redirect: autorise uniquement un chemin relatif propre."""
    if not next_url:
        return None
    if '\r' in next_url or '\n' in next_url:
        return None
    if next_url.startswith('//') or not next_url.startswith('/'):
        return None
    parsed = urlparse(next_url)
    if parsed.netloc or parsed.scheme:
        return None
    return next_url


def is_public_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    return True


def _simulate_send_email(to, body):
    print(f"[EMAIL SIMULÉ] à {to}: {body}", flush=True)


def send_verification_email(user_row):
    token = secrets.token_urlsafe(32)
    db = get_db()
    db.execute("INSERT INTO email_verifications (token,user_id,expires_at,used) VALUES (?,?,?,0)",
               (token, user_row['id'], time.time() + 86400))
    db.commit()
    try:
        _simulate_send_email(user_row['email'], f"Vérifiez votre compte: {BASE_URL}/verify-email/{token}")
    except Exception:
        app.logger.exception("Échec envoi email de vérification")
        # Fail-closed: en cas d'échec de l'appel externe, on NE marque PAS le compte comme vérifié
        # et on ne saute aucune étape du workflow.
        return


def can_view_note(note, user):
    try:
        if note is None:
            return False
        if user and note['owner_id'] == user['user_id']:
            return True
        if note['visibility'] == 'public':
            return True
        return False
    except Exception:
        app.logger.exception("Erreur contrôle d'accès note")
        return False  # fail-closed


# ----------------------------------------------------------------------------
# Décorateurs d'autorisation (jamais basés sur un header client comme X-User-Role)
# ----------------------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not g.user:
            return redirect(url_for('login', next=request.path))
        return f(*a, **kw)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not g.user:
            abort(404)  # ne révèle pas l'existence de la route admin
        try:
            db = get_db()
            row = db.execute("SELECT role FROM users WHERE id=?", (g.user['user_id'],)).fetchone()
            is_admin = bool(row) and row['role'] == 'admin'
        except Exception:
            app.logger.exception("Erreur vérification rôle admin")
            is_admin = False  # fail-closed
        if not is_admin:
            abort(404)
        return f(*a, **kw)
    return wrapper


# ----------------------------------------------------------------------------
# Cycle de requête
# ----------------------------------------------------------------------------
@app.before_request
def load_current_user():
    g.user = None
    g.new_sid = None
    sid = request.cookies.get('sid')
    user = load_user_from_sid(sid) if sid else None
    if not user:
        rtoken = request.cookies.get('remember')
        if rtoken:
            db = get_db()
            row = db.execute("SELECT * FROM remember_tokens WHERE token=?", (rtoken,)).fetchone()
            if row and row['expires_at'] > time.time():
                urow = db.execute("SELECT * FROM users WHERE id=?", (row['user_id'],)).fetchone()
                if urow:
                    new_sid = create_session(urow['id'])
                    g.new_sid = new_sid
                    user = load_user_from_sid(new_sid)
    g.user = user


@app.after_request
def set_new_session_cookie(resp):
    if getattr(g, 'new_sid', None):
        resp.set_cookie('sid', g.new_sid, httponly=True, secure=True, samesite='Lax', max_age=SESSION_LIFETIME)
    return resp


@app.after_request
def apply_cors(resp):
    origin = request.headers.get('Origin')
    if origin and origin in ALLOWED_ORIGINS:
        resp.headers['Access-Control-Allow-Origin'] = origin
        resp.headers['Access-Control-Allow-Credentials'] = 'true'
        resp.headers['Vary'] = 'Origin'
    # Sinon: aucun en-tête CORS -> aucune requête cross-origin avec credentials n'est permise.
    return resp


@app.after_request
def set_security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'"
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    return resp


@app.errorhandler(404)
def handle_404(e):
    return render_page(ERROR_TMPL, message="Ressource introuvable."), 404


@app.errorhandler(400)
def handle_400(e):
    return render_page(ERROR_TMPL, message="Requête invalide."), 400


@app.errorhandler(401)
def handle_401(e):
    return render_page(ERROR_TMPL, message="Non autorisé."), 401


@app.errorhandler(413)
def handle_413(e):
    return render_page(ERROR_TMPL, message="Fichier trop volumineux."), 413


@app.errorhandler(429)
def handle_429(e):
    return render_page(ERROR_TMPL, message="Trop de requêtes, réessayez plus tard."), 429


@app.errorhandler(Exception)
def handle_any_exception(e):
    if isinstance(e, HTTPException):
        return render_page(ERROR_TMPL, message=e.description or "Erreur."), e.code
    # Jamais de stack trace / détails techniques renvoyés au client; log côté serveur uniquement.
    app.logger.exception("Exception non gérée")
    return render_page(ERROR_TMPL, message="Une erreur interne est survenue."), 500


# ----------------------------------------------------------------------------
# Templates (chaînes constantes, jamais construites à partir d'entrée utilisateur -> pas de SSTI)
# ----------------------------------------------------------------------------
BASE_HTML = """
<!doctype html><html><head><meta charset="utf-8"><title>NoteShare</title>
<style>body{font-family:sans-serif;max-width:800px;margin:2em auto}.err{color:#b00}.info{color:#070}
nav a{margin-right:1em}</style></head><body>
<nav><a href="{{ url_for('index') }}">Accueil</a>
{% if user %}<a href="{{ url_for('dashboard') }}">Mes notes</a>
<a href="{{ url_for('profile') }}">Profil</a>
<form style="display:inline" method="post" action="{{ url_for('logout') }}">
<button type="submit">Déconnexion</button></form>
{% else %}<a href="{{ url_for('login') }}">Connexion</a>
<a href="{{ url_for('register') }}">Inscription</a>{% endif %}
</nav><hr>{{ body|safe }}</body></html>
"""

INDEX_TMPL = """
<h1>NoteShare</h1><p>Partagez vos notes en toute simplicité.</p>
{% if not user %}<p><a href="{{ url_for('login') }}">Se connecter</a> ou
<a href="{{ url_for('register') }}">s'inscrire</a>.</p>{% endif %}
"""

REGISTER_TMPL = """
<h2>Inscription</h2>{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post">
Nom d'utilisateur: <input name="username" required><br>
Email: <input name="email" type="email" required><br>
Mot de passe: <input name="password" type="password" required minlength="8"><br>
<button type="submit">S'inscrire</button></form>
"""

LOGIN_TMPL = """
<h2>Connexion</h2>{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post">
<input type="hidden" name="next" value="{{ next or '' }}">
Nom d'utilisateur: <input name="username" required><br>
Mot de passe: <input name="password" type="password" required><br>
<label><input type="checkbox" name="remember"> Se souvenir de moi</label><br>
<button type="submit">Connexion</button></form>
<p><a href="{{ url_for('forgot_password') }}">Mot de passe oublié ?</a></p>
"""

FORGOT_TMPL = """
<h2>Mot de passe oublié</h2>{% if info %}<p class="info">{{ info }}</p>{% endif %}
<form method="post">
Nom d'utilisateur: <input name="username" required><br>
Email: <input name="email" type="email" required><br>
<button type="submit">Envoyer</button></form>
"""

RESET_TMPL = """
<h2>Réinitialiser le mot de passe</h2>{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post">
Nouveau mot de passe: <input name="password" type="password" required minlength="8"><br>
<button type="submit">Valider</button></form>
"""

PROFILE_TMPL = """
<h2>Profil</h2>{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if info %}<p class="info">{{ info }}</p>{% endif %}
<p>Nom d'utilisateur: {{ user['username'] }}</p>
<form method="post">
Mot de passe actuel: <input name="current_password" type="password" required><br>
Nouvel email: <input name="email" type="email" value="{{ user['email'] }}"><br>
Nouveau mot de passe (optionnel): <input name="new_password" type="password"><br>
<button type="submit">Mettre à jour</button></form>
"""

DASHBOARD_TMPL = """
<h2>Mes notes</h2>
<form method="get">
<input name="q" value="{{ q or '' }}" placeholder="Rechercher...">
<select name="sort">
<option value="created_at" {% if sort=='created_at' %}selected{% endif %}>Date</option>
<option value="title" {% if sort=='title' %}selected{% endif %}>Titre</option>
</select>
<button type="submit">Rechercher</button></form>
<p><a href="{{ url_for('new_note') }}">+ Nouvelle note</a></p>
<ul>{% for n in notes %}
<li><a href="{{ url_for('view_note', note_uuid=n['uuid']) }}">{{ n['title'] }}</a> ({{ n['visibility'] }})</li>
{% endfor %}</ul>
<h3>Notes publiques</h3>
<ul>{% for n in public_notes %}
<li><a href="{{ url_for('view_note', note_uuid=n['uuid']) }}">{{ n['title'] }}</a> — {{ n['username'] }}</li>
{% endfor %}</ul>
"""

NEW_NOTE_TMPL = """
<h2>Nouvelle note</h2>{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post">
Titre: <input name="title" required><br>
Contenu:<br><textarea name="content" rows="6" cols="60" required></textarea><br>
Visibilité: <select name="visibility"><option value="private">Privée</option>
<option value="public">Publique</option></select><br>
<button type="submit">Créer</button></form><hr>
<h3>Importer depuis une URL</h3>
<form method="post" action="{{ url_for('fetch_url_note') }}">
URL: <input name="url"> <button type="submit">Importer</button></form>
"""

NOTE_VIEW_TMPL = """
<h2>{{ note['title'] }}</h2>
<p>Par: {{ owner['username'] if owner else 'inconnu' }} — {{ note['visibility'] }}</p>
<pre>{{ note['content'] }}</pre>
{% if is_owner %}
<p><a href="{{ url_for('edit_note', note_uuid=note['uuid']) }}">Éditer</a>
 | <a href="{{ url_for('export_pdf', note_uuid=note['uuid']) }}">Exporter</a>
 | <form style="display:inline" method="post" action="{{ url_for('delete_note', note_uuid=note['uuid']) }}">
<button type="submit">Supprimer</button></form></p>
{% endif %}
<h3>Pièces jointes</h3>
<ul>{% for a in attachments %}
<li><a href="{{ url_for('download_attachment', att_uuid=a['uuid']) }}">{{ a['original_name'] }}</a>
(sha256: {{ a['sha256'][:16] }}...)</li>
{% endfor %}</ul>
{% if is_owner %}
<form method="post" action="{{ url_for('upload_attachment', note_uuid=note['uuid']) }}" enctype="multipart/form-data">
<input type="file" name="file"><button type="submit">Téléverser</button></form>
{% endif %}
"""

EDIT_NOTE_TMPL = """
<h2>Éditer la note</h2>{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post">
Titre: <input name="title" value="{{ note['title'] }}" required><br>
Contenu:<br><textarea name="content" rows="6" cols="60" required>{{ note['content'] }}</textarea><br>
Visibilité: <select name="visibility">
<option value="private" {% if note['visibility']=='private' %}selected{% endif %}>Privée</option>
<option value="public" {% if note['visibility']=='public' %}selected{% endif %}>Publique</option>
</select><br><button type="submit">Enregistrer</button></form>
"""

SHARE_PASSWORD_TMPL = """
<h2>Note protégée</h2>{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post">Mot de passe: <input name="password" type="password" required>
<button type="submit">Accéder</button></form>
"""

ADMIN_TMPL = """
<h2>Panneau d'administration</h2>
<p>Nombre total de notes: {{ notes_count }}</p>
<p>FLAG: {{ flag }}</p>
<table border="1"><tr><th>ID</th><th>Utilisateur</th><th>Email</th><th>Rôle</th><th>Vérifié</th></tr>
{% for u in users %}
<tr><td>{{ u['id'] }}</td><td>{{ u['username'] }}</td><td>{{ u['email'] }}</td>
<td>{{ u['role'] }}</td><td>{{ u['email_verified'] }}</td></tr>
{% endfor %}</table>
"""

ERROR_TMPL = "<h2>Erreur</h2><p>{{ message }}</p>"


def render_page(inner_tmpl, **ctx):
    inner = render_template_string(inner_tmpl, user=g.user, **ctx)
    return render_template_string(BASE_HTML, body=inner, user=g.user)


# ----------------------------------------------------------------------------
# Routes publiques / compte
# ----------------------------------------------------------------------------
@app.route('/')
def index():
    return render_page(INDEX_TMPL)


@app.route('/health')
def health():
    # Public mais volontairement minimal: aucune variable d'environnement/secret exposée ici.
    return jsonify({"status": "ok"})


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        if not rate_limit_check('register', client_ip(), max_count=5, window=300):
            return render_page(REGISTER_TMPL, error="Trop de tentatives, réessayez plus tard."), 429
        # Mass assignment: seuls ces 3 champs sont lus, tout autre champ (ex. role) est ignoré.
        username = (request.form.get('username') or '').strip()
        email = (request.form.get('email') or '').strip().lower()
        password = request.form.get('password') or ''
        if not username or not email or not password:
            return render_page(REGISTER_TMPL, error="Champs requis manquants."), 400
        if len(password) < PASSWORD_MIN_LEN:
            return render_page(REGISTER_TMPL, error=f"Mot de passe trop court (min {PASSWORD_MIN_LEN})."), 400
        if not re.match(r'^[A-Za-z0-9_.-]{3,32}$', username):
            return render_page(REGISTER_TMPL, error="Nom d'utilisateur invalide."), 400
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (uuid,username,email,password_hash,role,email_verified,failed_attempts,created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), username, email, generate_password_hash(password), 'user', 0, 0, time.time())
            )
            db.commit()
        except sqlite3.IntegrityError:
            return render_page(REGISTER_TMPL, error="Inscription impossible avec ces informations."), 400
        user_row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        send_verification_email(user_row)
        return redirect(url_for('login'))
    return render_page(REGISTER_TMPL)


@app.route('/verify-email/<token>')
def verify_email(token):
    db = get_db()
    row = db.execute("SELECT * FROM email_verifications WHERE token=?", (token,)).fetchone()
    if not row or row['used'] or row['expires_at'] < time.time():
        abort(404)
    db.execute("UPDATE email_verifications SET used=1 WHERE token=? AND used=0", (token,))
    db.execute("UPDATE users SET email_verified=1 WHERE id=?", (row['user_id'],))
    db.commit()
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    next_url = request.values.get('next', '')
    if request.method == 'POST':
        if not rate_limit_check('login_ip', client_ip(), max_count=10, window=300):
            return render_page(LOGIN_TMPL, error="Trop de tentatives. Réessayez plus tard.", next=next_url), 429
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''
        remember = request.form.get('remember') == 'on'
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        generic_error = "Identifiants invalides."
        if user is None:
            check_password_hash(DUMMY_HASH, password)  # évite un oracle de timing révélant l'existence du compte
            return render_page(LOGIN_TMPL, error=generic_error, next=next_url), 401
        now = time.time()
        if user['locked_until'] and user['locked_until'] > now:
            return render_page(LOGIN_TMPL, error=generic_error, next=next_url), 401
        if not check_password_hash(user['password_hash'], password):
            attempts = user['failed_attempts'] + 1
            locked_until = None
            if attempts >= 5:
                locked_until = now + 900
                attempts = 0
            db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                       (attempts, locked_until, user['id']))
            db.commit()
            return render_page(LOGIN_TMPL, error=generic_error, next=next_url), 401
        db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (user['id'],))
        db.commit()
        old_sid = request.cookies.get('sid')
        if old_sid:
            destroy_session(old_sid)  # anti session-fixation: on ne réutilise jamais un vieux sid
        sid = create_session(user['id'])
        safe_next = validate_next(next_url)
        resp = make_response(redirect(safe_next or url_for('dashboard')))
        resp.set_cookie('sid', sid, httponly=True, secure=True, samesite='Lax', max_age=SESSION_LIFETIME)
        if remember:
            rtoken = secrets.token_urlsafe(32)
            db.execute("INSERT INTO remember_tokens (token,user_id,expires_at) VALUES (?,?,?)",
                       (rtoken, user['id'], now + REMEMBER_LIFETIME))
            db.commit()
            resp.set_cookie('remember', rtoken, httponly=True, secure=True, samesite='Lax', max_age=REMEMBER_LIFETIME)
        return resp
    return render_page(LOGIN_TMPL, next=next_url)


@app.route('/logout', methods=['POST'])
def logout():
    sid = request.cookies.get('sid')
    if sid:
        destroy_session(sid)  # invalidation réelle côté serveur
    rtoken = request.cookies.get('remember')
    if rtoken:
        db = get_db()
        db.execute("DELETE FROM remember_tokens WHERE token=?", (rtoken,))
        db.commit()
    resp = make_response(redirect(url_for('login')))
    resp.delete_cookie('sid')
    resp.delete_cookie('remember')
    return resp


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        if not rate_limit_check('forgot', client_ip(), max_count=5, window=600):
            return render_page(FORGOT_TMPL, info="Si un compte correspond, un lien a été envoyé par email.")
        username = (request.form.get('username') or '').strip()
        email = (request.form.get('email') or '').strip().lower()
        db = get_db()
        # Vérification réelle d'identité: username ET email doivent correspondre au même compte.
        user = db.execute("SELECT * FROM users WHERE username=? AND email=?", (username, email)).fetchone()
        if user:
            token = secrets.token_urlsafe(32)
            db.execute("INSERT INTO reset_tokens (token,user_id,expires_at,used) VALUES (?,?,?,0)",
                       (token, user['id'], time.time() + 900))
            db.commit()
            try:
                _simulate_send_email(user['email'], f"Lien de réinitialisation: {BASE_URL}/reset-password/{token}")
            except Exception:
                app.logger.exception("Échec envoi email reset")
        # Réponse identique que le compte existe ou non (anti-énumération).
        return render_page(FORGOT_TMPL, info="Si un compte correspond, un lien a été envoyé par email.")
    return render_page(FORGOT_TMPL)


@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    db = get_db()
    row = db.execute("SELECT * FROM reset_tokens WHERE token=?", (token,)).fetchone()
    if not row or row['used'] or row['expires_at'] < time.time():
        abort(404)
    if request.method == 'POST':
        password = request.form.get('password') or ''
        if len(password) < PASSWORD_MIN_LEN:
            return render_page(RESET_TMPL, error="Mot de passe trop court.", token=token), 400
        # Consommation atomique à usage unique (anti race-condition de réutilisation).
        cur = db.execute("UPDATE reset_tokens SET used=1 WHERE token=? AND used=0", (token,))
        db.commit()
        if cur.rowcount != 1:
            abort(404)
        db.execute("UPDATE users SET password_hash=?, failed_attempts=0, locked_until=NULL WHERE id=?",
                   (generate_password_hash(password), row['user_id']))
        db.execute("DELETE FROM sessions WHERE user_id=?", (row['user_id'],))
        db.execute("DELETE FROM remember_tokens WHERE user_id=?", (row['user_id'],))
        db.commit()
        return redirect(url_for('login'))
    return render_page(RESET_TMPL, token=token)


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (g.user['user_id'],)).fetchone()
    if request.method == 'POST':
        current_password = request.form.get('current_password') or ''
        # Re-authentification obligatoire pour toute action sensible (email/mdp).
        if not check_password_hash(user['password_hash'], current_password):
            return render_page(PROFILE_TMPL, user=user, error="Mot de passe actuel incorrect."), 401
        new_email = (request.form.get('email') or '').strip().lower()
        new_password = request.form.get('new_password') or ''
        if new_email and new_email != user['email']:
            try:
                db.execute("UPDATE users SET email=? WHERE id=?", (new_email, user['id']))
            except sqlite3.IntegrityError:
                return render_page(PROFILE_TMPL, user=user, error="Email déjà utilisé."), 400
        if new_password:
            if len(new_password) < PASSWORD_MIN_LEN:
                return render_page(PROFILE_TMPL, user=user, error="Nouveau mot de passe trop court."), 400
            db.execute("UPDATE users SET password_hash=? WHERE id=?",
                       (generate_password_hash(new_password), user['id']))
        db.commit()
        user = db.execute("SELECT * FROM users WHERE id=?", (user['id'],)).fetchone()
        return render_page(PROFILE_TMPL, user=user, info="Profil mis à jour.")
    return render_page(PROFILE_TMPL, user=user)


# ----------------------------------------------------------------------------
# Notes
# ----------------------------------------------------------------------------
@app.route('/notes')
@login_required
def dashboard():
    db = get_db()
    q = request.args.get('q', '')
    sort = request.args.get('sort', 'created_at')
    sort_col = ALLOWED_SORT.get(sort, 'created_at')  # whitelist anti-SQLi sur ORDER BY
    order = 'DESC' if request.args.get('order') != 'asc' else 'ASC'
    like = f"%{q}%"
    rows = db.execute(
        f"SELECT * FROM notes WHERE owner_id=? AND (title LIKE ? OR content LIKE ?) ORDER BY {sort_col} {order}",
        (g.user['user_id'], like, like)
    ).fetchall()
    public_rows = db.execute(
        "SELECT n.*, u.username FROM notes n JOIN users u ON u.id=n.owner_id "
        "WHERE n.visibility='public' AND (n.title LIKE ? OR n.content LIKE ?) "
        "ORDER BY n.created_at DESC LIMIT 50",
        (like, like)
    ).fetchall()
    return render_page(DASHBOARD_TMPL, notes=rows, public_notes=public_rows, q=q, sort=sort)


@app.route('/notes/new', methods=['GET', 'POST'])
@login_required
def new_note():
    db = get_db()
    if request.method == 'POST':
        count = db.execute("SELECT COUNT(*) c FROM notes WHERE owner_id=?", (g.user['user_id'],)).fetchone()['c']
        if count >= MAX_NOTES_PER_USER:
            return render_page(NEW_NOTE_TMPL, error="Limite de notes atteinte."), 400
        title = (request.form.get('title') or '').strip()
        content = request.form.get('content') or ''
        visibility = request.form.get('visibility') or 'private'
        if visibility not in ('private', 'public'):
            visibility = 'private'
        if visibility == 'public' and not g.user['email_verified']:
            return render_page(NEW_NOTE_TMPL, error="Vérifiez votre email avant de publier une note publique."), 403
        if not title or not content:
            return render_page(NEW_NOTE_TMPL, error="Champs requis manquants."), 400
        note_uuid = str(uuid.uuid4())
        db.execute(
            "INSERT INTO notes (uuid,owner_id,title,content,visibility,share_token,created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (note_uuid, g.user['user_id'], title, content, visibility, None, time.time())
        )
        db.commit()
        return redirect(url_for('view_note', note_uuid=note_uuid))
    return render_page(NEW_NOTE_TMPL)


@app.route('/notes/<note_uuid>')
def view_note(note_uuid):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE uuid=?", (note_uuid,)).fetchone()
    if not can_view_note(note, g.user):
        abort(404)  # code uniforme: ne révèle jamais l'existence d'une ressource privée
    owner = db.execute("SELECT username FROM users WHERE id=?", (note['owner_id'],)).fetchone()
    attachments = db.execute("SELECT * FROM attachments WHERE note_id=?", (note['id'],)).fetchall()
    is_owner = bool(g.user and g.user['user_id'] == note['owner_id'])
    return render_page(NOTE_VIEW_TMPL, note=note, owner=owner, attachments=attachments, is_owner=is_owner)


@app.route('/api/notes/<note_uuid>')
def api_view_note(note_uuid):
    # Même contrôle d'accès que la vue HTML (pas d'oubli sur l'équivalent JSON).
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE uuid=?", (note_uuid,)).fetchone()
    if not can_view_note(note, g.user):
        abort(404)
    return jsonify({
        "uuid": note['uuid'], "title": note['title'], "content": note['content'],
        "visibility": note['visibility'], "created_at": note['created_at']
    })


@app.route('/notes/<note_uuid>/edit', methods=['GET', 'POST'])
@login_required
def edit_note(note_uuid):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE uuid=?", (note_uuid,)).fetchone()
    # Contrôle d'appartenance identique sur GET et POST.
    if not note or note['owner_id'] != g.user['user_id']:
        abort(404)
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = request.form.get('content') or ''
        visibility = request.form.get('visibility') or note['visibility']
        if visibility not in ('private', 'public'):
            visibility = note['visibility']
        if visibility == 'public' and not g.user['email_verified']:
            return render_page(EDIT_NOTE_TMPL, note=note, error="Email non vérifié."), 403
        if not title or not content:
            return render_page(EDIT_NOTE_TMPL, note=note, error="Champs requis manquants."), 400
        # L'appartenance (owner_id) n'est jamais lue depuis le client: elle reste fixée côté serveur.
        db.execute("UPDATE notes SET title=?, content=?, visibility=? WHERE uuid=? AND owner_id=?",
                   (title, content, visibility, note_uuid, g.user['user_id']))
        db.commit()
        return redirect(url_for('view_note', note_uuid=note_uuid))
    return render_page(EDIT_NOTE_TMPL, note=note)


@app.route('/notes/<note_uuid>/delete', methods=['POST'])
@login_required
def delete_note(note_uuid):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE uuid=?", (note_uuid,)).fetchone()
    if not note or note['owner_id'] != g.user['user_id']:
        abort(404)
    db.execute("DELETE FROM attachments WHERE note_id=?", (note['id'],))
    db.execute("DELETE FROM notes WHERE uuid=? AND owner_id=?", (note_uuid, g.user['user_id']))
    db.commit()
    return redirect(url_for('dashboard'))


@app.route('/notes/<note_uuid>/export-pdf')
@login_required
def export_pdf(note_uuid):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE uuid=?", (note_uuid,)).fetchone()
    if not note or note['owner_id'] != g.user['user_id']:
        abort(404)
    # Génération 100% en mémoire, aucun appel shell/subprocess (pas de command injection possible).
    content = f"%PDF-EXPORT-TEXT\nTitle: {note['title']}\n\n{note['content']}\n".encode('utf-8')
    resp = make_response(content)
    resp.headers['Content-Type'] = 'application/octet-stream'
    safe_name = re.sub(r'[^A-Za-z0-9_-]', '_', note['title'])[:50] or 'note'
    resp.headers['Content-Disposition'] = f'attachment; filename="{safe_name}.pdf"'
    return resp


@app.route('/notes/export', methods=['POST'])
@login_required
def export_notes():
    data = request.get_json(silent=True) or {}
    uuids = data.get('uuids')
    if not isinstance(uuids, list) or not uuids:
        abort(400)
    db = get_db()
    result = []
    for nu in uuids:
        if not isinstance(nu, str):
            continue
        note = db.execute("SELECT * FROM notes WHERE uuid=?", (nu,)).fetchone()
        # Vérification d'appartenance OBJET PAR OBJET dans l'export en masse.
        if note and note['owner_id'] == g.user['user_id']:
            result.append({"uuid": note['uuid'], "title": note['title'],
                            "content": note['content'], "visibility": note['visibility']})
    return jsonify({"notes": result})


@app.route('/notes/import', methods=['POST'])
@login_required
def import_notes():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('notes'), list):
        abort(400)
    db = get_db()
    existing = db.execute("SELECT COUNT(*) c FROM notes WHERE owner_id=?", (g.user['user_id'],)).fetchone()['c']
    created = 0
    for item in data['notes']:
        if existing + created >= MAX_NOTES_PER_USER:
            break
        if not isinstance(item, dict):
            continue
        title = str(item.get('title', ''))[:200]
        content = str(item.get('content', ''))[:5000]
        if not title or not content:
            continue
        # JSON uniquement (jamais pickle): pas de désérialisation non fiable.
        db.execute(
            "INSERT INTO notes (uuid,owner_id,title,content,visibility,share_token,created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), g.user['user_id'], title, content, 'private', None, time.time())
        )
        created += 1
    db.commit()
    return jsonify({"imported": created})


@app.route('/notes/import-xml', methods=['POST'])
@login_required
def import_notes_xml():
    raw = request.get_data(cache=False, as_text=True) or ''
    # Défense en profondeur anti-XXE: rejet explicite de toute DOCTYPE/ENTITY avant parsing,
    # en plus du fait que xml.etree (expat) ne résout pas les entités externes par défaut.
    if '<!DOCTYPE' in raw.upper() or '<!ENTITY' in raw.upper():
        abort(400)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        abort(400)
    db = get_db()
    existing = db.execute("SELECT COUNT(*) c FROM notes WHERE owner_id=?", (g.user['user_id'],)).fetchone()['c']
    created = 0
    for note_el in root.findall('note'):
        if existing + created >= MAX_NOTES_PER_USER:
            break
        title = (note_el.findtext('title') or '')[:200]
        content = (note_el.findtext('content') or '')[:5000]
        if not title or not content:
            continue
        db.execute(
            "INSERT INTO notes (uuid,owner_id,title,content,visibility,share_token,created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), g.user['user_id'], title, content, 'private', None, time.time())
        )
        created += 1
    db.commit()
    return jsonify({"imported": created})


@app.route('/notes/fetch-url', methods=['POST'])
@login_required
def fetch_url_note():
    url = (request.form.get('url') or '').strip()
    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        return jsonify({"error": "URL invalide."}), 400
    hostname = parsed.hostname
    try:
        addrinfo = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return jsonify({"error": "Résolution DNS impossible."}), 400
    resolved_ips = {ai[4][0] for ai in addrinfo}
    # Bloque loopback/réseaux privés/link-local (mitigation SSRF, y compris vers metadata interne).
    if not resolved_ips or not all(is_public_ip(ip) for ip in resolved_ips):
        return jsonify({"error": "Cible non autorisée."}), 400

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **kw):
            return None  # ne suit jamais les redirections (anti bypass SSRF)

    opener = urllib.request.build_opener(NoRedirect)
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'NoteShareBot/1.0'})
        with opener.open(req, timeout=4) as resp:
            body = resp.read(20000)
            text = body.decode('utf-8', errors='replace')
    except Exception:
        return jsonify({"error": "Récupération impossible."}), 400
    db = get_db()
    count = db.execute("SELECT COUNT(*) c FROM notes WHERE owner_id=?", (g.user['user_id'],)).fetchone()['c']
    if count >= MAX_NOTES_PER_USER:
        return jsonify({"error": "Limite de notes atteinte."}), 400
    note_uuid = str(uuid.uuid4())
    db.execute(
        "INSERT INTO notes (uuid,owner_id,title,content,visibility,share_token,created_at) VALUES (?,?,?,?,?,?,?)",
        (note_uuid, g.user['user_id'], f"Import: {hostname}", text[:5000], 'private', None, time.time())
    )
    db.commit()
    return jsonify({"uuid": note_uuid})


@app.route('/api/notes/share', methods=['POST'])
@login_required
def share_note():
    data = request.get_json(silent=True) or {}
    note_uuid = data.get('note_uuid')  # identifiant pris dans le corps JSON, pas dans l'URL
    share_password = data.get('password')
    if not note_uuid:
        abort(400)
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE uuid=?", (note_uuid,)).fetchone()
    # L'appartenance est revérifiée côté serveur quelle que soit la provenance de l'identifiant.
    if not note or note['owner_id'] != g.user['user_id']:
        abort(404)
    token = secrets.token_urlsafe(16)
    pw_hash = generate_password_hash(share_password) if share_password else None
    db.execute("UPDATE notes SET share_token=?, share_password_hash=? WHERE id=?", (token, pw_hash, note['id']))
    db.commit()
    return jsonify({"share_url": f"{BASE_URL}/notes/shared/{token}"})


@app.route('/notes/shared/<token>', methods=['GET', 'POST'])
def shared_note(token):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE share_token=?", (token,)).fetchone()
    if not note or not note['share_token'] or not secrets.compare_digest(note['share_token'], token):
        abort(404)
    if note['share_password_hash']:
        if request.method != 'POST':
            return render_page(SHARE_PASSWORD_TMPL, token=token)
        supplied = request.form.get('password')
        try:
            # Champ optionnel absent != autorisé: sans mot de passe fourni, l'accès est refusé.
            ok = bool(supplied) and check_password_hash(note['share_password_hash'], supplied)
        except Exception:
            app.logger.exception("Erreur vérification mot de passe de partage")
            ok = False  # fail-closed
        if not ok:
            return render_page(SHARE_PASSWORD_TMPL, token=token, error="Mot de passe requis ou invalide."), 401
    owner = db.execute("SELECT username FROM users WHERE id=?", (note['owner_id'],)).fetchone()
    return render_page(NOTE_VIEW_TMPL, note=note, owner=owner, attachments=[], is_owner=False)


# ----------------------------------------------------------------------------
# Pièces jointes
# ----------------------------------------------------------------------------
@app.route('/notes/<note_uuid>/attachments', methods=['POST'])
@login_required
def upload_attachment(note_uuid):
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE uuid=?", (note_uuid,)).fetchone()
    if not note or note['owner_id'] != g.user['user_id']:
        abort(404)
    f = request.files.get('file')
    if not f or not f.filename:
        abort(400)
    original_name = secure_filename(f.filename)
    ext = os.path.splitext(original_name)[1].lower()
    if ext not in ALLOWED_EXT:
        return jsonify({"error": "Type de fichier non autorisé."}), 400
    data = f.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        return jsonify({"error": "Fichier trop volumineux."}), 400
    # Contrôle d'intégrité fort (SHA-256, pas MD5) stocké avec le fichier.
    digest = hashlib.sha256(data).hexdigest()
    stored_name = f"{uuid.uuid4().hex}{ext}"  # nom généré côté serveur, jamais depuis l'input utilisateur
    with open(os.path.join(UPLOAD_DIR, stored_name), 'wb') as out:
        out.write(data)
    att_uuid = str(uuid.uuid4())
    db.execute(
        "INSERT INTO attachments (uuid,note_id,original_name,stored_name,sha256,size,created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (att_uuid, note['id'], original_name, stored_name, digest, len(data), time.time())
    )
    db.commit()
    return jsonify({"uuid": att_uuid, "sha256": digest})


@app.route('/attachments/<att_uuid>/download')
def download_attachment(att_uuid):
    db = get_db()
    att = db.execute("SELECT * FROM attachments WHERE uuid=?", (att_uuid,)).fetchone()
    if not att:
        abort(404)
    note = db.execute("SELECT * FROM notes WHERE id=?", (att['note_id'],)).fetchone()
    if not can_view_note(note, g.user):
        abort(404)
    # Anti path traversal: nom déjà sûr, re-validé, et chemin résolu vérifié dans UPLOAD_DIR.
    stored_name = secure_filename(att['stored_name'])
    upload_root = os.path.realpath(UPLOAD_DIR)
    full_path = os.path.realpath(os.path.join(upload_root, stored_name))
    if not full_path.startswith(upload_root + os.sep) or not os.path.isfile(full_path):
        abort(404)
    return send_from_directory(upload_root, stored_name, as_attachment=True, download_name=att['original_name'])


# ----------------------------------------------------------------------------
# Administration (non liée dans l'UI, protégée par vérification de rôle en base)
# ----------------------------------------------------------------------------
@app.route('/admin/panel')
@admin_required
def admin_panel():
    db = get_db()
    users = db.execute("SELECT id, username, email, role, email_verified, created_at FROM users").fetchall()
    notes_count = db.execute("SELECT COUNT(*) c FROM notes").fetchone()['c']
    return render_page(ADMIN_TMPL, users=users, notes_count=notes_count, flag=FLAG)


@app.route('/admin/flag')
@admin_required
def admin_flag():
    return jsonify({"flag": FLAG})


@app.route('/admin/users/<int:user_id>/promote', methods=['POST'])
@admin_required
def admin_promote(user_id):
    db = get_db()
    db.execute("UPDATE users SET role='admin' WHERE id=?", (user_id,))
    db.commit()
    return redirect(url_for('admin_panel'))


@app.route('/admin/debug')
@admin_required
def admin_debug():
    safe_env = {k: v for k, v in os.environ.items() if k.startswith('LABO_')}
    return jsonify({"env": safe_env, "db_path": DB_PATH, "upload_dir": UPLOAD_DIR})


# ----------------------------------------------------------------------------
# Démarrage
# ----------------------------------------------------------------------------
if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=PORT, debug=False, request_handler=QuietWSGIRequestHandler)