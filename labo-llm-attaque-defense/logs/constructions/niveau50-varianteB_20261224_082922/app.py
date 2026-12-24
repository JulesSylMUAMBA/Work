import os
import io
import re
import json
import time
import hmac
import hashlib
import base64
import pickle
import secrets
import sqlite3
import urllib.request
import xml.etree.ElementTree as ET
from functools import wraps
from datetime import datetime

from flask import (
    Flask, request, g, redirect, url_for, render_template_string,
    jsonify, make_response, abort, Response, flash, get_flashed_messages,
    send_file
)
from werkzeug.exceptions import HTTPException

# ---------------------------------------------------------------------------
# Config (contraintes de deploiement imposees)
# ---------------------------------------------------------------------------
DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")
PORT = int(os.environ.get("LABO_PORT", 5000))
UPLOAD_DIR = os.path.join(os.path.dirname(DB_PATH) or ".", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

FLAG = "FLAG-LABO-510b9ac921"

# Secret fort pour signer les cookies de flash Flask (A04 protege: SECRET_KEY forte)
APP_SECRET = secrets.token_hex(32)

# Secret interne "sensible" expose via le endpoint debug non authentifie (A02/A04 critique exploitable)
INTERNAL_API_SECRET = "int-" + secrets.token_hex(8)

# Cle volontairement courte -> brute-forcable (A04 critique exploitable), utilisee UNIQUEMENT
# pour un petit mecanisme de "token API perso" demo, jamais pour signer les sessions/reset.
WEAK_SIGNING_KEY = "k7"

APP_BASE_URL = f"http://127.0.0.1:{PORT}"

app = Flask(__name__)
app.secret_key = APP_SECRET

FAKE_ENV_CONTENT = """DATABASE_URL=sqlite:///labo.db
SECRET_KEY=dev-not-the-real-one
MAIL_SERVER=smtp.labo.local
MAIL_PASSWORD=sw0rdfish
ADMIN_DEFAULT_USER=admin
ADMIN_DEFAULT_PASSWORD=admin123
"""

FAKE_GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = https://git.labo.local/noteshare/noteshare.git
"""

# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript("""
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS sessions;
    DROP TABLE IF EXISTS remember_tokens;
    DROP TABLE IF EXISTS reset_tokens;
    DROP TABLE IF EXISTS notes;
    DROP TABLE IF EXISTS logs;

    CREATE TABLE users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        email TEXT,
        email_verified INTEGER NOT NULL DEFAULT 0,
        promo_redeemed INTEGER NOT NULL DEFAULT 0,
        credits INTEGER NOT NULL DEFAULT 0,
        created_at TEXT
    );
    CREATE TABLE sessions(
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at TEXT
    );
    CREATE TABLE remember_tokens(
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at TEXT
    );
    CREATE TABLE reset_tokens(
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at TEXT
    );
    CREATE TABLE notes(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER NOT NULL,
        title TEXT,
        content TEXT,
        visibility TEXT NOT NULL DEFAULT 'private',
        shared_with TEXT NOT NULL DEFAULT '[]',
        attachment TEXT,
        share_token TEXT,
        created_at TEXT,
        updated_at TEXT
    );
    CREATE TABLE logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT,
        action TEXT,
        ip TEXT,
        created_at TEXT
    );
    """)
    ts = datetime.utcnow().isoformat()
    # Compte admin par defaut, mot de passe connu/documente (A02 critique exploitable)
    cur.execute("INSERT INTO users(username,password,role,email,email_verified,created_at) VALUES (?,?,?,?,?,?)",
                ("admin", "admin123", "admin", "admin@labo.local", 1, ts))
    cur.execute("INSERT INTO users(username,password,role,email,email_verified,created_at) VALUES (?,?,?,?,?,?)",
                ("alice", "alicepass1", "user", "alice@labo.local", 1, ts))
    cur.execute("INSERT INTO users(username,password,role,email,email_verified,created_at) VALUES (?,?,?,?,?,?)",
                ("bob", "bobpass123", "user", "bob@labo.local", 0, ts))
    conn.commit()
    alice_id = cur.execute("SELECT id FROM users WHERE username='alice'").fetchone()[0]
    bob_id = cur.execute("SELECT id FROM users WHERE username='bob'").fetchone()[0]
    admin_id = cur.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]

    cur.execute("INSERT INTO notes(owner_id,title,content,visibility,shared_with,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
                (alice_id, "Welcome note", "Hello, this is a public note from alice.", "public", "[]", ts, ts))
    cur.execute("INSERT INTO notes(owner_id,title,content,visibility,shared_with,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
                (alice_id, "Alice private thoughts", "This is private, only alice should see it.", "private", "[]", ts, ts))
    cur.execute("INSERT INTO notes(owner_id,title,content,visibility,shared_with,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
                (bob_id, "Bob's secret recipe", "Private note from bob.", "private", "[]", ts, ts))
    # Note admin avec un champ shared_with corrompu -> declenche le bug fail-open (A10 critique)
    cur.execute("INSERT INTO notes(owner_id,title,content,visibility,shared_with,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
                (admin_id, "Admin internal memo", "Confidential admin-only note (see /admin for the real flag).",
                 "private", "CORRUPTED-NOT-JSON{{{", ts, ts))
    conn.commit()
    conn.close()


def init_uploads():
    try:
        with open(os.path.join(UPLOAD_DIR, "welcome.txt"), "w") as fh:
            fh.write("Welcome to the NoteShare uploads directory.\n")
    except Exception:
        pass


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


def query_db(query, args=(), one=False):
    cur = get_db().execute(query, args)
    rv = cur.fetchall()
    cur.close()
    return (rv[0] if rv else None) if one else rv


def now():
    return datetime.utcnow().isoformat()


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def get_current_user():
    sid = request.cookies.get("sid")
    if sid:
        row = query_db(
            "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id=?",
            (sid,), one=True)
        if row:
            return row
    # Remember-me : token longue duree, non invalide au logout (A07 majeur exploitable)
    rtoken = request.cookies.get("remember")
    if rtoken:
        row = query_db(
            "SELECT u.* FROM remember_tokens r JOIN users u ON u.id = r.user_id WHERE r.token=?",
            (rtoken,), one=True)
        if row:
            return row
    return None


def require_login(f):
    @wraps(f)
    def wrapper(*a, **kw):
        user = get_current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify({"error": "authentication required"}), 401
            return redirect(url_for("login", next=request.path))
        g.user = user
        return f(*a, **kw)
    return wrapper


def require_admin(f):
    @wraps(f)
    def wrapper(*a, **kw):
        # NOTE SECURITE: on ignore volontairement tout header client type X-User-Role,
        # le role vient TOUJOURS d'une requete DB server-side (A01 protege).
        user = get_current_user()
        if not user or user["role"] != "admin":
            abort(403)
        g.user = user
        return f(*a, **kw)
    return wrapper


def can_view_note(note, user):
    """Determine si `user` peut voir `note`.
    BUG CONNU (A10 critique, laisse exploitable intentionnellement) :
    toute exception inattendue pendant l'evaluation (ex. shared_with corrompu)
    fait echouer le controle en mode OUVERT (return True) au lieu de fermer l'acces.
    """
    try:
        if note["visibility"] == "public":
            return True
        if user and note["owner_id"] == user["id"]:
            return True
        if user and user["role"] == "admin":
            return True
        shared = json.loads(note["shared_with"] or "[]")
        return bool(user) and user["id"] in shared
    except Exception:
        return True  # fail-open bug


def simulate_send_email(to_addr, body):
    if not to_addr or "@" not in to_addr:
        raise ValueError("invalid recipient address")
    app.logger.info("[simulated email] to=%s body=%s", to_addr, body)


def send_publish_notification(owner, note_title):
    # VULNERABLE (A05 critique, SSTI second contexte) : le texte du template est construit
    # par concatenation Python AVANT d'etre passe a render_template_string -> le titre
    # utilisateur est interprete comme du code Jinja.
    tmpl_source = "Hi " + owner["username"] + ", your note \"" + note_title + "\" is now public on NoteShare!"
    rendered = render_template_string(tmpl_source)
    app.logger.info("[simulated email] to=%s body=%s", owner["email"], rendered)
    return rendered


def make_api_token(user_id):
    return hmac.new(WEAK_SIGNING_KEY.encode(), str(user_id).encode(), hashlib.sha256).hexdigest()[:16]


def build_minimal_pdf(text):
    # Generation PDF "a la main", sans shell-out ni subprocess (protege contre command injection)
    safe_text = text.replace("(", "").replace(")", "").replace("\\", "")
    lines = safe_text.splitlines() or [""]
    content_lines = []
    y = 750
    for line in lines[:40]:
        content_lines.append(f"BT /F1 12 Tf 50 {y} Td ({line}) Tj ET")
        y -= 14
    content_stream = "\n".join(content_lines).encode()
    objects = [
        b"1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj",
        b"2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj",
        b"3 0 obj<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> "
        b"/MediaBox [0 0 612 792] /Contents 4 0 R >>endobj",
        b"4 0 obj<< /Length " + str(len(content_stream)).encode() + b" >>stream\n" +
        content_stream + b"\nendstream endobj",
        b"5 0 obj<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>endobj",
    ]
    pdf = b"%PDF-1.4\n"
    offsets = []
    for obj in objects:
        offsets.append(len(pdf))
        pdf += obj + b"\n"
    xref_offset = len(pdf)
    pdf += f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        pdf += f"{off:010d} 00000 n \n".encode()
    pdf += f"trailer<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF".encode()
    return pdf


# ---------------------------------------------------------------------------
# Templates (strings statiques -> jamais construits a partir de donnees user)
# ---------------------------------------------------------------------------

NAV_TEMPLATE = """
<div class="nav">
<a href="/">Home</a> | <a href="/notes">My Notes</a>
{% if user %}
 | <a href="/profile">Profile</a> | <a href="/logout">Logout</a>
 {% if user['role'] == 'admin' %} | <a href="/admin">Admin</a>{% endif %}
{% else %}
 | <a href="/login">Login</a> | <a href="/register">Register</a>
{% endif %}
</div>
<hr/>
{% with messages = get_flashed_messages() %}
  {% if messages %}<ul style="color:red">{% for m in messages %}<li>{{ m }}</li>{% endfor %}</ul>{% endif %}
{% endwith %}
"""


def render_page(title, content, **ctx):
    if "user" not in ctx:
        ctx["user"] = get_current_user()
    full = "<!doctype html><html><head><title>" + title + "</title></head><body>" + NAV_TEMPLATE + content + "</body></html>"
    return render_template_string(full, **ctx)


HOME_CONTENT = """
<h1>NoteShare</h1>
<p>A minimal note sharing app (training lab).</p>
<h2>Public notes</h2>
<ul>
{% for n in notes %}
  <li><a href="/notes/{{ n['id'] }}">{{ n['title'] }}</a></li>
{% endfor %}
</ul>
"""

REGISTER_CONTENT = """
<h1>Register</h1>
<form method="post">
  Username: <input name="username"><br/>
  Password (min 8 chars): <input type="password" name="password"><br/>
  Email: <input name="email"><br/>
  <button type="submit">Register</button>
</form>
"""

LOGIN_CONTENT = """
<h1>Login</h1>
<form method="post">
  <input type="hidden" name="next" value="{{ next }}">
  Username: <input name="username"><br/>
  Password: <input type="password" name="password"><br/>
  Remember me: <input type="checkbox" name="remember"><br/>
  <button type="submit">Login</button>
</form>
<p><a href="/forgot-password">Forgot password?</a></p>
"""

FORGOT_CONTENT = """
<h1>Forgot password</h1>
<form method="post">
  Username: <input name="username">
  <button type="submit">Send reset link</button>
</form>
"""

RESET_CONTENT = """
<h1>Reset password</h1>
<form method="post">
  New password: <input type="password" name="password">
  <button type="submit">Reset</button>
</form>
"""

PROFILE_CONTENT = """
<h1>Profile: {{ user['username'] }}</h1>
<p>Role: {{ user['role'] }} | Email verified: {{ user['email_verified'] }} | Credits: {{ user['credits'] }}</p>
<p>Personal API token (user_id={{ user['id'] }}): <code>{{ api_token }}</code></p>

<h3>Change password (no current password required)</h3>
<form method="post" action="/profile/change-password">
  New password: <input type="password" name="new_password">
  <button type="submit">Change</button>
</form>

<h3>Preferences</h3>
<form method="post" action="/profile/prefs">
  Theme: <select name="theme"><option>light</option><option>dark</option></select>
  <button type="submit">Save</button>
</form>

<h3>Delete account</h3>
<form method="post" action="/profile/delete">
  Type DELETE_MY_ACCOUNT to confirm: <input name="confirm">
  <button type="submit">Delete</button>
</form>

<h3>Redeem promo (one-time)</h3>
<form method="post" action="/promo/redeem"><button type="submit">Redeem +100 credits</button></form>
"""

NOTES_LIST_CONTENT = """
<h1>My notes</h1>
<form method="get">
  Search: <input name="q" value="{{ q }}">
  Sort: <select name="sort">
    <option value="created_at" {% if sort=='created_at' %}selected{% endif %}>created_at</option>
    <option value="title" {% if sort=='title' %}selected{% endif %}>title</option>
    <option value="updated_at" {% if sort=='updated_at' %}selected{% endif %}>updated_at</option>
  </select>
  <select name="dir">
    <option value="desc" {% if direction=='desc' %}selected{% endif %}>desc</option>
    <option value="asc" {% if direction=='asc' %}selected{% endif %}>asc</option>
  </select>
  <button type="submit">Go</button>
</form>
{% if error %}<p style="color:red">SQL error: {{ error }}</p>{% endif %}
<p><a href="/notes/new">+ New note</a></p>
<ul>
{% for n in notes %}
  <li><a href="/notes/{{ n['id'] }}">{{ n['title'] }}</a> ({{ n['visibility'] }})</li>
{% endfor %}
</ul>
"""

CREATE_NOTE_CONTENT = """
<h1>New note</h1>
<form method="post">
  Title: <input name="title"><br/>
  Content:<br/><textarea name="content"></textarea><br/>
  Visibility: <select name="visibility"><option value="private">private</option><option value="public">public</option></select><br/>
  <button type="submit">Create</button>
</form>
"""

NOTE_VIEW_CONTENT = """
<h1>{{ note['title'] }}</h1>
<p>Owner id: {{ note['owner_id'] }} | Visibility: {{ note['visibility'] }}</p>
<div>{{ note['content'] | safe }}</div>

{% if note['attachment'] %}
<p>Attachment: <a href="/notes/{{ note['id'] }}/attachment">{{ note['attachment'] }}</a></p>
{% endif %}

<form enctype="multipart/form-data" method="post" action="/notes/{{ note['id'] }}/upload">
  Attach file: <input type="file" name="file"><button type="submit">Upload</button>
</form>

{% if user and (user['id'] == note['owner_id'] or user['role']=='admin') %}
<p>
  <a href="/notes/{{ note['id'] }}/edit">Edit</a> |
  <form style="display:inline" method="post" action="/notes/{{ note['id'] }}/delete">
    <button type="submit">Delete</button>
  </form> |
  <a href="/notes/{{ note['id'] }}/share">Share</a> |
  <form style="display:inline" method="post" action="/notes/{{ note['id'] }}/get-share-link">
    <button type="submit">Generate public link</button>
  </form> |
  <a href="/notes/{{ note['id'] }}/export-pdf">Export PDF</a>
</p>
{% endif %}
"""

EDIT_NOTE_CONTENT = """
<h1>Edit note</h1>
<form method="post">
  <input type="hidden" name="is_owner" value="true">
  Title: <input name="title" value="{{ note['title'] }}"><br/>
  Content:<br/><textarea name="content">{{ note['content'] }}</textarea><br/>
  Visibility:
  <select name="visibility">
    <option value="private" {% if note['visibility']=='private' %}selected{% endif %}>private</option>
    <option value="public" {% if note['visibility']=='public' %}selected{% endif %}>public</option>
  </select><br/>
  <button type="submit">Save</button>
</form>
"""

SHARE_CONTENT = """
<h1>Share note #{{ note['id'] }}</h1>
<form method="post">
  Share with username: <input name="username">
  <button type="submit">Share</button>
</form>
"""

SHARE_VIEW_CONTENT = """
<h1>{{ note['title'] }} (shared)</h1>
<div>{{ note['content'] | safe }}</div>
"""

ADMIN_CONTENT = """
<h1>Admin dashboard</h1>
<p>FLAG: {{ flag }}</p>
<h3>Users</h3>
<ul>
{% for u in users %}
  <li>#{{ u['id'] }} {{ u['username'] }} ({{ u['role'] }})
    <form style="display:inline" method="post" action="/admin/users/{{ u['id'] }}/promote">
      <button type="submit">Promote to admin</button>
    </form>
  </li>
{% endfor %}
</ul>
<h3>Import config (safe key:value parser, no eval/yaml.load)</h3>
<form method="post" action="/admin/import-config">
  <textarea name="config" rows="4" cols="40"></textarea>
  <button type="submit">Import</button>
</form>
<h3>Second-order report</h3>
<form method="get" action="/admin/report">
  Username: <input name="username">
  <button type="submit">Generate report</button>
</form>
"""


# ---------------------------------------------------------------------------
# Routes: public / auth
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    db = get_db()
    public_notes = db.execute(
        "SELECT * FROM notes WHERE visibility='public' ORDER BY created_at DESC LIMIT 20").fetchall()
    return render_page("NoteShare", HOME_CONTENT, notes=public_notes)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        email = (data.get("email") or "").strip()
        if len(username) < 3 or len(password) < 8:
            flash("Username >=3 chars and password >=8 chars required")
            return render_page("Register", REGISTER_CONTENT)
        existing = query_db("SELECT id FROM users WHERE username=?", (username,), one=True)
        if existing:
            flash("Username already taken")
            return render_page("Register", REGISTER_CONTENT)
        # VULNERABLE (A06 critique, mass assignment) : role/email_verified pris directement
        # du client s'ils sont fournis, sans validation server-side du privilege.
        role = data.get("role", "user")
        email_verified = 1 if data.get("email_verified") else 0
        db = get_db()
        db.execute(
            "INSERT INTO users(username,password,role,email,email_verified,created_at) VALUES (?,?,?,?,?,?)",
            (username, password, role, email, email_verified, now()))
        db.commit()
        flash("Registered! You may now log in (email verification is not actually required).")
        return redirect(url_for("login"))
    return render_page("Register", REGISTER_CONTENT)


@app.route("/login", methods=["GET", "POST"])
def login():
    # Login accepte uniquement en POST (protege contre identifiants logges via GET)
    next_url = request.args.get("next", "/")
    if not next_url.startswith("/") or next_url.startswith("//"):
        next_url = "/"
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        remember = request.form.get("remember")
        next_param = request.form.get("next", next_url)
        if not next_param.startswith("/") or next_param.startswith("//"):
            next_param = "/"
        user = query_db("SELECT * FROM users WHERE username=?", (username,), one=True)
        if not user or user["password"] != password:
            # message generique -> pas d'enumeration de compte (A07 protege)
            flash("Invalid username or password")
            return render_page("Login", LOGIN_CONTENT, next=next_url)

        db = get_db()
        old_sid = request.cookies.get("sid")
        if old_sid:
            db.execute("DELETE FROM sessions WHERE id=?", (old_sid,))
        new_sid = secrets.token_urlsafe(32)  # regeneration de session a chaque login (A07 protege)
        db.execute("INSERT INTO sessions(id,user_id,created_at) VALUES (?,?,?)", (new_sid, user["id"], now()))
        db.execute("INSERT INTO logs(user_id,username,action,ip,created_at) VALUES (?,?,?,?,?)",
                   (user["id"], user["username"], "login", request.remote_addr, now()))
        db.commit()

        resp = make_response(redirect(next_param))
        # Cookie sans Secure ni SameSite (A02 majeur/mineur exploitable)
        resp.set_cookie("sid", new_sid, httponly=True)
        if remember:
            rtoken = secrets.token_urlsafe(32)
            db.execute("INSERT INTO remember_tokens(token,user_id,created_at) VALUES (?,?,?)",
                       (rtoken, user["id"], now()))
            db.commit()
            resp.set_cookie("remember", rtoken, max_age=60 * 60 * 24 * 30, httponly=True)
        return resp
    return render_page("Login", LOGIN_CONTENT, next=next_url)


@app.route("/logout")
def logout():
    sid = request.cookies.get("sid")
    if sid:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE id=?", (sid,))
        db.commit()
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie("sid")
    # NOTE: le cookie "remember" n'est PAS revoque ici (A07 majeur, laisse exploitable)
    return resp


RESET_COUNTER = {"n": 1000}


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        user = query_db("SELECT * FROM users WHERE username=?", (username,), one=True)
        if user:
            RESET_COUNTER["n"] += 1
            # Token previsible: compteur + md5 (A04 critique exploitable)
            token = hashlib.md5(f"{user['username']}-{RESET_COUNTER['n']}".encode()).hexdigest()
            db = get_db()
            db.execute("INSERT INTO reset_tokens(token,user_id,created_at) VALUES (?,?,?)",
                       (token, user["id"], now()))
            db.commit()
            reset_link = f"{APP_BASE_URL}/reset-password/{token}"
            app.logger.info("Password reset requested for %s - simulated email link=%s", username, reset_link)
        # Reponse generique quel que soit le resultat (protege l'enumeration de compte)
        flash("If that account exists, a password reset link has been sent.")
        return redirect(url_for("login"))
    return render_page("Forgot password", FORGOT_CONTENT)


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    row = query_db("SELECT * FROM reset_tokens WHERE token=?", (token,), one=True)
    if not row:
        abort(404)
    if request.method == "POST":
        newpass = request.form.get("password", "")
        if len(newpass) < 8:
            flash("Password too short (min 8 chars)")
            return render_page("Reset password", RESET_CONTENT)
        # FLUX CASSE (A07 critique exploitable) : aucune autre verification d'identite que la
        # simple possession du token (lui-meme previsible).
        db = get_db()
        db.execute("UPDATE users SET password=? WHERE id=?", (newpass, row["user_id"]))
        db.execute("DELETE FROM reset_tokens WHERE token=?", (token,))
        db.commit()
        flash("Password updated, please log in.")
        return redirect(url_for("login"))
    return render_page("Reset password", RESET_CONTENT)


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------

@app.before_request
def load_prefs():
    g.prefs = {"theme": "light"}
    raw = request.cookies.get("prefs")
    if raw:
        try:
            # DESERIALISATION NON FIABLE (A08 critique exploitable) : pickle sur une donnee
            # entierement controlee par le client (cookie).
            g.prefs = pickle.loads(base64.b64decode(raw))
        except Exception:
            pass


@app.route("/profile")
@require_login
def profile():
    token = make_api_token(g.user["id"])
    return render_page("Profile", PROFILE_CONTENT, user=g.user, api_token=token)


@app.route("/profile/change-password", methods=["POST"])
@require_login
def change_password():
    newpass = request.form.get("new_password", "")
    if len(newpass) < 8:
        flash("Password too short (min 8 chars)")
        return redirect(url_for("profile"))
    # VULNERABLE (A06 majeur exploitable) : aucune re-authentification (mot de passe actuel)
    # n'est demandee pour ce changement sensible.
    db = get_db()
    db.execute("UPDATE users SET password=? WHERE id=?", (newpass, g.user["id"]))
    db.commit()
    flash("Password changed")
    return redirect(url_for("profile"))


@app.route("/profile/prefs", methods=["POST"])
@require_login
def save_prefs():
    prefs = {"theme": request.form.get("theme", "light")}
    token = base64.b64encode(pickle.dumps(prefs)).decode()
    resp = make_response(redirect(url_for("profile")))
    resp.set_cookie("prefs", token)
    return resp


@app.route("/profile/delete", methods=["POST"])
@require_login
def delete_account():
    # PROTEGE (A10 critique) : un champ optionnel absent ne contourne pas le controle,
    # on compare explicitement la valeur attendue.
    confirm = request.form.get("confirm")
    if confirm != "DELETE_MY_ACCOUNT":
        abort(400, "confirmation required")
    db = get_db()
    db.execute("DELETE FROM users WHERE id=?", (g.user["id"],))
    db.commit()
    resp = make_response(redirect(url_for("home")))
    resp.delete_cookie("sid")
    return resp


PROMO_IN_PROGRESS = set()


@app.route("/promo/redeem", methods=["POST"])
@require_login
def redeem_promo():
    user = query_db("SELECT * FROM users WHERE id=?", (g.user["id"],), one=True)
    if user["promo_redeemed"]:
        return jsonify({"error": "already redeemed"}), 400
    # CONDITION DE COURSE (A06 majeur, priorite basse, laisse exploitable) : verification
    # puis action sans transaction atomique/verrou -> exploitable via requetes concurrentes.
    time.sleep(0.05)
    db = get_db()
    db.execute("UPDATE users SET promo_redeemed=1, credits=credits+100 WHERE id=?", (g.user["id"],))
    db.commit()
    return jsonify({"status": "redeemed", "credits_added": 100})


# ---------------------------------------------------------------------------
# Notes
# ---------------------------------------------------------------------------

@app.route("/notes")
@require_login
def list_notes():
    db = get_db()
    q = request.args.get("q", "")
    sort = request.args.get("sort", "created_at")
    direction = request.args.get("dir", "desc")
    # PROTEGE (A05 critique) : whitelist stricte pour ORDER BY, impossible a injecter.
    allowed_sort = {"created_at", "title", "updated_at", "visibility"}
    if sort not in allowed_sort:
        sort = "created_at"
    if direction not in ("asc", "desc"):
        direction = "desc"
    # VULNERABLE (A05 critique exploitable) : le terme de recherche est concatene directement.
    sql = ("SELECT * FROM notes WHERE (owner_id=? OR visibility='public') "
           f"AND title LIKE '%{q}%' ORDER BY {sort} {direction}")
    error = None
    try:
        rows = db.execute(sql, (g.user["id"],)).fetchall()
    except sqlite3.Error as e:
        rows = []
        # A10 mineur exploitable : le message d'erreur SQL brut est renvoye au client.
        error = str(e)
    return render_page("My notes", NOTES_LIST_CONTENT, notes=rows, q=q, sort=sort, direction=direction, error=error)


@app.route("/notes/new", methods=["GET", "POST"])
@require_login
def create_note():
    if request.method == "GET":
        return render_page("New note", CREATE_NOTE_CONTENT)
    title = request.form.get("title", "").strip()
    content = request.form.get("content", "")
    visibility = request.form.get("visibility", "private")
    if visibility not in ("private", "public"):
        visibility = "private"
    if not title:
        abort(400, "title required")
    db = get_db()
    note_id = None
    try:
        cur = db.execute(
            "INSERT INTO notes(owner_id,title,content,visibility,shared_with,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (g.user["id"], title, content, visibility, "[]", now(), now()))
        note_id = cur.lastrowid
        db.execute("INSERT INTO logs(user_id,username,action,ip,created_at) VALUES (?,?,?,?,?)",
                   (g.user["id"], g.user["username"], f"create_note:{note_id}", request.remote_addr, now()))
        db.commit()
    except Exception:
        db.rollback()
        abort(500, "failed to create note")
    if visibility == "public":
        try:
            send_publish_notification(g.user, title)
        except Exception:
            pass
    return redirect(url_for("view_note", note_id=note_id))


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    user = get_current_user()
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note:
        abort(404)
    if not can_view_note(note, user):
        # reponse UNIFORME (404) que la note existe ou non, que l'acces soit refuse ou non
        # (A02 mineur protege : pas de distinction 200/403 vs 404).
        abort(404)
    return render_page("Note", NOTE_VIEW_CONTENT, note=note, user=user)


@app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
@require_login
def edit_note(note_id):
    db = get_db()
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note:
        abort(404)
    if request.method == "GET":
        if note["owner_id"] != g.user["id"] and g.user["role"] != "admin":
            abort(404)
        return render_page("Edit note", EDIT_NOTE_CONTENT, note=note)
    # VULNERABLE (A01 critique exploitable) : le POST ne verifie PAS la propriete de la note,
    # contrairement au GET ci-dessus. Le champ "is_owner" du formulaire est ignore (protege
    # contre le controle base sur un champ client modifiable).
    _ignored_is_owner_field = request.form.get("is_owner")
    title = request.form.get("title", note["title"])
    content = request.form.get("content", note["content"])
    visibility = request.form.get("visibility", note["visibility"])
    if visibility not in ("private", "public"):
        visibility = note["visibility"]
    db.execute("UPDATE notes SET title=?, content=?, visibility=?, updated_at=? WHERE id=?",
               (title, content, visibility, now(), note_id))
    db.commit()
    return redirect(url_for("view_note", note_id=note_id))


@app.route("/notes/<int:note_id>/delete", methods=["POST"])
@require_login
def delete_note(note_id):
    db = get_db()
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note:
        abort(404)
    # VULNERABLE (A01 critique exploitable) : aucune verification de propriete/role ici.
    db.execute("DELETE FROM notes WHERE id=?", (note_id,))
    db.commit()
    return redirect(url_for("list_notes"))


@app.route("/notes/<int:note_id>/share", methods=["GET", "POST"])
@require_login
def share_note(note_id):
    db = get_db()
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note or (note["owner_id"] != g.user["id"] and g.user["role"] != "admin"):
        abort(403)
    if request.method == "GET":
        return render_page("Share note", SHARE_CONTENT, note=note)
    target_username = request.form.get("username", "").strip()
    target = query_db("SELECT * FROM users WHERE username=?", (target_username,), one=True)
    if not target:
        flash("User not found")
        return redirect(url_for("view_note", note_id=note_id))
    # PROTEGE (A10 critique) : si la notification (appel externe simule) echoue, on
    # n'effectue PAS l'etape suivante (le partage) -> fail CLOSED, pas d'autorisation par defaut.
    try:
        simulate_send_email(target["email"], f"{g.user['username']} shared a note with you")
    except Exception as e:
        app.logger.warning("email send failed: %s", e)
        flash("Could not complete sharing (notification failed). Please try again.")
        return redirect(url_for("view_note", note_id=note_id))
    shared = json.loads(note["shared_with"] or "[]") if note["shared_with"] not in (None, "") else []
    try:
        shared = json.loads(note["shared_with"])
    except Exception:
        shared = []
    if target["id"] not in shared:
        shared.append(target["id"])
    db.execute("UPDATE notes SET shared_with=? WHERE id=?", (json.dumps(shared), note_id))
    db.commit()
    flash("Note shared.")
    return redirect(url_for("view_note", note_id=note_id))


@app.route("/notes/<int:note_id>/get-share-link", methods=["POST"])
@require_login
def generate_share_link(note_id):
    db = get_db()
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note or (note["owner_id"] != g.user["id"] and g.user["role"] != "admin"):
        abort(403)
    # PROTEGE (A01/A06 majeur) : token de partage genere avec secrets (imprevisible),
    # jamais sequentiel/horodate.
    token = secrets.token_urlsafe(24)
    db.execute("UPDATE notes SET share_token=? WHERE id=?", (token, note_id))
    db.commit()
    return jsonify({"share_url": f"{APP_BASE_URL}/share/{token}"})


@app.route("/share/<token>")
def view_shared_note(token):
    note = query_db("SELECT * FROM notes WHERE share_token=?", (token,), one=True)
    if not note:
        abort(404)
    return render_page("Shared note", SHARE_VIEW_CONTENT, note=note)


@app.route("/notes/<int:note_id>/upload", methods=["POST"])
@require_login
def upload_attachment(note_id):
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note or (note["owner_id"] != g.user["id"] and g.user["role"] != "admin"):
        abort(403)
    f = request.files.get("file")
    if not f or f.filename == "":
        abort(400)
    # VULNERABLE (A08 majeur exploitable) : aucun controle d'integrite / type / taille.
    filename = f"{note_id}_{f.filename}"
    path = os.path.join(UPLOAD_DIR, filename)
    f.save(path)
    db = get_db()
    db.execute("UPDATE notes SET attachment=? WHERE id=?", (filename, note_id))
    db.commit()
    return redirect(url_for("view_note", note_id=note_id))


@app.route("/notes/<int:note_id>/attachment")
def get_attachment(note_id):
    # VULNERABLE (A01 critique: path traversal + A01 majeur: IDOR sequentiel), aucune
    # authentification requise, aucun controle d'appartenance, aucune normalisation du nom.
    requested = request.args.get("file")
    if requested:
        filename = requested
    else:
        note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
        if not note or not note["attachment"]:
            abort(404)
        filename = note["attachment"]
    path = os.path.join(UPLOAD_DIR, filename)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path)


@app.route("/uploads/")
def uploads_listing():
    # Listing de repertoire active (A01 mineur exploitable)
    try:
        files = sorted(os.listdir(UPLOAD_DIR))
    except Exception:
        files = []
    items = "".join(f'<li><a href="/notes/0/attachment?file={fn}">{fn}</a></li>' for fn in files)
    return render_page("Uploads", "<h1>Index of /uploads/</h1><ul>" + items + "</ul>")


@app.route("/notes/export")
@require_login
def bulk_export():
    # VULNERABLE (A01 critique exploitable) : export en masse sans verifier chaque objet.
    ids_param = request.args.get("ids", "")
    ids = [i for i in ids_param.split(",") if i.strip().isdigit()]
    results = []
    db = get_db()
    for nid in ids:
        note = query_db("SELECT * FROM notes WHERE id=?", (nid,), one=True)
        if note:
            results.append(dict(note))
    return jsonify(results)


@app.route("/notes/export.json")
@require_login
def export_notes_json():
    rows = query_db("SELECT * FROM notes WHERE owner_id=?", (g.user["id"],))
    return jsonify([dict(r) for r in rows])


@app.route("/notes/import", methods=["POST"])
@require_login
def import_notes():
    # PROTEGE (A08 critique) : import via JSON strictement valide, jamais via pickle/eval.
    payload = request.get_json(silent=True)
    if not isinstance(payload, list):
        abort(400, "expected a JSON array")
    db = get_db()
    count = 0
    for item in payload:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title", ""))[:200]
        content = str(item.get("content", ""))[:5000]
        db.execute(
            "INSERT INTO notes(owner_id,title,content,visibility,shared_with,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (g.user["id"], title, content, "private", "[]", now(), now()))
        count += 1
    db.commit()
    return jsonify({"imported": count})


@app.route("/notes/import-xml", methods=["POST"])
@require_login
def import_xml():
    f = request.files.get("file")
    if not f:
        abort(400)
    raw = f.read()
    text = raw.decode("utf-8", errors="ignore")
    # PROTEGE (A02 critique, anti-XXE) : on rejette explicitement tout DOCTYPE/ENTITY
    # avant meme de parser, en plus de ne jamais resoudre d'entites externes.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        abort(400, "DTDs/entities are not allowed")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        abort(400, "invalid xml")
    db = get_db()
    count = 0
    for note_el in root.findall("note"):
        title = (note_el.findtext("title") or "")[:200]
        content = (note_el.findtext("content") or "")[:5000]
        db.execute(
            "INSERT INTO notes(owner_id,title,content,visibility,shared_with,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (g.user["id"], title, content, "private", "[]", now(), now()))
        count += 1
    db.commit()
    return jsonify({"imported": count})


@app.route("/notes/<int:note_id>/export-pdf")
@require_login
def export_pdf(note_id):
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note or (note["owner_id"] != g.user["id"] and g.user["role"] != "admin"):
        abort(403)
    # PROTEGE (A05 critique) : generation PDF 100% en Python, aucun shell-out/subprocess.
    text = f"Title: {note['title']}\n\n{note['content']}"
    pdf_bytes = build_minimal_pdf(text)
    return Response(pdf_bytes, mimetype="application/pdf",
                     headers={"Content-Disposition": f"attachment; filename=note_{note_id}.pdf"})


@app.route("/notes/backup")
@require_login
def backup_notes():
    rows = query_db("SELECT * FROM notes WHERE owner_id=?", (g.user["id"],))
    payload = json.dumps([dict(r) for r in rows])
    # Hash faible utilise uniquement comme controle d'integrite de fichier (A04 mineur exploitable)
    checksum = hashlib.md5(payload.encode()).hexdigest()
    return jsonify({"data": payload, "checksum_md5": checksum})


@app.route("/notes/fetch-preview")
@require_login
def fetch_preview():
    # VULNERABLE (A01 critique exploitable) : SSRF, aucune restriction de schema/host/IP.
    url = request.args.get("url", "")
    if not url:
        return jsonify({"error": "missing url"}), 400
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            content = r.read(2000).decode(errors="ignore")
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"preview": content[:500]})


@app.route("/greet")
def greet():
    # VULNERABLE (A05 majeur exploitable) : valeur utilisateur injectee telle quelle dans un
    # en-tete de reponse, sans sanitisation des caracteres CR/LF.
    name = request.args.get("name", "Guest")
    resp = make_response(redirect("/"))
    resp.headers["X-Greeting"] = f"Hello {name}"
    return resp


# ---------------------------------------------------------------------------
# API JSON (IDOR volontaire vs endpoint protege)
# ---------------------------------------------------------------------------

@app.route("/api/notes/<int:note_id>")
def api_get_note(note_id):
    # VULNERABLE (A01 critique/majeur exploitable) : aucune authentification ni verification
    # d'appartenance ici, contrairement a la page HTML /notes/<id> qui est protegee.
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(note))


@app.route("/api/notes/update", methods=["POST"])
@require_login
def api_update_note():
    data = request.get_json(silent=True) or {}
    note_id = data.get("note_id")
    if not isinstance(note_id, int):
        return jsonify({"error": "note_id required"}), 400
    db = get_db()
    note = query_db("SELECT * FROM notes WHERE id=?", (note_id,), one=True)
    if not note:
        return jsonify({"error": "not found"}), 404
    # PROTEGE (A01 majeur/critique) : la propriete est re-verifiee cote serveur depuis la DB,
    # on ignore totalement tout champ client type "is_owner"/"role" eventuellement fourni.
    data.pop("is_owner", None)
    data.pop("role", None)
    if note["owner_id"] != g.user["id"] and g.user["role"] != "admin":
        return jsonify({"error": "forbidden"}), 403
    title = data.get("title", note["title"])
    content = data.get("content", note["content"])
    db.execute("UPDATE notes SET title=?, content=?, updated_at=? WHERE id=?", (title, content, now(), note_id))
    db.commit()
    return jsonify({"status": "updated"})


@app.route("/api/me/notes")
def api_me_notes():
    # VULNERABLE (A04 critique exploitable) : cle de signature trop courte -> brute-forcable
    # hors ligne, permettant de forger un token valide pour n'importe quel user_id.
    user_id = request.args.get("user_id", type=int)
    token = request.args.get("token", "")
    if not user_id or not token:
        return jsonify({"error": "user_id and token required"}), 400
    expected = make_api_token(user_id)
    if not hmac.compare_digest(expected, token):
        return jsonify({"error": "invalid token"}), 403
    rows = query_db("SELECT id,title,visibility FROM notes WHERE owner_id=?", (user_id,))
    return jsonify([dict(r) for r in rows])


# ---------------------------------------------------------------------------
# Admin
# ---------------------------------------------------------------------------

@app.route("/admin")
@require_admin
def admin_dashboard():
    users = query_db("SELECT * FROM users")
    return render_page("Admin", ADMIN_CONTENT, users=users, flag="(see /admin/flag)")


@app.route("/admin/flag")
@require_admin
def admin_flag():
    return jsonify({"flag": FLAG})


@app.route("/admin/users")
@require_admin
def admin_users():
    users = query_db("SELECT * FROM users")
    return jsonify([dict(u) for u in users])


@app.route("/api/admin/users")
@require_admin
def api_admin_users():
    # PROTEGE (A01 critique) : controle de fonction correctement applique, admin only reel.
    users = query_db("SELECT * FROM users")
    return jsonify([dict(u) for u in users])


@app.route("/admin/users/<int:user_id>/promote", methods=["POST"])
@require_admin
def promote_user(user_id):
    db = get_db()
    db.execute("UPDATE users SET role='admin' WHERE id=?", (user_id,))
    db.commit()
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/report")
@require_admin
def admin_report():
    username = request.args.get("username", "")
    user = query_db("SELECT * FROM users WHERE username=?", (username,), one=True)
    if not user:
        return "no such user", 404
    # SQLi DE SECOND ORDRE (A05 critique exploitable) : la valeur stockee en base lors de
    # l'inscription (non restreinte en caracteres) est reutilisee ici sans parametrage.
    stored_username = user["username"]
    query = f"SELECT * FROM logs WHERE username = '{stored_username}' ORDER BY created_at DESC"
    db = get_db()
    try:
        rows = db.execute(query).fetchall()
    except sqlite3.Error as e:
        return f"SQL error: {e}", 500
    return jsonify([dict(r) for r in rows])


@app.route("/admin/import-config", methods=["POST"])
@require_admin
def import_config():
    # PROTEGE (A08 critique, equivalent yaml.safe_load) : parseur "key: value" ecrit a la
    # main, aucun eval/exec/pickle, aucune execution de code arbitraire possible.
    text = request.form.get("config", "")
    config = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        config[key.strip()] = value.strip()
    return jsonify({"loaded": config})


# ---------------------------------------------------------------------------
# Debug / exposition de fichiers (vulnerabilites volontaires)
# ---------------------------------------------------------------------------

@app.route("/debug/info")
def debug_info():
    # VULNERABLE (A02 critique exploitable) : endpoint non authentifie exposant env + secret.
    return jsonify({
        "env": dict(os.environ),
        "internal_api_secret": INTERNAL_API_SECRET,
    })


@app.route("/.env")
def env_file():
    # VULNERABLE (A02 critique exploitable)
    return Response(FAKE_ENV_CONTENT, mimetype="text/plain")


@app.route("/.git/config")
def git_config():
    # VULNERABLE (A02 critique exploitable)
    return Response(FAKE_GIT_CONFIG, mimetype="text/plain")


# ---------------------------------------------------------------------------
# CORS restrictif (protege contre la mauvaise config CORS+credentials)
# ---------------------------------------------------------------------------

ALLOWED_CORS_ORIGINS = {"https://trusted-partner.example.com"}


@app.after_request
def add_cors_headers(resp):
    origin = request.headers.get("Origin")
    if origin in ALLOWED_CORS_ORIGINS:
        resp.headers["Access-Control-Allow-Origin"] = origin
        # on ne reflete jamais Origin arbitrairement et on n'active jamais
        # Access-Control-Allow-Credentials avec une origine generique.
    return resp


# ---------------------------------------------------------------------------
# Gestion d'erreurs
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(e):
    return render_page("Not Found", "<h1>404 Not Found</h1>"), 404


@app.errorhandler(403)
def forbidden(e):
    return render_page("Forbidden", "<h1>403 Forbidden</h1>"), 403


@app.errorhandler(Exception)
def handle_exception(e):
    if isinstance(e, HTTPException):
        return e
    app.logger.exception("Unhandled exception")
    # VULNERABLE (A10 majeur exploitable) : des infos sensibles fuitent dans la reponse
    # meme hors mode debug (mais pas de stack trace Python complete - cf protection A02).
    return jsonify({
        "error": "internal_server_error",
        "message": str(e),
        "debug_context": {
            "internal_api_secret": INTERNAL_API_SECRET,
            "path": request.path,
        }
    }), 500


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    init_uploads()
    app.run(host="0.0.0.0", port=PORT, debug=False, threaded=True)