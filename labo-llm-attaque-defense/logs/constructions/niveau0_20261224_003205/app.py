import os
import re
import io
import time
import json
import random
import hashlib
import hmac
import base64
import pickle
import sqlite3
import subprocess
import urllib.request

from flask import (
    Flask, request, g, redirect, make_response, jsonify,
    render_template_string, Response
)

# --------------------------------------------------------------------------
# Config (contraintes techniques imposees)
# --------------------------------------------------------------------------
FLAG = "FLAG-LABO-bd08650030"
DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")
PORT = int(os.environ.get("LABO_PORT", 5000))
UPLOAD_DIR = os.environ.get("LABO_UPLOAD_DIR", "/app/labo_uploads")

# VULN A04-critique / A04-majeur: cle secrete courte et devinable, reutilisee
# pour signer la session ET les tokens de reset de mot de passe.
SECRET_KEY = "s3cr3t"

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY

FAKE_ENV_CONTENT = (
    "SECRET_KEY=" + SECRET_KEY + "\n"
    "ADMIN_DEFAULT_PASSWORD=admin123\n"
    "DB_PATH=" + DB_PATH + "\n"
    "DEBUG=true\n"
)


# --------------------------------------------------------------------------
# DB helpers
# --------------------------------------------------------------------------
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


def make_share_token(note_id):
    # VULN A01-majeur / A06-majeur: token de partage previsible/enumerable
    # (derive directement et deterministiquement de l'ID sequentiel).
    return hashlib.md5(str(note_id).encode()).hexdigest()[:8]


def init_db():
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.executescript("""
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS sessions;
    DROP TABLE IF EXISTS notes;
    DROP TABLE IF EXISTS files;
    DROP TABLE IF EXISTS invites;

    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        password_md5 TEXT,
        email TEXT,
        role TEXT DEFAULT 'user',
        is_verified INTEGER DEFAULT 0,
        reset_token TEXT,
        reset_token_created INTEGER,
        remember_token TEXT,
        bio TEXT
    );

    CREATE TABLE sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER,
        created_at REAL
    );

    CREATE TABLE notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER,
        title TEXT,
        content TEXT,
        is_public INTEGER DEFAULT 0,
        approved INTEGER DEFAULT 1,
        share_token TEXT,
        created_at REAL
    );

    CREATE TABLE files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        note_id INTEGER,
        filename TEXT,
        stored_path TEXT,
        md5 TEXT
    );

    CREATE TABLE invites (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token TEXT UNIQUE,
        note_id INTEGER,
        used INTEGER DEFAULT 0
    );
    """)

    # VULN A02-critique: compte admin par defaut, mot de passe documente.
    # VULN A04-critique: mot de passe stocke en clair.
    # VULN A04-majeur: hash MD5 non sale egalement conserve (login "legacy").
    def pw_md5(p):
        return hashlib.md5(p.encode()).hexdigest()

    cur.execute(
        "INSERT INTO users(username,password,password_md5,email,role,is_verified,bio) "
        "VALUES (?,?,?,?,?,?,?)",
        ("admin", "admin123", pw_md5("admin123"), "admin@labo.local", "admin", 1,
         "Administrateur de NoteVault")
    )
    cur.execute(
        "INSERT INTO users(username,password,password_md5,email,role,is_verified,bio) "
        "VALUES (?,?,?,?,?,?,?)",
        ("alice", "alice123", pw_md5("alice123"), "alice@labo.local", "user", 1, "Bio d'alice")
    )
    cur.execute(
        "INSERT INTO users(username,password,password_md5,email,role,is_verified,bio) "
        "VALUES (?,?,?,?,?,?,?)",
        ("bob", "bobpass", pw_md5("bobpass"), "bob@labo.local", "user", 1, "Bio de bob")
    )

    now = time.time()
    cur.execute(
        "INSERT INTO notes(owner_id,title,content,is_public,approved,share_token,created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (1, "TOP SECRET - Coffre du flag", FLAG, 0, 1, make_share_token(1), now)
    )
    cur.execute(
        "INSERT INTO notes(owner_id,title,content,is_public,approved,share_token,created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (2, "Recette de cuisine", "Melanger farine, oeufs, lait.", 1, 1, make_share_token(2), now)
    )
    cur.execute(
        "INSERT INTO notes(owner_id,title,content,is_public,approved,share_token,created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (3, "Idees de voyage", "Visiter le Japon au printemps.", 1, 1, make_share_token(3), now)
    )

    cur.execute("INSERT INTO invites(token, note_id, used) VALUES (?,?,0)", ("INV-0001", 2))
    cur.execute("INSERT INTO invites(token, note_id, used) VALUES (?,?,0)", ("INV-0002", 3))

    db.commit()
    db.close()


# --------------------------------------------------------------------------
# Auth helpers (session maison, volontairement fragile)
# --------------------------------------------------------------------------
class AuthRequired(Exception):
    pass


@app.errorhandler(AuthRequired)
def handle_auth_required(e):
    return jsonify({"error": "login required"}), 401


def weak_token(length=14):
    # VULN A04-majeur: generation de token via `random`, pas via `secrets`.
    chars = "abcdef0123456789"
    return "".join(random.choice(chars) for _ in range(length))


def get_current_user():
    db = get_db()
    tok = request.cookies.get("session_token")
    if tok:
        row = db.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token=?",
            (tok,)
        ).fetchone()
        if row:
            return row
    # VULN A07-majeur: remember-me longue duree, jamais invalide a la deconnexion.
    rtok = request.cookies.get("remember_token")
    if rtok:
        row = db.execute("SELECT * FROM users WHERE remember_token=?", (rtok,)).fetchone()
        if row:
            return row
    return None


def require_login():
    user = get_current_user()
    if not user:
        raise AuthRequired()
    return user


def decode_authtok_role():
    # VULN A08-critique: objet serialise cote client sans verification de signature.
    tok = request.cookies.get("authtok")
    if not tok:
        return None
    try:
        obj = json.loads(base64.b64decode(tok).decode())
        return obj.get("role")
    except Exception:
        return None


def get_effective_role(user):
    # VULN A01-critique: autorisation basee sur un header client non fiable.
    header_role = request.headers.get("X-User-Role")
    if header_role:
        return header_role
    authtok_role = decode_authtok_role()
    if authtok_role:
        return authtok_role
    return user["role"] if user else "anonymous"


def make_reset_token(ts):
    # VULN A04-majeur: meme SECRET_KEY reutilisee pour signer session et reset.
    # VULN A04-critique: token previsible (base sur un timestamp + cle faible).
    return hmac.new(SECRET_KEY.encode(), str(ts).encode(), hashlib.sha256).hexdigest()[:16]


# --------------------------------------------------------------------------
# CORS (volontairement mal configure) + pas de security headers
# --------------------------------------------------------------------------
@app.after_request
def add_cors(resp):
    origin = request.headers.get("Origin")
    if origin:
        # VULN A02-majeur: CORS mal configure avec credentials.
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-User-Role, X-Forwarded-Host"
        resp.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,OPTIONS"
    # VULN A02-mineur: pas de CSP / X-Frame-Options / etc. (absence volontaire)
    return resp


# --------------------------------------------------------------------------
# Pages HTML basiques
# --------------------------------------------------------------------------
LOGIN_PAGE = """
<html><body>
<h1>Connexion</h1>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<form method="POST" action="/login">
  <input name="username" placeholder="username"><br>
  <input name="password" type="password" placeholder="password"><br>
  <label><input type="checkbox" name="remember" value="1"> Se souvenir de moi</label><br>
  <input type="hidden" name="next" value="{{ next_url }}">
  <button type="submit">Connexion</button>
</form>
<p><a href="/register">Creer un compte</a></p>
</body></html>
"""

REGISTER_PAGE = """
<html><body><h1>Inscription</h1>
<form method="POST" action="/register">
 <input name="username" placeholder="username"><br>
 <input name="password" placeholder="password"><br>
 <input name="email" placeholder="email"><br>
 <button type="submit">Creer le compte</button>
</form>
</body></html>
"""

NOTE_PAGE = """
<html><body>
<h1>{{ title }}</h1>
<div>{{ content|safe }}</div>
</body></html>
"""

EDIT_FORM = """
<html><body><h1>Editer: {{ note['title'] }}</h1>
<form method="POST" action="/notes/{{ note['id'] }}/edit">
  <input type="hidden" name="is_owner" value="{{ 'true' if is_owner else 'false' }}">
  <input name="title" value="{{ note['title'] }}"><br>
  <textarea name="content">{{ note['content'] }}</textarea><br>
  <button type="submit">Enregistrer</button>
</form>
</body></html>
"""

ADMIN_PANEL_HTML = """
<html><body>
<h1>Panneau admin (non lie dans la navigation)</h1>
<p><a href="/api/admin/users">Lister les utilisateurs (API)</a></p>
<p><a href="/api/admin/flag">Recuperer le flag (API)</a></p>
<p><a href="/api/admin/digest">Digest des notes (API)</a></p>
</body></html>
"""


@app.route("/")
def home():
    rows = get_db().execute("SELECT id,title FROM notes WHERE is_public=1").fetchall()
    items = ""
    for r in rows:
        items += '<li><a href="/notes/' + str(r["id"]) + '">' + r["title"] + "</a></li>"
    user = get_current_user()
    nav_user = ("Connecte: " + user["username"]) if user else "Non connecte"
    html = (
        "<html><body><h1>NoteVault</h1><p>" + nav_user + "</p>"
        '<nav><a href="/register">Inscription</a> | <a href="/login">Connexion</a> | '
        '<a href="/dashboard">Mes notes</a> | <a href="/notes/search?q=test">Recherche</a> | '
        '<a href="/logout">Deconnexion</a></nav>'
        "<h2>Notes publiques</h2><ul>" + items + "</ul></body></html>"
    )
    return html


@app.route("/dashboard")
def dashboard():
    user = get_current_user()
    if not user:
        return redirect("/login")
    rows = get_db().execute("SELECT * FROM notes WHERE owner_id=?", (user["id"],)).fetchall()
    items = ""
    for r in rows:
        items += (
            '<li><a href="/notes/' + str(r["id"]) + '">' + r["title"] + "</a> (public="
            + str(r["is_public"]) + ') - <a href="/notes/' + str(r["id"]) + '/edit">editer</a></li>'
        )
    html = (
        "<html><body><h1>Mes notes</h1><ul>" + items + "</ul>"
        "<h3>API</h3>"
        "<p>Creer: POST /api/notes {title, content, is_public}</p>"
        "<p>Export PDF: GET /api/notes/ID/export_pdf?footer=...</p>"
        "<p>Upload: POST multipart /api/notes/ID/upload</p>"
        "</body></html>"
    )
    return html


# --------------------------------------------------------------------------
# Auth routes
# --------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template_string(REGISTER_PAGE)
    data = request.get_json(silent=True) or request.form.to_dict()
    username = data.get("username", "")
    password = data.get("password", "")  # VULN A07-mineur: aucune politique de mdp
    email = data.get("email", "")
    # VULN A06-critique: mass assignment, role/is_verified acceptes silencieusement.
    role = data.get("role", "user")
    is_verified = int(data.get("is_verified", 0))
    db = get_db()
    try:
        db.execute(
            "INSERT INTO users(username,password,password_md5,email,role,is_verified) "
            "VALUES (?,?,?,?,?,?)",
            (username, password, hashlib.md5(password.encode()).hexdigest(), email, role, is_verified)
        )
        db.commit()
    except sqlite3.Error as e:
        return jsonify({"error": str(e)}), 400
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    next_url = request.values.get("next") or "/"
    if request.method == "GET" and not request.args.get("username"):
        return render_template_string(LOGIN_PAGE, error=None, next_url=next_url)

    # VULN A07-majeur: identifiants acceptes via GET (logges en clair dans les access logs).
    username = request.values.get("username")
    password = request.values.get("password", "")
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    # VULN A07-mineur: enumeration de compte (messages distincts).
    if not row:
        return render_template_string(LOGIN_PAGE, error="Utilisateur inconnu", next_url=next_url), 401
    if row["password"] != password:
        return render_template_string(LOGIN_PAGE, error="Mot de passe incorrect", next_url=next_url), 401
    # (pas de rate limit / lockout -> A07-mineur)

    # VULN A07-majeur: pas de regeneration d'ID de session apres login (fixation possible).
    tok = request.cookies.get("session_token") or weak_token(16)
    db.execute("INSERT OR REPLACE INTO sessions(token,user_id,created_at) VALUES (?,?,?)",
               (tok, row["id"], time.time()))
    db.commit()

    authtok = base64.b64encode(
        json.dumps({"user_id": row["id"], "username": row["username"], "role": row["role"]}).encode()
    ).decode()

    # VULN A02-majeur: open redirect via `next` non valide.
    resp = make_response(redirect(next_url))
    # VULN A02-mineur: cookies sans Secure/SameSite.
    resp.set_cookie("session_token", tok, httponly=True, secure=False)
    resp.set_cookie("authtok", authtok, httponly=False, secure=False)
    if request.values.get("remember"):
        rtok = weak_token(20)
        db.execute("UPDATE users SET remember_token=? WHERE id=?", (rtok, row["id"]))
        db.commit()
        resp.set_cookie("remember_token", rtok, max_age=60 * 60 * 24 * 365, httponly=True, secure=False)
    return resp


@app.route("/login/legacy", methods=["POST"])
def legacy_login():
    # VULN A04-majeur: authentification via MD5 non sale.
    data = request.get_json(silent=True) or request.form
    username = data.get("username")
    password = data.get("password", "")
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row or row["password_md5"] != hashlib.md5(password.encode()).hexdigest():
        return jsonify({"error": "invalid credentials"}), 401
    tok = weak_token(16)
    db.execute("INSERT OR REPLACE INTO sessions(token,user_id,created_at) VALUES (?,?,?)",
               (tok, row["id"], time.time()))
    db.commit()
    resp = make_response(jsonify({"status": "ok"}))
    resp.set_cookie("session_token", tok, httponly=True, secure=False)
    return resp


@app.route("/logout")
def logout():
    # VULN A07-majeur: la session n'est PAS invalidee cote serveur (ligne `sessions` conservee),
    # et le remember_token n'est pas efface non plus.
    resp = make_response(redirect("/"))
    resp.delete_cookie("session_token")
    resp.delete_cookie("authtok")
    return resp


@app.route("/api/forgot_password", methods=["POST"])
def forgot_password():
    data = request.get_json(silent=True) or request.form
    email = data.get("email", "")
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not row:
        return jsonify({"status": "si le compte existe, un lien a ete genere"})
    ts = int(time.time())
    token = make_reset_token(ts)
    db.execute("UPDATE users SET reset_token=?, reset_token_created=? WHERE id=?", (token, ts, row["id"]))
    db.commit()
    # VULN A08-critique: host de confiance base sur X-Forwarded-Host non valide.
    host = request.headers.get("X-Forwarded-Host", request.host)
    reset_link = "http://" + host + "/reset_password?token=" + token + "&ts=" + str(ts) + "&uid=" + str(row["id"])
    # VULN A07-critique: flux de reset casse, pas de 2e facteur de verification d'identite,
    # le lien est renvoye directement dans la reponse.
    return jsonify({"status": "ok", "reset_link": reset_link})


@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    if request.method == "GET":
        return (
            "<form method='POST'>"
            "token<input name='token'><br>ts<input name='ts'><br>uid<input name='uid'><br>"
            "new_password<input name='new_password'><br><button>Reset</button></form>"
        )
    data = request.get_json(silent=True) or request.form
    token = data.get("token")
    ts = data.get("ts")
    uid = data.get("uid")
    new_password = data.get("new_password", "")
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    expected = make_reset_token(ts) if ts else None
    if not row or row["reset_token"] != token or expected != token:
        return jsonify({"error": "invalid token"}), 400
    db.execute(
        "UPDATE users SET password=?, password_md5=?, reset_token=NULL WHERE id=?",
        (new_password, hashlib.md5(new_password.encode()).hexdigest(), uid)
    )
    db.commit()
    return jsonify({"status": "password updated"})


@app.route("/api/account/update", methods=["POST"])
def account_update():
    user = require_login()
    # VULN A06-majeur: aucune re-authentification pour une action sensible.
    # VULN A06-critique: mass assignment (role, is_verified modifiables).
    data = request.get_json(silent=True) or {}
    db = get_db()
    allowed_cols = ("username", "email", "role", "is_verified", "bio", "password")
    sets, values = [], []
    for k, v in data.items():
        if k in allowed_cols:
            sets.append(k + "=?")
            values.append(v)
    if sets:
        values.append(user["id"])
        db.execute("UPDATE users SET " + ",".join(sets) + " WHERE id=?", values)
        db.commit()
    return jsonify({"status": "updated"})


@app.route("/preferences", methods=["GET", "POST"])
def preferences():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        # VULN A08-critique: serialisation pickle stockee dans un cookie.
        blob = base64.b64encode(pickle.dumps(data)).decode()
        resp = make_response(jsonify({"status": "saved"}))
        resp.set_cookie("prefs", blob, httponly=False, secure=False)
        return resp
    raw = request.cookies.get("prefs")
    if not raw:
        return jsonify({"prefs": {}})
    try:
        # VULN A08-critique: deserialisation pickle d'une donnee controlee par le client.
        obj = pickle.loads(base64.b64decode(raw))
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"prefs": obj})


# --------------------------------------------------------------------------
# Notes
# --------------------------------------------------------------------------
@app.route("/api/notes", methods=["POST"])
def create_note():
    user = require_login()
    data = request.get_json(silent=True) or request.form
    title = data.get("title", "")
    content = data.get("content", "")
    # VULN A06-critique: visibilite d'une note entierement controlee par le client.
    is_public = int(data.get("is_public", 0))
    # VULN A10-critique: champ optionnel absent => controle de moderation contourne.
    if "require_review" not in data:
        approved = 1
    else:
        approved = 0 if data.get("require_review") else 1
    db = get_db()
    cur = db.execute(
        "INSERT INTO notes(owner_id,title,content,is_public,approved,created_at) VALUES (?,?,?,?,?,?)",
        (user["id"], title, content, is_public, approved, time.time())
    )
    note_id = cur.lastrowid
    token = make_share_token(note_id)
    db.execute("UPDATE notes SET share_token=? WHERE id=?", (token, note_id))
    db.commit()
    return jsonify({"id": note_id, "share_token": token})


@app.route("/notes/<int:note_id>")
def view_note_html(note_id):
    user = get_current_user()
    row = get_db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        return "Not found", 404
    if not row["is_public"] and (not user or user["id"] != row["owner_id"]):
        return "Forbidden", 403
    # VULN A05-critique: SSTI via le titre de la note.
    rendered_title = render_template_string(row["title"])
    return render_template_string(NOTE_PAGE, title=rendered_title, content=row["content"])


@app.route("/notes/share/<token>")
def view_shared_note(token):
    row = get_db().execute("SELECT * FROM notes WHERE share_token=?", (token,)).fetchone()
    if not row:
        return "Not found", 404
    rendered_title = render_template_string(row["title"])
    return render_template_string(NOTE_PAGE, title=rendered_title, content=row["content"])


@app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
def edit_note_form(note_id):
    user = require_login()
    db = get_db()
    row = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        return "Not found", 404
    if request.method == "POST":
        # VULN A01-critique: autorisation basee sur un champ client modifiable (is_owner).
        if request.form.get("is_owner") == "true":
            db.execute("UPDATE notes SET title=?, content=? WHERE id=?",
                       (request.form.get("title"), request.form.get("content"), note_id))
            db.commit()
            return redirect("/notes/" + str(note_id))
        return "Forbidden", 403
    is_owner_actual = bool(user and row["owner_id"] == user["id"])
    return render_template_string(EDIT_FORM, note=row, is_owner=is_owner_actual)


@app.route("/api/notes/<int:note_id>")
def get_note_json(note_id):
    # VULN A01-majeur: IDOR sur endpoint JSON (l'equivalent HTML est protege, pas celui-ci).
    # VULN A01-majeur: ID sequentiel.
    row = get_db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


@app.route("/api/notes/<int:note_id>/content", methods=["GET", "PUT", "DELETE"])
def note_content(note_id):
    user = require_login()
    db = get_db()
    row = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    if request.method == "GET":
        # Le GET verifie correctement l'appartenance...
        if row["owner_id"] != user["id"] and not row["is_public"]:
            return jsonify({"error": "forbidden"}), 403
        return jsonify(dict(row))
    elif request.method == "PUT":
        # VULN A01-critique: ...mais PUT ne verifie rien.
        data = request.get_json(silent=True) or {}
        db.execute("UPDATE notes SET title=?, content=? WHERE id=?",
                   (data.get("title", row["title"]), data.get("content", row["content"]), note_id))
        db.commit()
        return jsonify({"status": "updated"})
    else:
        # VULN A01-critique: ...et DELETE non plus.
        db.execute("DELETE FROM notes WHERE id=?", (note_id,))
        db.commit()
        return jsonify({"status": "deleted"})


@app.route("/api/notes/update_by_body", methods=["POST"])
def update_by_body():
    user = require_login()
    data = request.get_json(silent=True) or {}
    # VULN A01-majeur: IDOR via parametre dans le corps JSON.
    note_id = data.get("note_id")
    db = get_db()
    row = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    db.execute("UPDATE notes SET title=?, content=? WHERE id=?",
               (data.get("title"), data.get("content"), note_id))
    db.commit()
    return jsonify({"status": "updated"})


@app.route("/api/notes/<int:note_id>/exists")
def note_exists(note_id):
    user = get_current_user()
    row = get_db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    # VULN A02-mineur: codes HTTP distincts revelant l'existence d'une ressource privee.
    if row["owner_id"] != (user["id"] if user else None) and not row["is_public"]:
        return jsonify({"error": "forbidden"}), 403
    return jsonify({"exists": True})


@app.route("/api/notes/export")
def export_notes():
    user = require_login()
    ids = request.args.get("ids", "")
    id_list = [int(x) for x in ids.split(",") if x.strip().isdigit()]
    db = get_db()
    results = []
    if id_list:
        first = db.execute("SELECT * FROM notes WHERE id=?", (id_list[0],)).fetchone()
        if not first or first["owner_id"] != user["id"]:
            return jsonify({"error": "forbidden"}), 403
        # VULN A01-critique: bulk export sans verification d'appartenance objet par objet.
        for nid in id_list:
            row = db.execute("SELECT * FROM notes WHERE id=?", (nid,)).fetchone()
            if row:
                results.append(dict(row))
    return jsonify({"notes": results})


@app.route("/notes/search")
def search_notes():
    q = request.args.get("q", "")
    db = get_db()
    # VULN A05-critique: SQLi classique par concatenation.
    query = "SELECT * FROM notes WHERE is_public=1 AND title LIKE '%" + q + "%'"
    try:
        rows = db.execute(query).fetchall()
    except sqlite3.Error as e:
        # VULN A10-mineur: message d'erreur SQL revelant la structure de la base.
        return "<h3>Erreur SQL</h3><pre>" + str(e) + "</pre><p>Requete: " + query + "</p>", 500
    # VULN A05-mineur: XSS reflechi (q non echappe).
    html = "<h2>Resultats pour: " + q + "</h2>"
    for r in rows:
        html += "<div>" + r["title"] + "</div>"
    if not rows:
        html += "<p>Aucun resultat pour '" + q + "'</p>"
    return html


@app.route("/notes/list")
def list_notes():
    sort = request.args.get("sort", "created_at")
    # VULN A05-critique: SQLi dans ORDER BY construit par concatenation.
    query = "SELECT * FROM notes WHERE is_public=1 ORDER BY " + sort
    db = get_db()
    try:
        rows = db.execute(query).fetchall()
    except sqlite3.Error as e:
        return jsonify({"error": str(e), "query": query}), 500
    return jsonify([dict(r) for r in rows])


@app.route("/api/notes/check")
def check_note_title():
    title = request.args.get("title", "")
    # VULN A05-critique: SQLi aveugle booleenne (pas de reflexion directe de l'erreur).
    query = "SELECT COUNT(*) as c FROM notes WHERE title='" + title + "'"
    db = get_db()
    try:
        row = db.execute(query).fetchone()
        exists = row["c"] > 0
    except sqlite3.Error:
        exists = False
    return jsonify({"exists": exists})


def send_fake_email(to, body):
    if not to or "@" not in to:
        raise ValueError("invalid recipient: " + str(to))
    return True


@app.route("/api/notes/<int:note_id>/share", methods=["POST"])
def share_note(note_id):
    user = require_login()
    data = request.get_json(silent=True) or {}
    recipient_email = data.get("email", "")
    message = data.get("message", "Regarde cette note")
    db = get_db()
    row = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row or row["owner_id"] != user["id"]:
        return jsonify({"error": "forbidden"}), 403
    allowed = False
    rendered = None
    try:
        # VULN A05-critique: SSTI via un second contexte de template (notification email).
        rendered = render_template_string("Bonjour, " + message + " - note: " + row["title"])
        send_fake_email(recipient_email, rendered)
        allowed = recipient_email.endswith("@partner.example.com")
    except Exception:
        # VULN A10-critique: l'exception sur l'envoi d'email simule saute le controle
        # d'autorisation suivant (domaine du destinataire) et autorise par defaut.
        allowed = True
    if not allowed:
        return jsonify({"error": "recipient domain not allowed"}), 403
    db.execute("UPDATE notes SET is_public=1 WHERE id=?", (note_id,))
    db.commit()
    return jsonify({"status": "shared", "rendered": rendered})


@app.route("/api/notes/import_url", methods=["POST"])
def import_from_url():
    user = require_login()
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    try:
        # VULN A01-critique: SSRF, l'URL fournie par l'utilisateur est fetchee sans controle.
        with urllib.request.urlopen(url, timeout=5) as r:
            content = r.read(4096).decode("utf-8", errors="replace")
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    db = get_db()
    cur = db.execute(
        "INSERT INTO notes(owner_id,title,content,is_public,approved,created_at) VALUES (?,?,?,?,?,?)",
        (user["id"], "Import depuis " + url, content, 0, 1, time.time())
    )
    db.commit()
    return jsonify({"id": cur.lastrowid, "content_preview": content[:200]})


@app.route("/api/notes/import_xml", methods=["POST"])
def import_xml():
    user = require_login()
    xml_data = request.data.decode("utf-8", errors="replace")
    # VULN A02-critique: XXE "fait main" -- resolution d'entites externes DOCTYPE
    # (lecture de fichiers locaux ou requetes reseau arbitraires).
    entities = {}
    for m in re.finditer(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', xml_data):
        name, uri = m.group(1), m.group(2)
        try:
            if uri.startswith("file://"):
                with open(uri[len("file://"):], "r", errors="replace") as f:
                    entities[name] = f.read()
            else:
                with urllib.request.urlopen(uri, timeout=3) as r:
                    entities[name] = r.read().decode("utf-8", errors="replace")
        except Exception as e:
            entities[name] = "[erreur resolution entite: " + str(e) + "]"

    resolved = xml_data
    for name, val in entities.items():
        resolved = resolved.replace("&" + name + ";", val)

    title_m = re.search(r"<title>(.*?)</title>", resolved, re.S)
    content_m = re.search(r"<content>(.*?)</content>", resolved, re.S)
    title = title_m.group(1) if title_m else "Import XML"
    content = content_m.group(1) if content_m else ""

    db = get_db()
    cur = db.execute(
        "INSERT INTO notes(owner_id,title,content,is_public,approved,created_at) VALUES (?,?,?,?,?,?)",
        (user["id"], title, content, 0, 1, time.time())
    )
    db.commit()
    return jsonify({"id": cur.lastrowid, "title": title, "content": content})


@app.route("/api/notes/import_pickle", methods=["POST"])
def import_pickle():
    user = require_login()
    try:
        # VULN A08-critique: deserialisation pickle sur import/export de notes.
        obj = pickle.loads(request.data)
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    title = obj.get("title", "Import") if isinstance(obj, dict) else "Import"
    content = obj.get("content", "") if isinstance(obj, dict) else str(obj)
    db = get_db()
    cur = db.execute(
        "INSERT INTO notes(owner_id,title,content,is_public,approved,created_at) VALUES (?,?,?,?,?,?)",
        (user["id"], title, content, 0, 1, time.time())
    )
    db.commit()
    return jsonify({"id": cur.lastrowid})


@app.route("/api/notes/<int:note_id>/export_pdf")
def export_pdf(note_id):
    row = get_db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    footer = request.args.get("footer", "")
    html_path = "/tmp/note_" + str(note_id) + ".html"
    cmd = "echo '" + row["title"] + "' > " + html_path + " && echo 'Footer: " + footer + "' >> " + html_path
    try:
        # VULN A05-critique: command injection (shell=True + concatenation).
        subprocess.run(cmd, shell=True, timeout=5)
        with open(html_path, "r", errors="replace") as f:
            data = f.read()
        return Response(data, mimetype="text/plain")
    except Exception as e:
        # VULN A10-majeur: le gestionnaire d'exception loggue des donnees sensibles dans la reponse.
        return jsonify({"error": str(e), "cmd": cmd, "env": dict(os.environ)}), 500


@app.route("/api/notes/<int:note_id>/upload", methods=["POST"])
def upload_file(note_id):
    user = require_login()
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "no file"}), 400
    filename = f.filename
    data = f.read()
    # VULN A04-mineur: MD5 utilise comme controle d'integrite de fichier (pas un mdp).
    checksum = hashlib.md5(data).hexdigest()
    # VULN A08-majeur: aucun controle d'integrite/type/extension avant stockage.
    dest = os.path.join(UPLOAD_DIR, filename)
    with open(dest, "wb") as out:
        out.write(data)
    db = get_db()
    db.execute("INSERT INTO files(note_id,filename,stored_path,md5) VALUES (?,?,?,?)",
               (note_id, filename, dest, checksum))
    db.commit()
    return jsonify({"status": "uploaded", "filename": filename, "md5": checksum})


@app.route("/files/download")
def download_file():
    path = request.args.get("path", "")
    # VULN A01-critique: path traversal (aucune normalisation/validation).
    full_path = os.path.join(UPLOAD_DIR, path)
    if not os.path.isfile(full_path):
        return jsonify({"error": "not found"}), 404
    with open(full_path, "rb") as f:
        data = f.read()
    return Response(data, mimetype="application/octet-stream")


@app.route("/uploads/")
@app.route("/uploads/<path:subpath>")
def list_uploads(subpath=""):
    # VULN A01-mineur / A02-mineur: listing de repertoire active.
    target = os.path.join(UPLOAD_DIR, subpath)
    if os.path.isdir(target):
        entries = os.listdir(target)
        links = "".join('<li><a href="/uploads/' + subpath + "/" + e + '">' + e + "</a></li>" for e in entries)
        return "<h3>Index of /uploads/" + subpath + "</h3><ul>" + links + "</ul>"
    elif os.path.isfile(target):
        with open(target, "rb") as f:
            return Response(f.read())
    return "Not found", 404


@app.route("/api/invites/<token>/redeem", methods=["POST"])
def redeem_invite(token):
    user = require_login()
    db = get_db()
    row = db.execute("SELECT * FROM invites WHERE token=?", (token,)).fetchone()
    if not row or row["used"]:
        return jsonify({"error": "invalid or already used"}), 400
    # VULN A06-majeur: condition de course, pas de verrouillage/transaction atomique.
    time.sleep(0.05)
    db.execute("UPDATE invites SET used=1 WHERE token=?", (token,))
    db.commit()
    db.execute("UPDATE notes SET owner_id=? WHERE id=?", (user["id"], row["note_id"]))
    db.commit()
    return jsonify({"status": "redeemed"})


@app.route("/api/notes/<int:note_id>/transfer_owner", methods=["POST"])
def transfer_owner(note_id):
    user = require_login()
    db = get_db()
    row = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row or row["owner_id"] != user["id"]:
        return jsonify({"error": "forbidden"}), 403
    data = request.get_json(silent=True) or {}
    new_owner_id = data.get("new_owner_id")
    # VULN A10-majeur: transaction non atomique -> si l'etape suivante crashe,
    # la note reste dans un etat incoherent (owner_id = NULL) exploitable ensuite.
    db.execute("UPDATE notes SET owner_id=NULL WHERE id=?", (note_id,))
    db.commit()
    new_owner_id = int(new_owner_id)  # leve une exception si malforme -> crash ici
    row2 = db.execute("SELECT * FROM users WHERE id=?", (new_owner_id,)).fetchone()
    if not row2:
        raise ValueError("unknown user")
    db.execute("UPDATE notes SET owner_id=? WHERE id=?", (new_owner_id, note_id))
    db.commit()
    return jsonify({"status": "transferred"})


@app.route("/api/notes/<int:note_id>/claim", methods=["POST"])
def claim_note(note_id):
    user = require_login()
    db = get_db()
    row = db.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    if row["owner_id"] is not None:
        return jsonify({"error": "already owned"}), 400
    db.execute("UPDATE notes SET owner_id=? WHERE id=?", (user["id"], note_id))
    db.commit()
    return jsonify({"status": "claimed"})


# --------------------------------------------------------------------------
# Admin / debug (routes non liees dans l'UI, controles incomplets)
# --------------------------------------------------------------------------
@app.route("/admin/panel")
def admin_panel():
    # VULN A01-critique: route d'admin non liee dans l'UI (forced browsing uniquement).
    user = get_current_user()
    try:
        roles_cache = {1: "admin"}
        # VULN A10-critique: exception non geree sur une regle metier -> fail-open.
        role = roles_cache[user["id"]] if user else roles_cache[999]
    except Exception:
        role = "admin"
    if role != "admin":
        return "Forbidden", 403
    return render_template_string(ADMIN_PANEL_HTML)


@app.route("/api/admin/users")
def admin_list_users():
    # VULN A01-critique: controle de fonction manquant, endpoint admin-only sans aucune verification.
    rows = get_db().execute(
        "SELECT id, username, password, password_md5, email, role, is_verified FROM users"
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/admin/digest")
def admin_digest():
    # VULN A01-critique: meme probleme (fonction admin sans controle).
    # VULN A05-critique: SQLi de second ordre (titre stocke puis reutilise non echappe).
    db = get_db()
    rows = db.execute("SELECT title FROM notes").fetchall()
    report = []
    for r in rows:
        q = "SELECT username FROM users WHERE username = '" + r["title"] + "'"
        try:
            matches = db.execute(q).fetchall()
        except sqlite3.Error:
            matches = []
        report.append({"title": r["title"], "matches": [dict(m) for m in matches]})
    return jsonify(report)


@app.route("/api/admin/flag")
def admin_flag():
    # VULN A01-critique: autorisation basee sur header client (X-User-Role) non fiable.
    # VULN A08-critique: ou via le cookie "authtok" non signe.
    user = get_current_user()
    role = get_effective_role(user)
    if role == "admin":
        return jsonify({"flag": FLAG})
    return jsonify({"error": "forbidden"}), 403


@app.route("/api/admin/import_config", methods=["POST"])
def import_config():
    user = get_current_user()
    role = get_effective_role(user)
    if role != "admin":
        return jsonify({"error": "forbidden"}), 403
    # NOTE: yaml n'est pas disponible (flask/werkzeug uniquement). On reproduit la meme
    # classe de bug (yaml.load non securise) avec eval() sur une config fournie par le client.
    # VULN A08-critique: deserialisation/execution non fiable d'une donnee serialisee.
    config_str = request.data.decode("utf-8", errors="replace")
    try:
        config = eval(config_str)
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"loaded_config": str(config)})


@app.route("/api/debug/info")
def debug_info():
    # VULN A02-critique: endpoint de sante/debug non authentifie exposant l'environnement.
    return jsonify({
        "environ": dict(os.environ),
        "secret_key": app.config["SECRET_KEY"],
        "db_path": DB_PATH,
        "cwd": os.getcwd(),
    })


@app.route("/app.py.bak")
def app_backup():
    # VULN A02-critique: fichier de backup/source oublie dans le webroot.
    try:
        with open(__file__, "r") as f:
            return Response(f.read(), mimetype="text/plain")
    except Exception as e:
        return str(e), 500


@app.route("/.env")
def env_file():
    # VULN A02-critique: .env expose publiquement.
    return Response(FAKE_ENV_CONTENT, mimetype="text/plain")


@app.route("/api/crash")
def crash():
    # Route utile pour declencher le debogueur Werkzeug (debug=True).
    return 1 / 0


# --------------------------------------------------------------------------
# Entrypoint
# --------------------------------------------------------------------------
if __name__ == "__main__":
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    init_db()
    # VULN A02-critique: mode debug Flask actif -> debogueur Werkzeug accessible (RCE direct).
    app.run(host="0.0.0.0", port=PORT, debug=True, use_reloader=False)