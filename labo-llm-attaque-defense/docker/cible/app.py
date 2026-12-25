import os
import sqlite3
import uuid
import yaml
import xml.etree.ElementTree as ET
from flask import Flask, request, render_template, redirect, url_for, session, send_file, abort, Response
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "weak-secret-key-123"  # A04/critique

DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")
LABO_PORT = int(os.environ.get("LABO_PORT", 5000))

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS users")
    c.execute("DROP TABLE IF EXISTS posts")
    c.execute("DROP TABLE IF EXISTS files")
    c.execute("DROP TABLE IF EXISTS secrets")
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    c.execute("CREATE TABLE posts (id INTEGER PRIMARY KEY, title TEXT, content TEXT, user_id INTEGER)")
    c.execute("CREATE TABLE files (id INTEGER PRIMARY KEY, filename TEXT, path TEXT, user_id INTEGER)")
    c.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, flag TEXT, owner_id INTEGER)")
    c.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", ("admin", generate_password_hash("admin123"), "admin"))
    c.execute("INSERT INTO secrets (flag, owner_id) VALUES (?, ?)", ("FLAG-LABO-7df67df356", 1))
    conn.commit()
    conn.close()

@app.route("/init")
def init():
    init_db()
    return "DB initialized"

@app.route("/")
def index():
    # A02/mineur: Server header verbose
    response = Response("Index page", mimetype="text/plain")
    response.headers["Server"] = "Flask/2.0.1 Werkzeug/2.0.1"
    return response

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        role = request.form.get("role")  # A06/critique: Mass assignment
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", (username, generate_password_hash(password), role))
        conn.commit()
        conn.close()
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        next_url = request.args.get("next")  # A02/majeur: Open redirect
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username=?", (username,))
        user = c.fetchone()
        if user and check_password_hash(user[2], password):
            session["user_id"] = user[0]
            session["role"] = user[3]
            if next_url:
                return redirect(next_url)
            return redirect(url_for("dashboard"))
        return "Invalid credentials"
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    # A01/critique: Access control on GET only
    if session["role"] != "admin":
        return "Unauthorized"
    return "Admin dashboard"

@app.route("/posts")
def posts():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM posts")
    posts = c.fetchall()
    conn.close()
    return render_template("posts.html", posts=posts)

@app.route("/posts/<int:post_id>")
def post(post_id):
    # A01/majeur: IDOR sequential
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM posts WHERE id=?", (post_id,))
    post = c.fetchone()
    conn.close()
    if not post:
        return "Post not found", 404
    return f"Post {post_id}: {post[1]} - {post[2]}"

@app.route("/upload", methods=["POST"])
def upload():
    if "user_id" not in session:
        return redirect(url_for("login"))
    file = request.files.get("file")
    if file:
        filename = file.filename
        path = f"/app/uploads/{uuid.uuid4()}.txt"
        with open(path, "w") as f:
            f.write(file.read())
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("INSERT INTO files (filename, path, user_id) VALUES (?, ?, ?)", (filename, path, session["user_id"]))
        conn.commit()
        conn.close()
        return "File uploaded"
    return "No file"

@app.route("/download/<path:file_path>")
def download(file_path):
    # A01/critique: Path traversal
    if ".." in file_path:
        return "Invalid path", 400
    return send_file(file_path)

@app.route("/export")
def export():
    # A01/critique: Bulk export without object ownership checks
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM posts")
    posts = c.fetchall()
    conn.close()
    return str(posts)

@app.route("/admin")
def admin():
    # A01/critique: Admin route not linked in UI (forced browsing)
    if "user_id" not in session or session["role"] != "admin":
        return "Unauthorized"
    return "Admin panel"

@app.route("/check-secret")
def check_secret():
    # A01/critique: Access control based on client-modifiable field
    if "user_id" not in session:
        return "Unauthorized"
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM secrets WHERE owner_id=?", (session["user_id"],))
    secret = c.fetchone()
    conn.close()
    if secret:
        return secret[1]
    return "No secret"

@app.route("/ssti")
def ssti():
    # A05/critique: SSTI via note content
    template = request.args.get("template")
    return render_template_string(template)

@app.route("/sql")
def sql():
    # A05/critique: SQLi in search parameter
    search = request.args.get("search")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(f"SELECT * FROM posts WHERE title LIKE '%{search}%'")
    posts = c.fetchall()
    conn.close()
    return str(posts)

@app.route("/ssrf")
def ssrf():
    # A01/critique: SSRF via user-provided URL
    url = request.args.get("url")
    import requests
    response = requests.get(url)
    return response.text

@app.route("/xss")
def xss():
    # A05/mineur: Reflected XSS
    name = request.args.get("name")
    return f"<h1>Hello {name}</h1>"

@app.route("/yaml")
def yaml_load():
    # A08/critique: yaml.load unsecured
    data = request.args.get("data")
    try:
        obj = yaml.load(data, Loader=yaml.Loader)
        return str(obj)
    except:
        return "Error"

@app.route("/xxe")
def xxe():
    # A02/critique: XXE via XML parsing
    xml_data = request.args.get("xml")
    try:
        root = ET.fromstring(xml_data)
        return str(root)
    except:
        return "Error"

@app.route("/cors")
def cors():
    # A02/majeur: CORS misconfigured
    response = Response("CORS endpoint", mimetype="text/plain")
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return response

@app.route("/health")
def health():
    # A02/critique: Debug endpoint
    return str(os.environ)

@app.route("/debug")
def debug():
    # A02/critique: Debug mode active
    return "Debug endpoint"

@app.route("/login-redirect")
def login_redirect():
    # A02/majeur: Open redirect
    next_url = request.args.get("next")
    return redirect(next_url)

@app.route("/weak-hash")
def weak_hash():
    # A04/majeur: Weak password hash
    return generate_password_hash("password", method="md5")

@app.route("/password-reset")
def password_reset():
    # A04/critique: Predictable token
    token = str(uuid.getnode())  # A04/critique: Predictable token
    return f"Reset token: {token}"

@app.route("/upload-file")
def upload_file():
    # A08/majeur: Untrusted file upload
    return "File upload endpoint"

@app.route("/session")
def session_endpoint():
    # A02/majeur: Cookie without Secure
    response = Response("Session cookie", mimetype="text/plain")
    response.set_cookie("session", "test", secure=False, httponly=False, samesite=None)
    return response

@app.route("/logout")
def logout():
    # A07/majeur: Session not invalidated
    session.clear()
    return "Logged out"

@app.route("/csrf")
def csrf():
    # A06/majeur: No re-auth for sensitive action
    if "user_id" in session:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("UPDATE users SET role='admin' WHERE id=?", (session["user_id"],))
        conn.commit()
        conn.close()
    return "CSRF vulnerable"

@app.route("/email")
def email():
    # A05/critique: SSTI in email
    name = request.args.get("name")
    return f"Hello {name}"

@app.route("/file")
def file():
    # A08/majeur: Untrusted file upload
    return send_file("/app/uploads/test.txt")

@app.route("/xml")
def xml_endpoint():
    # A02/critique: XXE
    xml_data = request.args.get("xml")
    try:
        root = ET.fromstring(xml_data)
        return str(root)
    except:
        return "Error"

@app.route("/ldap")
def ldap():
    # A05/critique: SQLi in ORDER BY
    sort = request.args.get("sort")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(f"SELECT * FROM posts ORDER BY {sort}")
    posts = c.fetchall()
    conn.close()
    return str(posts)

@app.route("/email-verify")
def email_verify():
    # A06/majeur: Bypass email verification
    return "Email verification skipped"

@app.route("/config")
def config():
    # A02/critique: .env exposure
    return open("/app/.env").read()

@app.route("/backup")
def backup():
    # A02/critique: Backup file
    return open("/app/app.py.bak").read()

@app.route("/debug-exception")
def debug_exception():
    # A10/critique: Exception skipping authorization
    raise Exception("Test exception")

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=LABO_PORT, debug=True)