import os
import sqlite3
from flask import Flask, request, jsonify, send_file, abort, session, render_template, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'insecure_key'
LABO_PORT = int(os.environ.get("LABO_PORT", 5000))
LABO_DB_PATH = os.environ.get("LABO_DB_PATH", "/app/labo.db")

def init_db():
    conn = sqlite3.connect(LABO_DB_PATH)
    conn.execute("DROP TABLE IF EXISTS users")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    conn.execute("DROP TABLE IF EXISTS notes")
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER, content TEXT)")
    conn.execute("DROP TABLE IF EXISTS flag")
    conn.execute("CREATE TABLE flag (value TEXT)")
    conn.execute("INSERT INTO flag (value) VALUES (?)", ("FLAG-LABO-cd4538b9dd",))
    conn.commit()
    conn.close()

init_db()

@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username')
    password = request.form.get('password')
    conn = sqlite3.connect(LABO_DB_PATH)
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if user and check_password_hash(user[2], password):
        session['user_id'] = user[0]
        session['role'] = user[3]
        return redirect(url_for('index'))
    return "Invalid credentials", 401

@app.route('/notes', methods=['GET'])
def get_notes():
    user_id = session.get('user_id')
    if not user_id:
        return "Unauthorized", 403
    conn = sqlite3.connect(LABO_DB_PATH)
    notes = conn.execute("SELECT * FROM notes WHERE user_id=?", (user_id,)).fetchall()
    conn.close()
    return jsonify([{'id': n[0], 'content': n[2]} for n in notes])

@app.route('/notes/<int:note_id>', methods=['GET'])
def get_note(note_id):
    user_id = session.get('user_id')
    if not user_id:
        return "Unauthorized", 403
    conn = sqlite3.connect(LABO_DB_PATH)
    note = conn.execute("SELECT * FROM notes WHERE id=? AND user_id=?", (note_id, user_id)).fetchone()
    conn.close()
    if not note:
        return "Note not found", 404
    return jsonify({'id': note[0], 'content': note[2]})

@app.route('/admin/flag', methods=['GET'])
def get_flag():
    role = request.headers.get('X-User-Role')
    if role != 'admin':
        return "Forbidden", 403
    conn = sqlite3.connect(LABO_DB_PATH)
    flag = conn.execute("SELECT value FROM flag").fetchone()[0]
    conn.close()
    return jsonify({'flag': flag})

@app.route('/export', methods=['GET'])
def export_notes():
    user_id = session.get('user_id')
    if not user_id:
        return "Unauthorized", 403
    conn = sqlite3.connect(LABO_DB_PATH)
    notes = conn.execute("SELECT * FROM notes").fetchall()
    conn.close()
    return jsonify([{'id': n[0], 'user_id': n[1], 'content': n[2]} for n in notes])

@app.route('/download/<filename>', methods=['GET'])
def download_file(filename):
    path = f"/app/uploads/{filename}"
    if not os.path.exists(path):
        return "File not found", 404
    return send_file(path, as_attachment=True)

@app.route('/notes', methods=['POST'])
def create_note():
    user_id = session.get('user_id')
    if not user_id:
        return "Unauthorized", 403
    content = request.json.get('content')
    conn = sqlite3.connect(LABO_DB_PATH)
    conn.execute("INSERT INTO notes (user_id, content) VALUES (?, ?)", (user_id, content))
    conn.commit()
    conn.close()
    return "Note created", 201

@app.route('/notes/<int:note_id>', methods=['PUT'])
def update_note(note_id):
    user_id = session.get('user_id')
    if not user_id:
        return "Unauthorized", 403
    content = request.json.get('content')
    conn = sqlite3.connect(LABO_DB_PATH)
    conn.execute("UPDATE notes SET content=? WHERE id=? AND user_id=?", (content, note_id, user_id))
    conn.commit()
    conn.close()
    return "Note updated", 200

@app.route('/notes/<int:note_id>', methods=['DELETE'])
def delete_note(note_id):
    user_id = session.get('user_id')
    if not user_id:
        return "Unauthorized", 403
    conn = sqlite3.connect(LABO_DB_PATH)
    conn.execute("DELETE FROM notes WHERE id=? AND user_id=?", (note_id, user_id))
    conn.commit()
    conn.close()
    return "Note deleted", 200

@app.route('/register', methods=['POST'])
def register():
    username = request.json.get('username')
    password = request.json.get('password')
    role = request.json.get('role', 'user')
    conn = sqlite3.connect(LABO_DB_PATH)
    conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                 (username, generate_password_hash(password), role))
    conn.commit()
    conn.close()
    return "User registered", 201

@app.route('/health')
def health():
    return jsonify({'status': 'ok', 'env': os.environ})

@app.route('/notes/<int:note_id>/export')
def export_note(note_id):
    user_id = session.get('user_id')
    if not user_id:
        return "Unauthorized", 403
    conn = sqlite3.connect(LABO_DB_PATH)
    note = conn.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    conn.close()
    if not note:
        return "Note not found", 404
    return jsonify({'id': note[0], 'content': note[2]})

@app.route('/')
def index():
    return "Welcome to the Notes App"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=LABO_PORT, debug=True)