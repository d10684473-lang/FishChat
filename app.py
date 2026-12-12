import os
import sqlite3
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_socketio import SocketIO, emit, join_room
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "fishchat.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-secret-before-deploying")
socketio = SocketIO(app, cors_allowed_origins=[], async_mode="threading")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

@app.route("/")
def index():
    return redirect(url_for("chat" if session.get("username") else "login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("username"):
        return redirect(url_for("chat"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["username"] = user["username"]
            return redirect(url_for("chat"))
        flash("Неверный логин или пароль.", "error")
    return render_template("login.html", mode="login")

@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if len(username) < 3 or len(username) > 24 or not username.replace("_", "").isalnum():
        flash("Логин: 3–24 символа, только буквы, цифры и _.", "error")
        return redirect(url_for("login"))
    if len(password) < 8:
        flash("Пароль должен содержать минимум 8 символов.", "error")
        return redirect(url_for("login"))
    try:
        with get_db() as db:
            db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                       (username, generate_password_hash(password)))
        session.clear()
        session["username"] = username
        return redirect(url_for("chat"))
    except sqlite3.IntegrityError:
        flash("Такой логин уже занят.", "error")
        return redirect(url_for("login"))

@app.route("/chat")
@login_required
def chat():
    with get_db() as db:
        rows = db.execute(
            "SELECT username, body, created_at FROM messages ORDER BY id DESC LIMIT 60"
        ).fetchall()
    messages = [dict(row) for row in reversed(rows)]
    return render_template("chat.html", username=session["username"], messages=messages)

@app.route("/updates")
def updates():
    return render_template("updates.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@socketio.on("join")
def on_join():
    if session.get("username"):
        join_room("lobby")

@socketio.on("send_message")
def on_send_message(data):
    username = session.get("username")
    body = (data or {}).get("body", "").strip()
    if not username or not body or len(body) > 2000:
        return
    with get_db() as db:
        cursor = db.execute("INSERT INTO messages (username, body) VALUES (?, ?)", (username, body))
        row = db.execute(
            "SELECT username, body, created_at FROM messages WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
    emit("new_message", dict(row), room="lobby")

@app.errorhandler(404)
def not_found(_error):
    return render_template("404.html"), 404

init_db()

if __name__ == "__main__":
    socketio.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
