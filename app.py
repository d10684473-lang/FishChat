import os
import re
import sqlite3
import time

from flask import Flask, jsonify, redirect, render_template, request, session
from flask_socketio import SocketIO, emit, join_room
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'fishchat-change-me-2026')
socketio = SocketIO(app, cors_allowed_origins='*', async_mode='threading')

DB = os.environ.get('DB_PATH', 'fishchat.db')
USERNAME_RE = re.compile(r'^[a-z0-9_]{3,20}$')


def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


with db() as _c:
    _c.executescript('''
    CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, name TEXT NOT NULL, pw TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT, chat TEXT NOT NULL,
        sender TEXT NOT NULL, text TEXT NOT NULL, ts INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_chat ON messages(chat, id);
    ''')


def norm(u):
    return (u or '').strip().lower().lstrip('@')


def chat_id(a, b):
    return 'general' if b == 'general' else '|'.join(sorted([a, b]))


def get_name(username):
    with db() as c:
        r = c.execute('SELECT name FROM users WHERE username=?', (username,)).fetchone()
    return r['name'] if r else username


# ---------- pages ----------
@app.route('/')
def index():
    if 'u' in session:
        return redirect('/chat')
    return render_template('login.html')


@app.route('/chat')
def chat():
    if 'u' not in session:
        return redirect('/')
    return render_template('chat.html', username=session['u'], name=get_name(session['u']))


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')


# ---------- auth api ----------
@app.post('/api/check')
def api_check():
    u = norm((request.get_json(silent=True) or {}).get('username'))
    if not USERNAME_RE.match(u):
        return jsonify(status='invalid')
    with db() as c:
        taken = c.execute('SELECT 1 FROM users WHERE username=?', (u,)).fetchone()
    return jsonify(status='taken' if taken else 'free')


@app.post('/api/register')
def api_register():
    d = request.get_json(silent=True) or {}
    u, name, pw = norm(d.get('username')), (d.get('name') or '').strip()[:40], d.get('password') or ''
    if not USERNAME_RE.match(u):
        return jsonify(error='Юзернейм: 3–20 символов, a-z, 0-9 и _'), 400
    if not name:
        return jsonify(error='Введите имя'), 400
    if len(pw) < 4:
        return jsonify(error='Пароль минимум 4 символа'), 400
    try:
        with db() as c:
            c.execute('INSERT INTO users VALUES (?,?,?)', (u, name, generate_password_hash(pw)))
    except sqlite3.IntegrityError:
        return jsonify(error='Этот юзернейм уже занят'), 409
    session['u'] = u
    return jsonify(ok=True)


@app.post('/api/login')
def api_login():
    d = request.get_json(silent=True) or {}
    u, pw = norm(d.get('username')), d.get('password') or ''
    with db() as c:
        r = c.execute('SELECT * FROM users WHERE username=?', (u,)).fetchone()
    if not r:
        return jsonify(error='Аккаунта с таким юзернеймом нет'), 404
    if not check_password_hash(r['pw'], pw):
        return jsonify(error='Неверный пароль'), 401
    session['u'] = u
    return jsonify(ok=True)


# ---------- chat api ----------
@app.get('/api/users')
def api_users():
    if 'u' not in session:
        return jsonify([]), 401
    q = norm(request.args.get('q'))
    if not q:
        return jsonify([])
    like = '%' + q.replace('%', '').replace('_', '\\_') + '%'
    with db() as c:
        rows = c.execute(
            "SELECT username, name FROM users WHERE username != ? AND "
            "(username LIKE ? ESCAPE '\\' OR lower(name) LIKE ? ESCAPE '\\') LIMIT 20",
            (session['u'], like, like)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get('/api/dialogs')
def api_dialogs():
    if 'u' not in session:
        return jsonify([]), 401
    me = session['u']
    with db() as c:
        rows = c.execute(
            "SELECT m.chat, m.sender, m.text, m.ts FROM messages m JOIN "
            "(SELECT chat, MAX(id) mid FROM messages WHERE chat != 'general' GROUP BY chat) x "
            "ON m.id = x.mid ORDER BY m.id DESC").fetchall()
        out = []
        for r in rows:
            a, b = r['chat'].split('|')
            if me not in (a, b):
                continue
            peer = b if a == me else a
            out.append(dict(peer=peer, name=get_name(peer), text=r['text'], ts=r['ts'], sender=r['sender']))
        g = c.execute("SELECT sender, text, ts FROM messages WHERE chat='general' ORDER BY id DESC LIMIT 1").fetchone()
    return jsonify(dialogs=out, general=dict(g) if g else None)


@app.get('/api/history')
def api_history():
    if 'u' not in session:
        return jsonify([]), 401
    peer = norm(request.args.get('peer')) if request.args.get('peer') != 'general' else 'general'
    cid = chat_id(session['u'], peer)
    with db() as c:
        rows = c.execute(
            'SELECT sender, text, ts FROM (SELECT * FROM messages WHERE chat=? ORDER BY id DESC LIMIT 200) ORDER BY id',
            (cid,)).fetchall()
        names = {}
        out = []
        for r in rows:
            s = r['sender']
            if s not in names:
                names[s] = get_name(s)
            out.append(dict(sender=s, name=names[s], text=r['text'], ts=r['ts']))
    return jsonify(out)


# ---------- realtime ----------
@socketio.on('connect')
def on_connect():
    if 'u' not in session:
        return False
    join_room('general')
    join_room('u:' + session['u'])


@socketio.on('send')
def on_send(data):
    me = session.get('u')
    if not me:
        return
    to = 'general' if data.get('to') == 'general' else norm(data.get('to'))
    text = (data.get('text') or '').strip()[:2000]
    if not text:
        return
    if to != 'general':
        with db() as c:
            if not c.execute('SELECT 1 FROM users WHERE username=?', (to,)).fetchone():
                return
    ts = int(time.time())
    with db() as c:
        c.execute('INSERT INTO messages(chat, sender, text, ts) VALUES (?,?,?,?)',
                  (chat_id(me, to), me, text, ts))
    msg = dict(sender=me, name=get_name(me), to=to, text=text, ts=ts, cid=data.get('cid'))
    if to == 'general':
        emit('msg', msg, to='general')
    else:
        emit('msg', msg, to='u:' + to)
        if to != me:
            emit('msg', msg, to='u:' + me)


if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), allow_unsafe_werkzeug=True)
