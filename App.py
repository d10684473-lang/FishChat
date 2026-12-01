import eventlet

eventlet.monkey_patch()

from datetime import datetime
import os
from flask import Flask, redirect, render_template, request, session, url_for
from flask_socketio import SocketIO, emit, join_room

app = Flask(__name__, template_folder='.')
app.config['SECRET_KEY'] = os.environ.get(
    'SECRET_KEY', 'edalem-telegram-clone-secret-2026'
)
socketio = SocketIO(app, cors_allowed_origins='*', async_mode='eventlet')

users = {}
messages = {
    'general': [
        {
            'sender': 'Едалем Бот',
            'text': 'Добро пожаловать в мессенджер Едалем! 👋',
            'time': '12:00',
            'color': '#3390ec',
        }
    ],
    'saved': [],
}


@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        color = request.form.get('color', '#3390ec')
        if username:
            session['username'] = username
            session['color'] = color
            if username not in users:
                users[username] = {'color': color, 'online': True}
            return redirect(url_for('chat'))
    return render_template('login.html')


@app.route('/chat')
def chat():
    if 'username' not in session:
        return redirect(url_for('login'))
    return render_template(
        'chat.html',
        username=session['username'],
        color=session.get('color', '#3390ec'),
        users=users,
        initial_messages=messages['general'],
    )


@app.route('/logout')
def logout():
    username = session.pop('username', None)
    if username and username in users:
        users[username]['online'] = False
        socketio.emit('user_list', users)
    return redirect(url_for('login'))


@socketio.on('connect')
def handle_connect():
    username = session.get('username')
    if username:
        users[username] = {
            'color': session.get('color', '#3390ec'),
            'online': True,
        }
        join_room('general')
        join_room(username)
        emit('user_list', users, broadcast=True)


@socketio.on('disconnect')
def handle_disconnect():
    username = session.get('username')
    if username and username in users:
        users[username]['online'] = False
        emit('user_list', users, broadcast=True)


@socketio.on('join_chat')
def handle_join_chat(data):
    username = session.get('username')
    room = data.get('room')
    if not username or not room:
        return
    join_room(room)
    history = messages.get(room, [])
    emit('chat_history', {'room': room, 'messages': history})


@socketio.on('send_message')
def handle_send_message(data):
    username = session.get('username')
    if not username:
        return

    room = data.get('room', 'general')
    text = data.get('text', '').strip()
    if not text:
        return

    msg = {
        'sender': username,
        'text': text,
        'time': datetime.now().strftime('%H:%M'),
        'color': session.get('color', '#3390ec'),
        'room': room,
    }

    if room not in messages:
        messages[room] = []
    messages[room].append(msg)

    emit('new_message', msg, to=room)


@socketio.on('typing')
def handle_typing(data):
    username = session.get('username')
    room = data.get('room', 'general')
    if username:
        emit(
            'user_typing',
            {'username': username, 'room': room},
            to=room,
            include_self=False,
        )


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    socketio.run(app, host='0.0.0.0', port=port)

