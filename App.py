import os
import time
import hmac
import secrets
from typing import List, Dict, Any, Optional, Union, Set
from flask import (Flask, render_template, request, redirect, url_for,
                   session, jsonify, send_from_directory, Response)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import event, inspect, text, or_, and_
from sqlalchemy.engine import Engine

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

# ===================== DATABASE CONFIG =====================
_db_url: str = os.environ.get('DATABASE_URL', 'sqlite:///fishchat.db?timeout=30')
if _db_url.startswith('postgres://'):
    _db_url = _db_url.replace('postgres://', 'postgresql+psycopg://', 1)
elif _db_url.startswith('postgresql://'):
    _db_url = _db_url.replace('postgresql://', 'postgresql+psycopg://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = _db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {"pool_pre_ping": True, "pool_recycle": 300}
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
    if 'sqlite' in str(db.engine.url):
        try:
            cur = dbapi_connection.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
        except Exception:
            pass

db = SQLAlchemy(app)

# ===================== MODELS =====================
class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False, default='Рыбак')
    password = db.Column(db.String(200), nullable=False)
    bio = db.Column(db.String(200), default='')
    avatar = db.Column(db.Text, default='')
    last_seen = db.Column(db.Float, default=0.0)

class Group(db.Model):
    __tablename__ = 'group'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, default='')
    owner_id = db.Column(db.Integer, nullable=False)
    avatar = db.Column(db.Text, default='')
    created_at = db.Column(db.Float, default=time.time)

class GroupMember(db.Model):
    __tablename__ = 'group_member'
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, nullable=False, index=True)
    user_id = db.Column(db.Integer, nullable=False, index=True)
    is_admin = db.Column(db.Boolean, default=False)
    joined_at = db.Column(db.Float, default=time.time)

class Message(db.Model):
    __tablename__ = 'message'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, nullable=False, index=True)
    receiver_id = db.Column(db.Integer, nullable=True, index=True) # Для личек
    group_id = db.Column(db.Integer, nullable=True, index=True)    # Для групп
    msg_type = db.Column(db.String(20), default='text')
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.Float, default=0.0, index=True)
    read_at = db.Column(db.Float, default=0.0)

# ===================== DB INIT =====================
with app.app_context():
    try:
        db.create_all()
    except Exception as e:
        print(f"DB Init Error: {e}")

# ===================== SECURITY =====================
@app.after_request
def add_header(response: Response) -> Response:
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response

@app.before_request
def _ensure_csrf() -> Optional[Response]:
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)

@app.before_request
def _csrf_protect() -> Optional[Response]:
    if request.method in ('GET', 'HEAD', 'OPTIONS'): return None
    if request.path == '/': return None
    token = session.get('csrf_token', '')
    sent = request.headers.get('X-CSRFToken', '')
    if not token or not sent or not hmac.compare_digest(token, sent):
        return jsonify({'ok': False, 'error': 'CSRF verification failed'}), 403

# ===================== HELPERS =====================
def is_online(u: Optional[User]) -> bool:
    return bool(u and u.last_seen and (time.time() - u.last_seen) < 30)

def serialize_msg(m: Message) -> Dict[str, Any]:
    d = {c.name: getattr(m, c.name) for c in m.__table__.columns}
    sender = db.session.get(User, m.sender_id)
    d['sender_name'] = sender.name if sender else "Неизвестный"
    d['sender_avatar'] = sender.avatar if sender else ""
    return d

def _build_convs(me: User) -> Dict[str, List[Dict[str, Any]]]:
    try:
        # Личные чаты
        chats = Chat.query.filter(or_(Chat.user1_id == me.id, Chat.user2_id == me.id)).all()
        chat_map = {(c.user2_id if c.user1_id == me.id else c.user1_id): c for c in chats}
        users = []
        for uid, c in chat_map.items():
            u = db.session.get(User, uid)
            if not u: continue
            last_msg = Message.query.filter(
                or_(
                    and_(Message.sender_id == me.id, Message.receiver_id == uid),
                    and_(Message.sender_id == uid, Message.receiver_id == me.id)
                )
            ).order_by(Message.created_at.desc()).first()
            users.append({
                'type': 'user', 'id': u.id, 'title': u.name or u.username, 
                'avatar': u.avatar, 'online': is_online(u),
                'updated_at': last_msg.created_at if last_msg else 0
            })
        
        # Группы
        memberships = GroupMember.query.filter_by(user_id=me.id).all()
        groups = []
        for m in memberships:
            g = db.session.get(Group, m.group_id)
            if not g: continue
            last_msg = Message.query.filter_by(group_id=g.id).order_by(Message.created_at.desc()).first()
            groups.append({
                'type': 'group', 'id': g.id, 'title': g.name, 
                'avatar': g.avatar, 'online': False,
                'updated_at': last_msg.created_at if last_msg else g.created_at
            })
            
        users.sort(key=lambda x: -x['updated_at'])
        groups.sort(key=lambda x: -x['updated_at'])
        return {'users': users, 'groups': groups}
    except Exception as e:
        print(f"Conv Error: {e}")
        return {'users': [], 'groups': []}

# ===================== ROUTES =====================
@app.route('/', methods=['GET', 'POST'])
def index() -> Union[str, Response]:
    if 'uid' in session: return redirect(url_for('chat'))
    error = None
    if request.method == 'POST':
        act = request.form.get('action')
        un = request.form.get('username', '').strip().lower()
        pw = request.form.get('password', '')
        nm = request.form.get('name', '').strip() or un
        try:
            if act == 'register':
                if User.query.filter_by(username=un).first():
                    error = 'Логин занят'
                else:
                    u = User(username=un, name=nm, password=generate_password_hash(pw))
                    db.session.add(u)
                    db.session.commit()
                    session['uid'] = u.id
                    return redirect(url_for('chat'))
            else:
                u = User.query.filter_by(username=un).first()
                if u and check_password_hash(u.password, pw):
                    session['uid'] = u.id
                    return redirect(url_for('chat'))
                error = 'Неверный логин или пароль'
        except Exception as e:
            db.session.rollback()
            error = 'Ошибка БД'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout() -> Response:
    session.clear()
    return redirect(url_for('index'))

@app.route('/chat')
def chat() -> Union[str, Response]:
    if 'uid' not in session: return redirect(url_for('index'))
    me = db.session.get(User, session['uid'])
    if not me: session.clear(); return redirect(url_for('index'))
    
    try:
        me.last_seen = time.time()
        db.session.commit()
    except: db.session.rollback()
    
    oid = request.args.get('u', type=int)
    gid = request.args.get('g', type=int)
    
    other = db.session.get(User, oid) if oid else None
    group = db.session.get(Group, gid) if gid else None
    
    if other:
        c = Chat.query.filter(
            or_(
                and_(Chat.user1_id == me.id, Chat.user2_id == other.id),
                and_(Chat.user1_id == other.id, Chat.user2_id == me.id)
            )
        ).first()
        if not c:
            c = Chat(user1_id=min(me.id, other.id), user2_id=max(me.id, other.id), updated_at=time.time())
            db.session.add(c)
            db.session.commit()
            
    return render_template('chat.html', me=me, other=other, group=group, convs=_build_convs(me), now=time.time())

@app.route('/api/create_group', methods=['POST'])
def create_group() -> Response:
    data = request.json or {}
    name = data.get('name', '').strip()
    if not name: return jsonify({'ok': False, 'error': 'Введите название'}), 400
    try:
        g = Group(name=name, description=data.get('desc', ''), owner_id=session['uid'])
        db.session.add(g)
        db.session.flush()
        db.session.add(GroupMember(group_id=g.id, user_id=session['uid'], is_admin=True))
        db.session.commit()
        return jsonify({'ok': True, 'group_id': g.id})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/group_info/<int:gid>')
def group_info(gid: int) -> Response:
    g = db.session.get(Group, gid)
    if not g: return jsonify({'ok': False}), 404
    
    members = GroupMember.query.filter_by(group_id=gid).all()
    my_member = next((m for m in members if m.user_id == session['uid']), None)
    
    m_list = []
    for m in members:
        u = db.session.get(User, m.user_id)
        if u: m_list.append({'id': u.id, 'name': u.name, 'is_admin': m.is_admin, 'avatar': u.avatar})
        
    return jsonify({
        'ok': True, 'name': g.name, 'desc': g.description, 'owner_id': g.owner_id,
        'my_admin': my_member.is_admin if my_member else False,
        'members': m_list, 'count': len(m_list)
    })

@app.route('/api/promote_admin', methods=['POST'])
def promote_admin() -> Response:
    data = request.json or {}
    gid = data.get('group_id')
    target_uid = data.get('user_id')
    
    my_member = GroupMember.query.filter_by(group_id=gid, user_id=session['uid'], is_admin=True).first()
    if not my_member: return jsonify({'ok': False, 'error': 'Нет прав'}), 403
    
    target = GroupMember.query.filter_by(group_id=gid, user_id=target_uid).first()
    if target:
        target.is_admin = True
        db.session.commit()
    return jsonify({'ok': True})

@app.route('/api/search_groups')
def search_groups() -> Response:
    q = (request.args.get('q') or '').strip()
    if not q: return jsonify({'ok': True, 'groups': []})
    groups = Group.query.filter(Group.name.ilike(f'%{q}%')).limit(10).all()
    res = []
    for g in groups:
        is_member = GroupMember.query.filter_by(group_id=g.id, user_id=session['uid']).first()
        res.append({'id': g.id, 'name': g.name, 'count': GroupMember.query.filter_by(group_id=g.id).count(), 'joined': bool(is_member)})
    return jsonify({'ok': True, 'groups': res})

@app.route('/api/join_group', methods=['POST'])
def join_group() -> Response:
    data = request.json or {}
    gid = data.get('group_id')
    if not GroupMember.query.filter_by(group_id=gid, user_id=session['uid']).first():
        db.session.add(GroupMember(group_id=gid, user_id=session['uid']))
        db.session.commit()
    return jsonify({'ok': True})

@app.route('/send', methods=['POST'])
def send() -> Response:
    data = request.json or {}
    oid = data.get('oid')
    gid = data.get('gid')
    
    if not oid and not gid: return jsonify({'ok': False}), 400
    try:
        msg = Message(
            sender_id=session['uid'], receiver_id=oid, group_id=gid,
            msg_type=data.get('type', 'text'), content=str(data.get('content', '')), 
            created_at=time.time()
        )
        db.session.add(msg)
        db.session.commit()
        return jsonify({'ok': True, 'message': serialize_msg(msg)})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/poll')
def poll() -> Response:
    uid = session['uid']
    oid = request.args.get('u', type=int)
    gid = request.args.get('g', type=int)
    
    try:
        me = db.session.get(User, uid)
        if me: me.last_seen = time.time(); db.session.commit()
            
        if gid:
            msgs = Message.query.filter_by(group_id=gid).order_by(Message.id.desc()).limit(100).all()
        elif oid:
            Message.query.filter_by(sender_id=oid, receiver_id=uid, read_at=0).update({'read_at': time.time()})
            db.session.commit()
            msgs = Message.query.filter(
                or_(
                    and_(Message.sender_id == uid, Message.receiver_id == oid),
                    and_(Message.sender_id == oid, Message.receiver_id == uid)
                )
            ).order_by(Message.id.desc()).limit(100).all()
        else:
            return jsonify({'ok': True, 'messages': []})
            
        msgs.reverse()
        return jsonify({'ok': True, 'messages': [serialize_msg(m) for m in msgs]})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/conversations')
def api_convs() -> Response:
    me = db.session.get(User, session['uid'])
    if not me: return jsonify({'ok': False}), 401
    return jsonify({'ok': True, 'convs': _build_convs(me)})

@app.route('/upload', methods=['POST'])
def upload() -> Response:
    f = request.files.get('file')
    if not f: return jsonify({'ok': False}), 400
    try:
        saved = f"{int(time.time())}_{secure_filename(f.filename)}"
        f.save(os.path.join(app.config['UPLOAD_FOLDER'], saved))
        return jsonify({'ok': True, 'url': url_for('uploaded_file', fn=saved)})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/uploads/<path:fn>')
def uploaded_file(fn: str) -> Response:
    return send_from_directory(os.path.abspath(app.config['UPLOAD_FOLDER']), fn)

# ДЛЯ ЧАТОВ КЛАССА CHAT (ВНУТРЕННИЙ)
class Chat(db.Model):
    __tablename__ = 'chat'
    id = db.Column(db.Integer, primary_key=True)
    user1_id = db.Column(db.Integer, nullable=False)
    user2_id = db.Column(db.Integer, nullable=False)
    updated_at = db.Column(db.Float, default=0.0)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), threaded=True)
