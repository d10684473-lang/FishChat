import os
import secrets
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, jsonify, abort
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import or_, and_


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

database_url = os.environ.get("DATABASE_URL", "sqlite:///fishchat.db")
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql+psycopg://", 1)
elif database_url.startswith("postgresql://"):
    database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)

app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_pre_ping": True,
    "pool_recycle": 300
}

db = SQLAlchemy(app)


# ---------------- DATABASE ----------------

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(24), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now())


class Group(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(60), nullable=False)
    description = db.Column(db.String(250), default="")
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now())


class Membership(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey("group.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    role = db.Column(db.String(12), default="member")
    __table_args__ = (
        db.UniqueConstraint("group_id", "user_id"),
    )


class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    group_id = db.Column(db.Integer, db.ForeignKey("group.id"), nullable=True)
    content = db.Column(db.String(2000), nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now())


with app.app_context():
    db.create_all()


# ---------------- SECURITY ----------------

def current_user():
    user_id = session.get("user_id")
    return db.session.get(User, user_id) if user_id else None


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not current_user():
            return jsonify({"error": "Необходим вход"}), 401
        return func(*args, **kwargs)
    return wrapper


@app.before_request
def csrf_check():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if request.endpoint in ("login", "register"):
            return

        token = session.get("csrf_token")
        supplied = request.headers.get("X-CSRF-Token")

        if not token or not supplied or not secrets.compare_digest(token, supplied):
            return jsonify({"error": "Ошибка защиты запроса. Обнови страницу."}), 403


@app.context_processor
def inject_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}


# ---------------- PAGES ----------------

@app.route("/")
def index():
    if current_user():
        return redirect(url_for("chat"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")

    user = User.query.filter_by(username=username).first()

    if not user or not check_password_hash(user.password, password):
        return render_template("login.html", error="Неверный логин или пароль")

    session.clear()
    session["user_id"] = user.id
    session["csrf_token"] = secrets.token_urlsafe(32)
    return redirect(url_for("chat"))


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")

    if not 3 <= len(username) <= 24:
        return render_template("login.html", error="Логин должен содержать 3–24 символа")

    if not username.replace("_", "").isalnum():
        return render_template("login.html", error="Используй только буквы, цифры и _")

    if len(password) < 8 or len(password) > 128:
        return render_template("login.html", error="Пароль должен содержать 8–128 символов")

    if User.query.filter_by(username=username).first():
        return render_template("login.html", error="Такой пользователь уже существует")

    user = User(
        username=username,
        password=generate_password_hash(password)
    )
    db.session.add(user)
    db.session.commit()

    session.clear()
    session["user_id"] = user.id
    session["csrf_token"] = secrets.token_urlsafe(32)
    return redirect(url_for("chat"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/chat")
def chat():
    if not current_user():
        return redirect(url_for("login"))
    return render_template("chat.html")


# ---------------- API ----------------

@app.get("/api/me")
@login_required
def me():
    user = current_user()
    return jsonify({"id": user.id, "username": user.username})


@app.get("/api/users")
@login_required
def search_users():
    q = request.args.get("q", "").strip().lower()[:24]
    if not q:
        return jsonify([])

    users = User.query.filter(
        User.username.contains(q),
        User.id != current_user().id
    ).limit(20).all()

    return jsonify([
        {"id": u.id, "username": u.username}
        for u in users
    ])


@app.get("/api/groups")
@login_required
def search_groups():
    q = request.args.get("q", "").strip()[:60]
    groups = Group.query.filter(Group.name.contains(q)).limit(30).all()

    result = []
    for group in groups:
        member_count = Membership.query.filter_by(group_id=group.id).count()
        joined = Membership.query.filter_by(
            group_id=group.id, user_id=current_user().id
        ).first() is not None

        result.append({
            "id": group.id,
            "name": group.name,
            "description": group.description,
            "members": member_count,
            "joined": joined
        })

    return jsonify(result)


@app.post("/api/groups")
@login_required
def create_group():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    description = str(data.get("description", "")).strip()

    if not 3 <= len(name) <= 60:
        return jsonify({"error": "Название: от 3 до 60 символов"}), 400

    if len(description) > 250:
        return jsonify({"error": "Описание слишком длинное"}), 400

    group = Group(
        name=name,
        description=description,
        owner_id=current_user().id
    )
    db.session.add(group)
    db.session.flush()

    db.session.add(Membership(
        group_id=group.id,
        user_id=current_user().id,
        role="owner"
    ))
    db.session.commit()

    return jsonify({"id": group.id, "name": group.name})


@app.post("/api/groups/<int:group_id>/join")
@login_required
def join_group(group_id):
    group = db.session.get(Group, group_id)
    if not group:
        return jsonify({"error": "Группа не найдена"}), 404

    user = current_user()
    membership = Membership.query.filter_by(
        group_id=group.id, user_id=user.id
    ).first()

    if not membership:
        db.session.add(Membership(group_id=group.id, user_id=user.id))
        db.session.commit()

    return jsonify({"ok": True})


@app.get("/api/groups/<int:group_id>")
@login_required
def group_info(group_id):
    group = db.session.get(Group, group_id)
    if not group:
        return jsonify({"error": "Группа не найдена"}), 404

    membership = Membership.query.filter_by(
        group_id=group.id, user_id=current_user().id
    ).first()

    if not membership:
        return jsonify({"error": "Сначала вступи в группу"}), 403

    members = Membership.query.filter_by(group_id=group.id).all()
    result = []

    for m in members:
        user = db.session.get(User, m.user_id)
        if user:
            result.append({
                "id": user.id,
                "username": user.username,
                "role": m.role
            })

    return jsonify({
        "id": group.id,
        "name": group.name,
        "description": group.description,
        "owner_id": group.owner_id,
        "members": result,
        "my_role": membership.role
    })


@app.post("/api/groups/<int:group_id>/admins/<int:user_id>")
@login_required
def set_admin(group_id, user_id):
    group = db.session.get(Group, group_id)
    if not group:
        return jsonify({"error": "Группа не найдена"}), 404

    if group.owner_id != current_user().id:
        return jsonify({"error": "Только создатель может управлять администраторами"}), 403

    membership = Membership.query.filter_by(
        group_id=group_id, user_id=user_id
    ).first()

    if not membership or user_id == group.owner_id:
        return jsonify({"error": "Участник не найден"}), 404

    data = request.get_json(silent=True) or {}
    action = data.get("action")

    if action == "promote":
        membership.role = "admin"
    elif action == "demote":
        membership.role = "member"
    else:
        return jsonify({"error": "Неизвестное действие"}), 400

    db.session.commit()
    return jsonify({"ok": True})


@app.post("/api/groups/<int:group_id>/members/<int:user_id>/remove")
@login_required
def remove_member(group_id, user_id):
    group = db.session.get(Group, group_id)
    if not group:
        return jsonify({"error": "Группа не найдена"}), 404

    me = current_user()
    my_membership = Membership.query.filter_by(
        group_id=group_id, user_id=me.id
    ).first()

    if not my_membership or my_membership.role not in ("owner", "admin"):
        return jsonify({"error": "Недостаточно прав"}), 403

    if user_id == group.owner_id:
        return jsonify({"error": "Нельзя удалить создателя"}), 400

    target = Membership.query.filter_by(
        group_id=group_id, user_id=user_id
    ).first()

    if not target:
        return jsonify({"error": "Участник не найден"}), 404

    if my_membership.role == "admin" and target.role == "admin":
        return jsonify({"error": "Администратор не может удалить другого администратора"}), 403

    db.session.delete(target)
    db.session.commit()
    return jsonify({"ok": True})


# ---------------- MESSAGES ----------------

def serialize_message(message):
    sender = db.session.get(User, message.sender_id)
    return {
        "id": message.id,
        "sender_id": message.sender_id,
        "sender": sender.username if sender else "Удалённый пользователь",
        "content": message.content,
        "created_at": message.created_at.strftime("%H:%M") if message.created_at else ""
    }


@app.get("/api/messages")
@login_required
def get_messages():
    user = current_user()
    group_id = request.args.get("group_id", type=int)
    peer_id = request.args.get("user_id", type=int)

    query = Message.query

    if group_id:
        membership = Membership.query.filter_by(
            group_id=group_id, user_id=user.id
        ).first()
        if not membership:
            return jsonify({"error": "Нет доступа к группе"}), 403
        query = query.filter_by(group_id=group_id)

    elif peer_id:
        peer = db.session.get(User, peer_id)
        if not peer or peer.id == user.id:
            return jsonify({"error": "Пользователь не найден"}), 404
        query = query.filter(
            Message.group_id.is_(None),
            or_(
                and_(Message.sender_id == user.id, Message.receiver_id == peer_id),
                and_(Message.sender_id == peer_id, Message.receiver_id == user.id)
            )
        )
    else:
        return jsonify({"error": "Укажи группу или пользователя"}), 400

    messages = query.order_by(Message.id.desc()).limit(100).all()
    messages.reverse()
    return jsonify([serialize_message(m) for m in messages])


@app.post("/api/messages")
@login_required
def send_message():
    data = request.get_json(silent=True) or {}
    content = str(data.get("content", "")).strip()
    group_id = data.get("group_id")
    peer_id = data.get("user_id")

    if not content or len(content) > 2000:
        return jsonify({"error": "Сообщение должно содержать 1–2000 символов"}), 400

    user = current_user()

    if group_id:
        try:
            group_id = int(group_id)
        except (ValueError, TypeError):
            return jsonify({"error": "Неверная группа"}), 400

        membership = Membership.query.filter_by(
            group_id=group_id, user_id=user.id
        ).first()

        if not membership:
            return jsonify({"error": "Ты не участник группы"}), 403

        message = Message(
            sender_id=user.id,
            group_id=group_id,
            content=content
        )

    elif peer_id:
        try:
            peer_id = int(peer_id)
        except (ValueError, TypeError):
            return jsonify({"error": "Неверный пользователь"}), 400

        if peer_id == user.id or not db.session.get(User, peer_id):
            return jsonify({"error": "Пользователь не найден"}), 404

        message = Message(
            sender_id=user.id,
            receiver_id=peer_id,
            content=content
        )
    else:
        return jsonify({"error": "Не указан получатель"}), 400

    db.session.add(message)
    db.session.commit()

    return jsonify(serialize_message(message))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
