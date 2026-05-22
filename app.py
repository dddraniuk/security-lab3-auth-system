from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import struct
import time
from functools import wraps
from pathlib import Path

from flask import Flask, flash, g, redirect, render_template, request, session, url_for

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "security_lab.db"

app = Flask(__name__)
app.secret_key = "secret-key"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                lock_until INTEGER NOT NULL DEFAULT 0,
                totp_secret TEXT NOT NULL,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                banned INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        conn.commit()


def get_user_by_username(username: str):
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()


def get_user_by_id(user_id: int):
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()


def count_users() -> int:
    with get_db() as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
        return int(row["c"])


def update_security_state(user_id: int, failed_attempts: int, lock_until: int):
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET failed_attempts = ?, lock_until = ? WHERE id = ?",
            (failed_attempts, lock_until, user_id),
        )
        conn.commit()


def update_totp_enabled(user_id: int, enabled: int):
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET totp_enabled = ? WHERE id = ?",
            (enabled, user_id),
        )
        conn.commit()


def password_is_strong(password: str) -> bool:
    if len(password) < 8:
        return False
    has_upper = re.search(r"[A-Z]", password)
    has_lower = re.search(r"[a-z]", password)
    has_digit = re.search(r"\d", password)
    has_special = re.search(r"[^A-Za-z0-9]", password)
    return all([has_upper, has_lower, has_digit, has_special])


def hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(10)).decode("utf-8")


def _totp_code(secret: str, for_time: float | None = None, interval: int = 30, digits: int = 6) -> str:
    if for_time is None:
        for_time = time.time()

    counter = int(for_time // interval)
    key = base64.b32decode(secret, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()

    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code_int:0{digits}d}"


def verify_totp(code: str, secret: str, window: int = 1) -> bool:
    code = code.strip().replace(" ", "")
    if not code.isdigit():
        return False

    now = time.time()
    for step in range(-window, window + 1):
        if _totp_code(secret, now + step * 30) == code:
            return True
    return False


@app.before_request
def load_current_user():
    g.user = None
    user_id = session.get("user_id")
    if user_id is not None:
        user = get_user_by_id(user_id)
        if user is None:
            session.clear()
            g.user = None
        else:
            g.user = user


@app.context_processor
def inject_user():
    return {"current_user": g.user}


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            flash("Спочатку увійдіть у систему.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                flash("Спочатку увійдіть у систему.", "warning")
                return redirect(url_for("login"))
            if g.user["role"] not in roles:
                return render_template("forbidden.html"), 403
            return view(*args, **kwargs)
        return wrapper
    return decorator


def format_lock_remaining(lock_until: int) -> str:
    remaining = max(0, lock_until - int(time.time()))
    if remaining == 0:
        return "0 хв."
    minutes = (remaining + 59) // 60
    return f"{minutes} хв."


@app.route("/")
def home():
    if g.user:
        return redirect(url_for("admin_panel") if g.user["role"] == "admin" else url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
            flash("Некоректний логін.", "danger")
            return render_template("register.html")

        if not password_is_strong(password):
            flash("Слабкий пароль.", "danger")
            return render_template("register.html")

        if get_user_by_username(username):
            flash("Користувач вже існує.", "danger")
            return render_template("register.html")

        role = "admin" if count_users() == 0 else "user"
        salt = secrets.token_hex(16)
        password_hash = hash_password(password, salt)
        totp_secret = generate_totp_secret()

        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, salt, role, totp_secret)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, password_hash, salt, role, totp_secret),
            )
            conn.commit()

        flash("Реєстрація успішна.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        user = get_user_by_username(username)

        if not user:
            flash("Користувача не знайдено.", "danger")
            return render_template("login.html")

        if int(user["banned"]) == 1:
            flash("Ваш акаунт заблокований адміністратором.", "danger")
            return render_template("login.html")

        now = int(time.time())

        if user["lock_until"] and now < int(user["lock_until"]):
            flash(f"Акаунт заблоковано. Залишилось: {format_lock_remaining(user['lock_until'])}", "warning")
            return render_template("login.html")

        if hash_password(password, user["salt"]) == user["password_hash"]:
            update_security_state(user["id"], 0, 0)

            if int(user["totp_enabled"]) == 1:
                session["pre_2fa_user_id"] = user["id"]
                return redirect(url_for("otp_verify"))

            session["user_id"] = user["id"]

            return redirect(url_for("admin_panel") if user["role"] == "admin" else url_for("dashboard"))

        failed = int(user["failed_attempts"]) + 1
        lock_until = now + 300 if failed >= 3 else 0
        update_security_state(user["id"], failed, lock_until)

        if failed >= 3:
            flash("Акаунт заблоковано на 5 хвилин.", "warning")
        else:
            flash(f"Неправильний пароль. Спроба {failed}/3.", "danger")

    return render_template("login.html")


@app.route("/otp", methods=["GET", "POST"])
def otp_verify():
    pending_id = session.get("pre_2fa_user_id")

    if not pending_id:
        return redirect(url_for("login"))

    user = get_user_by_id(pending_id)

    if request.method == "POST":
        code = request.form.get("otp", "").strip()

        if verify_totp(code, user["totp_secret"]):
            session.pop("pre_2fa_user_id", None)
            session["user_id"] = user["id"]

            return redirect(url_for("admin_panel") if user["role"] == "admin" else url_for("dashboard"))

        flash("Невірний код.", "danger")

    return render_template("otp.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/admin")
@role_required("admin")
def admin_panel():
    with get_db() as conn:
        users = conn.execute(
            "SELECT * FROM users ORDER BY role DESC, username ASC"
        ).fetchall()

        total_users = conn.execute(
            "SELECT COUNT(*) AS c FROM users"
        ).fetchone()["c"]

        admins = conn.execute(
            "SELECT COUNT(*) AS c FROM users WHERE role = 'admin'"
        ).fetchone()["c"]

        with_2fa = conn.execute(
            "SELECT COUNT(*) AS c FROM users WHERE totp_enabled = 1"
        ).fetchone()["c"]

    return render_template(
        "admin.html",
        users=users,
        total_users=total_users,
        admins=admins,
        with_2fa=with_2fa,
    )


@app.route("/toggle-ban/<int:user_id>")
@role_required("admin")
def toggle_ban(user_id):

    target = get_user_by_id(user_id)

    if target is None:
        flash("Користувача не знайдено.", "danger")
        return redirect(url_for("admin_panel"))

    if target["id"] == g.user["id"]:
        flash("Неможливо забанити самого себе.", "warning")
        return redirect(url_for("admin_panel"))

    new_status = 0 if int(target["banned"]) == 1 else 1

    with get_db() as conn:
        conn.execute(
            "UPDATE users SET banned = ? WHERE id = ?",
            (new_status, user_id),
        )
        conn.commit()

    return redirect(url_for("admin_panel"))


@app.route("/enable-2fa", methods=["GET", "POST"])
@login_required
def enable_2fa():
    user = g.user

    if request.method == "POST":
        code = request.form.get("otp", "").strip()

        if verify_totp(code, user["totp_secret"]):
            update_totp_enabled(user["id"], 1)
            flash("2FA увімкнено.", "success")
            return redirect(url_for("dashboard"))

        flash("Невірний код.", "danger")

    return render_template(
        "enable_2fa.html",
        secret=user["totp_secret"],
        enabled=int(user["totp_enabled"])
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)