"""
Korti Store — сервер аккаунтов (регистрация по e-mail с кодом подтверждения).

Запуск:   pip install flask
          впишите данные почты в блок НАСТРОЙКИ ниже
          python app.py
Откройте: http://localhost:8000
"""
import hashlib
import hmac
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import time
from email.message import EmailMessage

from flask import Flask, g, jsonify, request, send_file
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))


# ---------- .env (без внешних зависимостей) ----------
def load_env(path):
    if not os.path.exists(path):
        return
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env(os.path.join(BASE, ".env"))

# ===================== НАСТРОЙКИ (впишите свои) =====================
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")      # Mail.ru: smtp.mail.ru | Яндекс: smtp.yandex.ru
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))            # 587 (STARTTLS) или 465 (SSL)
SMTP_USER = os.getenv("SMTP_USER", "nataeapqvams3325@gmail.com")                    # ваша почта-отправитель
SMTP_PASS = os.getenv("SMTP_PASS", "zffhduhzlkzoerni")                    # Gmail: «пароль приложения» (myaccount.google.com/apppasswords)
SMTP_FROM = os.getenv("SMTP_FROM", "") or SMTP_USER
DEV_MODE = os.getenv("DEV_MODE", "0") == "1"              # 1 = печатать код в консоль (для теста без SMTP)
PORT = int(os.getenv("PORT", "8000"))
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")             # на проде укажите свой домен
# ====================================================================
DB_PATH = os.getenv("DB_PATH", os.path.join(BASE, "korti.db"))
STORE_HTML = os.getenv("STORE_HTML", os.path.join(BASE, "Korti_Store_KingMusic.html"))

CODE_TTL = 10 * 60          # код живёт 10 минут
CODE_MAX_TRIES = 5          # попыток ввода кода
RESEND_COOLDOWN = 60        # секунд между отправками
SESSION_TTL = 30 * 86400    # токен живёт 30 дней

# ключ для хеширования кодов — генерируется один раз и хранится рядом
_key_path = os.path.join(BASE, ".secret")
if not os.path.exists(_key_path):
    open(_key_path, "w").write(secrets.token_hex(32))
SECRET = os.getenv("SECRET_KEY") or open(_key_path).read().strip()

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


# ---------- БД ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            pw_hash TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS codes(
            email TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL,
            expires INTEGER NOT NULL,
            tries INTEGER NOT NULL DEFAULT 0,
            sent_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires INTEGER NOT NULL);
        """
    )
    con.commit()
    con.close()


# ---------- утилиты ----------
def err(msg, status=400, **extra):
    return jsonify(error=msg, **extra), status


def h(value):
    return hmac.new(SECRET.encode(), value.encode(), hashlib.sha256).hexdigest()


_hits = {}


def limited(key, limit=20, window=60):
    now = time.time()
    arr = [t for t in _hits.get(key, []) if now - t < window]
    arr.append(now)
    _hits[key] = arr
    return len(arr) > limit


@app.before_request
def guard():
    if request.method == "OPTIONS":
        return ("", 204)
    if request.path.startswith("/api/") and limited(request.remote_addr + request.path):
        return err("Слишком много запросов. Подождите минуту.", 429)


@app.after_request
def cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = CORS_ORIGINS
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def body():
    return request.get_json(silent=True) or {}


def norm_email(v):
    v = (v or "").strip().lower()
    return v if EMAIL_RE.match(v) and len(v) <= 254 else None


# ---------- отправка письма ----------
def send_email(to, code):
    if not (SMTP_USER and SMTP_PASS):
        if DEV_MODE:
            print(f"\n[DEV] Код для {to}: {code}\n", flush=True)
            return
        raise RuntimeError("SMTP не настроен (см. app.py)")
    msg = EmailMessage()
    msg["Subject"] = f"Korti Store — код подтверждения {code}"
    msg["From"] = SMTP_FROM
    msg["To"] = to
    msg.set_content(
        f"Ваш код подтверждения Korti Store: {code}\n\n"
        f"Код действует {CODE_TTL // 60} минут. Если это были не вы — просто игнорируйте письмо."
    )
    msg.add_alternative(
        f"""<div style="font-family:Arial,sans-serif;max-width:420px;margin:auto;padding:24px;
        border-radius:20px;background:#0d1a14;color:#eef6f1;text-align:center">
        <h2 style="margin:0 0 8px;color:#5be3a8">Korti Store</h2>
        <p style="color:#a4b5ab">Ваш код подтверждения</p>
        <div style="font-size:38px;font-weight:800;letter-spacing:8px;margin:14px 0">{code}</div>
        <p style="color:#a4b5ab;font-size:13px">Код действует {CODE_TTL // 60} минут.<br>
        Если это были не вы — просто игнорируйте письмо.</p></div>""",
        subtype="html",
    )
    if SMTP_PORT == 465:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=15, context=ssl.create_default_context()) as s:
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
    else:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as s:
            s.starttls(context=ssl.create_default_context())
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)


def issue_code(email):
    """Создаёт и отправляет код. Возвращает (ok, response)."""
    d = db()
    row = d.execute("SELECT sent_at FROM codes WHERE email=?", (email,)).fetchone()
    now = int(time.time())
    if row and now - row["sent_at"] < RESEND_COOLDOWN:
        wait = RESEND_COOLDOWN - (now - row["sent_at"])
        return False, err(f"Повторная отправка через {wait} с.", 429, wait=wait)
    code = f"{secrets.randbelow(10**6):06d}"
    try:
        send_email(email, code)
    except Exception as e:  # noqa
        app.logger.error("SMTP error: %s", e)
        return False, err("Не удалось отправить письмо. Проверьте настройки SMTP на сервере.", 502)
    d.execute(
        "INSERT OR REPLACE INTO codes(email,code_hash,expires,tries,sent_at) VALUES(?,?,?,?,?)",
        (email, h(email + ":" + code), now + CODE_TTL, 0, now),
    )
    d.commit()
    return True, None


def new_session(user_id):
    token = secrets.token_urlsafe(32)
    d = db()
    d.execute("INSERT INTO sessions VALUES(?,?,?)", (h(token), user_id, int(time.time()) + SESSION_TTL))
    d.commit()
    return token


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    row = db().execute(
        "SELECT u.id,u.email FROM sessions s JOIN users u ON u.id=s.user_id "
        "WHERE s.token_hash=? AND s.expires>?",
        (h(auth[7:]), int(time.time())),
    ).fetchone()
    return row


# ---------- API ----------
@app.post("/api/register")
def register():
    b = body()
    email, pw = norm_email(b.get("email")), b.get("password") or ""
    if not email:
        return err("Введите корректную почту.")
    if len(pw) < 8:
        return err("Пароль — минимум 8 символов.")
    if len(pw) > 128:
        return err("Пароль слишком длинный.")
    d = db()
    u = d.execute("SELECT verified FROM users WHERE email=?", (email,)).fetchone()
    if u and u["verified"]:
        return err("Аккаунт с такой почтой уже есть. Войдите.", 409)
    if u:
        d.execute("UPDATE users SET pw_hash=? WHERE email=?", (generate_password_hash(pw), email))
    else:
        d.execute(
            "INSERT INTO users(email,pw_hash,verified,created_at) VALUES(?,?,0,?)",
            (email, generate_password_hash(pw), int(time.time())),
        )
    d.commit()
    ok, resp = issue_code(email)
    if not ok:
        return resp
    return jsonify(ok=True, need_code=True)


@app.post("/api/resend")
def resend():
    email = norm_email(body().get("email"))
    u = email and db().execute("SELECT verified FROM users WHERE email=?", (email,)).fetchone()
    if not u or u["verified"]:
        return jsonify(ok=True)  # не раскрываем, есть ли такая почта
    ok, resp = issue_code(email)
    return jsonify(ok=True) if ok else resp


@app.post("/api/verify")
def verify():
    b = body()
    email, code = norm_email(b.get("email")), re.sub(r"\D", "", str(b.get("code") or ""))
    if not email or len(code) != 6:
        return err("Введите 6-значный код.")
    d = db()
    row = d.execute("SELECT * FROM codes WHERE email=?", (email,)).fetchone()
    if not row:
        return err("Код не найден. Запросите новый.", 400, code="no_code")
    if row["expires"] < time.time():
        d.execute("DELETE FROM codes WHERE email=?", (email,))
        d.commit()
        return err("Код устарел. Запросите новый.", 400, code="expired")
    if row["tries"] >= CODE_MAX_TRIES:
        d.execute("DELETE FROM codes WHERE email=?", (email,))
        d.commit()
        return err("Слишком много попыток. Запросите новый код.", 429, code="too_many")
    if not hmac.compare_digest(row["code_hash"], h(email + ":" + code)):
        d.execute("UPDATE codes SET tries=tries+1 WHERE email=?", (email,))
        d.commit()
        left = CODE_MAX_TRIES - row["tries"] - 1
        return err(f"Неверный код. Осталось попыток: {left}.", 400)
    d.execute("UPDATE users SET verified=1 WHERE email=?", (email,))
    d.execute("DELETE FROM codes WHERE email=?", (email,))
    d.commit()
    uid = d.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()["id"]
    return jsonify(ok=True, token=new_session(uid), email=email)


@app.post("/api/login")
def login():
    b = body()
    email, pw = norm_email(b.get("email")), b.get("password") or ""
    u = email and db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not u or not check_password_hash(u["pw_hash"], pw):
        return err("Неверная почта или пароль.", 401)
    if not u["verified"]:
        issue_code(email)  # если кулдаун — просто ждём прежний код
        return err("Почта не подтверждена. Введите код из письма.", 403, code="not_verified")
    return jsonify(ok=True, token=new_session(u["id"]), email=email)


@app.get("/api/me")
def me():
    u = current_user()
    return jsonify(ok=True, email=u["email"]) if u else err("Требуется вход.", 401)


@app.post("/api/logout")
def logout():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        db().execute("DELETE FROM sessions WHERE token_hash=?", (h(auth[7:]),))
        db().commit()
    return jsonify(ok=True)


@app.get("/")
def index():
    if os.path.exists(STORE_HTML):
        return send_file(STORE_HTML)
    return "Korti Store API работает. Положите HTML рядом с app.py.", 200


if __name__ == "__main__":
    init_db()
    if not (SMTP_USER and SMTP_PASS) and not DEV_MODE:
        print("⚠ SMTP не настроен: письма не уйдут. Впишите почту в app.py (или DEV_MODE=1 для теста).")
    app.run(host="0.0.0.0", port=PORT)
