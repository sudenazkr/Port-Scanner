#!/usr/bin/env python3
"""
Flask Web Arayüzü — Advanced Port Scanner
Flask-Login + SQLite + Admin Panel
"""

from flask import Flask, render_template, request, jsonify, Response, redirect, url_for, flash, session
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from functools import wraps
import threading
import json
import queue
import sys
import os
import sqlite3
import hashlib
import uuid
import random
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(__file__))
from port_scanner import run_scan
from dataclasses import asdict

app = Flask(__name__)
app.secret_key = "port_scanner_gizli_anahtar_degistir"

# ─── Gmail Ayarları ────────────────────────────────────────────────────────────
# .env dosyasından veya buradan ayarlayın
GMAIL_USER     = "sudenazkoru0@gmail.com"     # ornek@gmail.com
GMAIL_PASSWORD = "byeu thhk nxju avbc"  # App Password (16 hane)

def send_otp_email(to_email: str, code: str, username: str) -> bool:
    """Gmail SMTP ile OTP kodu gönderir."""
    if not GMAIL_USER or not GMAIL_PASSWORD:
        print("[!] Gmail ayarları eksik — GMAIL_USER ve GMAIL_PASSWORD gerekli")
        return False
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"Port Scanner — Doğrulama Kodunuz: {code}"
        msg["From"] = f"Port Scanner <{GMAIL_USER}>"
        msg["To"]      = to_email

        html = f"""
        <div style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:32px;border-radius:8px;max-width:480px">
          <h2 style="color:#fff;margin-bottom:8px">PORT SCANNER</h2>
          <p style="color:#4a5568;font-size:12px;margin-bottom:24px">Two-Factor Authentication</p>
          <p>Merhaba <strong style="color:#58c0e8">{username}</strong>,</p>
          <p style="margin:16px 0">Giriş doğrulama kodunuz:</p>
          <div style="background:#090c10;border:1px solid #1e2730;border-radius:6px;padding:20px;text-align:center;margin:20px 0">
            <span style="font-size:36px;font-weight:700;letter-spacing:12px;color:#39d353">{code}</span>
          </div>
          <p style="color:#4a5568;font-size:11px">Bu kod <strong style="color:#e3b341">10 dakika</strong> geçerlidir.</p>
          <p style="color:#4a5568;font-size:11px">Bu kodu siz istemediyseniz dikkate almayın.</p>
        </div>
        """
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(GMAIL_USER, GMAIL_PASSWORD)
            server.sendmail(GMAIL_USER, to_email, msg.as_string())
        return True
    except Exception as e:
        print(f"[!] E-posta gönderilemedi: {e}")
        return False

# ─── Flask-Login ───────────────────────────────────────────────────────────────
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Lütfen giriş yapın."

class User(UserMixin):
    def __init__(self, id, username, is_admin=False):
        self.id       = id
        self.username = username
        self.is_admin = bool(is_admin)

@login_manager.user_loader
def load_user(user_id):
    conn = get_db()
    row  = conn.execute("SELECT id, username, is_admin FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return User(row["id"], row["username"], row["is_admin"]) if row else None


# ─── Admin decorator ──────────────────────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash("Bu sayfaya erişim yetkiniz yok.")
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return decorated


# ─── Veritabanı ────────────────────────────────────────────────────────────────
DB_PATH = os.path.join(os.path.dirname(__file__), "scanner.db")

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT    UNIQUE NOT NULL,
            password TEXT    NOT NULL,
            email    TEXT    DEFAULT '',
            is_admin INTEGER DEFAULT 0,
            is_active INTEGER DEFAULT 1,
            twofa_enabled INTEGER DEFAULT 0,
            created  TEXT    NOT NULL
        );
        CREATE TABLE IF NOT EXISTS otp_codes (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER NOT NULL,
            code       TEXT    NOT NULL,
            expires_at TEXT    NOT NULL,
            used       INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL,
            target      TEXT    NOT NULL,
            ports       TEXT    NOT NULL,
            open_count  INTEGER DEFAULT 0,
            os_guess    TEXT    DEFAULT '',
            elapsed     REAL    DEFAULT 0,
            created     TEXT    NOT NULL,
            result_json TEXT    DEFAULT '{}',
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
    """)
    for col in ["is_admin", "is_active", "email", "twofa_enabled"]:
        try:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {'TEXT DEFAULT ''' if col == 'email' else 'INTEGER DEFAULT 0'}")
            conn.commit()
        except: pass
    conn.close()

def hash_pw(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


# ─── Auth ──────────────────────────────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = get_db()
        row  = conn.execute(
            "SELECT id, username, password, is_admin, is_active, twofa_enabled, email FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()
        if not row or row["password"] != hash_pw(password):
            flash("Kullanıcı adı veya şifre hatalı.")
        elif not row["is_active"]:
            flash("Hesabınız devre dışı bırakılmış.")
        elif row["twofa_enabled"] and row["email"]:
            # 2FA aktif → OTP gönder
            code = create_otp(row["id"])
            ok   = send_otp_email(row["email"], code, row["username"])
            session["pending_user_id"] = row["id"]
            if ok:
                flash(f"Doğrulama kodu {row['email']} adresine gönderildi.")
            else:
                flash("E-posta gönderilemedi. Gmail ayarlarını kontrol edin.")
            return redirect(url_for("verify_otp_page"))
        else:
            login_user(User(row["id"], row["username"], row["is_admin"]))
            return redirect(url_for("index"))
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email    = request.form.get("email", "").strip()
        if len(username) < 3:
            flash("Kullanıcı adı en az 3 karakter olmalı.")
        elif len(password) < 6:
            flash("Şifre en az 6 karakter olmalı.")
        elif "@" not in email:
            flash("Geçerli bir e-posta adresi girin.")
        else:
            try:
                conn = get_db()
                count    = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                is_admin = 1 if count == 0 else 0
                conn.execute(
                    "INSERT INTO users (username, password, email, is_admin, is_active, twofa_enabled, created) VALUES (?,?,?,?,1,1,?)",
                    (username, hash_pw(password), email, is_admin, datetime.now().isoformat(timespec="seconds"))
                )
                conn.commit()
                conn.close()
                flash("Kayıt başarılı! Giriş yapabilirsiniz.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Bu kullanıcı adı zaten alınmış.")
    return render_template("login.html", mode="register")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


# ─── OTP Yardımcıları ─────────────────────────────────────────────────────────
def create_otp(user_id: int) -> str:
    code    = str(random.randint(100000, 999999))
    expires = (datetime.now() + timedelta(minutes=10)).isoformat(timespec="seconds")
    conn = get_db()
    conn.execute("DELETE FROM otp_codes WHERE user_id = ?", (user_id,))
    conn.execute("INSERT INTO otp_codes (user_id, code, expires_at) VALUES (?,?,?)",
                 (user_id, code, expires))
    conn.commit()
    conn.close()
    return code

def verify_otp(user_id: int, code: str) -> bool:
    conn = get_db()
    row  = conn.execute(
        "SELECT id, expires_at FROM otp_codes WHERE user_id=? AND code=? AND used=0",
        (user_id, code)
    ).fetchone()
    if not row:
        conn.close()
        return False
    if datetime.now().isoformat() > row["expires_at"]:
        conn.close()
        return False
    conn.execute("UPDATE otp_codes SET used=1 WHERE id=?", (row["id"],))
    conn.commit()
    conn.close()
    return True


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp_page():
    user_id = session.get("pending_user_id")
    if not user_id:
        return redirect(url_for("login"))
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if verify_otp(user_id, code):
            session.pop("pending_user_id", None)
            conn = get_db()
            row  = conn.execute("SELECT id, username, is_admin FROM users WHERE id=?", (user_id,)).fetchone()
            conn.close()
            login_user(User(row["id"], row["username"], row["is_admin"]))
            return redirect(url_for("index"))
        flash("Kod hatalı veya süresi dolmuş.")
    return render_template("verify_otp.html")


@app.route("/settings/2fa", methods=["GET", "POST"])
@login_required
def settings_2fa():
    conn = get_db()
    row  = conn.execute("SELECT email, twofa_enabled FROM users WHERE id=?", (current_user.id,)).fetchone()
    conn.close()
    if request.method == "POST":
        action = request.form.get("action")
        conn   = get_db()
        if action == "enable":
            email = request.form.get("email", "").strip()
            if "@" not in email:
                flash("Geçerli bir e-posta girin.")
            else:
                conn.execute("UPDATE users SET email=?, twofa_enabled=1 WHERE id=?", (email, current_user.id))
                conn.commit()
                flash("2FA etkinleştirildi!")
        elif action == "disable":
            conn.execute("UPDATE users SET twofa_enabled=0 WHERE id=?", (current_user.id,))
            conn.commit()
            flash("2FA devre dışı bırakıldı.")
        conn.close()
        return redirect(url_for("settings_2fa"))
    return render_template("settings_2fa.html", email=row["email"], twofa_enabled=row["twofa_enabled"],
                           username=current_user.username)


# ─── Ana Sayfa ─────────────────────────────────────────────────────────────────
@app.route("/")
@login_required
def index():
    conn  = get_db()
    scans = conn.execute(
        "SELECT id, target, ports, open_count, os_guess, elapsed, created FROM scans "
        "WHERE user_id = ? ORDER BY id DESC LIMIT 10",
        (current_user.id,)
    ).fetchall()
    conn.close()
    return render_template("index.html", username=current_user.username,
                           is_admin=current_user.is_admin, scans=scans)


# ─── Admin Panel ───────────────────────────────────────────────────────────────
@app.route("/admin")
@login_required
@admin_required
def admin():
    conn = get_db()
    users = conn.execute(
        "SELECT u.id, u.username, u.is_admin, u.is_active, u.created, "
        "COUNT(s.id) as scan_count "
        "FROM users u LEFT JOIN scans s ON s.user_id = u.id "
        "GROUP BY u.id ORDER BY u.id"
    ).fetchall()
    scans = conn.execute(
        "SELECT s.id, s.target, s.ports, s.open_count, s.elapsed, s.created, u.username "
        "FROM scans s JOIN users u ON u.id = s.user_id "
        "ORDER BY s.id DESC LIMIT 50"
    ).fetchall()
    stats = conn.execute(
        "SELECT COUNT(DISTINCT user_id) as total_users, COUNT(*) as total_scans, "
        "SUM(open_count) as total_open FROM scans"
    ).fetchone()
    user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close()
    return render_template("admin.html",
        users=users, scans=scans, stats=stats,
        user_count=user_count, username=current_user.username)

@app.route("/admin/user/<int:uid>/toggle_admin", methods=["POST"])
@login_required
@admin_required
def toggle_admin(uid):
    if uid == current_user.id:
        return jsonify({"error": "Kendi admin yetkinizi değiştiremezsiniz."}), 400
    conn = get_db()
    conn.execute("UPDATE users SET is_admin = NOT is_admin WHERE id = ?", (uid,))
    conn.commit()
    row = conn.execute("SELECT is_admin FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return jsonify({"is_admin": bool(row["is_admin"])})

@app.route("/admin/user/<int:uid>/toggle_active", methods=["POST"])
@login_required
@admin_required
def toggle_active(uid):
    if uid == current_user.id:
        return jsonify({"error": "Kendi hesabınızı devre dışı bırakamazsınız."}), 400
    conn = get_db()
    conn.execute("UPDATE users SET is_active = NOT is_active WHERE id = ?", (uid,))
    conn.commit()
    row = conn.execute("SELECT is_active FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return jsonify({"is_active": bool(row["is_active"])})

@app.route("/admin/user/<int:uid>/delete", methods=["POST"])
@login_required
@admin_required
def delete_user(uid):
    if uid == current_user.id:
        return jsonify({"error": "Kendinizi silemezsiniz."}), 400
    conn = get_db()
    conn.execute("DELETE FROM scans WHERE user_id = ?", (uid,))
    conn.execute("DELETE FROM users WHERE id = ?", (uid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})

@app.route("/admin/scan/<int:sid>/delete", methods=["POST"])
@login_required
@admin_required
def delete_scan(sid):
    conn = get_db()
    conn.execute("DELETE FROM scans WHERE id = ?", (sid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})

@app.route("/admin/stats")
@login_required
@admin_required
def admin_stats():
    conn = get_db()
    daily = conn.execute(
        "SELECT substr(created,1,10) as day, COUNT(*) as count "
        "FROM scans GROUP BY day ORDER BY day DESC LIMIT 14"
    ).fetchall()
    top_targets = conn.execute(
        "SELECT target, COUNT(*) as count FROM scans GROUP BY target ORDER BY count DESC LIMIT 5"
    ).fetchall()
    conn.close()
    return jsonify({
        "daily": [dict(r) for r in daily],
        "top_targets": [dict(r) for r in top_targets],
    })


# ─── Tarama Geçmişi API ────────────────────────────────────────────────────────
@app.route("/api/history")
@login_required
def history():
    conn  = get_db()
    rows  = conn.execute(
        "SELECT id, target, ports, open_count, os_guess, elapsed, created FROM scans "
        "WHERE user_id = ? ORDER BY id DESC LIMIT 20",
        (current_user.id,)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/history/<int:scan_id>")
@login_required
def history_detail(scan_id):
    conn = get_db()
    row  = conn.execute(
        "SELECT result_json FROM scans WHERE id = ? AND user_id = ?",
        (scan_id, current_user.id)
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Bulunamadı"}), 404
    return jsonify(json.loads(row["result_json"]))


# ─── Tarama Motoru ─────────────────────────────────────────────────────────────
active_scans: dict = {}
scan_lock = threading.Lock()

def scan_worker(scan_id, user_id, target, port_range, timeout, threads, grab, os_detect, udp_scan, ports_str):
    log_q = active_scans[scan_id]["log"]
    class LogCapture:
        def write(self, text):
            if text.strip(): log_q.put(("log", text.strip()))
        def flush(self): pass
    old_stdout = sys.stdout
    sys.stdout = LogCapture()
    try:
        result = run_scan(
            target=target, port_range=port_range, timeout=timeout,
            threads=threads, grab_banners=grab, os_detect=os_detect,
            udp_scan=udp_scan, show_closed=False, verbose=True,
        )
        result_dict = asdict(result)
        open_count = len([p for p in result_dict["ports"] if p["state"] == "open"])
        conn = get_db()
        conn.execute(
            "INSERT INTO scans (user_id, target, ports, open_count, os_guess, elapsed, created, result_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (user_id, target, ports_str, open_count,
             result_dict.get("os_guess",""), result_dict.get("elapsed",0),
             datetime.now().isoformat(timespec="seconds"), json.dumps(result_dict))
        )
        conn.commit()
        conn.close()
        with scan_lock:
            active_scans[scan_id]["result"] = result_dict
            active_scans[scan_id]["done"]   = True
        log_q.put(("done", result_dict))
    except Exception as e:
        log_q.put(("error", str(e)))
        with scan_lock:
            active_scans[scan_id]["done"] = True
    finally:
        sys.stdout = old_stdout

@app.route("/api/scan", methods=["POST"])
@login_required
def start_scan():
    data      = request.get_json()
    target    = data.get("target", "").strip()
    ports_str = data.get("ports", "1-1024").strip()
    timeout   = float(data.get("timeout", 1.0))
    threads   = int(data.get("threads", 200))
    grab      = data.get("banner", True)
    os_detect = data.get("os_detect", True)
    udp_scan  = data.get("udp_scan", False)
    if not target:
        return jsonify({"error": "Hedef gerekli"}), 400
    if "-" in ports_str:
        a, b = ports_str.split("-", 1)
        port_range = (int(a), int(b))
    else:
        p = int(ports_str)
        port_range = (p, p)
    scan_id = str(uuid.uuid4())[:8]
    with scan_lock:
        active_scans[scan_id] = {"result": None, "done": False, "log": queue.Queue()}
    threading.Thread(
        target=scan_worker,
        args=(scan_id, current_user.id, target, port_range, timeout, threads, grab, os_detect, udp_scan, ports_str),
        daemon=True,
    ).start()
    return jsonify({"scan_id": scan_id})

@app.route("/api/scan/<scan_id>/stream")
@login_required
def stream(scan_id):
    if scan_id not in active_scans:
        return jsonify({"error": "Bulunamadı"}), 404
    def generate():
        log_q = active_scans[scan_id]["log"]
        while True:
            try:
                kind, data = log_q.get(timeout=30)
                yield f"data: {json.dumps({'type': kind, 'data': data})}\n\n"
                if kind in ("done", "error"): break
            except queue.Empty:
                yield 'data: {"type":"ping"}\n\n'
    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    os.makedirs("templates", exist_ok=True)
    init_db()
    print("  Veritabanı hazır:", DB_PATH)
    app.run(debug=True, host="0.0.0.0", port=5000, threaded=True)
