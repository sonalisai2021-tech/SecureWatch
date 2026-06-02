from flask import Flask, render_template, request
import sqlite3
import datetime
from collections import defaultdict

app = Flask(__name__)

# ---------------- INIT DATABASE ----------------
def init_db():
    conn = sqlite3.connect("securewatch.db")
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            ip TEXT,
            time TEXT,
            status TEXT,
            user_agent TEXT
        )
    """)

    conn.commit()
    conn.close()

init_db()


# ---------------- LOGIN PAGE ----------------
@app.route('/', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']
        ip = request.remote_addr
        user_agent = request.headers.get("User-Agent")
        time = datetime.datetime.now()

        conn = sqlite3.connect("securewatch.db")
        c = conn.cursor()

        # SUCCESS LOGIN
        if username == "admin" and password == "1234":
            conn.close()
            return "Login Success ✔"

        # FAILED LOGIN
        else:
            c.execute("""
                INSERT INTO logs (username, ip, time, status, user_agent)
                VALUES (?, ?, ?, ?, ?)
            """, (username, ip, str(time), "FAILED", user_agent))

            conn.commit()
            conn.close()

            return "Login Failed ❌"

    return render_template("login.html")


# ---------------- DASHBOARD ----------------
@app.route('/dashboard')
def dashboard():

    conn = sqlite3.connect("securewatch.db")
    c = conn.cursor()

    c.execute("SELECT ip, time FROM logs")
    logs = c.fetchall()

    conn.close()

    # ---------------- ATTACK DETECTION ENGINE ----------------
    ip_tracker = defaultdict(list)

    for ip, time in logs:
        ip_tracker[ip].append(time)

    suspicious_ips = []

    for ip, times in ip_tracker.items():

        # 🔥 ADVANCED RULE: brute force detection
        if len(times) >= 5:
            suspicious_ips.append(ip)

    # ---------------- ALERT SYSTEM ----------------
    if suspicious_ips:
        alert = "⚠️ HIGH RISK: BRUTE FORCE ATTACK DETECTED"
    else:
        alert = "✅ SYSTEM NORMAL"

    return render_template(
        "dashboard.html",
        total=len(logs),
        suspicious_ips=suspicious_ips,
        alert=alert
    )


# ---------------- RUN APP ----------------
if __name__ == '__main__':
    app.run(debug=True)