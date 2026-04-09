"""
╔══════════════════════════════════════════════════════╗
║         HONEYPOT SYSTEM — Main Application           ║
║         Cybersecurity Final Year Project             ║
╚══════════════════════════════════════════════════════╝

HOW TO RUN:
    pip install flask
    python app.py

Then open browser:
    Honeypot (fake login): http://localhost:5000
    Dashboard:             http://localhost:5000/dashboard
    Simulate attack:       http://localhost:5000/simulate
"""

from flask import Flask, render_template, request, jsonify, redirect, url_for
import json
import os
import datetime
import threading
import time
import random
import smtplib
from email.mime.text import MIMEText

app = Flask(__name__)

# ─── Config ───────────────────────────────────────────────────────────────────
LOG_FILE = "logs/attack_log.json"

# Email config (optional — fill to enable real email alerts)
EMAIL_ENABLED  = False          # Set True and fill below to get real emails
EMAIL_FROM     = "your_email@gmail.com"
EMAIL_TO       = "your_email@gmail.com"
EMAIL_PASSWORD = "your_app_password"   # Gmail App Password

os.makedirs("logs", exist_ok=True)
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w") as f:
        json.dump([], f)

# ─── Helpers ──────────────────────────────────────────────────────────────────

def load_logs():
    try:
        with open(LOG_FILE, "r") as f:
            return json.load(f)
    except:
        return []

def save_log(entry):
    logs = load_logs()
    logs.insert(0, entry)          # newest first
    logs = logs[:200]              # keep last 200
    with open(LOG_FILE, "w") as f:
        json.dump(logs, f, indent=2)

def make_log(ip, username, password, attack_type, status, port=80, extra=""):
    """Create a structured attack log entry."""
    now = datetime.datetime.now()
    entry = {
        "id":          len(load_logs()) + 1,
        "timestamp":   now.strftime("%Y-%m-%d %H:%M:%S"),
        "date":        now.strftime("%d %b %Y"),
        "time":        now.strftime("%H:%M:%S"),
        "ip":          ip,
        "username":    username,
        "password":    password,
        "attack_type": attack_type,
        "port":        port,
        "status":      status,          # CAPTURED / BLOCKED / PROBING
        "extra":       extra,
        "country":     get_fake_country(ip),
        "severity":    get_severity(attack_type),
    }
    save_log(entry)
    send_alert(entry)
    return entry

def get_fake_country(ip):
    """Map IP ranges to country for demo purposes."""
    if ip.startswith("192.168") or ip.startswith("127") or ip.startswith("10."):
        return "Local Network"
    table = {
        "1": "China", "2": "USA", "3": "Russia", "4": "Germany",
        "5": "Brazil", "6": "India", "7": "France", "8": "UK",
        "9": "Netherlands", "0": "Unknown",
    }
    return table.get(ip[0], "Unknown")

def get_severity(attack_type):
    high   = ["Brute Force", "SQL Injection", "Credential Stuffing", "Remote Code Execution"]
    medium = ["Port Scan", "Directory Traversal", "XSS Attempt"]
    if attack_type in high:   return "HIGH"
    if attack_type in medium: return "MEDIUM"
    return "LOW"

def send_alert(entry):
    """Send email alert (only if EMAIL_ENABLED = True)."""
    if not EMAIL_ENABLED:
        return
    try:
        subject = f"[HONEYPOT ALERT] {entry['attack_type']} from {entry['ip']}"
        body = f"""
HONEYPOT ATTACK DETECTED!
==========================
Time      : {entry['timestamp']}
IP Address: {entry['ip']}
Country   : {entry['country']}
Attack    : {entry['attack_type']}
Username  : {entry['username']}
Password  : {entry['password']}
Severity  : {entry['severity']}
Port      : {entry['port']}
==========================
        """
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"]    = EMAIL_FROM
        msg["To"]      = EMAIL_TO
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as s:
            s.login(EMAIL_FROM, EMAIL_PASSWORD)
            s.send_message(msg)
    except Exception as e:
        print(f"[EMAIL] Could not send: {e}")

# ─── FAKE LOGIN PAGE (Honeypot Trap) ──────────────────────────────────────────

@app.route("/", methods=["GET", "POST"])
def honeypot_login():
    """The fake login page — looks like a real server admin panel."""
    alert = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        ip       = request.headers.get("X-Forwarded-For", request.remote_addr)

        # Detect attack type
        sql_keywords = ["'", '"', "--", ";", "OR 1", "or 1", "DROP", "SELECT", "UNION"]
        if any(k in username or k in password for k in sql_keywords):
            attack_type = "SQL Injection"
        elif len(password) > 50:
            attack_type = "Credential Stuffing"
        else:
            attack_type = "Brute Force"

        entry = make_log(ip, username, password, attack_type, "CAPTURED", port=80)

        # Always show wrong password — never let attacker in!
        alert = "wrong"
        print(f"\n[🚨 HONEYPOT] {attack_type} from {ip} | User: {username} | Pass: {password}")

    return render_template("login.html", alert=alert)

# ─── DASHBOARD ────────────────────────────────────────────────────────────────

@app.route("/dashboard")
def dashboard():
    """Live attack monitoring dashboard."""
    return render_template("dashboard.html")

@app.route("/api/logs")
def api_logs():
    """API endpoint — returns latest logs as JSON."""
    logs = load_logs()
    total   = len(logs)
    high    = sum(1 for l in logs if l.get("severity") == "HIGH")
    medium  = sum(1 for l in logs if l.get("severity") == "MEDIUM")
    low     = sum(1 for l in logs if l.get("severity") == "LOW")

    # Count by attack type
    atypes = {}
    for l in logs:
        t = l.get("attack_type", "Unknown")
        atypes[t] = atypes.get(t, 0) + 1

    # Count by country
    countries = {}
    for l in logs:
        c = l.get("country", "Unknown")
        countries[c] = countries.get(c, 0) + 1

    # Last 20 for timeline
    timeline = []
    for l in logs[:20]:
        timeline.append({"time": l.get("time",""), "type": l.get("attack_type","")})

    return jsonify({
        "logs":      logs[:50],
        "stats": {
            "total": total, "high": high, "medium": medium, "low": low,
            "attack_types": atypes,
            "countries":    countries,
            "timeline":     timeline,
        }
    })

@app.route("/api/clear", methods=["POST"])
def clear_logs():
    with open(LOG_FILE, "w") as f:
        json.dump([], f)
    return jsonify({"status": "cleared"})

# ─── SIMULATE ATTACKS (for demo) ──────────────────────────────────────────────

FAKE_IPS = [
    "192.168.1.105", "45.33.32.156", "103.21.244.0",
    "185.220.101.45", "91.108.4.10",  "198.51.100.23",
    "203.0.113.42",   "1.2.3.4",      "5.188.210.33",
    "180.76.15.21",   "2.56.57.1",    "8.8.8.8",
]
FAKE_USERS = [
    "admin", "root", "administrator", "user", "test",
    "oracle", "postgres", "ubuntu", "pi", "guest",
    "Admin", "ROOT", "admin123", "superuser",
]
FAKE_PASSWORDS = [
    "123456", "password", "admin", "root", "12345678",
    "qwerty", "abc123", "letmein", "monkey", "1234567890",
    "pass@123", "admin@123", "' OR '1'='1", "admin'--",
    "P@ssw0rd", "123456789", "iloveyou", "sunshine",
]
ATTACK_TYPES = [
    "Brute Force", "SQL Injection", "Port Scan",
    "Credential Stuffing", "Directory Traversal",
    "XSS Attempt", "Remote Code Execution",
]

@app.route("/simulate")
def simulate_page():
    """Page to trigger simulated attacks for demo."""
    return render_template("simulate.html")

@app.route("/api/simulate", methods=["POST"])
def simulate_attack():
    """Inject one fake attack into the log."""
    ip          = random.choice(FAKE_IPS)
    username    = random.choice(FAKE_USERS)
    password    = random.choice(FAKE_PASSWORDS)
    attack_type = random.choice(ATTACK_TYPES)

    # SQL injection if password contains quotes
    if "'" in password or "--" in password:
        attack_type = "SQL Injection"

    entry = make_log(ip, username, password, attack_type, "CAPTURED",
                     port=random.choice([22, 80, 443, 3306, 8080, 21, 23]))
    return jsonify({"status": "ok", "entry": entry})

@app.route("/api/simulate/burst", methods=["POST"])
def simulate_burst():
    """Inject 10 attacks at once."""
    entries = []
    for _ in range(10):
        ip          = random.choice(FAKE_IPS)
        username    = random.choice(FAKE_USERS)
        password    = random.choice(FAKE_PASSWORDS)
        attack_type = random.choice(ATTACK_TYPES)
        if "'" in password or "--" in password:
            attack_type = "SQL Injection"
        entry = make_log(ip, username, password, attack_type, "CAPTURED",
                         port=random.choice([22, 80, 443, 3306, 8080]))
        entries.append(entry)
        time.sleep(0.05)
    return jsonify({"status": "ok", "count": len(entries)})

# ─── RUN ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════╗
║           🍯  HONEYPOT SYSTEM — STARTED                  ║
╠══════════════════════════════════════════════════════════╣
║  Fake Login  →  http://localhost:5000                    ║
║  Dashboard   →  http://localhost:5000/dashboard          ║
║  Simulate    →  http://localhost:5000/simulate           ║
╚══════════════════════════════════════════════════════════╝
    """)
    app.run(debug=True, port=5000, use_reloader=False)
