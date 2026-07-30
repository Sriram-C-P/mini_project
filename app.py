import os
import sys
import sqlite3
import datetime
from urllib.parse import urlparse, urldefrag
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "ml"))
from feature_extractor import scan_url, is_public_ip

app = Flask(__name__, static_folder="frontend", static_url_path="")
CORS(app)

DB_FILE = os.path.join(os.path.dirname(__file__), "scan_logs.db")
ADMIN_SECRET_KEY = os.getenv("ADMIN_SECRET_KEY", "phishguard-admin-secret-key-123")

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        c.execute("""
            CREATE TABLE IF NOT EXISTS scan_logs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                url         TEXT    NOT NULL,
                label       TEXT    NOT NULL,
                risk_score  REAL    NOT NULL,
                confidence  REAL    NOT NULL,
                scanned_at  TEXT    NOT NULL
            )
        """)
        conn.commit()

def log_scan(url, label, risk_score, confidence):
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        c.execute(
            "INSERT INTO scan_logs (url, label, risk_score, confidence, scanned_at) VALUES (?,?,?,?,?)",
            (url, label, risk_score, confidence, datetime.datetime.utcnow().isoformat())
        )
        conn.commit()

def sanitize_url(raw_url):
    """Strips query parameters & sensitive hash tokens for privacy."""
    clean_url, _ = urldefrag(raw_url)
    parsed = urlparse(clean_url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True)
    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' in request body"}), 400

    raw_url = data["url"].strip()
    if not raw_url:
        return jsonify({"error": "URL cannot be empty"}), 400

    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url

    clean_url = sanitize_url(raw_url)
    hostname = urlparse(clean_url).netloc

    # Strict SSRF Gatekeeper
    if not is_public_ip(hostname):
        return jsonify({"error": "Scanning internal/private network addresses is forbidden"}), 400

    try:
        result = scan_url(clean_url, fetch_html=data.get("fetch_html", True), skip_whois=data.get("skip_whois", False))
        if "error" in result:
            return jsonify(result), 500

        log_scan(
            url=result["url"],
            label=result["label"],
            risk_score=result["risk_score"],
            confidence=result["confidence"],
        )
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/history", methods=["GET"])
def api_history():
    with sqlite3.connect(DB_FILE) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM scan_logs ORDER BY id DESC LIMIT 50")
        rows = [dict(row) for row in c.fetchall()]
    return jsonify(rows), 200

@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    auth_header = request.headers.get("X-Admin-Key", "")
    if auth_header != ADMIN_SECRET_KEY:
        return jsonify({"error": "Unauthorized deletion request"}), 403

    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        c.execute("DELETE FROM scan_logs")
        conn.commit()
    return jsonify({"status": "success", "message": "History cleared"}), 200

@app.route("/api/stats", methods=["GET"])
def api_stats():
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM scan_logs")
        total = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM scan_logs WHERE label='PHISHING'")
        phishing = c.fetchone()[0]

    return jsonify({
        "total_scans": total,
        "phishing_detected": phishing,
        "legitimate": total - phishing,
        "phishing_rate": round(phishing / total * 100, 1) if total > 0 else 0
    }), 200

if __name__ == "__main__":
    init_db()
    app.run(debug=False, host="0.0.0.0", port=5000)