"""
BFDS FalconEye — Flask API (No-Auth / Testing Mode)
All endpoints are open — no JWT required.

Endpoints
─────────
POST  /api/auth/login
GET   /api/health
GET   /api/dashboard/summary
GET   /api/transactions          ?status=
GET   /api/transactions/audit-log
GET   /api/alerts                ?status= &type=
GET   /api/users                 ?status= &risk_profile=
GET   /api/cards                 ?type=   &status=
GET   /api/merchants             ?blacklisted=
GET   /api/devices               ?trusted=
GET   /api/locations
GET   /api/authentication        ?role=   &active=
GET   /api/auth/audit-log        ?status= &event_type=
GET   /api/reports/<report_type>
PUT   /api/<resource>/<rid>
POST  /api/<resource>
"""

import os
import datetime
import logging

import pyodbc
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from dotenv import load_dotenv

# ─────────────────────────────────────────────
# Config
# ─────────────────────────────────────────────
load_dotenv()

app = Flask(__name__)
CORS(app)   # Allow all origins (fine for local testing)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)

# Path to bfdsUI folder — adjust if your folder layout differs
UI_FOLDER = os.getenv("UI_FOLDER", os.path.join(os.path.dirname(__file__), "..", "bfdsUI"))

# ── Serve the HTML UI files directly from Flask ──────────────────────────────
# This makes the relative /api/ fetch() calls in login.html and app.html work
# without needing a separate web server.
@app.route("/")
def serve_login():
    return send_from_directory(UI_FOLDER, "login.html")

@app.route("/<path:filename>")
def serve_ui(filename):
    return send_from_directory(UI_FOLDER, filename)
# ─────────────────────────────────────────────────────────────────────────────

DB_DRIVER   = os.getenv("DB_DRIVER",   "{ODBC Driver 17 for SQL Server}")
DB_SERVER   = os.getenv("DB_SERVER",   "DESKTOP-8P0MR9D")
DB_NAME     = os.getenv("DB_NAME",     "bank_fraud_detection_db")
#DB_USER     = os.getenv("DB_USER",     "sa")
#DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_TRUSTED  = os.getenv("DB_TRUSTED",  "yes")   # "yes" = Windows Auth


# ─────────────────────────────────────────────
# Database helpers
# ─────────────────────────────────────────────
def get_conn():
    if DB_TRUSTED.lower() == "yes":
        conn_str = (
            "DRIVER={" + DB_DRIVER + "};"
            "SERVER=" + DB_SERVER + ";"
            "DATABASE=" + DB_NAME + ";"
            "Trusted_Connection=yes;"
            "TrustServerCertificate=yes;"
        )
    else:
        conn_str = (
            "DRIVER={" + DB_DRIVER + "};"
            "SERVER=" + DB_SERVER + ";"
            "DATABASE=" + DB_NAME + ";"
            "UID=" + DB_USER + ";"
            "PWD=" + DB_PASSWORD + ";"
            "TrustServerCertificate=yes;"
        )
    return pyodbc.connect(conn_str, timeout=10)


def query(sql: str, params: tuple = (), many: bool = True):
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        cols = [c[0] for c in cur.description]
        rows = cur.fetchall()
        result = [dict(zip(cols, row)) for row in rows]
        return result if many else (result[0] if result else None)
    finally:
        conn.close()


def execute(sql: str, params: tuple = ()):
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def log_auth_event(auth_id, employee_id, username_attempted, event_type, login_status, 
                   failure_reason=None, ip_address=None, geo_country=None, geo_city=None,
                   mfa_used=False, mfa_outcome=None, notes=None):
    """Insert a record into authentication_audit_log."""
    try:
        execute(
            """
            INSERT INTO dbo.authentication_audit_log 
            (auth_id, employee_id, username_attempted, event_type, login_status, 
             failure_reason, ip_address, geo_country, geo_city, mfa_used, mfa_outcome, 
             event_timestamp, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE(), ?)
            """,
            (auth_id, employee_id, username_attempted, event_type, login_status,
             failure_reason, ip_address, geo_country, geo_city, mfa_used, mfa_outcome, notes)
        )
    except Exception as e:
        log.error("Failed to log auth event: %s", e)


def to_json(rows):
    """Make datetime/date/decimal objects JSON-safe."""
    import json
    from decimal import Decimal
    def default(obj):
        if isinstance(obj, (datetime.datetime, datetime.date)):
            return obj.isoformat()
        if isinstance(obj, Decimal):
            return float(obj)
        raise TypeError
    return json.loads(json.dumps(rows, default=default))


# ─────────────────────────────────────────────
# Error handlers
# ─────────────────────────────────────────────
@app.errorhandler(404)
def not_found(_):
    return jsonify({"error": "Endpoint not found"}), 404

@app.errorhandler(500)
def server_error(exc):
    log.exception("Unhandled error")
    return jsonify({"error": str(exc)}), 500


# ─────────────────────────────────────────────
# Health
# ─────────────────────────────────────────────
@app.get("/api/health")
def health():
    try:
        get_conn().close()
        db_ok = True
    except Exception as exc:
        log.error("DB unreachable: %s", exc)
        db_ok = False
    return jsonify({
        "status":    "ok" if db_ok else "degraded",
        "db":        "connected" if db_ok else "unreachable",
        "timestamp": datetime.datetime.utcnow().isoformat(),
    })


# ─────────────────────────────────────────────
# Favicon (silence browser 404)
# ─────────────────────────────────────────────
@app.get("/favicon.ico")
def favicon():
    return "", 204  # No Content


# ─────────────────────────────────────────────
# Auth — login
# ─────────────────────────────────────────────
@app.post("/api/auth/login")
def auth_login():
    try:
        body     = request.get_json(force=True, silent=True) or {}
        username = (body.get("username") or "").strip()
        password = (body.get("password") or "")
        role_req = (body.get("role") or "").strip()

        if not username or not password:
            log_auth_event(
                auth_id=None, employee_id=None, username_attempted=username,
                event_type="login_failure", login_status="failure",
                failure_reason="missing_credentials", ip_address=request.remote_addr,
                notes="Username or password not provided"
            )
            return jsonify({"error": "username and password are required"}), 400

        # ── 1. Fetch record ───────────────────────────────────────────────
        try:
            rec = query(
                """
                SELECT auth_id, employee_id, username, password_hash,
                       role, is_active, failed_attempts, locked_until,
                       email, mfa_enabled, must_change_password
                FROM   dbo.authentication
                WHERE  username = ?
                """,
                (username,),
                many=False,
            )
        except Exception as dbe:
            log.exception("DB error during login query")
            return jsonify({"error": "Database error", "detail": str(dbe)}), 500

        if rec is None:
            log_auth_event(
                auth_id=None, employee_id=None, username_attempted=username,
                event_type="username_not_found", login_status="failure",
                failure_reason="username_not_found", ip_address=request.remote_addr,
                notes="Username not found in database"
            )
            return jsonify({"error": "Invalid username or password"}), 401

        # ── 2. Account checks ─────────────────────────────────────────────
        if not rec["is_active"]:
            log_auth_event(
                auth_id=rec["auth_id"], employee_id=rec["employee_id"], username_attempted=username,
                event_type="inactive_account", login_status="failure",
                failure_reason="account_deactivated", ip_address=request.remote_addr,
                notes="Account is deactivated"
            )
            return jsonify({"error": "Account is deactivated. Contact your administrator."}), 403

        locked = rec["locked_until"]
        if locked:
            # Strip timezone info so comparison never raises TypeError
            locked_naive = locked.replace(tzinfo=None) if getattr(locked, "tzinfo", None) else locked
            if datetime.datetime.utcnow() < locked_naive:
                log_auth_event(
                    auth_id=rec["auth_id"], employee_id=rec["employee_id"], username_attempted=username,
                    event_type="account_locked", login_status="failure",
                    failure_reason="account_locked", ip_address=request.remote_addr,
                    notes=f"Account locked until {locked_naive.strftime('%H:%M UTC')}"
                )
                return jsonify({"error": f"Account locked until {locked_naive.strftime('%H:%M UTC')}"}), 423

        if role_req and rec["role"] != role_req:
            log_auth_event(
                auth_id=rec["auth_id"], employee_id=rec["employee_id"], username_attempted=username,
                event_type="login_failure", login_status="failure",
                failure_reason="role_mismatch", ip_address=request.remote_addr,
                notes=f"Requested role {role_req} does not match user role {rec['role']}"
            )
            return jsonify({"error": "Invalid username or password"}), 401

        # ── 3. Password verification ──────────────────────────────────────
        stored_hash = (rec["password_hash"] or "").strip()
        ok = False

        if stored_hash.startswith("$2"):
            # Real bcrypt hash (starts with $2b$ or $2a$)
            try:
                import bcrypt
                ok = bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
            except Exception as bce:
                log.error("bcrypt error for %s: %s", username, bce)
                return jsonify({
                    "error": "Password check failed",
                    "detail": str(bce),
                    "hint": "Stored hash may be malformed. Check the authentication table."
                }), 500
        else:
            # Plain-text fallback for dev/test environments
            log.warning("Non-bcrypt hash for user %s — comparing as plain text (dev only)", username)
            ok = (password == stored_hash)

        if not ok:
            log_auth_event(
                auth_id=rec["auth_id"], employee_id=rec["employee_id"], username_attempted=username,
                event_type="login_failure", login_status="failure",
                failure_reason="invalid_password", ip_address=request.remote_addr,
                notes="Password verification failed"
            )
            return jsonify({"error": "Invalid username or password"}), 401

        # ── 4. Success ────────────────────────────────────────────────────
        try:
            execute(
                """UPDATE dbo.authentication
                   SET failed_attempts=0, locked_until=NULL, last_login_at=?
                   WHERE auth_id=?""",
                (datetime.datetime.utcnow(), rec["auth_id"]),
            )
        except Exception as ue:
            log.warning("Could not update last_login_at for %s: %s", username, ue)

        # Log successful login
        ip_address = request.remote_addr
        log_auth_event(
            auth_id=rec["auth_id"],
            employee_id=rec["employee_id"],
            username_attempted=username,
            event_type="login_success",
            login_status="success",
            ip_address=ip_address,
            geo_country="US",
            geo_city="Unknown",
            mfa_used=rec["mfa_enabled"],
            mfa_outcome="passed" if rec["mfa_enabled"] else "skipped",
            notes="Successful login"
        )

        dummy_token = f"test-token-{rec['auth_id']}-{rec['role']}"

        return jsonify({
            "success": True,
            "token": dummy_token,
            "role": rec["role"],
            "username": rec["username"],
            "employee_id": rec["employee_id"],
            "must_change_password": bool(rec["must_change_password"]),
            "mfa_required": False,  # Disabled for development
        })

    except Exception as exc:
        log.exception("Unexpected error in auth_login")
        return jsonify({"error": "Login failed", "detail": str(exc)}), 500


# ─────────────────────────────────────────────
# Dashboard
# ─────────────────────────────────────────────
@app.get("/api/dashboard/summary")
def dashboard_summary():
    row = query(
        """
        SELECT
            (SELECT COUNT(*) FROM transactions)                            AS total_transactions,
            (SELECT COUNT(*) FROM alerts WHERE alert_status = 'open')     AS open_alerts,
            (SELECT COUNT(*) FROM alerts)                                  AS total_alerts,
            (SELECT COUNT(*) FROM users WHERE account_status = 'active')  AS active_users,
            (SELECT COUNT(*) FROM users)                                   AS total_users,
            (SELECT COUNT(*) FROM merchants WHERE is_blacklisted = 1)     AS blacklisted_merchants,
            (SELECT ISNULL(SUM(transaction_amount),0)
             FROM transactions WHERE transaction_status='completed')       AS total_volume,
            (SELECT COUNT(*) FROM transactions
             WHERE transaction_status='reversed')                          AS reversed_count,
            (SELECT COUNT(*) FROM dbo.authentication WHERE is_active=1)   AS active_employees
        """,
        many=False,
    )
    return jsonify(to_json([row])[0])


# ─────────────────────────────────────────────
# Transactions
# ─────────────────────────────────────────────
@app.get("/api/transactions")
def get_transactions():
    status = request.args.get("status", "")
    where, params = ["1=1"], []
    if status:
        where.append("t.transaction_status = ?")
        params.append(status)

    rows = query(
        f"""
        SELECT t.transaction_id, t.user_id, t.card_id, t.merchant_id,
               m.merchant_name,
               t.transaction_amount, t.currency_code,
               t.merchant_country, t.customer_country, t.merchant_mcc,
               t.transaction_status, t.is_online,
               t.device_id, t.ip_address, t.latitude, t.longitude,
               t.transaction_timestamp
        FROM   transactions t
        JOIN   merchants    m ON m.merchant_id = t.merchant_id
        WHERE  {' AND '.join(where)}
        ORDER  BY t.transaction_timestamp DESC
        """,
        tuple(params),
    )
    return jsonify(to_json(rows))


@app.post("/api/transactions")
def create_transaction():
    data = request.get_json()
    required = ["card_id", "merchant_id", "user_id", "transaction_amount"]
    for field in required:
        if field not in data or data[field] is None or data[field] == "":
            return jsonify({"error": f"Missing required field: {field}"}), 400
    
    try:
        execute(
            """
            INSERT INTO transactions (card_id, merchant_id, user_id, transaction_amount, 
                                      currency_code, transaction_timestamp, merchant_country, 
                                      customer_country, merchant_mcc, transaction_status, 
                                      is_online, device_id, ip_address, latitude, longitude)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                data["card_id"],
                data["merchant_id"],
                data["user_id"],
                data["transaction_amount"],
                data.get("currency_code", "USD"),
                data.get("transaction_timestamp", datetime.datetime.utcnow()),
                data.get("merchant_country"),
                data.get("customer_country"),
                data.get("merchant_mcc"),
                data.get("transaction_status", "completed"),
                1 if data.get("is_online") else 0 if data.get("is_online") is not None else None,
                data.get("device_id"),
                data.get("ip_address"),
                data.get("latitude"),
                data.get("longitude")
            )
        )
        return jsonify({"success": True, "message": "Transaction created successfully"}), 201
    except Exception as e:
        log.error("Error creating transaction: %s", e)
        return jsonify({"error": "Failed to create transaction", "detail": str(e)}), 500


@app.get("/api/transactions/audit-log")
def get_txn_audit():
    rows = query(
        """
        SELECT audit_id, transaction_id, previous_status, new_status,
               changed_by, changed_at, change_reason
        FROM   transaction_audit_log
        ORDER  BY changed_at DESC
        """
    )
    return jsonify(to_json(rows))


# ─────────────────────────────────────────────
# Alerts
# ─────────────────────────────────────────────
@app.get("/api/alerts")
def get_alerts():
    status = request.args.get("status", "")
    atype  = request.args.get("type", "")
    where, params = ["1=1"], []
    if status: where.append("a.alert_status = ?"); params.append(status)
    if atype:  where.append("a.alert_type = ?");   params.append(atype)

    rows = query(
        f"""
        SELECT a.alert_id, a.transaction_id, a.card_id, a.user_id,
               u.first_name + ' ' + u.last_name AS user_name,
               a.alert_type, a.risk_score, a.alert_message,
               a.alert_status, a.investigation_notes,
               a.created_at, a.resolved_at
        FROM   alerts a
        JOIN   users  u ON u.user_id = a.user_id
        WHERE  {' AND '.join(where)}
        ORDER  BY a.created_at DESC
        """,
        tuple(params),
    )
    return jsonify(to_json(rows))


# ─────────────────────────────────────────────
# Users
# ─────────────────────────────────────────────
@app.get("/api/users")
def get_users():
    status = request.args.get("status", "")
    risk   = request.args.get("risk_profile", "")
    where, params = ["1=1"], []
    if status: where.append("account_status = ?"); params.append(status)
    if risk:   where.append("risk_profile = ?");   params.append(risk)

    rows = query(
        f"""
        SELECT user_id, first_name, last_name, email, phone,
               country_iso_code, risk_profile, account_status,
               account_created_at, registration_ip_address
        FROM   users
        WHERE  {' AND '.join(where)}
        ORDER  BY user_id
        """,
        tuple(params),
    )
    return jsonify(to_json(rows))


@app.post("/api/users")
def create_user():
    data = request.get_json()
    required = ["first_name", "last_name", "email", "phone", "country_iso_code", "registration_ip_address", "account_status", "risk_profile"]
    for field in required:
        if field not in data or not data[field]:
            return jsonify({"error": f"Missing required field: {field}"}), 400
    
    try:
        execute(
            """
            INSERT INTO users (first_name, last_name, email, phone, country_iso_code, 
                              registration_ip_address, account_status, risk_profile, account_created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE())
            """,
            (data["first_name"], data["last_name"], data["email"], data["phone"],
             data["country_iso_code"], data["registration_ip_address"],
             data["account_status"], data["risk_profile"])
        )
        return jsonify({"success": True, "message": "User created successfully"}), 201
    except Exception as e:
        log.error("Error creating user: %s", e)
        return jsonify({"error": "Failed to create user", "detail": str(e)}), 500


# ─────────────────────────────────────────────
# Cards
# ─────────────────────────────────────────────
@app.get("/api/cards")
def get_cards():
    ctype  = request.args.get("type", "")
    status = request.args.get("status", "")
    where, params = ["1=1"], []
    if ctype:  where.append("c.card_type = ?");   params.append(ctype)
    if status: where.append("c.card_status = ?"); params.append(status)

    rows = query(
        f"""
        SELECT c.card_id, c.user_id,
               u.first_name + ' ' + u.last_name AS cardholder_name,
               c.card_type, c.last_four_digits, c.card_status,
               c.expiry_date, c.issued_date,
               c.daily_limit, c.monthly_limit, c.reported_lost_at
        FROM   cards c
        JOIN   users u ON u.user_id = c.user_id
        WHERE  {' AND '.join(where)}
        ORDER  BY c.card_id
        """,
        tuple(params),
    )
    return jsonify(to_json(rows))


@app.post("/api/cards")
def create_card():
    data = request.get_json()
    required = ["user_id", "card_type", "last_four_digits", "expiry_date", "daily_limit", "monthly_limit"]
    for field in required:
        if field not in data or not data[field]:
            return jsonify({"error": f"Missing required field: {field}"}), 400
    
    try:
        # Generate a simple hash for card_number_hash (in production, use proper hashing)
        import hashlib
        card_number_hash = hashlib.sha256(f"{data['user_id']}-{data['last_four_digits']}".encode()).hexdigest()
        
        execute(
            """
            INSERT INTO cards (user_id, card_type, last_four_digits, card_status, 
                              expiry_date, issued_date, daily_limit, monthly_limit, card_number_hash)
            VALUES (?, ?, ?, 'active', ?, GETUTCDATE(), ?, ?, ?)
            """,
            (data["user_id"], data["card_type"], data["last_four_digits"],
             data["expiry_date"], data["daily_limit"], data["monthly_limit"], card_number_hash)
        )
        return jsonify({"success": True, "message": "Card created successfully"}), 201
    except Exception as e:
        log.error("Error creating card: %s", e)
        return jsonify({"error": "Failed to create card", "detail": str(e)}), 500


# ─────────────────────────────────────────────
# Merchants
# ─────────────────────────────────────────────
@app.get("/api/merchants")
def get_merchants():
    bl = request.args.get("blacklisted", "")
    where, params = ["1=1"], []
    if bl != "":
        where.append("is_blacklisted = ?")
        params.append(1 if bl.lower() in ("1", "true", "yes") else 0)

    rows = query(
        f"""
        SELECT merchant_id, merchant_name, merchant_category_code,
               mcc_description, country_iso_code, risk_score,
               is_blacklisted, fraud_report_count, created_at
        FROM   merchants
        WHERE  {' AND '.join(where)}
        ORDER  BY merchant_id
        """,
        tuple(params),
    )
    return jsonify(to_json(rows))


@app.post("/api/merchants")
def create_merchant():
    data = request.get_json()
    required = ["merchant_name", "merchant_category_code", "mcc_description", "country_iso_code", "risk_score"]
    for field in required:
        if field not in data or not data[field]:
            return jsonify({"error": f"Missing required field: {field}"}), 400
    
    try:
        execute(
            """
            INSERT INTO merchants (merchant_name, merchant_category_code, mcc_description, 
                                    country_iso_code, risk_score, is_blacklisted, fraud_report_count, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, GETUTCDATE())
            """,
            (data["merchant_name"], data["merchant_category_code"], data["mcc_description"],
             data["country_iso_code"], data["risk_score"], data.get("is_blacklisted", 0))
        )
        return jsonify({"success": True, "message": "Merchant created successfully"}), 201
    except Exception as e:
        log.error("Error creating merchant: %s", e)
        return jsonify({"error": "Failed to create merchant", "detail": str(e)}), 500


# ─────────────────────────────────────────────
# Devices
# ─────────────────────────────────────────────
@app.get("/api/devices")
def get_devices():
    trusted = request.args.get("trusted", "")
    where, params = ["1=1"], []
    if trusted != "":
        where.append("d.is_trusted = ?")
        params.append(1 if trusted.lower() in ("1", "true", "yes") else 0)

    rows = query(
        f"""
        SELECT d.device_id, d.user_id,
               u.first_name + ' ' + u.last_name AS user_name,
               d.device_type, d.device_name, d.os_type,
               d.first_seen, d.last_seen, d.is_trusted
        FROM   user_devices d
        JOIN   users        u ON u.user_id = d.user_id
        WHERE  {' AND '.join(where)}
        ORDER  BY d.last_seen DESC
        """,
        tuple(params),
    )
    return jsonify(to_json(rows))


@app.post("/api/devices")
def create_device():
    data = request.get_json()
    required = ["device_id", "user_id", "device_type", "device_name", "os_type"]
    for field in required:
        if field not in data or not data[field]:
            return jsonify({"error": f"Missing required field: {field}"}), 400
    
    try:
        execute(
            """
            INSERT INTO user_devices (device_id, user_id, device_type, device_name, 
                                      os_type, is_trusted, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, GETUTCDATE(), GETUTCDATE())
            """,
            (data["device_id"], data["user_id"], data["device_type"],
             data["device_name"], data["os_type"], data.get("is_trusted", 0))
        )
        return jsonify({"success": True, "message": "Device created successfully"}), 201
    except Exception as e:
        log.error("Error creating device: %s", e)
        return jsonify({"error": "Failed to create device", "detail": str(e)}), 500


# ─────────────────────────────────────────────
# Known Locations
# ─────────────────────────────────────────────
@app.get("/api/locations")
def get_locations():
    rows = query(
        """
        SELECT l.location_id, l.user_id,
               u.first_name + ' ' + u.last_name AS user_name,
               l.city, l.country_iso_code,
               l.latitude, l.longitude,
               l.frequency_count, l.last_transaction_at
        FROM   user_known_locations l
        JOIN   users                u ON u.user_id = l.user_id
        ORDER  BY l.user_id, l.frequency_count DESC
        """
    )
    return jsonify(to_json(rows))


@app.post("/api/locations")
def create_location():
    data = request.get_json()
    required = ["user_id", "city", "country_iso_code", "latitude", "longitude"]
    for field in required:
        if field not in data or not data[field]:
            return jsonify({"error": f"Missing required field: {field}"}), 400
    
    try:
        execute(
            """
            INSERT INTO user_known_locations (user_id, city, country_iso_code, 
                                             latitude, longitude, frequency_count, last_transaction_at)
            VALUES (?, ?, ?, ?, ?, 1, GETUTCDATE())
            """,
            (data["user_id"], data["city"], data["country_iso_code"],
             data["latitude"], data["longitude"])
        )
        return jsonify({"success": True, "message": "Location created successfully"}), 201
    except Exception as e:
        log.error("Error creating location: %s", e)
        return jsonify({"error": "Failed to create location", "detail": str(e)}), 500


# ─────────────────────────────────────────────
# Authentication (employee accounts)
# ─────────────────────────────────────────────
@app.get("/api/authentication")
def get_authentication():
    role   = request.args.get("role", "")
    active = request.args.get("active", "")
    where, params = ["1=1"], []
    if role:    where.append("role = ?");     params.append(role)
    if active != "":
        where.append("is_active = ?")
        params.append(1 if active.lower() in ("1", "true", "yes") else 0)

    rows = query(
        f"""
        SELECT auth_id, employee_id, username, role,
               is_active, email, phone, mfa_enabled,
               failed_attempts, locked_until,
               last_login_at, last_login_ip,
               must_change_password, password_changed_at,
               created_at
        FROM   dbo.authentication
        WHERE  {' AND '.join(where)}
        ORDER  BY auth_id
        """,
        tuple(params),
    )
    return jsonify(to_json(rows))


@app.post("/api/authentication")
def create_authentication():
    data = request.get_json()
    log.info("Received authentication data: %s", data)
    required = ["username", "password", "email", "phone", "role"]
    for field in required:
        if field not in data or not data[field]:
            return jsonify({"error": f"Missing required field: {field}"}), 400
    
    try:
        # Hash password with bcrypt
        import bcrypt
        password_hash = bcrypt.hashpw(data["password"].encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        
        # Auto-generate employee_id based on role
        role_code = {
            'super_admin': 'SA',
            'compliance_officer': 'CO',
            'bank_employee': 'BE'
        }.get(data['role'], 'XX')
        
        # Get next ID for this role - extract numeric part from existing IDs
        next_id_row = query(
            """
            SELECT MAX(CAST(SUBSTRING(employee_id, CHARINDEX('-', employee_id, 5) + 1, LEN(employee_id) - CHARINDEX('-', employee_id, 5)) AS INT)) AS max_id
            FROM dbo.authentication
            WHERE employee_id LIKE ?
            """,
            (f'EMP-{role_code}-%',),
            many=False
        )
        max_id = next_id_row['max_id'] if next_id_row and next_id_row['max_id'] else 0
        next_id = max_id + 1
        employee_id = f"EMP-{role_code}-{next_id:03d}"
        
        log.info("Inserting with params: employee_id=%s, username=%s, role=%s, email=%s, phone=%s, mfa_enabled=%s, must_change_password=%s",
                 employee_id, data["username"], data["role"], data["email"], data["phone"], 
                 data.get("mfa_enabled", 0), data.get("must_change_password", 1))
        
        execute(
            """
            INSERT INTO dbo.authentication (employee_id, username, password_hash, salt, role, 
                                            email, phone, mfa_enabled, must_change_password, 
                                            is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE())
            """,
            (employee_id, data["username"], password_hash, '', data["role"],
             data["email"], data["phone"], int(data.get("mfa_enabled", 0) or 0),
             int(data.get("must_change_password", 1) or 1), 1)
        )
        return jsonify({"success": True, "message": "Authentication record created successfully", "employee_id": employee_id}), 201
    except Exception as e:
        log.error("Error creating authentication: %s", e)
        return jsonify({"error": "Failed to create authentication record", "detail": str(e)}), 500


# ─────────────────────────────────────────────
# Auth Audit Log
# ─────────────────────────────────────────────
@app.get("/api/auth/audit-log")
def get_auth_audit():
    status     = request.args.get("status", "")
    event_type = request.args.get("event_type", "")
    where, params = ["1=1"], []
    if status:     where.append("login_status = ?"); params.append(status)
    if event_type: where.append("event_type = ?");   params.append(event_type)

    rows = query(
        f"""
        SELECT log_id, auth_id, employee_id, username_attempted,
               event_type, login_status, failure_reason,
               ip_address, geo_country, geo_city,
               mfa_used, mfa_outcome, event_timestamp, notes
        FROM   dbo.authentication_audit_log
        WHERE  {' AND '.join(where)}
        ORDER  BY event_timestamp DESC
        """,
        tuple(params),
    )
    return jsonify(to_json(rows))


# ─────────────────────────────────────────────
# Reports
# ─────────────────────────────────────────────
REPORTS = {
    "geo_impossibility": """
        SELECT a.alert_id, a.user_id,
               u.first_name+' '+u.last_name AS user_name,
               a.alert_type, a.risk_score, a.alert_message,
               a.alert_status, a.created_at
        FROM alerts a JOIN users u ON u.user_id=a.user_id
        WHERE a.alert_type='impossible_travel'
        ORDER BY a.created_at DESC
    """,
    "structuring": """
        SELECT a.alert_id, a.user_id,
               u.first_name+' '+u.last_name AS user_name,
               a.alert_type, a.risk_score, a.alert_message,
               a.alert_status, a.created_at
        FROM alerts a JOIN users u ON u.user_id=a.user_id
        WHERE a.alert_type='structuring_aml'
        ORDER BY a.created_at DESC
    """,
    "high_risk": """
        SELECT a.alert_id, a.user_id,
               u.first_name+' '+u.last_name AS user_name,
               a.alert_type, a.risk_score, a.alert_message,
               a.alert_status, a.created_at
        FROM alerts a JOIN users u ON u.user_id=a.user_id
        WHERE a.alert_type IN ('blacklisted_merchant','high_risk_mcc')
        ORDER BY a.risk_score DESC
    """,
    "open_alerts": """
        SELECT a.alert_id, a.user_id,
               u.first_name+' '+u.last_name AS user_name,
               a.alert_type, a.risk_score, a.alert_message, a.created_at
        FROM alerts a JOIN users u ON u.user_id=a.user_id
        WHERE a.alert_status='open'
        ORDER BY a.risk_score DESC
    """,
    "transaction_summary": """
        SELECT transaction_status,
               COUNT(*) AS count,
               SUM(transaction_amount) AS total_amount,
               AVG(transaction_amount) AS avg_amount,
               MAX(transaction_amount) AS max_amount
        FROM transactions
        GROUP BY transaction_status
    """,
    "high_risk_users": """
        SELECT u.user_id, u.first_name, u.last_name, u.email,
               u.risk_profile, u.account_status,
               COUNT(a.alert_id) AS alert_count
        FROM users u
        LEFT JOIN alerts a ON a.user_id=u.user_id
        WHERE u.risk_profile='high'
        GROUP BY u.user_id,u.first_name,u.last_name,u.email,u.risk_profile,u.account_status
        ORDER BY alert_count DESC
    """,
}

@app.get("/api/reports/<report_type>")
def get_report(report_type):
    sql = REPORTS.get(report_type)
    if not sql:
        return jsonify({"error": f"Unknown report '{report_type}'",
                        "available": list(REPORTS.keys())}), 404
    rows = query(sql)
    return jsonify({"report_type": report_type, "count": len(rows), "data": to_json(rows)})


# ─────────────────────────────────────────────
# Generic PUT & POST
# ─────────────────────────────────────────────
RESOURCE_MAP = {
    "transactions":   ("transactions",          "transaction_id"),
    "alerts":         ("alerts",                "alert_id"),
    "users":          ("users",                 "user_id"),
    "cards":          ("cards",                 "card_id"),
    "merchants":      ("merchants",             "merchant_id"),
    "devices":        ("user_devices",          "device_id"),
    "locations":      ("user_known_locations",  "location_id"),
    "authentication": ("dbo.authentication",    "auth_id"),
}

UPDATABLE_FIELDS = {
    "transactions":   {"transaction_status", "investigation_notes"},
    "alerts":         {"alert_status", "investigation_notes"},
    "users":          {"account_status", "risk_profile", "phone"},
    "cards":          {"card_status", "daily_limit", "monthly_limit", "reported_lost_at"},
    "merchants":      {"is_blacklisted", "risk_score", "fraud_report_count"},
    "devices":        {"is_trusted", "device_name"},
    "locations":      {"frequency_count", "last_transaction_at"},
    "authentication": {"is_active", "role", "failed_attempts", "locked_until", "must_change_password"},
}

@app.put("/api/<resource>/<rid>")
def update_resource(resource, rid):
    if resource not in RESOURCE_MAP:
        return jsonify({"error": f"Unknown resource '{resource}'"}), 404

    table, pk = RESOURCE_MAP[resource]
    allowed   = UPDATABLE_FIELDS.get(resource, set())
    body      = request.get_json(force=True, silent=True) or {}
    updates   = {k: v for k, v in body.items() if k in allowed}

    if not updates:
        return jsonify({"error": "No valid fields to update",
                        "updatable_fields": list(allowed)}), 400

    set_clause = ", ".join(f"{col}=?" for col in updates)
    rowcount   = execute(
        f"UPDATE {table} SET {set_clause} WHERE {pk}=?",
        tuple(updates.values()) + (rid,),
    )
    if rowcount == 0:
        return jsonify({"error": f"No record with {pk}={rid}"}), 404
    return jsonify({"message": "Updated", "fields": list(updates.keys())})


@app.post("/api/<resource>")
def create_resource(resource):
    if resource not in RESOURCE_MAP:
        return jsonify({"error": f"Unknown resource '{resource}'"}), 404

    table, pk = RESOURCE_MAP[resource]
    body      = request.get_json(force=True, silent=True) or {}
    if not body:
        return jsonify({"error": "Empty body"}), 400

    cols  = list(body.keys())
    vals  = list(body.values())
    ph    = ",".join(["?"] * len(cols))
    col_s = ",".join(cols)

    try:
        conn = get_conn()
        cur  = conn.cursor()
        cur.execute(
            f"INSERT INTO {table} ({col_s}) OUTPUT INSERTED.{pk} VALUES ({ph})",
            tuple(vals),
        )
        new_id = cur.fetchone()[0]
        conn.commit()
        conn.close()
    except pyodbc.IntegrityError as exc:
        return jsonify({"error": "Constraint violation", "detail": str(exc)}), 409
    except Exception as exc:
        log.exception("INSERT failed on %s", table)
        return jsonify({"error": str(exc)}), 500

    return jsonify({"message": "Created", pk: new_id}), 201


# ─────────────────────────────────────────────
# Run
# ─────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    log.info("BFDS API (no-auth mode) → http://localhost:%d", port)
    app.run(host="0.0.0.0", port=port, debug=True)