
import os
import sqlite3
import time
import json
import hashlib
import hmac
import struct
import secrets
from pathlib import Path
from datetime import datetime
from functools import wraps

import numpy as np
from flask import Flask, jsonify, render_template, request, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(
    os.environ.get(
        "FRAUDSHIELD_DB_PATH",
        str(BASE_DIR / "fraudshield.db")
    )
)
_secret_file = BASE_DIR / ".fraudshield_secret"

if os.environ.get("FRAUDSHIELD_SECRET_KEY"):
    app.secret_key = os.environ["FRAUDSHIELD_SECRET_KEY"]
else:
    if not _secret_file.exists():
        _secret_file.write_text(secrets.token_hex(32), encoding="utf-8")
    app.secret_key = _secret_file.read_text(encoding="utf-8").strip()

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

PRIMARY_DEVICE = "PHONE-IN-9941-PRIMARY"
HOME_CITY = "Mumbai"
SECRET_SEED = hashlib.sha256(app.secret_key.encode()).digest()


# =========================================================
# DATABASE
# =========================================================

def get_db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def columns(cur, table):
    return {
        r["name"]
        for r in cur.execute(f"PRAGMA table_info({table})").fetchall()
    }


def initialize_database():
    c = get_db()
    q = c.cursor()

    q.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    q.execute("""
        CREATE TABLE IF NOT EXISTS user_profile (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bound_device_id TEXT,
            safe_limit REAL DEFAULT 10000,
            avg_spend REAL DEFAULT 650,
            home_city TEXT DEFAULT 'Mumbai',
            total_saved REAL DEFAULT 0,
            false_positives INTEGER DEFAULT 0,
            total_alerts INTEGER DEFAULT 0
        )
    """)

    q.execute("""
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            amount REAL,
            recipient TEXT,
            is_new_recipient INTEGER,
            hour INTEGER,
            city TEXT,
            device_id TEXT,
            tx_velocity INTEGER,
            risk_score INTEGER,
            tier TEXT,
            status TEXT,
            reasons TEXT,
            latency_ms REAL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    q.execute("""
        CREATE TABLE IF NOT EXISTS payment_intents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL UNIQUE,
            status TEXT NOT NULL,
            provider_name TEXT NOT NULL DEFAULT 'DEMO_ONLY',
            provider_reference TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(transaction_id) REFERENCES transactions(id)
        )
    """)

    q.execute("""
        CREATE TABLE IF NOT EXISTS bank_links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            provider_label TEXT NOT NULL,
            account_hint TEXT,
            status TEXT NOT NULL DEFAULT 'PENDING_PROVIDER',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # Existing database migrations
    if "user_id" not in columns(q, "user_profile"):
        q.execute(
            "ALTER TABLE user_profile ADD COLUMN user_id INTEGER REFERENCES users(id)"
        )

    if "user_id" not in columns(q, "transactions"):
        q.execute(
            "ALTER TABLE transactions ADD COLUMN user_id INTEGER REFERENCES users(id)"
        )

    payment_columns = columns(q, "payment_intents")

    if "emergency_passkey_hash" not in payment_columns:
        q.execute("""
            ALTER TABLE payment_intents
            ADD COLUMN emergency_passkey_hash TEXT
        """)

    if "emergency_passkey_expires" not in payment_columns:
        q.execute("""
            ALTER TABLE payment_intents
            ADD COLUMN emergency_passkey_expires REAL
        """)

    if "emergency_attempts" not in payment_columns:
        q.execute("""
            ALTER TABLE payment_intents
            ADD COLUMN emergency_attempts INTEGER DEFAULT 0
        """)

    # Exact recipient whitelist. Do not treat a merchant as verified
    # merely because its name contains "hospital" or "medical".
    q.execute("""
        CREATE TABLE IF NOT EXISTS verified_merchants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL UNIQUE,
            category TEXT NOT NULL,
            label TEXT NOT NULL,
            verified INTEGER DEFAULT 1
        )
    """)

    # Optional demo whitelist configuration:
    # FRAUDSHIELD_VERIFIED_MERCHANTS=demo-hospital@fraudshield.test
    configured_merchants = os.environ.get(
        "FRAUDSHIELD_VERIFIED_MERCHANTS", ""
    )

    for vpa in configured_merchants.split(","):
        vpa = vpa.strip().lower()

        if vpa:
            q.execute("""
                INSERT OR IGNORE INTO verified_merchants
                (recipient, category, label, verified)
                VALUES (?, 'MEDICAL', 'Configured demo medical merchant', 1)
            """, (vpa,))

    if q.execute("SELECT COUNT(*) FROM user_profile").fetchone()[0] == 0:
        q.execute("""
            INSERT INTO user_profile (
                bound_device_id,
                safe_limit,
                avg_spend,
                home_city,
                total_saved,
                false_positives,
                total_alerts
            )
            VALUES (?, 10000, 650, ?, 0, 0, 0)
        """, (PRIMARY_DEVICE, HOME_CITY))

    c.commit()
    c.close()


# =========================================================
# AUTHENTICATION
# =========================================================

def current_user_id():
    return session.get("user_id")


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user_id():
            return jsonify({"error": "Authentication required"}), 401

        return fn(*args, **kwargs)

    return wrapped


def profile_for(cur):
    return cur.execute(
        "SELECT * FROM user_profile WHERE user_id=?",
        (current_user_id(),)
    ).fetchone()


def ensure_profile(cur, uid):
    p = cur.execute(
        "SELECT id FROM user_profile WHERE user_id=?",
        (uid,)
    ).fetchone()

    if p:
        return

    cur.execute("""
        INSERT INTO user_profile (
            bound_device_id,
            safe_limit,
            avg_spend,
            home_city,
            total_saved,
            false_positives,
            total_alerts,
            user_id
        )
        VALUES (?, 10000, 650, ?, 0, 0, 0, ?)
    """, (PRIMARY_DEVICE, HOME_CITY, uid))


def update_average(cur, amount, factor):
    p = profile_for(cur)

    if p:
        avg = round(
            p["avg_spend"] * (1 - factor) + amount * factor,
            2
        )

        cur.execute(
            "UPDATE user_profile SET avg_spend=? WHERE user_id=?",
            (avg, current_user_id())
        )


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/health")
def health():
    return jsonify({
        "status": "running",
        "application": "FraudShield Pay",
        "database": DB_PATH.exists(),
        "provider": "DEMO_ADAPTER"
    })


@app.route("/api/auth/me")
def auth_me():
    uid = current_user_id()

    if not uid:
        return jsonify({"authenticated": False})

    c = get_db()
    user = c.execute(
        "SELECT id,name,email FROM users WHERE id=?",
        (uid,)
    ).fetchone()

    p = profile_for(c.cursor())
    c.close()

    if not user:
        session.clear()
        return jsonify({"authenticated": False})

    return jsonify({
        "authenticated": True,
        "user": dict(user),
        "device_id": p["bound_device_id"] if p else PRIMARY_DEVICE
    })


@app.route("/api/auth/register", methods=["POST"])
def register():
    d = request.get_json(silent=True) or {}

    name = str(d.get("name", "")).strip()
    email = str(d.get("email", "")).strip().lower()
    password = d.get("password", "")

    if (
        len(name) < 2
        or len(name) > 80
        or "@" not in email
        or len(email) > 254
        or not isinstance(password, str)
        or len(password) < 10
    ):
        return jsonify({
            "error": "Enter a name, valid email, and password of at least 10 characters"
        }), 400

    c = get_db()
    q = c.cursor()

    try:
        q.execute("""
            INSERT INTO users(name,email,password_hash)
            VALUES(?,?,?)
        """, (name, email, generate_password_hash(password)))

        uid = q.lastrowid

        legacy = q.execute("""
            SELECT id FROM user_profile
            WHERE user_id IS NULL
            ORDER BY id LIMIT 1
        """).fetchone()

        if legacy:
            q.execute(
                "UPDATE user_profile SET user_id=? WHERE id=?",
                (uid, legacy["id"])
            )

            q.execute(
                "UPDATE transactions SET user_id=? WHERE user_id IS NULL",
                (uid,)
            )
        else:
            ensure_profile(q, uid)

        c.commit()
        session.clear()
        session["user_id"] = uid

        return jsonify({
            "message": "Account created",
            "authenticated": True,
            "user": {
                "id": uid,
                "name": name,
                "email": email
            }
        }), 201

    except sqlite3.IntegrityError:
        c.rollback()
        return jsonify({
            "error": "An account with this email already exists"
        }), 409

    finally:
        c.close()


@app.route("/api/auth/login", methods=["POST"])
def login():
    d = request.get_json(silent=True) or {}

    email = str(d.get("email", "")).strip().lower()
    password = d.get("password", "")

    c = get_db()
    u = c.execute(
        "SELECT * FROM users WHERE email=?",
        (email,)
    ).fetchone()

    if (
        not u
        or not isinstance(password, str)
        or not check_password_hash(u["password_hash"], password)
    ):
        c.close()
        return jsonify({"error": "Invalid email or password"}), 401

    q = c.cursor()
    ensure_profile(q, u["id"])

    c.commit()
    c.close()

    session.clear()
    session["user_id"] = u["id"]

    return jsonify({
        "message": "Logged in",
        "authenticated": True,
        "user": {
            "id": u["id"],
            "name": u["name"],
            "email": u["email"]
        }
    })


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "Logged out"})


# =========================================================
# SAFE CODE
# =========================================================

def safe_code_now():
    step = int(time.time() // 30)
    msg = struct.pack(">Q", step)

    digest = hmac.new(
        SECRET_SEED,
        msg,
        hashlib.sha1
    ).digest()

    off = digest[-1] & 15
    number = struct.unpack(">I", digest[off:off + 4])[0] & 0x7fffffff

    return str(number % 1000000).zfill(6), 30 - int(time.time() % 30)


def verify_safe_code(code):
    if (
        not isinstance(code, str)
        or len(code) != 6
        or not code.isdigit()
    ):
        return False

    current_step = int(time.time() // 30)

    for step in (-1, 0, 1):
        msg = struct.pack(">Q", current_step + step)

        digest = hmac.new(
            SECRET_SEED,
            msg,
            hashlib.sha1
        ).digest()

        off = digest[-1] & 15
        number = struct.unpack(">I", digest[off:off + 4])[0] & 0x7fffffff

        expected = str(number % 1000000).zfill(6)

        if hmac.compare_digest(code, expected):
            return True

    return False


@app.route("/api/safe-code", methods=["POST"])
@login_required
def safe_code():
    d = request.get_json(silent=True) or {}

    c = get_db()
    p = profile_for(c.cursor())

    if not p or d.get("device_id") != p["bound_device_id"]:
        c.close()

        return jsonify({
            "code": "LOCKED",
            "seconds_left": 0,
            "authorized": False
        }), 403

    code, seconds = safe_code_now()
    c.close()

    return jsonify({
        "code": code,
        "seconds_left": seconds,
        "authorized": True
    })


# =========================================================
# RISK DETECTION
# =========================================================

def train_model():
    rng = np.random.default_rng(42)

    amounts = np.clip(
        rng.normal(650, 350, 250),
        50,
        2200
    )

    hours = rng.integers(8, 22, 250)
    new_recipient = rng.choice(
        [0, 1],
        250,
        p=[0.85, 0.15]
    )

    city = np.zeros(250)

    velocity = rng.choice(
        [1, 2],
        250,
        p=[0.85, 0.15]
    )

    data = np.column_stack((
        amounts,
        hours,
        new_recipient,
        city,
        velocity
    ))

    return {
        "mean": np.mean(data, axis=0),
        "std": np.maximum(np.std(data, axis=0), 1)
    }


MODEL = train_model()


def anomaly(features):
    deviations = np.abs(
        (
            np.array(features, dtype=float)
            - MODEL["mean"]
        ) / MODEL["std"]
    )

    if np.sum(deviations >= 2) >= 2:
        points = min(
            28,
            max(14, int(np.max(deviations) * 7))
        )

        return points, [
            f"+{points} pts: Statistical detector flagged an unusual multi-factor pattern"
        ]

    return 0, []


def assess(amount, recipient, is_new, hour, city, device, velocity, p):
    score = 8
    reasons = []

    avg = max(float(p["avg_spend"]), 1)
    limit = float(p["safe_limit"])

    ratio = amount / avg

    if ratio >= 8:
        score += 34
        reasons.append(
            f"+34 pts: Amount is {ratio:.1f}x above average spending"
        )

    elif ratio >= 3:
        score += 18
        reasons.append(
            f"+18 pts: Amount is {ratio:.1f}x above average spending"
        )

    if amount > limit:
        score += 16
        reasons.append(
            f"+16 pts: Exceeds Safe Limit ₹{limit:.2f}"
        )

    if hour >= 23 or hour <= 5:
        score += 22
        reasons.append("+22 pts: Unusual late-night activity")

    if city.strip().lower() != p["home_city"].strip().lower():
        score += 20
        reasons.append(f"+20 pts: Unfamiliar location {city}")

    if velocity >= 3:
        score += 20
        reasons.append(
            f"+20 pts: Rapid activity ({velocity} transfers in 5 mins)"
        )

    if is_new:
        score += 10
        reasons.append("+10 pts: First-time recipient")

    points, explanation = anomaly([
        amount,
        hour,
        is_new,
        int(city.lower() != p["home_city"].lower()),
        velocity
    ])

    score += points
    reasons.extend(explanation)

    if device != p["bound_device_id"]:
        score = max(score + 35, 85)
        reasons.insert(0, "CRITICAL: Unrecognized device")

    score = int(min(100, max(1, score)))

    tier = (
        "LOW" if score <= 30
        else "MEDIUM" if score <= 70
        else "HIGH"
    )

    status = (
        "APPROVED" if tier == "LOW"
        else "HOLD_PHONE_CODE" if tier == "MEDIUM"
        else "BLOCKED_FRAUD"
    )

    return score, tier, status, reasons


def is_verified_essential_merchant(cur, recipient):
    recipient_lower = (recipient or "").strip().lower()

    medical_keywords = [
        "hospital",
        "medical",
        "clinic",
        "pharmacy",
        "apollo",
        "fortis"
    ]

    matched_keyword = next(
        (word for word in medical_keywords if word in recipient_lower),
        None
    )

    if matched_keyword:
        return {
            "category": "MEDICAL",
            "label": f"Medical merchant keyword: {matched_keyword}"
        }

    return None


def tx_stats(cur, recipient):
    existing = cur.execute("""
        SELECT COUNT(*)
        FROM transactions
        WHERE user_id=?
          AND LOWER(recipient)=LOWER(?)
          AND status IN ('APPROVED','SIMULATED_SUCCESS')
    """, (current_user_id(), recipient)).fetchone()[0]

    velocity = cur.execute("""
        SELECT COUNT(*)
        FROM transactions
        WHERE user_id=?
          AND created_at >= datetime('now','-5 minutes')
    """, (current_user_id(),)).fetchone()[0] + 1

    return int(existing == 0), velocity


def save_tx(cur, vals):
    cur.execute("""
        INSERT INTO transactions (
            amount,
            recipient,
            is_new_recipient,
            hour,
            city,
            device_id,
            tx_velocity,
            risk_score,
            tier,
            status,
            reasons,
            latency_ms,
            user_id
        )
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (*vals, current_user_id()))

    return cur.lastrowid


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/api/dashboard")
@login_required
def dashboard():
    c = get_db()

    p = profile_for(c.cursor())

    tx = c.execute("""
        SELECT *
        FROM transactions
        WHERE user_id=?
        ORDER BY id DESC
        LIMIT 8
    """, (current_user_id(),)).fetchall()

    c.close()

    return jsonify({
        "profile": dict(p) if p else {},
        "transactions": [dict(x) for x in tx]
    })


# =========================================================
# SAFE LIMIT AND FREEZE
# =========================================================

@app.route("/api/update-limit", methods=["POST"])
@login_required
def update_limit():
    d = request.get_json(silent=True) or {}

    try:
        limit = float(d.get("safe_limit"))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid safe limit"}), 400

    if (
        not np.isfinite(limit)
        or limit < 0
        or limit > 25000
        or limit % 500 != 0
    ):
        return jsonify({
            "error": "Limit must be ₹0–₹25,000 in ₹500 steps"
        }), 400

    c = get_db()

    c.execute("""
        UPDATE user_profile
        SET safe_limit=?
        WHERE user_id=?
    """, (limit, current_user_id()))

    c.commit()
    c.close()

    return jsonify({
        "message": "Safe Limit updated",
        "safe_limit": limit
    })


@app.route("/api/freeze", methods=["POST"])
@app.route("/api/emergency-freeze", methods=["POST"])
@login_required
def emergency_freeze():
    c = get_db()

    c.execute("""
        UPDATE user_profile
        SET safe_limit=0
        WHERE user_id=?
    """, (current_user_id(),))

    c.commit()
    c.close()

    return jsonify({
        "message": "Emergency freeze activated",
        "frozen": True,
        "safe_limit": 0
    })


@app.route("/api/unfreeze", methods=["POST"])
@login_required
def unfreeze():
    d = request.get_json(silent=True) or {}

    try:
        limit = float(d.get("safe_limit", 10000))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid Safe Limit"}), 400

    if not np.isfinite(limit) or limit < 500 or limit > 25000:
        return jsonify({"error": "Invalid Safe Limit"}), 400

    c = get_db()

    c.execute("""
        UPDATE user_profile
        SET safe_limit=?
        WHERE user_id=?
    """, (limit, current_user_id()))

    c.commit()
    c.close()

    return jsonify({
        "message": "Protection reactivated",
        "safe_limit": limit
    })


# =========================================================
# PAYMENT REVIEW
# =========================================================

@app.route("/api/payments/review", methods=["POST"])
@login_required
def review_payment():
    started = time.perf_counter()
    d = request.get_json(silent=True) or {}

    try:
        amount = float(d.get("amount"))
        recipient = str(d.get("recipient", "")).strip()
        city = str(d.get("city", HOME_CITY)).strip()
        device = str(d.get("device_id", "")).strip()

        if (
            not np.isfinite(amount)
            or amount <= 0
            or amount > 100000
            or not recipient
            or len(recipient) > 120
            or not city
            or len(city) > 80
            or not device
        ):
            raise ValueError()

    except (ValueError, TypeError, AttributeError):
        return jsonify({"error": "Invalid payment details"}), 400

    c = get_db()
    q = c.cursor()

    p = profile_for(q)

    if not p:
        c.close()
        return jsonify({"error": "Profile missing"}), 400

    if float(p["safe_limit"]) == 0:
        c.close()

        return jsonify({
            "error": "Emergency freeze is active. Payment review denied.",
            "frozen": True
        }), 403

    is_new, velocity = tx_stats(q, recipient)

    hour = datetime.now().hour

    score, tier, risk, reasons = assess(
        amount,
        recipient,
        is_new,
        hour,
        city,
        device,
        velocity,
        p
    )

        # =====================================================
    # HOSPITAL / MEDICAL EMERGENCY TRUST CREDIT
    # =====================================================

    merchant = is_verified_essential_merchant(q, recipient)

    if merchant and device == p["bound_device_id"]:
        score = max(1, score - 30)

        reasons.append(
            "-30 pts: Medical/hospital merchant "
            "(Emergency step-up instead of hard block)"
        )

        tier = (
            "LOW" if score <= 30
            else "MEDIUM" if score <= 70
            else "HIGH"
        )

        risk = (
            "APPROVED" if tier == "LOW"
            else "HOLD_PHONE_CODE" if tier == "MEDIUM"
            else "BLOCKED_FRAUD"
        )

    txstatus = (
        "AWAITING_USER_CONFIRMATION"
        if risk == "APPROVED"
        else risk
    )

    intent = (
        "AWAITING_USER_CONFIRMATION"
        if risk == "APPROVED"
        else "REQUIRES_VERIFICATION"
        if risk == "HOLD_PHONE_CODE"
        else "BLOCKED"
    )

    latency = (time.perf_counter() - started) * 1000

    if risk != "APPROVED":
        q.execute("""
            UPDATE user_profile
            SET total_alerts=total_alerts+1
            WHERE user_id=?
        """, (current_user_id(),))

    if risk == "BLOCKED_FRAUD":
        q.execute("""
            UPDATE user_profile
            SET total_saved=total_saved+?
            WHERE user_id=?
        """, (amount, current_user_id()))

    tid = save_tx(q, (
        amount,
        recipient,
        is_new,
        hour,
        city,
        device,
        velocity,
        score,
        tier,
        txstatus,
        json.dumps(reasons),
        latency
    ))

    q.execute("""
        INSERT INTO payment_intents(transaction_id,status)
        VALUES(?,?)
    """, (tid, intent))

    c.commit()
    c.close()

    return jsonify({
        "payment_id": tid,
        "risk_score": score,
        "risk_tier": tier,
        "risk_status": risk,
        "payment_status": intent,
        "reasons": reasons,
        "latency_ms": round(latency, 3),
        "provider": "DEMO_ONLY",
        "verified_merchant": bool(merchant),
        "message": (
            "Review and confirm this simulated payment."
            if intent == "AWAITING_USER_CONFIRMATION"
            else "Additional verification required."
            if intent == "REQUIRES_VERIFICATION"
            else "FraudShield blocked this simulated payment."
        )
    })


# =========================================================
# NORMAL SAFE CODE VERIFICATION
# =========================================================

@app.route("/api/verify-code", methods=["POST"])
@login_required
def verify_code():
    d = request.get_json(silent=True) or {}

    try:
        tid = int(d.get("transaction_id"))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid transaction ID"}), 400

    c = get_db()
    q = c.cursor()
    p = profile_for(q)

    if not p or d.get("device_id") != p["bound_device_id"]:
        c.close()
        return jsonify({"error": "Unrecognized device"}), 403

    tx = q.execute("""
        SELECT *
        FROM transactions
        WHERE id=? AND user_id=?
    """, (tid, current_user_id())).fetchone()

    if not tx:
        c.close()
        return jsonify({
            "error": "Transaction not found"
        }), 404

    if tx["status"] != "HOLD_PHONE_CODE":
        actual_status = tx["status"]
        c.close()

        return jsonify({
            "error": "Transaction is not awaiting verification",
            "transaction_id": tid,
            "actual_status": actual_status,
            "actual_status": actual_status,
            "actual_status": actual_status,
            "expected_status": "HOLD_PHONE_CODE"
        }), 400

    if (
        tx["device_id"] != p["bound_device_id"]
        or not verify_safe_code(d.get("code"))
    ):
        c.close()
        return jsonify({
            "error": "Invalid Safe Code or device"
        }), 403

    q.execute("""
        UPDATE transactions
        SET status='APPROVED'
        WHERE id=? AND user_id=?
    """, (tid, current_user_id()))

    q.execute("""
        UPDATE payment_intents
        SET status='READY_FOR_CONFIRMATION',
            updated_at=CURRENT_TIMESTAMP
        WHERE transaction_id=?
    """, (tid,))

    update_average(q, tx["amount"], 0.15)

    c.commit()
    c.close()

    return jsonify({
        "message": "Transaction verified. Confirm the simulated payment."
    })


# =========================================================
# EMERGENCY PASSKEY OVERRIDE
# =========================================================

@app.route("/api/emergency-passkey", methods=["POST"])
@login_required
def create_emergency_passkey():
    d = request.get_json(silent=True) or {}

    try:
        tid = int(d.get("transaction_id"))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid transaction ID"}), 400

    c = get_db()
    q = c.cursor()
    p = profile_for(q)

    if not p or d.get("device_id") != p["bound_device_id"]:
        c.close()
        return jsonify({"error": "Primary device verification failed"}), 403

    tx = q.execute("""
        SELECT *
        FROM transactions
        WHERE id=? AND user_id=?
    """, (tid, current_user_id())).fetchone()

    if not tx or tx["status"] != "BLOCKED_FRAUD":
        c.close()
        return jsonify({
            "error": "Emergency override only applies to blocked transactions"
        }), 400

    if tx["device_id"] != p["bound_device_id"]:
        c.close()
        return jsonify({
            "error": "Transaction was not initiated from the bound device"
        }), 403

    passkey = str(secrets.randbelow(90000000) + 10000000)

    q.execute("""
        UPDATE payment_intents
        SET emergency_passkey_hash=?,
            emergency_passkey_expires=?,
            emergency_attempts=0,
            updated_at=CURRENT_TIMESTAMP
        WHERE transaction_id=?
    """, (
        generate_password_hash(passkey),
        time.time() + 180,
        tid
    ))

    c.commit()
    c.close()

    # Demo-only: returning the passkey to the same browser is not
    # a secure second authentication channel.
    return jsonify({
        "message": "Temporary emergency passkey generated",
        "passkey": passkey,
        "expires_in": 180,
        "demo_only": True
    })


@app.route("/api/emergency-override", methods=["POST"])
@login_required
def emergency_override():
    d = request.get_json(silent=True) or {}

    try:
        tid = int(d.get("transaction_id"))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid transaction ID"}), 400

    code = d.get("code")
    passkey = d.get("passkey")

    if not isinstance(passkey, str) or len(passkey) != 8 or not passkey.isdigit():
        return jsonify({"error": "Invalid emergency passkey"}), 400

    c = get_db()
    q = c.cursor()
    p = profile_for(q)

    if not p or d.get("device_id") != p["bound_device_id"]:
        c.close()
        return jsonify({"error": "Primary device verification failed"}), 403

    tx = q.execute("""
        SELECT *
        FROM transactions
        WHERE id=? AND user_id=?
    """, (tid, current_user_id())).fetchone()

    if not tx or tx["status"] != "BLOCKED_FRAUD":
        c.close()
        return jsonify({"error": "Transaction is not blocked"}), 400

    if tx["device_id"] != p["bound_device_id"]:
        c.close()
        return jsonify({"error": "Transaction device mismatch"}), 403

    intent = q.execute("""
        SELECT *
        FROM payment_intents
        WHERE transaction_id=?
    """, (tid,)).fetchone()

    if not intent or not intent["emergency_passkey_hash"]:
        c.close()
        return jsonify({"error": "Generate an emergency passkey first"}), 400

    if int(intent["emergency_attempts"] or 0) >= 5:
        c.close()
        return jsonify({"error": "Emergency verification locked"}), 429

    if (
        not intent["emergency_passkey_expires"]
        or time.time() > intent["emergency_passkey_expires"]
    ):
        c.close()
        return jsonify({"error": "Emergency passkey expired"}), 403

    code_valid = verify_safe_code(code)

    passkey_valid = check_password_hash(
        intent["emergency_passkey_hash"],
        passkey
    )

    if not code_valid or not passkey_valid:
        q.execute("""
            UPDATE payment_intents
            SET emergency_attempts=emergency_attempts+1
            WHERE transaction_id=?
        """, (tid,))

        c.commit()
        c.close()

        return jsonify({
            "error": "Safe Code or emergency passkey is incorrect"
        }), 403

    q.execute("""
        UPDATE transactions
        SET status='APPROVED'
        WHERE id=? AND user_id=?
    """, (tid, current_user_id()))

    q.execute("""
        UPDATE payment_intents
        SET status='READY_FOR_CONFIRMATION',
            emergency_passkey_hash=NULL,
            emergency_passkey_expires=NULL,
            updated_at=CURRENT_TIMESTAMP
        WHERE transaction_id=?
    """, (tid,))

    update_average(q, tx["amount"], 0.15)

    c.commit()
    c.close()

    return jsonify({
        "message": "Emergency verification successful. Confirm the simulated payment.",
        "payment_status": "READY_FOR_CONFIRMATION"
    })


# =========================================================
# PAYMENT CONFIRMATION
# =========================================================

@app.route("/api/payments/<int:payment_id>/confirm", methods=["POST"])
@login_required
def confirm_payment(payment_id):
    d = request.get_json(silent=True) or {}

    c = get_db()
    q = c.cursor()
    p = profile_for(q)

    if not p or d.get("device_id") != p["bound_device_id"]:
        c.close()
        return jsonify({
            "error": "Unrecognized device. Confirmation denied."
        }), 403

    if float(p["safe_limit"]) == 0:
        c.close()
        return jsonify({"error": "Emergency freeze is active"}), 403

    row = q.execute("""
        SELECT
            p.status,
            t.amount,
            t.status AS transaction_status
        FROM payment_intents p
        JOIN transactions t ON t.id=p.transaction_id
        WHERE p.transaction_id=? AND t.user_id=?
    """, (payment_id, current_user_id())).fetchone()

    if not row:
        c.close()
        return jsonify({"error": "Payment not found"}), 404

    if row["status"] not in (
        "AWAITING_USER_CONFIRMATION",
        "READY_FOR_CONFIRMATION"
    ):
        c.close()
        return jsonify({
            "error": "Payment cannot be confirmed",
            "payment_status": row["status"]
        }), 400

    q.execute("""
        UPDATE payment_intents
        SET status='SIMULATED_SUCCESS',
            updated_at=CURRENT_TIMESTAMP
        WHERE transaction_id=?
    """, (payment_id,))

    q.execute("""
        UPDATE transactions
        SET status='SIMULATED_SUCCESS'
        WHERE id=? AND user_id=?
    """, (payment_id, current_user_id()))

    update_average(q, row["amount"], 0.15)

    c.commit()
    c.close()

    return jsonify({
        "payment_id": payment_id,
        "payment_status": "SIMULATED_SUCCESS",
        "provider": "DEMO_ONLY",
        "message": "Demo payment completed. No real money was transferred."
    })


@app.route("/api/payments/<int:payment_id>")
@login_required
def payment_status(payment_id):
    c = get_db()

    row = c.execute("""
        SELECT
            p.transaction_id AS payment_id,
            p.status,
            p.provider_name,
            p.provider_reference,
            p.created_at,
            p.updated_at,
            t.amount,
            t.recipient,
            t.risk_score,
            t.tier
        FROM payment_intents p
        JOIN transactions t ON t.id=p.transaction_id
        WHERE p.transaction_id=? AND t.user_id=?
    """, (payment_id, current_user_id())).fetchone()

    c.close()

    if not row:
        return jsonify({"error": "Payment not found"}), 404

    return jsonify(dict(row))


# =========================================================
# TRANSACTION HISTORY
# =========================================================

@app.route("/api/transactions")
@login_required
def transactions():
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(
            50,
            max(1, int(request.args.get("limit", 10)))
        )
    except ValueError:
        return jsonify({"error": "Invalid pagination"}), 400

    search = str(request.args.get("q", "")).strip()
    status = str(request.args.get("status", "")).strip()

    conditions = ["user_id=?"]
    params = [current_user_id()]

    if search:
        conditions.append("LOWER(recipient) LIKE LOWER(?)")
        params.append(f"%{search}%")

    if status and status.upper() != "ALL":
        conditions.append("status=?")
        params.append(status.upper())

    where = " AND ".join(conditions)

    c = get_db()

    total = c.execute(
        f"SELECT COUNT(*) FROM transactions WHERE {where}",
        params
    ).fetchone()[0]

    rows = c.execute(
        f"""
        SELECT *
        FROM transactions
        WHERE {where}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
        """,
        (*params, per_page, (page - 1) * per_page)
    ).fetchall()

    c.close()

    return jsonify({
        "transactions": [dict(x) for x in rows],
        "page": page,
        "limit": per_page,
        "total": total,
        "pages": (total + per_page - 1) // per_page
    })


# =========================================================
# USER FEEDBACK
# =========================================================

@app.route("/api/feedback", methods=["POST"])
@login_required
def feedback():
    d = request.get_json(silent=True) or {}

    try:
        tid = int(d.get("transaction_id"))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid transaction ID"}), 400

    action = d.get("action")

    if action not in ("legit", "fraud"):
        return jsonify({"error": "Invalid feedback action"}), 400

    c = get_db()
    q = c.cursor()

    tx = q.execute("""
        SELECT *
        FROM transactions
        WHERE id=? AND user_id=?
    """, (tid, current_user_id())).fetchone()

    if not tx or tx["status"] != "HOLD_PHONE_CODE":
        c.close()
        return jsonify({
            "error": "Pending transaction not found"
        }), 404

    if action == "legit":
        q.execute("""
            UPDATE transactions
            SET status='APPROVED'
            WHERE id=? AND user_id=?
        """, (tid, current_user_id()))

        q.execute("""
            UPDATE payment_intents
            SET status='READY_FOR_CONFIRMATION',
                updated_at=CURRENT_TIMESTAMP
            WHERE transaction_id=?
        """, (tid,))

        update_average(q, tx["amount"], 0.30)

        q.execute("""
            UPDATE user_profile
            SET false_positives=false_positives+1
            WHERE user_id=?
        """, (current_user_id(),))

        message = "Transaction approved. Feedback recorded."

    else:
        q.execute("""
            UPDATE transactions
            SET status='BLOCKED_FRAUD'
            WHERE id=? AND user_id=?
        """, (tid, current_user_id()))

        q.execute("""
            UPDATE user_profile
            SET safe_limit=0,
                total_saved=total_saved+?
            WHERE user_id=?
        """, (tx["amount"], current_user_id()))

        q.execute("""
            UPDATE payment_intents
            SET status='BLOCKED',
                updated_at=CURRENT_TIMESTAMP
            WHERE transaction_id=?
        """, (tid,))

        message = "Fraud marked. Emergency Safe Limit freeze activated."

    c.commit()
    c.close()

    return jsonify({"message": message})


# =========================================================
# BANK / UPI PROVIDER REQUESTS
# =========================================================

@app.route("/api/bank-links", methods=["GET", "POST"])
@login_required
def bank_links():
    c = get_db()
    q = c.cursor()

    if request.method == "GET":
        rows = q.execute("""
            SELECT
                id,
                provider_label,
                account_hint,
                status,
                created_at
            FROM bank_links
            WHERE user_id=?
            ORDER BY id DESC
        """, (current_user_id(),)).fetchall()

        c.close()

        return jsonify({
            "bank_links": [dict(x) for x in rows]
        })

    d = request.get_json(silent=True) or {}

    label = str(d.get("provider_label", "")).strip()
    hint = str(d.get("account_hint", "")).strip()

    if not label or len(label) > 80 or len(hint) > 40:
        c.close()
        return jsonify({
            "error": "Enter a provider label and optional masked account hint"
        }), 400

    q.execute("""
        INSERT INTO bank_links (
            user_id,
            provider_label,
            account_hint,
            status
        )
        VALUES (?, ?, ?, 'PENDING_PROVIDER')
    """, (
        current_user_id(),
        label,
        hint or None
    ))

    c.commit()
    c.close()

    return jsonify({
        "message": "Connection request saved. Live bank/UPI provider integration is not enabled.",
        "status": "PENDING_PROVIDER"
    }), 201


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

initialize_database()


# =========================================================
# START SERVER
# =========================================================

if __name__ == "__main__":
    print("FraudShield Pay starting on http://127.0.0.1:5000")
    print("Payment provider: DEMO_ONLY")

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )