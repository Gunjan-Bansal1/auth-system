import sqlite3
import os
from datetime import datetime, timedelta
import random
import bcrypt

DB_NAME = os.getenv("DB_PATH", "auth.db")


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


# ---------------- PASSWORD HELPERS ---------------- #

def hash_password(password: str) -> str:
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(
        plain_password.encode("utf-8"),
        hashed_password.encode("utf-8")
    )


# ---------------- USERS TABLE ---------------- #

def create_users_table():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL DEFAULT '',
        is_verified BOOLEAN DEFAULT 0
    )
    """)

    conn.commit()
    conn.close()


def insert_user(email, password):
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
        INSERT INTO users (email, password)
        VALUES (?, ?)
        """, (email, password))

        conn.commit()
        return {"status": "success"}

    except Exception as e:
        return {"status": "error", "message": str(e)}

    finally:
        conn.close()


def get_all_users():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT id, email, is_verified FROM users")
    rows = cursor.fetchall()

    conn.close()

    return [dict(row) for row in rows]


# ---------------- OTP TABLE ---------------- #

def create_otp_table():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS otp (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL,
      otp TEXT NOT NULL,
      expires_at DATETIME NOT NULL,
      attempts INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """)

    conn.commit()
    conn.close()


# ---------------- PASSWORD RESETS AUDIT TABLE ---------------- #

def create_password_resets_table():
    """
    Tracks every successful password reset.
    Used to enforce:
      - Max 10 resets per rolling 24-hour window
      - Minimum 2-hour cooldown between consecutive resets
    """
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS password_resets (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      email      TEXT NOT NULL,
      reset_at   DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """)

    conn.commit()
    conn.close()


def create_otp(email: str):
    """
    Deletes ALL previous OTPs for this email, then inserts exactly ONE new OTP.
    This eliminates the multiple-OTP confusion completely.
    Returns the OTP string on success, None on rate-limit.
    """
    email = email.strip().lower()
    conn = get_connection()
    cursor = conn.cursor()

    try:
        # Rate-limit: allow max 5 OTP requests per 10 minutes
        cursor.execute("""
        SELECT COUNT(*) as count FROM otp
        WHERE email = ?
        AND created_at >= datetime('now', '-10 minutes')
        """, (email,))

        result = cursor.fetchone()

        if result["count"] >= 5:
            return None

        # ✅ Delete ALL previous OTPs for this email before inserting a new one
        cursor.execute("DELETE FROM otp WHERE email = ?", (email,))

        # Generate new OTP
        otp = str(random.randint(100000, 999999))
        expires_at = datetime.now() + timedelta(minutes=5)

        cursor.execute("""
        INSERT INTO otp (email, otp, expires_at)
        VALUES (?, ?, ?)
        """, (email, otp, expires_at))

        conn.commit()
        return otp

    finally:
        conn.close()


# ---------------- VERIFY OTP ---------------- #

def verify_otp(email: str, user_otp: str):
    """
    Always compares against the SINGLE latest OTP row for this email.
    Increments attempts on the specific row by id (not all rows for email).
    Returns consistent {status, message} dict.
    """
    email = email.strip().lower()
    user_otp = user_otp.strip()

    conn = get_connection()
    cursor = conn.cursor()

    try:
        # Fetch the latest OTP row with its id
        cursor.execute("""
        SELECT id, otp, expires_at, attempts FROM otp
        WHERE email = ?
        ORDER BY id DESC LIMIT 1
        """, (email,))

        row = cursor.fetchone()

        if not row:
            return {"status": "error", "message": "No OTP found. Please request a new one."}

        otp_id = row["id"]
        stored_otp = row["otp"]
        expires_at_str = row["expires_at"]
        attempts = row["attempts"]

        # Parse expires_at (SQLite stores as string)
        try:
            expires_at = datetime.fromisoformat(expires_at_str)
        except ValueError:
            expires_at = datetime.strptime(expires_at_str, "%Y-%m-%d %H:%M:%S.%f")

        # Check expiry
        if datetime.now() > expires_at:
            return {"status": "error", "message": "OTP expired. Please request a new one."}

        # Check max attempts
        if attempts >= 3:
            return {"status": "error", "message": "Too many attempts. Please request a new OTP."}

        # Wrong OTP — increment attempts on THIS specific row only
        if user_otp != stored_otp:
            cursor.execute("""
            UPDATE otp SET attempts = attempts + 1
            WHERE id = ?
            """, (otp_id,))
            conn.commit()
            remaining = 2 - attempts  # after this attempt
            return {
                "status": "error",
                "message": f"Invalid OTP. {remaining} attempt(s) remaining."
            }

        # ✅ OTP is correct — mark email as verified in users table
        cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
        existing_user = cursor.fetchone()

        if existing_user:
            cursor.execute("""
            UPDATE users SET is_verified = 1 WHERE email = ?
            """, (email,))
        else:
            # Create a placeholder user row; password will be set in /signup
            cursor.execute("""
            INSERT INTO users (email, password, is_verified)
            VALUES (?, '', 1)
            """, (email,))

        conn.commit()
        return {"status": "success", "message": "OTP verified successfully."}

    finally:
        conn.close()


# ---------------- SIGNUP ---------------- #

def set_user_password(email: str, password: str):
    email = email.strip().lower()

    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("SELECT is_verified FROM users WHERE email = ?", (email,))
        user = cursor.fetchone()

        if not user:
            return {"status": "error", "message": "User not found. Please complete OTP verification first."}

        if user["is_verified"] == 0:
            return {"status": "error", "message": "Email not verified. Please verify OTP first."}

        hashed_password = hash_password(password)

        cursor.execute("""
        UPDATE users SET password = ?
        WHERE email = ?
        """, (hashed_password, email))

        conn.commit()
        return {"status": "success", "message": "Account created successfully. You can now log in."}

    finally:
        conn.close()


# ---------------- LOGIN ---------------- #

def login_user(email: str, password: str):
    email = email.strip().lower()

    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
        SELECT email, password, is_verified FROM users
        WHERE email = ?
        """, (email,))

        user = cursor.fetchone()

        if not user:
            return {"status": "error", "message": "No account found with this email."}

        if user["is_verified"] == 0:
            return {"status": "error", "message": "Email not verified. Please verify your email first."}

        if not user["password"]:
            return {"status": "error", "message": "Account setup incomplete. Please set your password."}

        if not verify_password(password, user["password"]):
            return {"status": "error", "message": "Incorrect password."}

        return {"status": "success", "message": "Login successful."}

    finally:
        conn.close()


# ---------------- RESET PASSWORD ---------------- #

RESET_DAILY_LIMIT   = 10    # max resets per 24-hour window
RESET_COOLDOWN_HOURS = 2    # minimum hours between resets

def reset_password(email: str, new_password: str):
    """
    Resets the user's password with two hard constraints:
      1. No more than 10 resets within any rolling 24-hour window.
      2. At least 2 hours must pass since the last successful reset.
    """
    email = email.strip().lower()

    conn = get_connection()
    cursor = conn.cursor()

    try:
        # --- Verify user exists and is verified ---
        cursor.execute("SELECT id, is_verified FROM users WHERE email = ?", (email,))
        user = cursor.fetchone()

        if not user:
            return {"status": "error", "message": "No account found with this email."}

        if user["is_verified"] == 0:
            return {"status": "error", "message": "Email not verified."}

        # --- Constraint 1: Daily limit (rolling 24 hours) ---
        cursor.execute("""
        SELECT COUNT(*) AS count FROM password_resets
        WHERE email = ?
          AND reset_at >= datetime('now', '-24 hours')
        """, (email,))

        daily_count = cursor.fetchone()["count"]

        if daily_count >= RESET_DAILY_LIMIT:
            return {
                "status": "error",
                "message": f"Daily reset limit reached ({RESET_DAILY_LIMIT} resets per day). "
                           f"Try again after 24 hours."
            }

        # --- Constraint 2: 2-hour cooldown between resets ---
        cursor.execute("""
        SELECT reset_at FROM password_resets
        WHERE email = ?
        ORDER BY id DESC LIMIT 1
        """, (email,))

        last_reset_row = cursor.fetchone()

        if last_reset_row:
            try:
                last_reset = datetime.fromisoformat(last_reset_row["reset_at"])
            except ValueError:
                last_reset = datetime.strptime(last_reset_row["reset_at"], "%Y-%m-%d %H:%M:%S")

            cooldown_end  = last_reset + timedelta(hours=RESET_COOLDOWN_HOURS)
            now           = datetime.utcnow()

            if now < cooldown_end:
                remaining_mins = int((cooldown_end - now).total_seconds() / 60)
                hours_left     = remaining_mins // 60
                mins_left      = remaining_mins % 60

                if hours_left > 0:
                    wait_msg = f"{hours_left}h {mins_left}m"
                else:
                    wait_msg = f"{mins_left} minute(s)"

                return {
                    "status": "error",
                    "message": f"Please wait {wait_msg} before resetting your password again. "
                               f"Minimum {RESET_COOLDOWN_HOURS}-hour gap is required between resets."
                }

        # --- All checks passed — perform the reset ---
        hashed_password = hash_password(new_password)

        cursor.execute("""
        UPDATE users SET password = ?
        WHERE email = ?
        """, (hashed_password, email))

        # Log this reset in the audit table
        cursor.execute("""
        INSERT INTO password_resets (email) VALUES (?)
        """, (email,))

        conn.commit()

        resets_left = RESET_DAILY_LIMIT - daily_count - 1
        return {
            "status": "success",
            "message": f"Password reset successfully. You can now log in. "
                       f"({resets_left} reset(s) remaining today)"
        }

    finally:
        conn.close()