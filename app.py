from io import BytesIO
from functools import wraps
from email.message import EmailMessage

import os
import sqlite3
import secrets
import smtplib
import time
import uuid

from PIL import Image, UnidentifiedImageError
from dotenv import load_dotenv
from flask import (
    Flask, render_template, render_template_string, request,
    redirect, url_for, session, abort, flash
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename


# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY is missing. Set it in your .env file or hosting environment.")

DATABASE = "lost_found.db"
UPLOAD_FOLDER = os.path.join("static", "uploads")
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}
MAX_IMAGE_SIZE = 5 * 1024 * 1024

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_IMAGE_SIZE

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# ---------------------------------------------------------
# DATABASE
# ---------------------------------------------------------

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def add_column_if_missing(conn, table, column, definition):
    columns = [row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def create_database():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'student'
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS lost_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                item_name TEXT NOT NULL,
                category TEXT NOT NULL,
                location TEXT NOT NULL,
                date TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                image_filename TEXT,
                reported_by_user_id INTEGER
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS found_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                item_name TEXT NOT NULL,
                category TEXT NOT NULL,
                location TEXT NOT NULL,
                date TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                image_filename TEXT,
                reported_by_user_id INTEGER,
                claimed INTEGER NOT NULL DEFAULT 0
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS claims (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                found_item_id INTEGER NOT NULL,
                claimant_user_id INTEGER NOT NULL,
                claim_message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                admin_note TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                item_color TEXT,
                identifying_details TEXT,
                purchase_date TEXT,
                FOREIGN KEY (found_item_id) REFERENCES found_items(id),
                FOREIGN KEY (claimant_user_id) REFERENCES users(id)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS pending_registrations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                otp_expiry REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                otp_hash TEXT NOT NULL,
                otp_expiry REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                verified_until REAL
            )
        """)

        # Migrate databases created by earlier versions of CampusCare.
        add_column_if_missing(conn, "users", "role", "TEXT NOT NULL DEFAULT 'student'")

        for table in ("lost_items", "found_items"):
            add_column_if_missing(conn, table, "status", "TEXT NOT NULL DEFAULT 'pending'")
            add_column_if_missing(conn, table, "image_filename", "TEXT")
            add_column_if_missing(conn, table, "reported_by_user_id", "INTEGER")

        add_column_if_missing(conn, "found_items", "claimed", "INTEGER NOT NULL DEFAULT 0")
        add_column_if_missing(conn, "claims", "item_color", "TEXT")
        add_column_if_missing(conn, "claims", "identifying_details", "TEXT")
        add_column_if_missing(conn, "claims", "purchase_date", "TEXT")
        add_column_if_missing(conn, "password_resets", "verified_until", "REAL")

        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("Database initialization failed.")
        raise
    finally:
        conn.close()


create_database()


# ---------------------------------------------------------
# EMAIL / OTP
# ---------------------------------------------------------

def send_otp_email(recipient_email, otp, purpose="verification"):
    mail_server = os.getenv("MAIL_SERVER", "smtp.gmail.com")
    mail_port = int(os.getenv("MAIL_PORT", "587"))
    mail_username = os.getenv("MAIL_USERNAME")
    mail_password = os.getenv("MAIL_PASSWORD")

    if not mail_username or not mail_password:
        raise ValueError("Email settings are missing. Check MAIL_USERNAME and MAIL_PASSWORD.")

    if purpose == "reset":
        subject = "CampusCare - Password Reset OTP"
        body = f"""Hello,

Your CampusCare password reset OTP is: {otp}

This OTP is valid for 5 minutes. Do not share it with anyone.

If you did not request a password reset, you can ignore this email.

Regards,
CampusCare Team"""
    else:
        subject = "CampusCare - Email Verification OTP"
        body = f"""Hello,

Your CampusCare email verification OTP is: {otp}

This OTP is valid for 5 minutes. Do not share it with anyone.

If you did not request this code, you can ignore this email.

Regards,
CampusCare Team"""

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = mail_username
    message["To"] = recipient_email
    message.set_content(body)

    with smtplib.SMTP(mail_server, mail_port, timeout=20) as smtp:
        smtp.starttls()
        smtp.login(mail_username, mail_password)
        smtp.send_message(message)


# ---------------------------------------------------------
# AUTHENTICATION HELPERS
# ---------------------------------------------------------

def login_required(function):
    @wraps(function)
    def decorated_function(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.")
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return decorated_function


def admin_required():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    if session.get("user_role") != "admin":
        abort(403)
    return None


def validate_password(password):
    if len(password) < 8:
        return "Password must contain at least 8 characters."
    if not any(c.isupper() for c in password):
        return "Password must contain at least one uppercase letter."
    if not any(c.islower() for c in password):
        return "Password must contain at least one lowercase letter."
    if not any(c.isdigit() for c in password):
        return "Password must contain at least one number."
    if not any(not c.isalnum() for c in password):
        return "Password must contain at least one special character."
    return None


def create_notification(conn, user_id, title, message):
    if user_id:
        conn.execute(
            "INSERT INTO notifications (user_id, title, message) VALUES (?, ?, ?)",
            (user_id, title, message)
        )


# ---------------------------------------------------------
# ADMIN ACCOUNT SETUP
# ---------------------------------------------------------

@app.route("/admin-setup", methods=["GET", "POST"])
def admin_setup():
    setup_token = os.environ.get("ADMIN_SETUP_TOKEN")
    if not setup_token:
        abort(404)

    conn = get_db_connection()
    try:
        existing_admin = conn.execute(
            "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
    finally:
        conn.close()

    if existing_admin:
        return "Admin account already exists. Setup is disabled.", 403

    if request.method == "POST":
        submitted_token = request.form.get("setup_token", "")
        if not secrets.compare_digest(submitted_token, setup_token):
            return "Invalid setup token.", 403

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or "@" not in email:
            return "Please enter a valid name and email.", 400

        password_error = validate_password(password)
        if password_error:
            return password_error, 400

        conn = get_db_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing_admin = conn.execute(
                "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
            ).fetchone()
            if existing_admin:
                conn.rollback()
                return "Admin account already exists.", 403

            conn.execute("""
                INSERT INTO users (name, email, password_hash, role)
                VALUES (?, ?, ?, 'admin')
            """, (name, email, generate_password_hash(password)))
            conn.commit()
            return """
                <h2>Admin account created successfully!</h2>
                <p>You can now log in to CampusCare.</p>
            """
        except sqlite3.IntegrityError:
            conn.rollback()
            return "This email is already registered.", 409
        finally:
            conn.close()

    return render_template_string("""
        <!DOCTYPE html>
        <html><head>
            <title>CampusCare Admin Setup</title>
            <meta name="viewport" content="width=device-width, initial-scale=1">
        </head>
        <body style="font-family:Arial;max-width:450px;margin:50px auto;padding:20px;">
            <h2>Create Admin Account</h2>
            <form method="POST">
                <label>Setup Token</label><br>
                <input type="password" name="setup_token" required style="width:100%;padding:10px;margin:8px 0;"><br>
                <label>Admin Name</label><br>
                <input type="text" name="name" required style="width:100%;padding:10px;margin:8px 0;"><br>
                <label>Admin Email</label><br>
                <input type="email" name="email" required style="width:100%;padding:10px;margin:8px 0;"><br>
                <label>Admin Password</label><br>
                <input type="password" name="password" required style="width:100%;padding:10px;margin:8px 0;"><br>
                <button type="submit" style="padding:10px 20px;">Create Admin</button>
            </form>
        </body></html>
    """)


# ---------------------------------------------------------
# TEMPLATE CONTEXT / IMAGE UPLOAD
# ---------------------------------------------------------

@app.context_processor
def inject_unread_notification_count():
    unread_count = 0
    user_id = session.get("user_id")
    if user_id and session.get("user_role") == "student":
        conn = get_db_connection()
        try:
            unread_count = conn.execute("""
                SELECT COUNT(*) FROM notifications
                WHERE user_id = ? AND is_read = 0
            """, (user_id,)).fetchone()[0]
        finally:
            conn.close()
    return {"unread_notification_count": unread_count}


def save_uploaded_image(file):
    if not file or not file.filename:
        return None, None

    original_name = secure_filename(file.filename)
    if not original_name or "." not in original_name:
        return None, "Please select a valid image file."

    extension = original_name.rsplit(".", 1)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        return None, "Only JPG, JPEG, PNG and WEBP images are allowed."

    image_data = file.read()
    if not image_data:
        return None, "The selected image is empty."
    if len(image_data) > MAX_IMAGE_SIZE:
        return None, "Image size must not exceed 5 MB."

    try:
        image = Image.open(BytesIO(image_data))
        expected_formats = {"jpg": "JPEG", "jpeg": "JPEG", "png": "PNG", "webp": "WEBP"}
        if image.format != expected_formats[extension]:
            return None, "Image format does not match file extension."
        image.verify()
    except (UnidentifiedImageError, OSError, ValueError):
        return None, "The selected file is not a valid image."

    unique_filename = f"{uuid.uuid4().hex}.{extension}"
    file_path = os.path.join(app.config["UPLOAD_FOLDER"], unique_filename)
    with open(file_path, "wb") as image_file:
        image_file.write(image_data)

    return unique_filename, None


# ---------------------------------------------------------
# HOME / LOGIN / LOGOUT
# ---------------------------------------------------------

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db_connection()
        try:
            user = conn.execute("""
                SELECT id, name, password_hash, role
                FROM users WHERE email = ?
            """, (email,)).fetchone()
        finally:
            conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_role"] = user["role"]
            return redirect(url_for("home"))

        return "Invalid email or password. Please try again.", 401

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ---------------------------------------------------------
# FORGOT PASSWORD / RESET OTP
# ---------------------------------------------------------

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        session.pop("pending_password_reset_email", None)
        session.pop("password_reset_email", None)
        session.pop("password_reset_verified_until", None)

        email = request.form.get("email", "").strip().lower()
        if not email or "@" not in email or "." not in email.split("@")[-1]:
            flash("Please enter a valid email address.", "error")
            return redirect(url_for("forgot_password"))

        conn = get_db_connection()
        try:
            user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if user:
                now = time.time()
                existing = conn.execute(
                    "SELECT created_at FROM password_resets WHERE email = ?", (email,)
                ).fetchone()

                if existing and now - existing["created_at"] < 60:
                    session["pending_password_reset_email"] = email
                else:
                    otp = str(secrets.randbelow(900000) + 100000)
                    send_otp_email(email, otp, purpose="reset")
                    conn.execute("""
                        INSERT INTO password_resets
                        (email, otp_hash, otp_expiry, attempts, created_at, verified_until)
                        VALUES (?, ?, ?, 0, ?, NULL)
                        ON CONFLICT(email) DO UPDATE SET
                            otp_hash = excluded.otp_hash,
                            otp_expiry = excluded.otp_expiry,
                            attempts = 0,
                            created_at = excluded.created_at,
                            verified_until = NULL
                    """, (email, generate_password_hash(otp), now + 300, now))
                    conn.commit()
                    session["pending_password_reset_email"] = email
        except Exception:
            conn.rollback()
            app.logger.exception("Password reset OTP request failed.")
        finally:
            conn.close()

        flash("If this email is registered, an OTP has been sent. Please check your inbox.", "success")
        if session.get("pending_password_reset_email"):
            return redirect(url_for("verify_reset_otp"))
        return redirect(url_for("forgot_password"))

    return render_template("forgot_password.html")


@app.route("/verify-reset-otp", methods=["GET", "POST"])
def verify_reset_otp():
    email = session.get("pending_password_reset_email")
    if not email:
        flash("Please request a password reset OTP first.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        otp = request.form.get("otp", "").strip()
        if len(otp) != 6 or not otp.isdigit():
            flash("Please enter a valid 6-digit OTP.", "error")
            return redirect(url_for("verify_reset_otp"))

        conn = get_db_connection()
        try:
            reset = conn.execute("SELECT * FROM password_resets WHERE email = ?", (email,)).fetchone()
            if not reset:
                session.pop("pending_password_reset_email", None)
                flash("OTP request not found. Please request a new one.", "error")
                return redirect(url_for("forgot_password"))

            if reset["attempts"] >= 5 or time.time() >= reset["otp_expiry"]:
                conn.execute("DELETE FROM password_resets WHERE email = ?", (email,))
                conn.commit()
                session.pop("pending_password_reset_email", None)
                flash("OTP expired or too many attempts. Please request a new one.", "error")
                return redirect(url_for("forgot_password"))

            if not check_password_hash(reset["otp_hash"], otp):
                attempts = reset["attempts"] + 1
                if attempts >= 5:
                    conn.execute("DELETE FROM password_resets WHERE email = ?", (email,))
                    session.pop("pending_password_reset_email", None)
                    message = "Too many incorrect attempts. Please request a new OTP."
                else:
                    conn.execute("UPDATE password_resets SET attempts = ? WHERE email = ?", (attempts, email))
                    message = f"Incorrect OTP. {5 - attempts} attempts remaining."
                conn.commit()
                flash(message, "error")
                return redirect(url_for("forgot_password") if attempts >= 5 else url_for("verify_reset_otp"))

            verified_until = time.time() + 600
            conn.execute("UPDATE password_resets SET verified_until = ? WHERE email = ?", (verified_until, email))
            conn.commit()
            session["password_reset_email"] = email
            session["password_reset_verified_until"] = verified_until
            return redirect(url_for("reset_password"))
        except Exception:
            conn.rollback()
            app.logger.exception("Password reset OTP verification failed.")
            flash("Unable to verify OTP right now. Please try again.", "error")
            return redirect(url_for("verify_reset_otp"))
        finally:
            conn.close()

    return render_template("verify_reset_otp.html")


@app.route("/resend-reset-otp", methods=["POST"])
def resend_reset_otp():
    email = session.get("pending_password_reset_email")
    if not email:
        flash("Please request a password reset first.", "error")
        return redirect(url_for("forgot_password"))

    conn = get_db_connection()
    try:
        reset = conn.execute("SELECT created_at FROM password_resets WHERE email = ?", (email,)).fetchone()
        if not reset:
            flash("Please request a new password reset OTP.", "error")
            return redirect(url_for("forgot_password"))

        remaining = 60 - (time.time() - reset["created_at"])
        if remaining > 0:
            flash(f"Please wait {int(remaining) + 1} seconds before requesting another OTP.", "error")
            return redirect(url_for("verify_reset_otp"))

        otp = str(secrets.randbelow(900000) + 100000)
        now = time.time()
        send_otp_email(email, otp, purpose="reset")
        conn.execute("""
            UPDATE password_resets
            SET otp_hash = ?, otp_expiry = ?, attempts = 0,
                created_at = ?, verified_until = NULL
            WHERE email = ?
        """, (generate_password_hash(otp), now + 300, now, email))
        conn.commit()
        session.pop("password_reset_email", None)
        session.pop("password_reset_verified_until", None)
        flash("A new password reset OTP has been sent.", "success")
        return redirect(url_for("verify_reset_otp"))
    except Exception:
        conn.rollback()
        app.logger.exception("Password reset OTP resend failed.")
        flash("Unable to resend OTP. Please try again later.", "error")
        return redirect(url_for("verify_reset_otp"))
    finally:
        conn.close()


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    email = session.get("password_reset_email")
    session_expiry = session.get("password_reset_verified_until", 0)

    if not email or time.time() >= session_expiry:
        session.pop("password_reset_email", None)
        session.pop("password_reset_verified_until", None)
        flash("Your password reset session has expired. Please start again.", "error")
        return redirect(url_for("forgot_password"))

    conn = get_db_connection()
    try:
        reset = conn.execute(
            "SELECT verified_until FROM password_resets WHERE email = ?", (email,)
        ).fetchone()

        if not reset or not reset["verified_until"] or time.time() >= reset["verified_until"]:
            session.pop("password_reset_email", None)
            session.pop("password_reset_verified_until", None)
            flash("Please verify a new OTP before resetting your password.", "error")
            return redirect(url_for("forgot_password"))

        if request.method == "POST":
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            if not confirm_password:
                flash("Please confirm your new password.", "error")
                return redirect(url_for("reset_password"))
            if password != confirm_password:
                flash("Passwords do not match. Please try again.", "error")
                return redirect(url_for("reset_password"))

            error = validate_password(password)
            if error:
                flash(error, "error")
                return redirect(url_for("reset_password"))

            conn.execute("UPDATE users SET password_hash = ? WHERE email = ?",
                         (generate_password_hash(password), email))
            conn.execute("DELETE FROM password_resets WHERE email = ?", (email,))
            conn.commit()

            session.pop("pending_password_reset_email", None)
            session.pop("password_reset_email", None)
            session.pop("password_reset_verified_until", None)
            flash("Your password has been reset successfully. Please log in.", "success")
            return redirect(url_for("login"))
    except Exception:
        conn.rollback()
        app.logger.exception("Password reset failed.")
        flash("Unable to reset your password. Please try again.", "error")
        return redirect(url_for("reset_password"))
    finally:
        conn.close()

    return render_template("reset_password.html")


# ---------------------------------------------------------
# REGISTRATION / EMAIL VERIFICATION
# ---------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name:
            flash("Please enter your full name.", "error")
            return redirect(url_for("register"))
        if not email or "@" not in email or "." not in email.split("@")[-1]:
            flash("Please enter a valid email address.", "error")
            return redirect(url_for("register"))
        if not confirm_password:
            flash("Please confirm your password.", "error")
            return redirect(url_for("register"))
        if password != confirm_password:
            flash("Passwords do not match. Please try again.", "error")
            return redirect(url_for("register"))

        password_error = validate_password(password)
        if password_error:
            flash(password_error, "error")
            return redirect(url_for("register"))

        conn = get_db_connection()
        try:
            if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
                flash("This email is already registered. Please login.", "error")
                return redirect(url_for("register"))

            pending = conn.execute(
                "SELECT id, created_at FROM pending_registrations WHERE email = ?", (email,)
            ).fetchone()
            if pending and time.time() - pending["created_at"] < 60:
                flash("Please wait 60 seconds before requesting another OTP.", "error")
                return redirect(url_for("register"))

            otp = str(secrets.randbelow(900000) + 100000)
            now = time.time()
            conn.execute("""
                INSERT INTO pending_registrations
                (name, email, password_hash, otp_hash, otp_expiry, attempts, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(email) DO UPDATE SET
                    name = excluded.name,
                    password_hash = excluded.password_hash,
                    otp_hash = excluded.otp_hash,
                    otp_expiry = excluded.otp_expiry,
                    attempts = 0,
                    created_at = excluded.created_at
            """, (name, email, generate_password_hash(password),
                  generate_password_hash(otp), now + 300, now))
            conn.commit()

            # If SMTP fails, the pending record remains but no account is created.
            send_otp_email(email, otp)
        except Exception:
            conn.rollback()
            app.logger.exception("Registration or OTP email failed.")
            flash("Unable to send verification email. Please try again later.", "error")
            return redirect(url_for("register"))
        finally:
            conn.close()

        session["pending_registration_email"] = email
        flash("OTP sent to your email. Please verify your account.", "success")
        return redirect(url_for("verify_otp"))

    return render_template("register.html")


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    email = session.get("pending_registration_email")
    if not email:
        flash("Please register first.", "error")
        return redirect(url_for("register"))

    conn = get_db_connection()
    try:
        pending = conn.execute(
            "SELECT * FROM pending_registrations WHERE email = ?", (email,)
        ).fetchone()

        if not pending:
            session.pop("pending_registration_email", None)
            flash("Registration expired. Please register again.", "error")
            return redirect(url_for("register"))

        if request.method == "POST":
            otp = request.form.get("otp", "").strip()

            if pending["attempts"] >= 5 or time.time() >= pending["otp_expiry"]:
                conn.execute("DELETE FROM pending_registrations WHERE email = ?", (email,))
                conn.commit()
                session.pop("pending_registration_email", None)
                flash("OTP expired or too many attempts. Please register again.", "error")
                return redirect(url_for("register"))

            if len(otp) != 6 or not otp.isdigit():
                flash("Please enter a valid 6-digit OTP.", "error")
                return redirect(url_for("verify_otp"))

            if not check_password_hash(pending["otp_hash"], otp):
                attempts = pending["attempts"] + 1
                if attempts >= 5:
                    conn.execute("DELETE FROM pending_registrations WHERE email = ?", (email,))
                    conn.commit()
                    session.pop("pending_registration_email", None)
                    flash("Too many incorrect attempts. Please register again.", "error")
                    return redirect(url_for("register"))

                conn.execute("UPDATE pending_registrations SET attempts = ? WHERE email = ?",
                             (attempts, email))
                conn.commit()
                flash(f"Incorrect OTP. {5 - attempts} attempts remaining.", "error")
                return redirect(url_for("verify_otp"))

            conn.execute("""
                INSERT INTO users (name, email, password_hash)
                VALUES (?, ?, ?)
            """, (pending["name"], pending["email"], pending["password_hash"]))
            conn.execute("DELETE FROM pending_registrations WHERE email = ?", (email,))
            conn.commit()
            session.pop("pending_registration_email", None)
            flash("Email verified! Your account has been created.", "success")
            return redirect(url_for("login"))

        return render_template("verify_otp.html")
    finally:
        conn.close()


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    email = session.get("pending_registration_email")
    if not email:
        flash("Please register first.", "error")
        return redirect(url_for("register"))

    conn = get_db_connection()
    try:
        pending = conn.execute(
            "SELECT * FROM pending_registrations WHERE email = ?", (email,)
        ).fetchone()
        if not pending:
            session.pop("pending_registration_email", None)
            flash("Registration not found. Please register again.", "error")
            return redirect(url_for("register"))

        remaining = 60 - (time.time() - pending["created_at"])
        if remaining > 0:
            flash(f"Please wait {int(remaining) + 1} seconds before requesting another OTP.", "error")
            return redirect(url_for("verify_otp"))

        otp = str(secrets.randbelow(900000) + 100000)
        now = time.time()
        send_otp_email(email, otp)
        conn.execute("""
            UPDATE pending_registrations
            SET otp_hash = ?, otp_expiry = ?, attempts = 0, created_at = ?
            WHERE email = ?
        """, (generate_password_hash(otp), now + 300, now, email))
        conn.commit()
        flash("A new OTP has been sent to your email.", "success")
        return redirect(url_for("verify_otp"))
    except Exception:
        conn.rollback()
        app.logger.exception("OTP resend failed.")
        flash("Unable to resend OTP. Please try again later.", "error")
        return redirect(url_for("verify_otp"))
    finally:
        conn.close()


# ---------------------------------------------------------
# LOST / FOUND REPORTS
# ---------------------------------------------------------

@app.route("/lost-item", methods=["GET", "POST"])
@login_required
def lost_item():
    if request.method == "POST":
        image_filename, error = save_uploaded_image(request.files.get("item_image"))
        if error:
            return error, 400

        conn = get_db_connection()
        try:
            conn.execute("""
                INSERT INTO lost_items
                (item_name, category, location, date, description, image_filename, reported_by_user_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                request.form.get("item_name", "").strip(),
                request.form.get("category", "").strip(),
                request.form.get("location", "").strip(),
                request.form.get("date", "").strip(),
                request.form.get("description", "").strip(),
                image_filename,
                session.get("user_id")
            ))
            conn.commit()
        except Exception:
            conn.rollback()
            if image_filename:
                try:
                    os.remove(os.path.join(UPLOAD_FOLDER, image_filename))
                except OSError:
                    pass
            raise
        finally:
            conn.close()

        flash("Lost item report submitted successfully!")
        return redirect(url_for("home"))

    return render_template("lost_item.html")


@app.route("/found-item", methods=["GET", "POST"])
@login_required
def found_item():
    if request.method == "POST":
        image_filename, error = save_uploaded_image(request.files.get("item_image"))
        if error:
            return error, 400

        conn = get_db_connection()
        try:
            conn.execute("""
                INSERT INTO found_items
                (item_name, category, location, date, description, image_filename, reported_by_user_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                request.form.get("item_name", "").strip(),
                request.form.get("category", "").strip(),
                request.form.get("location", "").strip(),
                request.form.get("date", "").strip(),
                request.form.get("description", "").strip(),
                image_filename,
                session.get("user_id")
            ))
            conn.commit()
        except Exception:
            conn.rollback()
            if image_filename:
                try:
                    os.remove(os.path.join(UPLOAD_FOLDER, image_filename))
                except OSError:
                    pass
            raise
        finally:
            conn.close()

        flash("Found item report submitted successfully!")
        return redirect(url_for("home"))

    return render_template("found_item.html")


@app.route("/items")
def view_items():
    conn = get_db_connection()
    try:
        if session.get("user_role") == "admin":
            lost_items = conn.execute("SELECT * FROM lost_items ORDER BY id DESC").fetchall()
            found_items = conn.execute("SELECT * FROM found_items ORDER BY id DESC").fetchall()
        else:
            lost_items = conn.execute(
                "SELECT * FROM lost_items WHERE status = 'approved' ORDER BY id DESC"
            ).fetchall()
            found_items = conn.execute(
                "SELECT * FROM found_items WHERE status = 'approved' ORDER BY id DESC"
            ).fetchall()
    finally:
        conn.close()

    return render_template("items.html", lost_items=lost_items, found_items=found_items)


# ---------------------------------------------------------
# STUDENT CLAIMS
# ---------------------------------------------------------

@app.route("/claim/<int:found_item_id>", methods=["GET"])
@login_required
def claim_item_form(found_item_id):
    if session.get("user_role") != "student":
        abort(403)

    conn = get_db_connection()
    try:
        item = conn.execute("""
            SELECT * FROM found_items
            WHERE id = ? AND status = 'approved' AND claimed = 0
        """, (found_item_id,)).fetchone()
    finally:
        conn.close()

    if not item:
        flash("This item is not available for claiming.")
        return redirect(url_for("view_items"))

    return render_template("claim_item.html", item=item)


@app.route("/claim/<int:found_item_id>", methods=["POST"])
@login_required
def submit_claim(found_item_id):
    if session.get("user_role") != "student":
        abort(403)

    claim_message = request.form.get("claim_message", "").strip()
    item_color = request.form.get("item_color", "").strip()
    identifying_details = request.form.get("identifying_details", "").strip()
    purchase_date = request.form.get("purchase_date", "").strip() or None

    if not claim_message:
        flash("Please explain why you believe this item belongs to you.")
        return redirect(url_for("claim_item_form", found_item_id=found_item_id))
    if len(claim_message) > 1000:
        flash("Your claim message must be 1000 characters or fewer.")
        return redirect(url_for("claim_item_form", found_item_id=found_item_id))
    if not item_color:
        flash("Please enter the item's colour.")
        return redirect(url_for("claim_item_form", found_item_id=found_item_id))
    if len(item_color) > 60:
        flash("Item colour must be 60 characters or fewer.")
        return redirect(url_for("claim_item_form", found_item_id=found_item_id))
    if not identifying_details:
        flash("Please provide at least one unique identifying detail.")
        return redirect(url_for("claim_item_form", found_item_id=found_item_id))
    if len(identifying_details) > 500:
        flash("Identifying details must be 500 characters or fewer.")
        return redirect(url_for("claim_item_form", found_item_id=found_item_id))

    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        item = conn.execute("""
            SELECT id, claimed FROM found_items
            WHERE id = ? AND status = 'approved'
        """, (found_item_id,)).fetchone()

        if not item:
            abort(404)
        if item["claimed"]:
            flash("This item has already been claimed.")
            return redirect(url_for("view_items"))

        existing = conn.execute("""
            SELECT id FROM claims
            WHERE found_item_id = ? AND claimant_user_id = ?
            AND status IN ('pending', 'approved')
        """, (found_item_id, session["user_id"])).fetchone()

        if existing:
            flash("You have already submitted a claim for this item.")
            return redirect(url_for("view_items"))

        conn.execute("""
            INSERT INTO claims
            (found_item_id, claimant_user_id, claim_message, item_color, identifying_details, purchase_date)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (found_item_id, session["user_id"], claim_message,
              item_color, identifying_details, purchase_date))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    flash("Your claim request has been submitted successfully!")
    return redirect(url_for("my_claims"))


@app.route("/my-claims")
@login_required
def my_claims():
    if session.get("user_role") != "student":
        abort(403)

    conn = get_db_connection()
    try:
        claims = conn.execute("""
            SELECT claims.id, claims.found_item_id, claims.claim_message,
                   claims.item_color, claims.identifying_details, claims.purchase_date,
                   claims.status, claims.admin_note, claims.created_at,
                   found_items.item_name, found_items.category, found_items.location,
                   found_items.date, found_items.image_filename, found_items.claimed
            FROM claims
            JOIN found_items ON claims.found_item_id = found_items.id
            WHERE claims.claimant_user_id = ?
            ORDER BY claims.created_at DESC
        """, (session["user_id"],)).fetchall()
    finally:
        conn.close()

    return render_template(
        "my_claims.html",
        claims=claims,
        total_claims=len(claims),
        pending_claims=sum(1 for c in claims if c["status"] == "pending"),
        approved_claims=sum(1 for c in claims if c["status"] == "approved"),
        rejected_claims=sum(1 for c in claims if c["status"] == "rejected")
    )


# ---------------------------------------------------------
# STUDENT NOTIFICATIONS
# ---------------------------------------------------------

@app.route("/notifications")
@login_required
def notifications():
    if session.get("user_role") != "student":
        abort(403)

    conn = get_db_connection()
    try:
        user_notifications = conn.execute("""
            SELECT id, title, message, is_read, created_at
            FROM notifications WHERE user_id = ?
            ORDER BY created_at DESC, id DESC
        """, (session["user_id"],)).fetchall()
        unread_count = conn.execute("""
            SELECT COUNT(*) FROM notifications
            WHERE user_id = ? AND is_read = 0
        """, (session["user_id"],)).fetchone()[0]
    finally:
        conn.close()

    return render_template(
        "notifications.html",
        notifications=user_notifications,
        unread_count=unread_count
    )


@app.route("/notifications/read/<int:notification_id>", methods=["POST"])
@login_required
def mark_notification_read(notification_id):
    if session.get("user_role") != "student":
        abort(403)

    conn = get_db_connection()
    try:
        conn.execute("""
            UPDATE notifications SET is_read = 1
            WHERE id = ? AND user_id = ?
        """, (notification_id, session["user_id"]))
        conn.commit()
    finally:
        conn.close()

    return redirect(url_for("notifications"))


@app.route("/notifications/read-all", methods=["POST"])
@login_required
def mark_all_notifications_read():
    if session.get("user_role") != "student":
        abort(403)

    conn = get_db_connection()
    try:
        conn.execute(
            "UPDATE notifications SET is_read = 1 WHERE user_id = ?",
            (session["user_id"],)
        )
        conn.commit()
    finally:
        conn.close()

    flash("All notifications marked as read.")
    return redirect(url_for("notifications"))


# ---------------------------------------------------------
# ADMIN DASHBOARD
# ---------------------------------------------------------

@app.route("/admin")
def admin_dashboard():
    access = admin_required()
    if access:
        return access

    conn = get_db_connection()
    try:
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_students = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'student'").fetchone()[0]
        total_lost = conn.execute("SELECT COUNT(*) FROM lost_items").fetchone()[0]
        total_found = conn.execute("SELECT COUNT(*) FROM found_items").fetchone()[0]
        pending_reports = conn.execute("""
            SELECT (SELECT COUNT(*) FROM lost_items WHERE status = 'pending')
                 + (SELECT COUNT(*) FROM found_items WHERE status = 'pending')
        """).fetchone()[0]
        pending_claims = conn.execute(
            "SELECT COUNT(*) FROM claims WHERE status = 'pending'"
        ).fetchone()[0]
        total_claims = conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
        approved_claims = conn.execute(
            "SELECT COUNT(*) FROM claims WHERE status = 'approved'"
        ).fetchone()[0]

        recent_activity = conn.execute("""
            SELECT id, item_name, category, location, date, 'Lost' AS report_type
            FROM lost_items
            UNION ALL
            SELECT id, item_name, category, location, date, 'Found' AS report_type
            FROM found_items
            ORDER BY date DESC
            LIMIT 5
        """).fetchall()

        recent_claims = conn.execute("""
            SELECT claims.id, users.name AS claimant_name,
                   found_items.item_name, claims.created_at, claims.status
            FROM claims
            JOIN users ON claims.claimant_user_id = users.id
            JOIN found_items ON claims.found_item_id = found_items.id
            ORDER BY claims.created_at DESC, claims.id DESC
            LIMIT 5
        """).fetchall()
    finally:
        conn.close()

    return render_template(
        "admin_dashboard.html",
        total_users=total_users,
        total_students=total_students,
        total_lost=total_lost,
        total_found=total_found,
        pending_reports=pending_reports,
        pending_claims=pending_claims,
        total_claims=total_claims,
        approved_claims=approved_claims,
        recent_activity=recent_activity,
        recent_claims=recent_claims
    )


@app.route("/admin/users")
def manage_users():
    access = admin_required()
    if access:
        return access

    conn = get_db_connection()
    try:
        users = conn.execute(
            "SELECT id, name, email, role FROM users ORDER BY id ASC"
        ).fetchall()
    finally:
        conn.close()

    return render_template("manage_users.html", users=users)


@app.route("/admin/reports")
def manage_reports():
    access = admin_required()
    if access:
        return access

    conn = get_db_connection()
    try:
        lost_items = conn.execute("""
            SELECT id, item_name, category, location, date, description,
                   status, image_filename, reported_by_user_id, 'Lost' AS report_type
            FROM lost_items
        """).fetchall()
        found_items = conn.execute("""
            SELECT id, item_name, category, location, date, description,
                   status, image_filename, reported_by_user_id, 'Found' AS report_type
            FROM found_items
        """).fetchall()
    finally:
        conn.close()

    reports = list(lost_items) + list(found_items)
    reports.sort(key=lambda item: (item["date"], item["id"]), reverse=True)
    return render_template("manage_reports.html", reports=reports)


@app.route("/admin/reports/update", methods=["POST"])
def update_report_status():
    access = admin_required()
    if access:
        return access

    report_type = request.form.get("report_type")
    report_id = request.form.get("report_id")
    new_status = request.form.get("status")

    allowed_tables = {"Lost": "lost_items", "Found": "found_items"}
    if report_type not in allowed_tables or new_status not in ("approved", "rejected"):
        abort(400)

    try:
        report_id = int(report_id)
        if report_id <= 0:
            abort(400)
    except (TypeError, ValueError):
        abort(400)

    table = allowed_tables[report_type]
    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        report = conn.execute(
            f"SELECT item_name, status, reported_by_user_id FROM {table} WHERE id = ?",
            (report_id,)
        ).fetchone()

        if not report:
            abort(404)
        if report["status"] != "pending":
            flash("This report has already been reviewed.")
            return redirect(url_for("manage_reports"))

        conn.execute(f"UPDATE {table} SET status = ? WHERE id = ?", (new_status, report_id))
        if report["reported_by_user_id"]:
            create_notification(
                conn,
                report["reported_by_user_id"],
                f"{report_type} Report {new_status.title()}",
                f"Your {report_type.lower()} item report '{report['item_name']}' has been {new_status} by the CampusCare admin."
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    flash(f"{report_type} report #{report_id} has been {new_status}.")
    return redirect(url_for("manage_reports"))


@app.route("/admin/claims")
def manage_claims():
    access = admin_required()
    if access:
        return access

    conn = get_db_connection()
    try:
        claims = conn.execute("""
            SELECT claims.id, claims.found_item_id, claims.claim_message,
                   claims.item_color, claims.identifying_details, claims.purchase_date,
                   claims.status, claims.admin_note, claims.created_at,
                   users.name AS claimant_name, users.email AS claimant_email,
                   found_items.item_name, found_items.category, found_items.location,
                   found_items.date, found_items.image_filename, found_items.claimed
            FROM claims
            JOIN users ON claims.claimant_user_id = users.id
            JOIN found_items ON claims.found_item_id = found_items.id
            ORDER BY claims.created_at DESC
        """).fetchall()
    finally:
        conn.close()

    return render_template("manage_claims.html", claims=claims)


@app.route("/admin/claims/update", methods=["POST"])
def update_claim_status():
    access = admin_required()
    if access:
        return access

    claim_id = request.form.get("claim_id")
    new_status = request.form.get("status")
    admin_note = request.form.get("admin_note", "").strip()

    if new_status not in ("approved", "rejected"):
        abort(400)
    if len(admin_note) > 1000:
        flash("Admin note must be 1000 characters or fewer.")
        return redirect(url_for("manage_claims"))

    try:
        claim_id = int(claim_id)
        if claim_id <= 0:
            abort(400)
    except (TypeError, ValueError):
        abort(400)

    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        claim = conn.execute("""
            SELECT claims.id, claims.found_item_id, claims.claimant_user_id,
                   claims.status, found_items.claimed, found_items.item_name
            FROM claims
            JOIN found_items ON claims.found_item_id = found_items.id
            WHERE claims.id = ?
        """, (claim_id,)).fetchone()

        if not claim:
            abort(404)
        if claim["status"] != "pending":
            flash("This claim has already been reviewed.")
            return redirect(url_for("manage_claims"))

        if new_status == "approved":
            if claim["claimed"]:
                flash("This item has already been claimed.")
                return redirect(url_for("manage_claims"))

            other_claimants = conn.execute("""
                SELECT claimant_user_id FROM claims
                WHERE found_item_id = ? AND id != ? AND status = 'pending'
            """, (claim["found_item_id"], claim_id)).fetchall()

            conn.execute("""
                UPDATE claims SET status = 'approved', admin_note = ?
                WHERE id = ?
            """, (admin_note, claim_id))
            conn.execute("UPDATE found_items SET claimed = 1 WHERE id = ?",
                         (claim["found_item_id"],))
            conn.execute("""
                UPDATE claims
                SET status = 'rejected',
                    admin_note = 'Another claim for this item was approved.'
                WHERE found_item_id = ? AND id != ? AND status = 'pending'
            """, (claim["found_item_id"], claim_id))

            create_notification(
                conn, claim["claimant_user_id"], "Claim Approved",
                f"Your claim for '{claim['item_name']}' has been approved by the CampusCare admin."
            )
            for other in other_claimants:
                create_notification(
                    conn, other["claimant_user_id"], "Claim Rejected",
                    f"Your claim for '{claim['item_name']}' was rejected because another claim for this item was approved."
                )
        else:
            conn.execute("""
                UPDATE claims SET status = 'rejected', admin_note = ?
                WHERE id = ?
            """, (admin_note, claim_id))
            create_notification(
                conn, claim["claimant_user_id"], "Claim Rejected",
                f"Your claim for '{claim['item_name']}' has been rejected by the CampusCare admin."
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    flash(f"Claim #{claim_id} has been {new_status}.")
    return redirect(url_for("manage_claims"))


# ---------------------------------------------------------
# RUN LOCALLY
# ---------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=False)
