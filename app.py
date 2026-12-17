
from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

app = Flask(__name__)

# Secret key for login sessions
app.secret_key = os.environ.get(
    "SECRET_KEY",
    "campuscare-development-secret-change-before-deployment"
)


def create_database():
    conn = sqlite3.connect("lost_found.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lost_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_name TEXT NOT NULL,
            category TEXT NOT NULL,
            location TEXT NOT NULL,
            date TEXT NOT NULL,
            description TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS found_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_name TEXT NOT NULL,
            category TEXT NOT NULL,
            location TEXT NOT NULL,
            date TEXT NOT NULL,
            description TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


create_database()


# Home page
@app.route("/")
def home():
    return render_template("index.html")


# Login page and authentication
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        conn = sqlite3.connect("lost_found.db")
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, password_hash
            FROM users
            WHERE email = ?
        """, (email,))

        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user[2], password):
            session["user_id"] = user[0]
            session["user_name"] = user[1]

            return redirect(url_for("home"))

        return "Invalid email or password. Please try again."

    return render_template("login.html")


# Registration page
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        if not name or not email or len(password) < 8:
            return "Please enter a name, valid email, and password of at least 8 characters."

        password_hash = generate_password_hash(password)

        conn = sqlite3.connect("lost_found.db")
        cursor = conn.cursor()

        try:
            cursor.execute("""
                INSERT INTO users (name, email, password_hash)
                VALUES (?, ?, ?)
            """, (name, email, password_hash))

            conn.commit()

        except sqlite3.IntegrityError:
            conn.close()
            return "This email is already registered. Please use another email."

        conn.close()

        return redirect(url_for("login"))

    return render_template("register.html")


# Report lost item
@app.route("/lost-item", methods=["GET", "POST"])
def lost_item():
    if request.method == "POST":
        item_name = request.form["item_name"]
        category = request.form["category"]
        location = request.form["location"]
        date = request.form["date"]
        description = request.form["description"]

        conn = sqlite3.connect("lost_found.db")
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO lost_items
            (item_name, category, location, date, description)
            VALUES (?, ?, ?, ?, ?)
        """, (item_name, category, location, date, description))

        conn.commit()
        conn.close()

        return redirect(url_for("home"))

    return render_template("lost_item.html")


# Report found item
@app.route("/found-item", methods=["GET", "POST"])
def found_item():
    if request.method == "POST":
        item_name = request.form["item_name"]
        category = request.form["category"]
        location = request.form["location"]
        date = request.form["date"]
        description = request.form["description"]

        conn = sqlite3.connect("lost_found.db")
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO found_items
            (item_name, category, location, date, description)
            VALUES (?, ?, ?, ?, ?)
        """, (item_name, category, location, date, description))

        conn.commit()
        conn.close()

        return redirect(url_for("home"))

    return render_template("found_item.html")


# View lost and found items
@app.route("/items")
def view_items():
    conn = sqlite3.connect("lost_found.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM lost_items ORDER BY id DESC")
    lost_items = cursor.fetchall()

    cursor.execute("SELECT * FROM found_items ORDER BY id DESC")
    found_items = cursor.fetchall()

    conn.close()

    return render_template(
        "items.html",
        lost_items=lost_items,
        found_items=found_items
    )


if __name__ == "__main__":
    app.run(debug=True)
