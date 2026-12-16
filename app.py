
from flask import Flask, render_template, request, redirect, url_for
import sqlite3

app = Flask(__name__)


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

    conn.commit()
    conn.close()


# Create database when the application starts
create_database()


@app.route("/")
def home():
    return render_template("index.html")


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
