import sqlite3
from datetime import datetime
from functools import wraps

from flask import Flask, redirect, render_template, request, session, url_for
from flask_session import Session
from werkzeug.security import check_password_hash, generate_password_hash

# --------------------------------------------------
# App configuration
# --------------------------------------------------

app = Flask(__name__)

app.config["SESSION_PERMANENT"] = False
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

# --------------------------------------------------
# Database helper
# --------------------------------------------------

def get_db():
    conn = sqlite3.connect("parking.db")
    conn.row_factory = sqlite3.Row
    return conn

# --------------------------------------------------
# Login required decorator
# --------------------------------------------------

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get("user_id") is None:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

# --------------------------------------------------
# Routes
# --------------------------------------------------

@app.route("/")
@login_required
def index():
    conn = get_db()
    cars = conn.execute(
        "SELECT * FROM cars WHERE exit_time IS NULL"
    ).fetchall()
    conn.close()

    return render_template("index.html", cars=cars)


@app.route("/entry", methods=["GET", "POST"])
@login_required
def entry():
    if request.method == "POST":
        plate = request.form.get("license_plate")

        if not plate:
            return "Missing license plate", 400

        conn = get_db()
        conn.execute(
            "INSERT INTO cars (license_plate, entry_time) VALUES (?, ?)",
            (plate.upper(), datetime.now())
        )
        conn.commit()
        conn.close()

        return redirect(url_for("index"))

    return render_template("entry.html")


@app.route("/exit", methods=["POST"])
@login_required
def exit():
    plate = request.form.get("license_plate")

    if not plate:
        return "Missing license plate", 400

    conn = get_db()
    conn.execute(
        "UPDATE cars SET exit_time = ? WHERE license_plate = ? AND exit_time IS NULL",
        (datetime.now(), plate.upper())
    )
    conn.commit()
    conn.close()

    return redirect(url_for("index"))


@app.route("/history")
@login_required
def history():
    conn = get_db()
    cars = conn.execute(
        "SELECT * FROM cars WHERE exit_time IS NOT NULL ORDER BY entry_time DESC"
    ).fetchall()
    conn.close()

    return render_template("history.html", cars=cars)

# --------------------------------------------------
# Authentication
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    session.clear()

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if not username or not password:
            return "Missing username or password", 400

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        conn.close()

        if user is None or not check_password_hash(user["hash"], password):
            return "Invalid username or password", 403

        session["user_id"] = user["id"]
        return redirect(url_for("index"))

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        confirmation = request.form.get("confirmation")

        if not username or not password or not confirmation:
            return "Missing fields", 400

        if password != confirmation:
            return "Passwords do not match", 400

        conn = get_db()

        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if existing:
            conn.close()
            return "Username already exists", 400

        conn.execute(
            "INSERT INTO users (username, hash) VALUES (?, ?)",
            (username, generate_password_hash(password))
        )
        conn.commit()
        conn.close()

        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# --------------------------------------------------
# Run app
# --------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True)
