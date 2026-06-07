from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import sqlite3, os, datetime

app = Flask(__name__)
app.secret_key = "agrisecure-secret-key"

csrf = CSRFProtect(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

app.config["UPLOAD_FOLDER"] = "uploads"
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg"}

def db():
    return sqlite3.connect("agrisecure.db")

def init_db():
    conn = db()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nama TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS laporan (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            nama_tanaman TEXT NOT NULL,
            lokasi TEXT NOT NULL,
            kondisi TEXT NOT NULL,
            catatan TEXT,
            foto TEXT,
            status TEXT DEFAULT 'Menunggu',
            created_at TEXT
        )
    """)

    conn.commit()
    conn.close()

def log_activity(text):
    os.makedirs("logs", exist_ok=True)
    with open("logs/activity.log", "a") as f:
        f.write(f"{datetime.datetime.now()} - {text}\n")

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route("/")
def home():
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        nama = request.form["nama"]
        email = request.form["email"]
        password = request.form["password"]
        role = request.form["role"]

        if len(password) < 6:
            flash("Password minimal 6 karakter.")
            return redirect(url_for("register"))

        hashed = generate_password_hash(password)

        conn = db()
        c = conn.cursor()
        try:
            c.execute(
                "INSERT INTO users (nama,email,password,role) VALUES (?,?,?,?)",
                (nama, email, hashed, role)
            )
            conn.commit()
            flash("Registrasi berhasil. Silakan login.")
            log_activity(f"Register user: {email}")
            return redirect(url_for("login"))
        except:
            flash("Email sudah digunakan.")
        finally:
            conn.close()

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        conn = db()
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE email=?", (email,))
        user = c.fetchone()
        conn.close()

        if user and check_password_hash(user[3], password):
            session["user_id"] = user[0]
            session["nama"] = user[1]
            session["email"] = user[2]
            session["role"] = user[4]

            log_activity(f"Login berhasil: {email}")
            return redirect(url_for("dashboard"))
        else:
            log_activity(f"Login gagal: {email}")
            flash("Email atau password salah.")

    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = db()
    c = conn.cursor()

    if session["role"] == "admin":
        c.execute("SELECT laporan.*, users.nama FROM laporan JOIN users ON laporan.user_id = users.id")
    else:
        c.execute("SELECT * FROM laporan WHERE user_id=?", (session["user_id"],))

    laporan = c.fetchall()
    conn.close()

    return render_template("dashboard.html", laporan=laporan)

@app.route("/lapor", methods=["GET", "POST"])
def lapor():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if session["role"] != "petani":
        flash("Hanya petani yang dapat membuat laporan.")
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        nama_tanaman = request.form["nama_tanaman"]
        lokasi = request.form["lokasi"]
        kondisi = request.form["kondisi"]
        catatan = request.form["catatan"]
        file = request.files["foto"]

        if len(nama_tanaman) < 3:
            flash("Nama tanaman minimal 3 karakter.")
            return redirect(url_for("lapor"))

        filename = ""
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
        else:
            flash("Upload hanya boleh JPG, JPEG, atau PNG.")
            return redirect(url_for("lapor"))

        conn = db()
        c = conn.cursor()
        c.execute("""
            INSERT INTO laporan (user_id,nama_tanaman,lokasi,kondisi,catatan,foto,created_at)
            VALUES (?,?,?,?,?,?,?)
        """, (
            session["user_id"],
            nama_tanaman,
            lokasi,
            kondisi,
            catatan,
            filename,
            str(datetime.datetime.now())
        ))
        conn.commit()
        conn.close()

        log_activity(f"Laporan tanaman dibuat oleh {session['email']}")
        flash("Laporan berhasil dikirim.")
        return redirect(url_for("dashboard"))

    return render_template("lapor.html")

@app.route("/logout")
def logout():
    log_activity(f"Logout: {session.get('email')}")
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="0.0.0.0", port=5000)