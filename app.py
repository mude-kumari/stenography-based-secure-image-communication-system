
import os
import sqlite3
import base64
import secrets

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session, send_file
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from PIL import Image, ImageChops, ImageStat, UnidentifiedImageError

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# ==========================================
# FLASK APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "change-this-development-secret"
)

app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB = os.path.join(BASE_DIR, "stegosecure.db")

os.makedirs("uploads", exist_ok=True)


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with get_db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)


# ==========================================
# LOGIN CHECK
# ==========================================

def login_required():
    return session.get("user_id") is not None


# ==========================================
# PASSWORD-BASED KEY GENERATION
# ==========================================

def derive_key(password, salt):

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000
    )

    return base64.urlsafe_b64encode(
        kdf.derive(password.encode("utf-8"))
    )


# ==========================================
# LSB STEGANOGRAPHY - HIDE MESSAGE
# ==========================================

def hide_message(image, message, password):

    # Generate random salt
    salt = secrets.token_bytes(16)

    # Encrypt secret message
    key = derive_key(password, salt)

    encrypted = Fernet(key).encrypt(
        message.encode("utf-8")
    )

    # Create payload
    payload = b"STG1" + salt + encrypted

    # Convert payload into binary
    bits = ''.join(
        format(byte, "08b")
        for byte in payload
    )

    # Convert image into RGB
    image = image.convert("RGB")

    capacity = image.width * image.height * 3

    # Check image capacity
    if len(bits) + 32 > capacity:
        raise ValueError(
            "Image is too small for this message. "
            "Please select a larger image."
        )

    # Store payload length in first 32 bits
    all_bits = format(len(payload), "032b") + bits

    pixels = list(image.getdata())

    output = []

    index = 0

    for pixel in pixels:

        channels = list(pixel)

        for i in range(3):

            if index < len(all_bits):

                channels[i] = (
                    channels[i] & 254
                ) | int(all_bits[index])

                index += 1

        output.append(tuple(channels))

    image.putdata(output)

    return image


# ==========================================
# LSB STEGANOGRAPHY - EXTRACT MESSAGE
# ==========================================

def extract_message(image, password):

    image = image.convert("RGB")

    bits = []

    for pixel in image.getdata():

        for channel in pixel:

            bits.append(
                str(channel & 1)
            )

    if len(bits) < 32:
        raise ValueError("No hidden message found.")

    # Read payload size
    size = int(
        ''.join(bits[:32]),
        2
    )

    if size <= 20 or (32 + size * 8) > len(bits):
        raise ValueError(
            "Invalid hidden data or unsupported image."
        )

    # Convert binary into bytes
    raw = bytes(
        int(
            ''.join(bits[i:i + 8]),
            2
        )
        for i in range(32, 32 + size * 8, 8)
    )

    # Check project identifier
    if raw[:4] != b"STG1":
        raise ValueError(
            "This is not a StegoSecure image."
        )

    # Extract salt
    salt = raw[4:20]

    # Decrypt message
    try:

        key = derive_key(password, salt)

        decrypted = Fernet(key).decrypt(
            raw[20:]
        )

        return decrypted.decode("utf-8")

    except (InvalidToken, UnicodeDecodeError):

        raise ValueError(
            "Incorrect password or damaged image."
        )


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():

    return render_template("home.html")


# ==========================================
# USER REGISTRATION
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("Please fill in all fields.")
            return redirect(url_for("register"))

        if len(username) < 3:
            flash("Username must contain at least 3 characters.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))

        try:
            hashed_password = generate_password_hash(password)

            with get_db() as con:
                con.execute(
                    """
                    INSERT INTO users (username, email, password)
                    VALUES (?, ?, ?)
                    """,
                    (username, email, hashed_password)
                )

            flash("Registration successful! Please login.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Username or email already exists.")
            return redirect(url_for("register"))

        except sqlite3.Error:
            app.logger.exception("Registration database error")
            flash("Database error occurred.")
            return redirect(url_for("register"))

    return render_template("register.html")

# ==========================================
# USER LOGIN
# ==========================================


# ==========================================
# USER LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        # Get login details
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        # Check empty fields
        if not email or not password:
            flash("Please enter email and password.")
            return render_template("login.html")

        try:
            # Connect to database
            with get_db() as con:

                user = con.execute(
                    """
                    SELECT * FROM users
                    WHERE email = ?
                    """,
                    (email,)
                ).fetchone()

            # Debug information
            print("DATABASE LOCATION:", os.path.abspath(DB))
            print("EMAIL ENTERED:", email)
            print("USER FOUND:", user is not None)

            # Verify password
            if user and check_password_hash(
                user["password"], password
            ):

                # Clear old session
                session.clear()

                # Store user information
                session["user_id"] = user["id"]
                session["username"] = user["username"]

                print("LOGIN SUCCESSFUL")

                flash("Login successful!")

                # Redirect to dashboard
                return redirect(url_for("dashboard"))

            else:
                print("LOGIN FAILED")
                flash("Invalid email or password.")

        except sqlite3.Error:
            app.logger.exception("Login database error")
            flash("Database error occurred.")

    return render_template("login.html")




# ==========================================
# USER LOGOUT
# ==========================================

@app.route("/logout")
def logout():

    session.clear()

    flash("Logged out successfully.")

    return redirect(url_for("home"))


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    if not login_required():

        return redirect(url_for("login"))

    return render_template("dashboard.html")


# ==========================================
# HIDE SECRET MESSAGE
# ==========================================

@app.route("/hide", methods=["GET", "POST"])
def hide():

    if not login_required():

        return redirect(url_for("login"))

    if request.method == "POST":

        try:

            file = request.files.get("image")

            message = request.form.get(
                "message", ""
            )

            password = request.form.get(
                "secret", ""
            )

            # Check image
            if not file or not file.filename:

                raise ValueError(
                    "Please select an image."
                )

            if not file.filename.lower().endswith(
                (".png", ".jpg", ".jpeg", ".bmp")
            ):

                raise ValueError(
                    "Only PNG, JPG, JPEG and BMP images are allowed."
                )

            # Check message
            if not message.strip():

                raise ValueError(
                    "Please enter a secret message."
                )

            if len(message) > 3000:

                raise ValueError(
                    "Message must not exceed 3000 characters."
                )

            # Check password
            if len(password) < 8:

                raise ValueError(
                    "Passphrase must contain at least 8 characters."
                )

            # Open image
            image = Image.open(file.stream)

            image.load()

            if image.width * image.height > 16000000:

                raise ValueError(
                    "Image is too large."
                )

            # Hide message
            result = hide_message(
                image,
                message,
                password
            )

            # Generate output filename
            filename = secrets.token_hex(12) + ".png"

            path = os.path.join(
                "uploads",
                filename
            )

            # Save encoded image
            result.save(
                path,
                format="PNG"
            )

            # Download image
            return send_file(
                path,
                as_attachment=True,
                download_name="secure_image.png",
                mimetype="image/png"
            )

        except (
            ValueError,
            UnidentifiedImageError
        ) as error:

            flash(str(error))

        except Exception:

            app.logger.exception(
                "Error while hiding message"
            )

            flash(
                "Something went wrong while hiding the message."
            )

    return render_template("hide.html")


# ==========================================
# EXTRACT SECRET MESSAGE
# ==========================================

@app.route("/extract", methods=["GET", "POST"])
def extract():

    if not login_required():

        return redirect(url_for("login"))

    message = None

    if request.method == "POST":

        try:

            file = request.files.get("image")

            password = request.form.get(
                "secret", ""
            )

            if not file or not file.filename:

                raise ValueError(
                    "Please select an image."
                )

            if not password:

                raise ValueError(
                    "Please enter your secret password."
                )

            image = Image.open(file.stream)

            image.load()

            if image.width * image.height > 16000000:

                raise ValueError(
                    "Image is too large."
                )

            # Extract message
            message = extract_message(
                image,
                password
            )

            flash(
                "Secret message extracted successfully!"
            )

        except (
            ValueError,
            UnidentifiedImageError
        ) as error:

            flash(str(error))

        except Exception:

            app.logger.exception(
                "Error while extracting message"
            )

            flash(
                "Something went wrong during extraction."
            )

    return render_template(
        "extract.html",
        message=message
    )


# ==========================================
# IMAGE COMPARISON
# ==========================================

@app.route("/compare", methods=["GET", "POST"])
def compare():

    if not login_required():

        return redirect(url_for("login"))

    result = None

    if request.method == "POST":

        try:

            original_file = request.files.get(
                "original"
            )

            encoded_file = request.files.get(
                "encoded"
            )

            if (
                not original_file
                or not original_file.filename
                or not encoded_file
                or not encoded_file.filename
            ):

                raise ValueError(
                    "Please select both images."
                )

            original = Image.open(
                original_file.stream
            ).convert("RGB")

            encoded = Image.open(
                encoded_file.stream
            ).convert("RGB")

            if original.size != encoded.size:

                raise ValueError(
                    "Image dimensions must match."
                )

            # Calculate pixel difference
            difference = ImageChops.difference(
                original,
                encoded
            )

            statistics = ImageStat.Stat(
                difference
            )

            mean_difference = sum(
                statistics.mean
            ) / 3

            # Calculate approximate pixel similarity
            result = round(
                (1 - mean_difference / 255) * 100,
                4
            )

        except (
            ValueError,
            UnidentifiedImageError
        ) as error:

            flash(str(error))

        except Exception:

            app.logger.exception(
                "Image comparison error"
            )

            flash(
                "Unable to compare the selected images."
            )

    return render_template(
        "compare.html",
        result=result
    )


# ==========================================
# ABOUT PAGE
# ==========================================

@app.route("/about")
def about():

    return render_template("about.html")


# ==========================================
# ERROR HANDLERS
# ==========================================

@app.errorhandler(413)
def file_too_large(error):

    flash("File is too large. Maximum size is 10 MB.")

    return redirect(request.referrer or url_for("home"))


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    init_db()

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )
