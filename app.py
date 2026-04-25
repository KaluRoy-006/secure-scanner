import os
import hashlib
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, jsonify
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from database import db, User, ScanRecord
import csv
import io

app = Flask(__name__)
app.secret_key = "supersecretkey123"
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///scanner.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


UPLOAD_FOLDER = "uploads"
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5MB limit

ALLOWED_EXTENSIONS = {".pdf", ".docx", ".txt", ".jpg", ".jpeg", ".png"}

BLOCKED_EXTENSIONS = {".exe", ".bat", ".cmd", ".js", ".vbs", ".msi", ".sh", ".ps1"}

SUSPICIOUS_KEYWORDS = ["virus", "malware", "hack", "exploit", "payload", "trojan"]

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE



def get_extension(filename):
    return os.path.splitext(filename)[1].lower()

def has_double_extension(filename):
    parts = filename.split(".")
    return len(parts) > 2

def has_suspicious_name(filename):
    name_lower = filename.lower()
    return any(word in name_lower for word in SUSPICIOUS_KEYWORDS)

def generate_hash(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def scan_file(filename, file_size):
    ext = get_extension(filename)

    # Check blocked extensions
    if ext in BLOCKED_EXTENSIONS:
        return "Blocked", f"Blocked extension: {ext}"

    # Check double extensions
    if has_double_extension(filename):
        return "Blocked", "Double extension detected"

    # Check suspicious filename
    if has_suspicious_name(filename):
        return "Warning", "Suspicious filename detected"

    # Check allowed extensions
    if ext not in ALLOWED_EXTENSIONS:
        return "Warning", f"Unknown extension: {ext}"

    # Check file size
    if file_size > MAX_FILE_SIZE:
        return "Blocked", "File too large (max 5MB)"

    return "Safe", "File passed all security checks"



@app.route("/")
def home():
    return render_template("home.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid username or password", "danger")

    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    if not current_user.is_admin:
        flash("Access denied. Admin privileges required.", "danger")
        return redirect(url_for("home"))

    # Get statistics
    total_scans = ScanRecord.query.count()
    safe_scans = ScanRecord.query.filter_by(status="Safe").count()
    warning_scans = ScanRecord.query.filter_by(status="Warning").count()
    blocked_scans = ScanRecord.query.filter_by(status="Blocked").count()

    # Calculate percentages
    safe_percent = (safe_scans / total_scans * 100) if total_scans > 0 else 0
    warning_percent = (warning_scans / total_scans * 100) if total_scans > 0 else 0
    blocked_percent = (blocked_scans / total_scans * 100) if total_scans > 0 else 0

    # Get most common file type
    from sqlalchemy import func
    file_type_counts = db.session.query(
        ScanRecord.extension,
        func.count(ScanRecord.id).label('count')
    ).filter(ScanRecord.extension != '').group_by(ScanRecord.extension).order_by(
        func.count(ScanRecord.id).desc()
    ).all()

    most_common_ext = file_type_counts[0][0] if file_type_counts else "N/A"
    
    # Get recent scans
    recent_scans = ScanRecord.query.order_by(ScanRecord.upload_date.desc()).limit(10).all()

    stats = {
        "total": total_scans,
        "safe": safe_scans,
        "safe_percent": round(safe_percent, 1),
        "warning": warning_scans,
        "warning_percent": round(warning_percent, 1),
        "blocked": blocked_scans,
        "blocked_percent": round(blocked_percent, 1),
        "most_common": most_common_ext,
        "file_type_counts": file_type_counts
    }

    return render_template("dashboard.html", stats=stats, recent_scans=recent_scans)

@app.route("/history")
@login_required
def history():
    if not current_user.is_admin:
        flash("Access denied. Admin privileges required.", "danger")
        return redirect(url_for("home"))

    page = request.args.get('page', 1, type=int)
    per_page = 20

    scans = ScanRecord.query.order_by(ScanRecord.upload_date.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return render_template("history.html", scans=scans)

@app.route("/delete_record/<int:record_id>", methods=["POST"])
@login_required
def delete_record(record_id):
    if not current_user.is_admin:
        return jsonify({"error": "Access denied"}), 403

    record = ScanRecord.query.get_or_404(record_id)

    # Delete the file if it exists
    if record.saved_filename and record.saved_filename != "Not saved":
        file_path = os.path.join(app.config["UPLOAD_FOLDER"], record.saved_filename)
        if os.path.exists(file_path):
            os.remove(file_path)

    db.session.delete(record)
    db.session.commit()

    flash("Record deleted successfully", "success")
    return redirect(url_for("history"))

@app.route("/export_csv")
@login_required
def export_csv():
    if not current_user.is_admin:
        flash("Access denied. Admin privileges required.", "danger")
        return redirect(url_for("home"))

    scans = ScanRecord.query.order_by(ScanRecord.upload_date.desc()).all()

    # Create CSV in memory
    output = io.StringIO()
    writer = csv.writer(output)

    # Write header
    writer.writerow(['ID', 'Original Filename', 'Saved Filename', 'Extension', 'File Size',
                    'SHA-256 Hash', 'Status', 'Reason', 'Upload Date', 'IP Address'])

    # Write data
    for scan in scans:
        writer.writerow([
            scan.id,
            scan.original_filename,
            scan.saved_filename,
            scan.extension,
            scan.file_size,
            scan.file_hash,
            scan.status,
            scan.reason,
            scan.upload_date.strftime('%Y-%m-%d %H:%M:%S'),
            scan.ip_address
        ])

    output.seek(0)

    # Create response
    response = send_file(
        io.BytesIO(output.getvalue().encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name='scan_history.csv'
    )

    return response

@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        # Check if file was submitted
        if "file" not in request.files:
            flash("No file selected.", "danger")
            return redirect(url_for("upload"))

        file = request.files["file"]

        if file.filename == "":
            flash("No file selected.", "danger")
            return redirect(url_for("upload"))

        # Get file details
        original_filename = file.filename
        safe_name = secure_filename(original_filename)
        file_size = len(file.read())
        file.seek(0)  # Reset file pointer after reading

        # Scan the file
        status, reason = scan_file(original_filename, file_size)

        # Save the file if not blocked
        file_hash = "N/A"
        saved_filename = "Not saved"
        if status != "Blocked":
            save_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
            try:
                file.save(save_path)
                file_hash = generate_hash(save_path)
                saved_filename = safe_name
            except Exception as e:
                status = "Error"
                reason = f"Failed to save file: {str(e)}"
                saved_filename = "Not saved"

        # Send results to result page
        result = {
            "original_filename": original_filename,
            "saved_filename": saved_filename,
            "extension": get_extension(original_filename),
            "file_size": f"{file_size / 1024:.2f} KB",
            "file_hash": file_hash,
            "status": status,
            "reason": reason,
        }

        # Save to database
        scan_record = ScanRecord(
            original_filename=original_filename,
            saved_filename=saved_filename,
            extension=get_extension(original_filename),
            file_size=f"{file_size / 1024:.2f} KB",
            file_hash=file_hash,
            status=status,
            reason=reason,
            ip_address=request.remote_addr
        )
        db.session.add(scan_record)
        db.session.commit()

        return render_template("result.html", result=result)

    return render_template("upload.html")

    return sha256.hexdigest()

# Create database and admin user
def create_admin():
    with app.app_context():
        db.create_all()

        # Create admin user if it doesn't exist
        admin = User.query.filter_by(username="admin").first()
        if not admin:
            admin = User(
                username="admin",
                password_hash=generate_password_hash("admin123"),
                is_admin=True
            )
            db.session.add(admin)
            db.session.commit()
            print("Admin user created: username='admin', password='admin123'")

if __name__ == "__main__":
    create_admin()
    app.run(host='0.0.0.0', debug=True)