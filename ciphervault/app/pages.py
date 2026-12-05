"""Server-rendered pages."""
from flask import Blueprint, current_app, g, jsonify, render_template, request

from .db import get_db
from .security import admin_required, login_required

bp = Blueprint("pages", __name__)


@bp.get("/")
def landing():
    return render_template("landing.html")


@bp.get("/health")
def health():
    get_db().execute("SELECT 1").fetchone()
    return jsonify(status="ok")


@bp.get("/dashboard")
@login_required
def dashboard():
    db = get_db()
    uid = g.user["id"]
    stats = db.execute("SELECT COUNT(*) AS n, COALESCE(SUM(encrypted_size),0) AS used FROM files WHERE user_id = ?",
                       (uid,)).fetchone()
    ops = db.execute("SELECT COUNT(*) FROM activity_log WHERE user_id = ? AND action IN ('encrypt','decrypt')",
                     (uid,)).fetchone()[0]
    recent = db.execute("SELECT * FROM files WHERE user_id = ? ORDER BY id DESC LIMIT 5", (uid,)).fetchall()
    activity = db.execute("SELECT * FROM activity_log WHERE user_id = ? ORDER BY id DESC LIMIT 6", (uid,)).fetchall()
    quota = current_app.config["USER_QUOTA_MB"] * 1024 * 1024
    return render_template("dashboard.html", stats=stats, ops=ops, recent=recent, activity=activity,
                           quota=quota, pct=min(100, round(stats["used"] * 100 / quota)) if quota else 0)


@bp.get("/encrypt")
@login_required
def encrypt_page():
    return render_template("encrypt.html", max_mb=current_app.config["MAX_UPLOAD_MB"])


@bp.get("/decrypt")
@login_required
def decrypt_page():
    return render_template("decrypt.html", max_mb=current_app.config["MAX_UPLOAD_MB"])


@bp.get("/vault")
@login_required
def vault():
    return render_template("vault.html")


@bp.get("/activity")
@login_required
def activity():
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    per = 20
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM activity_log WHERE user_id = ?", (g.user["id"],)).fetchone()[0]
    rows = db.execute("SELECT * FROM activity_log WHERE user_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                      (g.user["id"], per, (page - 1) * per)).fetchall()
    return render_template("activity.html", rows=rows, page=page, pages=max(1, -(-total // per)))


@bp.get("/profile")
@login_required
def profile():
    return render_template("profile.html")


@bp.get("/admin")
@admin_required
def admin():
    db = get_db()
    users = db.execute(
        "SELECT u.*, (SELECT COUNT(*) FROM files f WHERE f.user_id = u.id) AS file_count, "
        "(SELECT COALESCE(SUM(encrypted_size),0) FROM files f WHERE f.user_id = u.id) AS bytes_used "
        "FROM users u ORDER BY u.id").fetchall()
    recent = db.execute(
        "SELECT a.*, u.email FROM activity_log a LEFT JOIN users u ON u.id = a.user_id "
        "ORDER BY a.id DESC LIMIT 15").fetchall()
    totals = db.execute("SELECT COUNT(*), COALESCE(SUM(encrypted_size),0) FROM files").fetchone()
    return render_template("admin.html", users=users, recent=recent, total_files=totals[0], total_bytes=totals[1])
