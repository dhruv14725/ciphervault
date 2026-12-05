"""JSON / download API. All routes require a signed-in user (admin routes require admin)."""
import hashlib
import shutil
import tempfile
from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, request, send_file
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from . import crypto
from .db import get_db, log_activity, now_iso
from .security import admin_required, login_required, validate_account_password, validate_file_password

bp = Blueprint("api", __name__, url_prefix="/api")

SORTS = {
    "newest": "created_at DESC",
    "oldest": "created_at ASC",
    "name": "original_name COLLATE NOCASE ASC",
    "size": "original_size DESC",
}


def err(message: str, status: int = 400, field: str | None = None):
    body = {"error": message}
    if field:
        body["field"] = field
    return jsonify(body), status


def file_dict(row) -> dict:
    return {
        "id": row["id"], "name": row["original_name"], "label": row["label"],
        "original_size": row["original_size"], "encrypted_size": row["encrypted_size"],
        "sha256": row["sha256"], "downloads": row["download_count"],
        "created_at": row["created_at"], "updated_at": row["updated_at"],
    }


def storage_path(user_id: int, stored_name: str) -> Path:
    return Path(current_app.config["STORAGE_DIR"]) / str(user_id) / stored_name


def get_owned_file(file_id: int):
    return get_db().execute(
        "SELECT * FROM files WHERE id = ? AND user_id = ?", (file_id, g.user["id"])
    ).fetchone()


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def stream_size(stream) -> int:
    stream.seek(0, 2)
    size = stream.tell()
    stream.seek(0)
    return size


def decrypt_to_response(src, password: str, fallback_name: str):
    """Decrypt src into a temporary file and return it as a download."""
    tmp = tempfile.TemporaryFile()
    try:
        meta = crypto.decrypt_stream(src, tmp, password)
    except crypto.CryptoError:
        tmp.close()
        raise
    tmp.seek(0)
    name = secure_filename(str(meta.get("name", ""))) or fallback_name
    response = send_file(tmp, as_attachment=True, download_name=name, mimetype="application/octet-stream")
    response.headers["X-Original-Filename"] = name
    return response, name


# ------------------------------------------------------------------ encrypt
@bp.post("/encrypt")
@login_required
def encrypt():
    upload = request.files.get("file")
    password = request.form.get("password", "")
    label = request.form.get("label", "").strip()[:100]
    if upload is None or not upload.filename:
        return err("Choose a file to encrypt.", field="file")
    msg = validate_file_password(password)
    if msg:
        return err(msg, field="password")
    if password != request.form.get("confirm_password", ""):
        return err("The two passwords do not match.", field="confirm_password")

    cfg = current_app.config
    size = stream_size(upload.stream)
    if size > cfg["MAX_UPLOAD_MB"] * 1024 * 1024:
        return err(f"File too large. The limit is {cfg['MAX_UPLOAD_MB']} MB.", 413, "file")
    db = get_db()
    used = db.execute("SELECT COALESCE(SUM(encrypted_size), 0) FROM files WHERE user_id = ?",
                      (g.user["id"],)).fetchone()[0]
    if used + size > cfg["USER_QUOTA_MB"] * 1024 * 1024:
        return err("Your vault storage quota is full. Delete some files first.", 413)

    name = secure_filename(upload.filename) or "file"
    stored = __import__("secrets").token_hex(16) + ".cvault"
    path = storage_path(g.user["id"], stored)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(path, "wb") as out:
            crypto.encrypt_stream(upload.stream, out, password,
                                  {"name": name, "size": size, "created": now_iso()},
                                  n_log2=cfg["SCRYPT_N_LOG2"])
        digest, enc_size = sha256_of(path), path.stat().st_size
        cur = db.execute(
            "INSERT INTO files (user_id, original_name, stored_name, label, original_size, encrypted_size, sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (g.user["id"], name, stored, label, size, enc_size, digest),
        )
        db.commit()
    except Exception:
        path.unlink(missing_ok=True)
        raise
    log_activity(g.user["id"], "encrypt", f"{name} ({size} bytes)")
    row = db.execute("SELECT * FROM files WHERE id = ?", (cur.lastrowid,)).fetchone()
    return jsonify(file=file_dict(row)), 201


# ------------------------------------------------------------------ decrypt (uploaded file)
@bp.post("/decrypt")
@login_required
def decrypt_upload():
    upload = request.files.get("file")
    password = request.form.get("password", "")
    if upload is None or not upload.filename:
        return err("Choose a .cvault file to decrypt.", field="file")
    if not password:
        return err("Enter the password used to encrypt this file.", field="password")
    try:
        response, name = decrypt_to_response(upload.stream, password, "decrypted-file")
    except crypto.DecryptionError as exc:
        log_activity(g.user["id"], "decrypt_failed", secure_filename(upload.filename)[:100])
        return err(str(exc), 400, "password")
    except crypto.CryptoError as exc:
        return err(str(exc), 400, "file")
    log_activity(g.user["id"], "decrypt", name)
    return response


# ------------------------------------------------------------------ files CRUD
@bp.get("/files")
@login_required
def list_files():
    q = request.args.get("q", "").strip()[:100]
    sort = SORTS.get(request.args.get("sort", "newest"), SORTS["newest"])
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    per_page = 10
    where, params = "user_id = ?", [g.user["id"]]
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where += " AND (original_name LIKE ? ESCAPE '\\' OR label LIKE ? ESCAPE '\\')"
        params += [like, like]
    db = get_db()
    total = db.execute(f"SELECT COUNT(*) FROM files WHERE {where}", params).fetchone()[0]
    rows = db.execute(
        f"SELECT * FROM files WHERE {where} ORDER BY {sort}, id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page],
    ).fetchall()
    return jsonify(items=[file_dict(r) for r in rows], total=total, page=page,
                   pages=max(1, -(-total // per_page)))


@bp.get("/files/<int:file_id>")
@login_required
def get_file(file_id):
    row = get_owned_file(file_id)
    if row is None:
        return err("File not found.", 404)
    return jsonify(file=file_dict(row))


@bp.patch("/files/<int:file_id>")
@login_required
def update_file(file_id):
    row = get_owned_file(file_id)
    if row is None:
        return err("File not found.", 404)
    data = request.get_json(silent=True) or {}
    label = str(data.get("label", "")).strip()
    if len(label) > 100:
        return err("Label must be 100 characters or fewer.", field="label")
    db = get_db()
    db.execute("UPDATE files SET label = ?, updated_at = ? WHERE id = ?", (label, now_iso(), file_id))
    db.commit()
    log_activity(g.user["id"], "update", f"Label changed on {row['original_name']}")
    return jsonify(file=file_dict(get_owned_file(file_id)))


@bp.delete("/files/<int:file_id>")
@login_required
def delete_file(file_id):
    row = get_owned_file(file_id)
    if row is None:
        return err("File not found.", 404)
    storage_path(g.user["id"], row["stored_name"]).unlink(missing_ok=True)
    db = get_db()
    db.execute("DELETE FROM files WHERE id = ?", (file_id,))
    db.commit()
    log_activity(g.user["id"], "delete", row["original_name"])
    return jsonify(ok=True)


@bp.get("/files/<int:file_id>/download")
@login_required
def download_encrypted(file_id):
    row = get_owned_file(file_id)
    path = storage_path(g.user["id"], row["stored_name"]) if row else None
    if row is None or not path.exists():
        return err("File not found.", 404)
    db = get_db()
    db.execute("UPDATE files SET download_count = download_count + 1 WHERE id = ?", (file_id,))
    db.commit()
    log_activity(g.user["id"], "download", row["original_name"] + ".cvault")
    return send_file(path, as_attachment=True, download_name=row["original_name"] + ".cvault",
                     mimetype="application/octet-stream")


@bp.post("/files/<int:file_id>/decrypt")
@login_required
def decrypt_stored(file_id):
    row = get_owned_file(file_id)
    path = storage_path(g.user["id"], row["stored_name"]) if row else None
    if row is None or not path.exists():
        return err("File not found.", 404)
    password = (request.get_json(silent=True) or {}).get("password", "")
    if not password:
        return err("Enter the encryption password.", field="password")
    try:
        with open(path, "rb") as src:
            response, _ = decrypt_to_response(src, password, row["original_name"])
    except crypto.DecryptionError as exc:
        log_activity(g.user["id"], "decrypt_failed", row["original_name"])
        return err(str(exc), 400, "password")
    except crypto.CryptoError as exc:
        return err(str(exc), 400)
    db = get_db()
    db.execute("UPDATE files SET download_count = download_count + 1 WHERE id = ?", (file_id,))
    db.commit()
    log_activity(g.user["id"], "decrypt", row["original_name"])
    return response


@bp.post("/files/<int:file_id>/verify")
@login_required
def verify(file_id):
    """Integrity check: recompute SHA-256 of the stored ciphertext and compare."""
    row = get_owned_file(file_id)
    path = storage_path(g.user["id"], row["stored_name"]) if row else None
    if row is None:
        return err("File not found.", 404)
    ok = path.exists() and sha256_of(path) == row["sha256"]
    log_activity(g.user["id"], "verify", f"{row['original_name']}: {'intact' if ok else 'MODIFIED'}")
    return jsonify(ok=ok, sha256=row["sha256"])


# ------------------------------------------------------------------ stats / activity
@bp.get("/stats")
@login_required
def stats():
    db = get_db()
    row = db.execute("SELECT COUNT(*), COALESCE(SUM(encrypted_size),0) FROM files WHERE user_id = ?",
                     (g.user["id"],)).fetchone()
    return jsonify(files=row[0], bytes_used=row[1],
                   quota_bytes=current_app.config["USER_QUOTA_MB"] * 1024 * 1024)


@bp.get("/activity")
@login_required
def activity():
    db = get_db()
    rows = db.execute(
        "SELECT action, detail, ip_address, created_at FROM activity_log WHERE user_id = ? "
        "ORDER BY id DESC LIMIT 50", (g.user["id"],)).fetchall()
    return jsonify(items=[dict(r) for r in rows])


# ------------------------------------------------------------------ profile
@bp.patch("/profile")
@login_required
def update_profile():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    if not (2 <= len(name) <= 80):
        return err("Name must be 2 to 80 characters.", field="name")
    db = get_db()
    db.execute("UPDATE users SET name = ? WHERE id = ?", (name, g.user["id"]))
    db.commit()
    log_activity(g.user["id"], "profile", "Name updated")
    return jsonify(name=name)


@bp.post("/profile/password")
@login_required
def change_password():
    data = request.get_json(silent=True) or {}
    if not check_password_hash(g.user["password_hash"], str(data.get("current_password", ""))):
        return err("Your current password is incorrect.", 400, "current_password")
    new = str(data.get("new_password", ""))
    msg = validate_account_password(new)
    if msg:
        return err(msg, field="new_password")
    if new != data.get("confirm_password"):
        return err("The two new passwords do not match.", field="confirm_password")
    db = get_db()
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new), g.user["id"]))
    db.commit()
    log_activity(g.user["id"], "password_change", "Account password changed")
    return jsonify(ok=True)


# ------------------------------------------------------------------ admin
@bp.patch("/admin/users/<int:user_id>")
@admin_required
def admin_update_user(user_id):
    if user_id == g.user["id"]:
        return err("You cannot change your own role or status.", 400)
    data = request.get_json(silent=True) or {}
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        return err("User not found.", 404)
    active = int(bool(data["is_active"])) if "is_active" in data else user["is_active"]
    role = data.get("role", user["role"])
    if role not in ("user", "admin"):
        return err("Invalid role.")
    db.execute("UPDATE users SET is_active = ?, role = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
               (active, role, user_id))
    db.commit()
    log_activity(g.user["id"], "admin_update", f"{user['email']}: active={active}, role={role}")
    return jsonify(ok=True)


@bp.delete("/admin/users/<int:user_id>")
@admin_required
def admin_delete_user(user_id):
    if user_id == g.user["id"]:
        return err("You cannot delete your own account.", 400)
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        return err("User not found.", 404)
    shutil.rmtree(Path(current_app.config["STORAGE_DIR"]) / str(user_id), ignore_errors=True)
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    log_activity(g.user["id"], "admin_delete", user["email"])
    return jsonify(ok=True)
