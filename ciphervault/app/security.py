"""CSRF protection, auth decorators, security headers, password policy."""
import hmac
import re
import secrets
from functools import wraps
from urllib.parse import urlparse

from flask import abort, current_app, g, jsonify, redirect, request, session, url_for

from .db import get_db

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


# ---------------------------------------------------------------- CSRF
def csrf_token() -> str:
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def check_csrf():
    if request.method in SAFE_METHODS:
        return
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    expected = session.get("_csrf", "")
    if not expected or not sent or not hmac.compare_digest(sent, expected):
        if request.path.startswith("/api/"):
            response = jsonify(error="Your session expired. Reload the page and try again.")
            response.status_code = 400
            abort(response)
        abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")


# ---------------------------------------------------------------- Auth
def load_user():
    g.user = None
    uid = session.get("user_id")
    if uid is None:
        return
    row = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if row is None or not row["is_active"]:
        session.clear()
        return
    g.user = row


def _is_api() -> bool:
    return request.path.startswith("/api/")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if _is_api():
                return jsonify(error="Please sign in to continue."), 401
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            if _is_api():
                return jsonify(error="Administrator access required."), 403
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def safe_next(target: str | None) -> str:
    if not target:
        return url_for("pages.dashboard")
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return url_for("pages.dashboard")
    return target


# ---------------------------------------------------------------- Validation
def validate_account_password(pw: str) -> str | None:
    if len(pw) < 10:
        return "Password must be at least 10 characters."
    if len(pw) > 128:
        return "Password must be at most 128 characters."
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        return "Password must contain at least one letter and one number."
    return None


def validate_file_password(pw: str) -> str | None:
    if len(pw) < 8:
        return "Encryption password must be at least 8 characters."
    if len(pw) > 256:
        return "Encryption password is too long (max 256 characters)."
    return None


# ---------------------------------------------------------------- Headers
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
    )
    if current_app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response
