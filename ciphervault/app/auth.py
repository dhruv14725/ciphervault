"""Registration, login (with lockout), logout."""
from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db, in_minutes, log_activity, now_iso, parse_iso, utcnow
from .security import EMAIL_RE, safe_next, validate_account_password

bp = Blueprint("auth", __name__)

# Used to keep response time similar when the e-mail does not exist.
_DUMMY_HASH = generate_password_hash("not-a-real-password")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("pages.dashboard"))
    form = {"name": "", "email": ""}
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        form.update(name=name, email=email)
        error = None
        if not (2 <= len(name) <= 80):
            error = "Please enter your name (2 to 80 characters)."
        elif not EMAIL_RE.match(email) or len(email) > 254:
            error = "Please enter a valid e-mail address."
        elif validate_account_password(pw):
            error = validate_account_password(pw)
        elif pw != confirm:
            error = "The two passwords do not match."
        if not error:
            db = get_db()
            if db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
                error = "An account with this e-mail already exists."
            else:
                cur = db.execute(
                    "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email, generate_password_hash(pw)),
                )
                db.commit()
                log_activity(cur.lastrowid, "register", "Account created")
                flash("Account created. Please sign in.", "success")
                return redirect(url_for("auth.login"))
        flash(error, "error")
    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("pages.dashboard"))
    from flask import current_app
    cfg = current_app.config
    email = ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        generic = "Incorrect e-mail or password."

        if user is not None:
            locked = parse_iso(user["locked_until"])
            if locked and locked > utcnow():
                mins = max(1, int((locked - utcnow()).total_seconds() // 60) + 1)
                flash(f"Too many failed attempts. Try again in about {mins} minute(s).", "error")
                return render_template("auth/login.html", email=email), 429

        ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, pw)
        if user is None or not ok:
            if user is not None:
                attempts = user["failed_attempts"] + 1
                locked_until = None
                if attempts >= cfg["MAX_LOGIN_ATTEMPTS"]:
                    locked_until, attempts = in_minutes(cfg["LOCKOUT_MINUTES"]), 0
                db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                           (attempts, locked_until, user["id"]))
                db.commit()
                log_activity(user["id"], "login_failed", "Incorrect password")
            flash(generic, "error")
            return render_template("auth/login.html", email=email), 401

        if not user["is_active"]:
            flash("This account has been deactivated. Contact an administrator.", "error")
            return render_template("auth/login.html", email=email), 403

        db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
                   (now_iso(), user["id"]))
        db.commit()
        session.clear()  # prevents session fixation
        session["user_id"] = user["id"]
        session.permanent = True
        log_activity(user["id"], "login", "Signed in")
        return redirect(safe_next(request.args.get("next")))
    return render_template("auth/login.html", email=email)


@bp.post("/logout")
def logout():
    if g.user:
        log_activity(g.user["id"], "logout", "Signed out")
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))
