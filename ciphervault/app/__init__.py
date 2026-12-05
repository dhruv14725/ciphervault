"""CipherVault application factory."""
import logging
import secrets
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from . import db as dbm
from .config import load_config
from .security import add_security_headers, check_csrf, csrf_token, load_user


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(load_config())
    if test_config:
        app.config.update(test_config)

    if not app.config["SECRET_KEY"]:
        if app.config["IS_PRODUCTION"]:
            raise RuntimeError("SECRET_KEY must be set when APP_ENV=production.")
        app.config["SECRET_KEY"] = secrets.token_hex(32)  # dev only: sessions reset on restart
        logging.getLogger(__name__).warning("SECRET_KEY not set; using a temporary development key.")

    app.config["MAX_CONTENT_LENGTH"] = app.config["MAX_UPLOAD_MB"] * 1024 * 1024 + 64 * 1024
    if app.config["TRUSTED_PROXIES"]:
        n = app.config["TRUSTED_PROXIES"]
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)

    Path(app.config["STORAGE_DIR"]).mkdir(parents=True, exist_ok=True)
    dbm.init_db(app.config["DATABASE_PATH"])

    app.teardown_appcontext(dbm.close_db)
    app.before_request(load_user)
    app.before_request(check_csrf)
    app.after_request(add_security_headers)
    app.jinja_env.globals["csrf_token"] = csrf_token

    from . import api, auth, cli, pages
    app.register_blueprint(auth.bp)
    app.register_blueprint(pages.bp)
    app.register_blueprint(api.bp)
    cli.register(app)

    _register_filters(app)
    _register_errors(app)
    cli.bootstrap_admin(app)
    return app


def _human_size(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def _register_filters(app: Flask) -> None:
    app.jinja_env.filters["filesize"] = _human_size


def _register_errors(app: Flask) -> None:
    messages = {
        400: ("Bad request", "The request could not be processed."),
        403: ("Access denied", "You do not have permission to view this page."),
        404: ("Page not found", "The page you are looking for does not exist."),
        405: ("Method not allowed", "That action is not supported here."),
        413: ("File too large", "The upload exceeds the maximum allowed size."),
        500: ("Something went wrong", "An unexpected error occurred. Please try again."),
    }

    def handler(err):
        code = getattr(err, "code", 500) or 500
        title, text = messages.get(code, ("Error", "An error occurred."))
        if code == 400 and getattr(err, "description", None) and "CSRF" in str(err.description):
            text = str(err.description)
        if request.path.startswith("/api/"):
            msg = text
            if code == 413:
                msg = f"File too large. The limit is {app.config['MAX_UPLOAD_MB']} MB."
            return jsonify(error=msg), code
        return render_template("error.html", code=code, title=title, text=text), code

    for code in messages:
        app.register_error_handler(code, handler)
    app.register_error_handler(Exception, lambda e: _unhandled(app, e, handler))


def _unhandled(app, err, handler):
    from werkzeug.exceptions import HTTPException
    if isinstance(err, HTTPException):
        return handler(err)
    app.logger.exception("Unhandled error")
    return handler(type("E", (), {"code": 500, "description": ""})())
