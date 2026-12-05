"""Command-line helpers: init-db, seed-db, create-admin, plus optional admin bootstrap."""
import io
from pathlib import Path

import click
from werkzeug.security import generate_password_hash

from . import crypto
from .db import connect, init_db, now_iso
from .security import EMAIL_RE, validate_account_password

SEED_SQL = Path(__file__).resolve().parent.parent / "database" / "seed.sql"

DEMO_FILES = [
    ("meeting-notes.txt", "Quarterly planning notes\n- Review roadmap\n- Confirm budget\n- Assign owners\n" * 8),
    ("passwords-backup.csv", "site,username\nexample.com,demo\nmail.example.org,demo@example.org\n"),
    ("project-brief.md", "# Project brief\n\nThis is a sample document sealed with AES-256-GCM.\n"),
]
DEMO_FILE_PASSWORD = "Vault@Demo1"


def _create_user(conn, name, email, password, role):
    conn.execute(
        "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)",
        (name, email.lower(), generate_password_hash(password), role),
    )
    conn.commit()


def bootstrap_admin(app) -> None:
    """Create an admin from ADMIN_EMAIL / ADMIN_PASSWORD if no admin exists yet."""
    email, pw = app.config["ADMIN_EMAIL"], app.config["ADMIN_PASSWORD"]
    if not email or not pw:
        return
    if not EMAIL_RE.match(email) or validate_account_password(pw):
        app.logger.warning("ADMIN_EMAIL/ADMIN_PASSWORD ignored: invalid e-mail or weak password.")
        return
    conn = connect(app.config["DATABASE_PATH"])
    try:
        if conn.execute("SELECT 1 FROM users WHERE role = 'admin'").fetchone() is None \
                and conn.execute("SELECT 1 FROM users WHERE email = ?", (email.lower(),)).fetchone() is None:
            _create_user(conn, "Administrator", email, pw, "admin")
            app.logger.info("Administrator account created for %s", email)
    finally:
        conn.close()


def seed_database(app) -> dict:
    """Load database/seed.sql (demo users + history) and create real encrypted sample files."""
    conn = connect(app.config["DATABASE_PATH"])
    try:
        conn.executescript(SEED_SQL.read_text(encoding="utf-8"))
        conn.commit()
        demo = conn.execute("SELECT id FROM users WHERE email = 'demo@ciphervault.local'").fetchone()
        created = 0
        if demo and conn.execute("SELECT COUNT(*) FROM files WHERE user_id = ?", (demo["id"],)).fetchone()[0] == 0:
            import hashlib, secrets
            user_dir = Path(app.config["STORAGE_DIR"]) / str(demo["id"])
            user_dir.mkdir(parents=True, exist_ok=True)
            for name, text in DEMO_FILES:
                raw = text.encode()
                stored = secrets.token_hex(16) + ".cvault"
                path = user_dir / stored
                with open(path, "wb") as out:
                    crypto.encrypt_stream(io.BytesIO(raw), out, DEMO_FILE_PASSWORD,
                                          {"name": name, "size": len(raw), "created": now_iso()},
                                          n_log2=app.config["SCRYPT_N_LOG2"])
                conn.execute(
                    "INSERT INTO files (user_id, original_name, stored_name, label, original_size, encrypted_size, sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (demo["id"], name, stored, "Sample file", len(raw), path.stat().st_size,
                     hashlib.sha256(path.read_bytes()).hexdigest()),
                )
                created += 1
            conn.commit()
        return {"sample_files": created}
    finally:
        conn.close()


def register(app) -> None:
    @app.cli.command("init-db")
    def init_db_cmd():
        """Create tables (safe to run repeatedly)."""
        init_db(app.config["DATABASE_PATH"])
        click.echo("Database ready.")

    @app.cli.command("seed-db")
    def seed_cmd():
        """Insert demo users, activity and sample encrypted files."""
        result = seed_database(app)
        click.echo(f"Seed data loaded ({result['sample_files']} sample files created).")
        click.echo("Demo logins: admin@ciphervault.local / Admin@12345  |  demo@ciphervault.local / Demo@12345")
        click.echo(f"Sample files use the encryption password: {DEMO_FILE_PASSWORD}")

    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.option("--name", default="Administrator")
    @click.password_option()
    def create_admin(email, name, password):
        """Create an administrator account."""
        err = validate_account_password(password)
        if err or not EMAIL_RE.match(email):
            raise click.ClickException(err or "Invalid e-mail address.")
        conn = connect(app.config["DATABASE_PATH"])
        try:
            _create_user(conn, name, email, password, "admin")
        except Exception as exc:  # duplicate e-mail
            raise click.ClickException(str(exc))
        finally:
            conn.close()
        click.echo("Administrator created.")
