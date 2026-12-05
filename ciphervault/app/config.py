"""Configuration loaded from environment variables (see .env.example)."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _path(name: str, default: str) -> str:
    p = Path(os.environ.get(name, default))
    return str(p if p.is_absolute() else BASE_DIR / p)


def load_config() -> dict:
    env = os.environ.get("APP_ENV", "development").lower()
    production = env == "production"
    return {
        "APP_ENV": env,
        "IS_PRODUCTION": production,
        "SECRET_KEY": os.environ.get("SECRET_KEY", ""),
        "DATABASE_PATH": _path("DATABASE_PATH", "instance/ciphervault.db"),
        "STORAGE_DIR": _path("STORAGE_DIR", "instance/vault"),
        "MAX_UPLOAD_MB": _int("MAX_UPLOAD_MB", 50),
        "USER_QUOTA_MB": _int("USER_QUOTA_MB", 500),
        "SESSION_COOKIE_SECURE": _bool("SESSION_COOKIE_SECURE", production),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "PERMANENT_SESSION_LIFETIME": 8 * 3600,
        "TRUSTED_PROXIES": _int("TRUSTED_PROXIES", 0),
        "SCRYPT_N_LOG2": min(max(_int("SCRYPT_N_LOG2", 15), 14), 20),
        "MAX_LOGIN_ATTEMPTS": _int("MAX_LOGIN_ATTEMPTS", 5),
        "LOCKOUT_MINUTES": _int("LOCKOUT_MINUTES", 15),
        "ADMIN_EMAIL": os.environ.get("ADMIN_EMAIL", "").strip(),
        "ADMIN_PASSWORD": os.environ.get("ADMIN_PASSWORD", ""),
    }
