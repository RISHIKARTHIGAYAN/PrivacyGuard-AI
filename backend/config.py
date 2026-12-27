import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("PRIVACYGUARD_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("PRIVACYGUARD_DB_PATH", str(DATA_DIR / "privacyguard.db")))
ENVIRONMENT = os.getenv("PRIVACYGUARD_ENV", "development").strip().lower() or "development"
_DEV_FALLBACK_SECRET = "dev-only-change-me-privacyguard-ai-secret-key-2026"
_DEV_ENVIRONMENTS = {"development", "dev", "local", "test"}
MIN_SECRET_KEY_LENGTH = 32


def resolve_secret_key(env: str | None = None, configured: str | None = None) -> str:
    """Resolve and validate JWT signing secret.

    Non-development environments fail closed if the secret is missing,
    matches the known dev fallback, or is shorter than MIN_SECRET_KEY_LENGTH.
    Never includes the secret value in error messages.
    """
    active_env = (ENVIRONMENT if env is None else env).strip().lower() or "development"
    raw = os.getenv("PRIVACYGUARD_SECRET_KEY", "") if configured is None else configured
    value = raw.strip()
    if active_env in _DEV_ENVIRONMENTS:
        return value or _DEV_FALLBACK_SECRET
    if not value:
        raise RuntimeError(
            "PRIVACYGUARD_SECRET_KEY must be set in non-development environments."
        )
    if value == _DEV_FALLBACK_SECRET:
        raise RuntimeError(
            "PRIVACYGUARD_SECRET_KEY cannot use the default development fallback in non-development environments."
        )
    if len(value) < MIN_SECRET_KEY_LENGTH:
        raise RuntimeError(
            f"PRIVACYGUARD_SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters in non-development environments."
        )
    return value


SECRET_KEY = resolve_secret_key()
TOKEN_EXPIRE_SECONDS = int(os.getenv("PRIVACYGUARD_TOKEN_EXPIRE_SECONDS", "28800"))
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "PRIVACYGUARD_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000",
    ).split(",")
    if origin.strip()
]
