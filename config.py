import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, 'instance')
DEFAULT_SQLITE_PATH = os.path.join(INSTANCE_DIR, 'kidcare.db')


def _resolve_database_uri() -> str:
    """
    Использует PostgreSQL из DATABASE_URL, если сервер БД доступен.
    При недоступности PostgreSQL переключается на локальную SQLite (instance/kidcare.db).
    """
    env_uri = os.getenv('DATABASE_URL', '').strip()
    default_pg = 'postgresql://kidcare_user:kidcare_password_2026@localhost:5432/kidcare_db'
    candidate = env_uri or default_pg

    if candidate.startswith('postgresql'):
        try:
            import psycopg
            pg_conn_uri = candidate.replace('postgresql+psycopg://', 'postgresql://', 1)
            with psycopg.connect(pg_conn_uri, connect_timeout=1):
                return candidate
        except Exception:
            os.makedirs(INSTANCE_DIR, exist_ok=True)
            return f"sqlite:///{DEFAULT_SQLITE_PATH}"
    return candidate


class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'default-kidcare-secret-key-2026')
    ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY', 'Po7wE0UPNsuoj66VQszCnK-MitGzYlHfppYODrHmk3U=')
    HMAC_INTEGRITY_KEY = os.getenv(
        'HMAC_INTEGRITY_KEY',
        'b4a57de1e52dfccf63b481dea1a642b16d5e3cc2d69cf51a58c387185f9f5c3d'
    )

    SQLALCHEMY_DATABASE_URI = _resolve_database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Сессионный токен на 5 минут (300 сек) контролируется в БД (UserSession)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=24)
    SESSION_TOKEN_TTL_SECONDS = 300
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = False
    SESSION_COOKIE_SAMESITE = 'Lax'
    WTF_CSRF_TIME_LIMIT = 3600
