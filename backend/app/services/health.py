"""Checks whether the database the app really uses (SQLite in the desktop app) and Redis are reachable."""
import redis
from sqlalchemy import text

from app.core.config import settings
from app.core.database import engine


def check_database() -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def check_redis() -> bool:
    try:
        client = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=3)
        return bool(client.ping())
    except Exception:
        return False
