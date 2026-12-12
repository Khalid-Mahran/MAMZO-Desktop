"""Checks whether the backing services (PostgreSQL, Redis) are reachable."""
import redis
from sqlalchemy import create_engine, text

from app.core.config import settings


def check_database() -> bool:
    try:
        engine = create_engine(settings.database_url, connect_args={"connect_timeout": 3})
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        engine.dispose()
        return True
    except Exception:
        return False


def check_redis() -> bool:
    try:
        client = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=3)
        return bool(client.ping())
    except Exception:
        return False
