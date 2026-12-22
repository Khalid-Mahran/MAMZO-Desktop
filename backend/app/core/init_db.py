"""Create database tables. Run: python -m app.core.init_db"""
import contextlib
import time

from sqlalchemy.exc import OperationalError

from app.core.database import Base, engine
from app.models import fingerprint, investigation  # noqa: F401  (registers the models)


def init_db() -> None:
    for i in range(5):
        try:
            Base.metadata.create_all(bind=engine)
            break
        except OperationalError:  # another MAMZO is making the same tables, or holds the file for a moment
            if i == 4:
                raise
            time.sleep(0.3)
    if engine.dialect.name == "sqlite":
        from app.core.database import SessionLocal
        from app.services.analysis_runner import clean_up

        with SessionLocal() as db:
            with contextlib.suppress(OperationalError):  # busy: the next start does it
                clean_up(db)


if __name__ == "__main__":
    init_db()
    print("Tables created:", ", ".join(Base.metadata.tables.keys()))
