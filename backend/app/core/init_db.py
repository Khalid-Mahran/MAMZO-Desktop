"""Create database tables. Run: python -m app.core.init_db"""
from app.core.database import Base, engine
from app.models import fingerprint, investigation  # noqa: F401  (registers the models)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    if engine.dialect.name == "sqlite":
        from app.core.database import SessionLocal
        from app.services.analysis_runner import clean_up

        with SessionLocal() as db:
            clean_up(db)


if __name__ == "__main__":
    init_db()
    print("Tables created:", ", ".join(Base.metadata.tables.keys()))
