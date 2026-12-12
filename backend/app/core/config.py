"""Application settings, loaded from environment variables / the .env file."""
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# .env lives in the project root, one level above backend/
ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        extra="ignore",
    )

    database_url: str
    redis_url: str
    secret_key: str
    quarantine_dir: str = "./storage/quarantine"
    max_upload_mb: int = 50

    # Parameters proposed by the MAMZO paper (kept configurable for experiments)
    max_extraction_depth: int = 10
    max_graph_nodes: int = 500
    propagation_gamma: float = 0.25


settings = Settings()
