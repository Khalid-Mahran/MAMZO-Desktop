"""GET /api/health: reports service status."""
from fastapi import APIRouter
from pydantic import BaseModel

from app.services.health import check_database, check_redis

router = APIRouter()


class HealthResponse(BaseModel):
    status: str
    database: bool
    redis: bool


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    db_ok = check_database()
    redis_ok = check_redis()
    return HealthResponse(
        status="ok" if db_ok else "degraded",  # Redis is optional: nothing in the desktop app needs it
        database=db_ok,
        redis=redis_ok,
    )
