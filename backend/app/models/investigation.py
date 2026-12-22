"""Investigation: one uploaded file and its analysis state."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import BigInteger, DateTime, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    filename: Mapped[str] = mapped_column(String(255))  # sanitized, display only
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    detected_type: Mapped[str] = mapped_column(String(16))  # "pe", "elf" or "zip"
    status: Mapped[str] = mapped_column(String(16), default="queued")
    stored_path: Mapped[str] = mapped_column(String(512))  # server-side path, never exposed by the API
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
