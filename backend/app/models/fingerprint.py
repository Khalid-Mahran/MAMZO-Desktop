"""Fingerprint: what the app remembers about each completed analysis (local history only)."""
import uuid
from datetime import datetime

from sqlalchemy import DateTime, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.investigation import utcnow


class Fingerprint(Base):
    __tablename__ = "fingerprints"

    analysis_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    imphash: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    data_json: Mapped[str] = mapped_column(Text)  # imports, node hashes, network IOCs
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
