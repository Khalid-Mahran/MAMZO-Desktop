"""API response shapes. Field names match docs/api-contract.md."""
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class InvestigationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    analysis_id: uuid.UUID = Field(validation_alias="id")
    filename: str
    sha256: str
    size_bytes: int
    detected_type: str
    status: str
    created_at: datetime
