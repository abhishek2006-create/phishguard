from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.config import MAX_URL_LENGTH

class URLCheckRequest(BaseModel):
    url: str = Field(min_length=1, max_length=MAX_URL_LENGTH)

    @field_validator("url")
    @classmethod
    def validate_url_input(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("URL cannot be empty.")

        return value

class URLCheckResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    

    id: int
    original_url: str
    normalized_url: str
    domain: str
    risk_score: float
    risk_level: str
    is_suspicious: bool
    reasons: list[dict]
    features: dict
    ml: dict | None = None
    detection_method: str
    disclaimer: str
    created_at: str

class URLReportRequest(BaseModel):
    url: str = Field(min_length=1, max_length=MAX_URL_LENGTH)

    reason: str = Field(min_length=3, max_length=100)

    description: str | None = Field(default=None, max_length=1000)

    @field_validator("url")
    @classmethod
    def validate_report_url(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("URL cannot be empty.")

        return value

class URLReportResponse(BaseModel):
    id: int
    url: str
    reason: str
    description: str | None
    status: str
    created_at: str