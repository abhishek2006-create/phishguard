from typing import Literal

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

    reason: Literal[
        "false_positive",
        "false_negative",
        "other",
    ]

    description: str | None = Field(default=None, max_length=1000)

    @field_validator("url")
    @classmethod
    def validate_report_url(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("URL cannot be empty.")

        return value

    @field_validator("description")
    @classmethod
    def clean_description(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()
        return value or None
class URLReportResponse(BaseModel):
    id: int
    url: str
    reason: str
    description: str | None
    status: str
    created_at: str

class URLReportStatusUpdate(BaseModel):
    status: Literal["reviewed", "rejected"]

class DomainRuleCreate(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    rule_type: Literal["allow", "block"]
    description: str | None = Field(default=None, max_length=1000)

    @field_validator("domain")
    @classmethod
    def validate_domain_input(cls, value: str) -> str:
        value = value.strip().lower()

        if not value:
            raise ValueError("Domain cannot be empty.")

        # Accept a hostname only, not a complete URL.
        if any(char in value for char in ["/", "\\", "@", ":", "?", "#", " "]):
            raise ValueError(
                "Enter a hostname only, without a scheme, path, port, or credentials."
            )

        if value.startswith(".") or value.endswith(".."):
            raise ValueError("Invalid domain format.")

        return value.rstrip(".")

    @field_validator("description")
    @classmethod
    def clean_domain_description(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()
        return value or None


class DomainRuleResponse(BaseModel):
    id: int
    domain: str
    rule_type: Literal["allow", "block"]
    description: str | None
    created_at: str