from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Float,
    JSON,
    Text,
    UniqueConstraint,
) 
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.connection import Base

class URLCheck(Base):
    __tablename__ = "url_checks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    original_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(50), nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JSON,default=list, nullable=False)
    features: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    ml_result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    domain_override: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
    )

    policy_action: Mapped[str] = mapped_column(
        String(20),
        default="assess",
        server_default="assess",
        nullable=False,
    )
    is_suspicious: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), 
        default=lambda:datetime.now(timezone.utc),
        nullable=False
    )

class DomainRule(Base):
    __tablename__ = "domain_rules"

    __table_args__ = (
        UniqueConstraint("domain", name="uq_domain_rules_domain"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    domain: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    rule_type: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

class URLReport(Base):
    __tablename__ = "url_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    url: Mapped[str] = mapped_column(String(2048), nullable=False)

    reason: Mapped[str] = mapped_column(String(100), nullable=False)

    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    status: Mapped[str] = mapped_column(
        String(30),
        default="pending",
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
