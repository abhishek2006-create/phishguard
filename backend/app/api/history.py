from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.models import URLCheck

router = APIRouter()

@router.get("/history")
def get_history(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    risk_level: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    statement = select(URLCheck)

    if risk_level:
        statement = statement.where(
            URLCheck.risk_level == risk_level.lower()
        )

    statement = (
        statement
        .order_by(URLCheck.created_at.desc())
        .offset(offset)
        .limit(limit)
    )

    records = db.scalars(statement).all()

    return {
        "items": [
            {
                "id": item.id,
                "url": item.original_url,
                "domain": item.domain,
                "risk_score": item.risk_score,
                "risk_level": item.risk_level,
                "is_suspicious": item.is_suspicious,
                "reasons": item.reasons,
                "ml": item.ml_result,
                "domain_override": item.domain_override,
                "policy_action": item.policy_action,
                "created_at": item.created_at.isoformat(),
            }
            for item in records
        ],
        "limit": limit,
        "offset": offset,
    }

@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    total = db.scalar(
        select(func.count()).select_from(URLCheck)
    ) or 0

    suspicious = db.scalar(
        select(func.count())
        .select_from(URLCheck)
        .where(URLCheck.is_suspicious.is_(True))
    ) or 0

    high_risk = db.scalar(
        select(func.count())
        .select_from(URLCheck)
        .where(URLCheck.risk_level == "high")
    ) or 0

    return {
        "total_checks": total,
        "suspicious_checks": suspicious,
        "high_risk_checks": high_risk,
        "low_or_medium_checks": total - high_risk - (
            db.scalar(
                select(func.count())
                .select_from(URLCheck)
                .where(URLCheck.risk_level == "medium")
            ) or 0
        ),
    }