from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.url_validator import (
    URLValidationError,
    validate_and_normalize_url,
)
from app.database.connection import get_db
from app.database.models import URLReport
from app.schemas.url_schema import URLReportRequest

router = APIRouter()

@router.post("/report")
def report_url(
    request: URLReportRequest,
    db: Session = Depends(get_db),
):
    try:
        validated = validate_and_normalize_url(request.url)

    except URLValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    report = URLReport(
        url=validated["normalized_url"],
        reason=request.reason,
        description=request.description,
    )

    db.add(report)
    db.commit()
    db.refresh(report)

    return {
        "id": report.id,
        "url": report.url,
        "reason": report.reason,
        "description": report.description,
        "status": report.status,
        "created_at": report.created_at.isoformat(),
    }

@router.get("/reports")
def get_reports(db: Session = Depends(get_db)):
    reports = (
        db.query(URLReport)
        .order_by(URLReport.created_at.desc())
        .limit(100)
        .all()
    )

    return {
        "items": [
            {
                "id": report.id,
                "url": report.url,
                "reason": report.reason,
                "description": report.description,
                "status": report.status,
                "created_at": report.created_at.isoformat(),
            }
            for report in reports
        ]
    }