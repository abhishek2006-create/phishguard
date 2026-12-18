
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.url_validator import (
    URLValidationError,
    validate_and_normalize_url,
)
from app.database.connection import get_db
from app.database.models import URLReport
from app.schemas.url_schema import (
    URLReportRequest,
    URLReportStatusUpdate,
)

router = APIRouter()


def serialize_report(report: URLReport) -> dict:
    return {
        "id": report.id,
        "url": report.url,
        "reason": report.reason,
        "description": report.description,
        "status": report.status,
        "created_at": report.created_at.isoformat(),
    }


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

    return serialize_report(report)


@router.get("/reports")
def get_reports(db: Session = Depends(get_db)):
    reports = (
        db.query(URLReport)
        .order_by(URLReport.created_at.desc())
        .limit(100)
        .all()
    )

    return {
        "items": [serialize_report(report) for report in reports]
    }


@router.patch("/reports/{report_id}/status")
def update_report_status(
    report_id: int,
    request: URLReportStatusUpdate,
    db: Session = Depends(get_db),
):
    report = (
        db.query(URLReport)
        .filter(URLReport.id == report_id)
        .first()
    )

    if report is None:
        raise HTTPException(
            status_code=404,
            detail="Report not found.",
        )

    report.status = request.status

    db.commit()
    db.refresh(report)

    return serialize_report(report)
