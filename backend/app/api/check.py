from datetime import timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.detection_engine import analyze_url
from app.core.url_validator import URLValidationError
from app.database.connection import get_db
from app.database.models import URLCheck
from app.schemas.url_schema import URLCheckRequest

router = APIRouter()

@router.post("/check-url")
def check_url(
    request: URLCheckRequest,
    db: Session = Depends(get_db),
):
    try:
        result = analyze_url(request.url)

    except URLValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    record = URLCheck(
        original_url=result["original_url"],
        normalized_url=result["normalized_url"],
        domain=result["domain"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        is_suspicious=result["is_suspicious"],
        reasons=result["reasons"],
        features=result["features"],
        ml_result=result.get("ml"),
    )

    db.add(record)
    db.commit()
    db.refresh(record)

    created_at = record.created_at

    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)

    return {
        **result,
        "id": record.id,
        "created_at": created_at.isoformat(),
    }