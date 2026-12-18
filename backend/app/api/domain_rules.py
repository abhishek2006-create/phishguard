import ipaddress

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.url_validator import (
    URLValidationError,
    validate_and_normalize_url,
)
from app.database.connection import get_db
from app.database.models import DomainRule
from app.schemas.url_schema import (
    DomainRuleCreate,
    DomainRuleResponse,
)

router = APIRouter()


def normalize_rule_domain(domain: str) -> str:
    """Validate and normalize a hostname for an allow/block rule."""
    try:
        validated = validate_and_normalize_url(f"https://{domain}")
    except URLValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid domain: {exc}",
        ) from exc

    hostname = validated["hostname"]

    # Domain rules accept DNS hostnames, not IP addresses.
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise HTTPException(
            status_code=422,
            detail="Enter a domain hostname, not an IP address.",
        )

    return hostname


def serialize_domain_rule(rule: DomainRule) -> dict:
    created_at = rule.created_at

    return {
        "id": rule.id,
        "domain": rule.domain,
        "rule_type": rule.rule_type,
        "description": rule.description,
        "created_at": created_at.isoformat(),
    }


@router.post(
    "/domain-rules",
    response_model=DomainRuleResponse,
    status_code=201,
)
def create_domain_rule(
    request: DomainRuleCreate,
    db: Session = Depends(get_db),
):
    domain = normalize_rule_domain(request.domain)

    rule = DomainRule(
        domain=domain,
        rule_type=request.rule_type,
        description=request.description,
    )

    db.add(rule)

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A rule for this domain already exists. Delete the existing rule before changing its type.",
        ) from exc

    db.refresh(rule)
    return serialize_domain_rule(rule)


@router.get("/domain-rules")
def get_domain_rules(
    db: Session = Depends(get_db),
):
    rules = (
        db.query(DomainRule)
        .order_by(DomainRule.created_at.desc(), DomainRule.id.desc())
        .all()
    )

    return {
        "items": [serialize_domain_rule(rule) for rule in rules]
    }


@router.delete("/domain-rules/{rule_id}")
def delete_domain_rule(
    rule_id: int,
    db: Session = Depends(get_db),
):
    rule = (
        db.query(DomainRule)
        .filter(DomainRule.id == rule_id)
        .first()
    )

    if rule is None:
        raise HTTPException(
            status_code=404,
            detail="Domain rule not found.",
        )

    db.delete(rule)
    db.commit()

    return {
        "message": "Domain rule deleted successfully.",
        "id": rule_id,
    }
