
from sqlalchemy.orm import Session

from app.database.models import DomainRule


def find_matching_domain_rule(
    hostname: str,
    rules: list[DomainRule],
) -> DomainRule | None:
    normalized_hostname = hostname.strip().lower().rstrip(".")

    matching_rules = []

    for rule in rules:
        rule_domain = rule.domain.strip().lower().rstrip(".")

        if (
            normalized_hostname == rule_domain
            or normalized_hostname.endswith("." + rule_domain)
        ):
            matching_rules.append(rule)

    if not matching_rules:
        return None

    # The most specific (longest) matching domain wins.
    return max(
        matching_rules,
        key=lambda rule: len(rule.domain),
    )


def resolve_domain_policy(
    hostname: str,
    db: Session,
) -> dict | None:
    """
    Resolve an administrator allow/block policy for a hostname.

    Returns None when no domain rule matches.
    """
    rules = db.query(DomainRule).all()

    matching_rule = find_matching_domain_rule(
        hostname,
        rules,
    )

    if matching_rule is None:
        return None

    return {
        "rule_id": matching_rule.id,
        "domain": matching_rule.domain,
        "rule_type": matching_rule.rule_type,
        "description": matching_rule.description,
    }
