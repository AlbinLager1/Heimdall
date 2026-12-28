"""Rule-based risk classification for DNS anomaly findings.

Risk scores are heuristic prioritization points, not probabilities or proof
of malicious activity. The classifier consumes trusted internal findings
from the DNS anomaly detector and validates their structure only.
"""

import math
from collections.abc import Mapping
from copy import deepcopy
from types import MappingProxyType


RULE_WEIGHTS = MappingProxyType({
    "high_entropy_first_label": 35,
    "long_domain": 15,
    "long_label": 25,
    "high_query_count": 25,
})

RULE_ORDER = tuple(RULE_WEIGHTS.keys())
MAX_RISK_SCORE = 100
SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH")
SEVERITY_BOUNDARIES = MappingProxyType({
    "LOW": 1,
    "MEDIUM": 25,
    "HIGH": 50,
})

RECOMMENDATIONS = MappingProxyType({
    "LOW": (
        "Review the flagged domain and confirm whether the observed "
        "pattern is expected."
    ),
    "MEDIUM": (
        "Investigate the flagged domain and compare its activity "
        "with expected traffic."
    ),
    "HIGH": (
        "Prioritize investigation of the flagged domain and related "
        "DNS activity."
    ),
})

_REQUIRED_REASON_FIELDS = ("rule", "observed", "threshold", "message")


def severity_for_score(risk_score):
    """Map a bounded risk score to a severity label."""
    if isinstance(risk_score, bool) or not isinstance(risk_score, int):
        raise TypeError("Risk score must be an integer")
    if not 0 <= risk_score <= MAX_RISK_SCORE:
        raise ValueError(
            f"Risk score must be between 0 and {MAX_RISK_SCORE}"
        )

    if risk_score >= SEVERITY_BOUNDARIES["HIGH"]:
        return "HIGH"
    if risk_score >= SEVERITY_BOUNDARIES["MEDIUM"]:
        return "MEDIUM"
    if risk_score >= SEVERITY_BOUNDARIES["LOW"]:
        return "LOW"
    return "NONE"


def _validate_finite_non_negative(value, label):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{label} must be numeric")

    try:
        is_finite = math.isfinite(value)
    except OverflowError as error:
        raise ValueError(
            f"{label} is too large to represent as a finite number"
        ) from error

    if not is_finite or value < 0:
        raise ValueError(f"{label} must be finite and non-negative")


def _validate_reason(reason):
    if not isinstance(reason, Mapping):
        raise TypeError("Each anomaly reason must be a mapping")

    missing = [
        field for field in _REQUIRED_REASON_FIELDS if field not in reason
    ]
    if missing:
        raise ValueError(f"Missing anomaly reason fields: {missing}")

    rule = reason["rule"]
    if not isinstance(rule, str) or not rule.strip():
        raise ValueError("Anomaly reason rule must be a non-empty string")
    if rule not in RULE_WEIGHTS:
        raise ValueError(f"Unknown detection rule: {rule!r}")

    message = reason["message"]
    if not isinstance(message, str) or not message.strip():
        raise ValueError("Anomaly reason message must be a non-empty string")

    _validate_finite_non_negative(
        reason["observed"], "Anomaly reason 'observed'"
    )
    _validate_finite_non_negative(
        reason["threshold"], "Anomaly reason 'threshold'"
    )

    return rule


def _validate_finding(finding):
    if not isinstance(finding, Mapping):
        raise TypeError("Each anomaly finding must be a mapping")

    missing = [
        field for field in ("domain", "reasons") if field not in finding
    ]
    if missing:
        raise ValueError(f"Missing anomaly finding fields: {missing}")

    domain = finding["domain"]
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("Anomaly finding domain must be a non-empty string")

    reasons = finding["reasons"]
    if not isinstance(reasons, (list, tuple)):
        raise TypeError(
            "Anomaly finding reasons must be a list or tuple"
        )
    if not reasons:
        raise ValueError("Anomaly finding reasons must not be empty")

    return domain, reasons


def classify_dns_risk(findings):
    """Create prioritized security alerts from DNS anomaly findings."""
    if (
        findings is None
        or isinstance(findings, (str, bytes, Mapping))
    ):
        raise TypeError("findings must be an iterable of mappings")

    try:
        entries = iter(findings)
    except TypeError as error:
        raise TypeError("findings must be an iterable of mappings") from error

    alerts = []
    seen_domains = set()

    for finding in entries:
        domain, reasons = _validate_finding(finding)
        if domain in seen_domains:
            raise ValueError(f"Duplicate anomaly domain: {domain!r}")
        seen_domains.add(domain)

        unique_rules = set()
        copied_reasons = []

        for reason in reasons:
            rule = _validate_reason(reason)
            unique_rules.add(rule)
            copied_reasons.append(deepcopy(dict(reason)))

        risk_score = min(
            MAX_RISK_SCORE,
            sum(RULE_WEIGHTS[rule] for rule in unique_rules),
        )
        severity = severity_for_score(risk_score)
        if severity == "NONE":
            continue

        contributing_rules = [
            rule for rule in RULE_ORDER if rule in unique_rules
        ]
        alerts.append({
            "domain": domain,
            "risk_score": risk_score,
            "severity": severity,
            "contributing_rules": contributing_rules,
            "reasons": copied_reasons,
            "recommendation": RECOMMENDATIONS[severity],
        })

    alerts.sort(key=lambda alert: (-alert["risk_score"], alert["domain"]))

    severity_counts = {level: 0 for level in SEVERITY_LEVELS}
    for alert in alerts:
        severity_counts[alert["severity"]] += 1

    return {
        "alerts": alerts,
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
    }
