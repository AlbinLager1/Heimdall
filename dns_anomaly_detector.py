"""Rule-based DNS anomaly detection.

Findings are indicators of potentially suspicious activity, not proof of
malicious behavior. Thresholds are inclusive (>=).
"""

import math
from collections.abc import Mapping
from types import MappingProxyType


DEFAULT_THRESHOLDS = MappingProxyType({
    "entropy_threshold": 3.5,
    "min_entropy_label_length": 8,
    "domain_length_threshold": 50,
    "label_length_threshold": 30,
    "query_count_threshold": 50,
})

_FLOAT_THRESHOLD_KEYS = frozenset({"entropy_threshold"})


def _validate_finite_non_negative(value, label):
    try:
        is_finite = math.isfinite(value)
    except OverflowError as error:
        raise ValueError(
            f"{label} is too large to represent as a finite number"
        ) from error

    if not is_finite or value < 0:
        raise ValueError(f"{label} must be finite and non-negative")


def _validate_thresholds(thresholds):
    if thresholds is None:
        merged = dict(DEFAULT_THRESHOLDS)
    else:
        if not isinstance(thresholds, Mapping):
            raise TypeError(
                "thresholds must be a mapping with string keys or None"
            )
        for key in thresholds:
            if not isinstance(key, str):
                raise TypeError("Threshold keys must be strings")
        unknown = set(thresholds) - set(DEFAULT_THRESHOLDS)
        if unknown:
            raise ValueError(f"Unknown threshold keys: {sorted(unknown)}")
        merged = dict(DEFAULT_THRESHOLDS)
        merged.update(thresholds)

    for key, value in merged.items():
        if isinstance(value, bool):
            raise TypeError(f"Threshold {key!r} must not be boolean")
        if key in _FLOAT_THRESHOLD_KEYS:
            if not isinstance(value, (int, float)):
                raise TypeError(f"Threshold {key!r} must be numeric")
            _validate_finite_non_negative(value, f"Threshold {key!r}")
        else:
            if not isinstance(value, int):
                raise TypeError(f"Threshold {key!r} must be an integer")
            if value < 1:
                raise ValueError(f"Threshold {key!r} must be >= 1")

    return merged


def _validate_entry(entry):
    if not isinstance(entry, Mapping):
        raise TypeError("Each domain statistic must be a mapping")

    required = ("domain", "length", "entropy", "query_count")
    missing = [key for key in required if key not in entry]
    if missing:
        raise ValueError(f"Missing domain statistic fields: {missing}")

    domain = entry["domain"]
    if not isinstance(domain, str) or not domain:
        raise ValueError("domain must be a non-empty string")

    for key in ("length", "query_count"):
        value = entry[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{key} must be a non-negative integer")

    entropy = entry["entropy"]
    if isinstance(entropy, bool) or not isinstance(entropy, (int, float)):
        raise TypeError("entropy must be numeric")
    _validate_finite_non_negative(entropy, "entropy")

    return domain, entry["length"], float(entropy), entry["query_count"]


def detect_dns_anomalies(domain_statistics, thresholds=None):
    """Return rule-based findings for precomputed DNS domain statistics."""
    active = _validate_thresholds(thresholds)
    if domain_statistics is None:
        raise TypeError("domain_statistics must be an iterable of mappings")
    try:
        entries = iter(domain_statistics)
    except TypeError as error:
        raise TypeError(
            "domain_statistics must be an iterable of mappings"
        ) from error

    anomalies = []

    for entry in entries:
        domain, length, entropy, query_count = _validate_entry(entry)
        labels = domain.split(".")
        longest_label_length = max((len(label) for label in labels), default=0)
        reasons = []

        if (
            len(labels[0]) >= active["min_entropy_label_length"]
            and entropy >= active["entropy_threshold"]
        ):
            reasons.append({
                "rule": "high_entropy_first_label",
                "observed": entropy,
                "threshold": active["entropy_threshold"],
                "message": (
                    f"First-label Shannon entropy {entropy:.2f} bits/character "
                    f"meets threshold >= {active['entropy_threshold']:.2f}."
                ),
            })

        if length >= active["domain_length_threshold"]:
            reasons.append({
                "rule": "long_domain",
                "observed": length,
                "threshold": active["domain_length_threshold"],
                "message": (
                    f"Domain length {length} meets threshold "
                    f">= {active['domain_length_threshold']}."
                ),
            })

        if longest_label_length >= active["label_length_threshold"]:
            reasons.append({
                "rule": "long_label",
                "observed": longest_label_length,
                "threshold": active["label_length_threshold"],
                "message": (
                    f"Longest label length {longest_label_length} meets "
                    f"threshold >= {active['label_length_threshold']}."
                ),
            })

        if query_count >= active["query_count_threshold"]:
            reasons.append({
                "rule": "high_query_count",
                "observed": query_count,
                "threshold": active["query_count_threshold"],
                "message": (
                    f"Domain was queried {query_count} times in this dataset, "
                    f"meeting threshold >= {active['query_count_threshold']}."
                ),
            })

        if reasons:
            anomalies.append({"domain": domain, "reasons": reasons})

    anomalies.sort(key=lambda item: item["domain"])
    return {
        "thresholds": dict(active),
        "flagged_domain_count": len(anomalies),
        "total_anomalies": sum(
            len(item["reasons"]) for item in anomalies
        ),
        "anomalies": anomalies,
    }
