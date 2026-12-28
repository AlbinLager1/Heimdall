# DNS Risk Classification and Security Alerts

Risk classification converts structured DNS anomaly findings from
`dns_anomaly_detector.py` into prioritized security alerts.

Risk scores are heuristic prioritization points. They are **not**
probabilities, confidence percentages, or proof of malicious activity.

## Risk levels

| Score | Risk level | Alert | Meaning |
|---:|---|---|---|
| 0 | `NONE` | No | No anomaly or no scored rule |
| 1-24 | `LOW` | Yes | Weak indicator requiring review |
| 25-49 | `MEDIUM` | Yes | Notable anomalous pattern |
| 50-100 | `HIGH` | Yes | Multiple indicators or a strong combined pattern |

The project intentionally uses three alert levels: `LOW`, `MEDIUM`, and
`HIGH`. A `CRITICAL` level is not used because the current evidence is
heuristic and does not include confirmation, timing, or source context.

## Rule weights

| Rule ID | Weight |
|---|---:|
| `high_entropy_first_label` | 35 |
| `long_domain` | 15 |
| `long_label` | 25 |
| `high_query_count` | 25 |

The weights sum to 100 across all four unique rules. Scores are capped
at 100.

## Trust boundary and input contract

The classifier consumes trusted internal findings produced by the DNS
anomaly detector. Structural validation checks types, required fields,
field ranges, domain uniqueness, rule IDs, and non-whitespace values,
but it does **not** independently verify whether an anomaly is genuine.

The classifier must not duplicate detection logic or recalculate
entropy, lengths, thresholds, or query counts. It uses only the rule IDs
and evidence already present in the findings.

Input findings must contain exactly one entry per unique normalized
domain. Duplicate domain entries are rejected with `ValueError` rather
than merged or scored independently.

Whitespace-only domain and message strings are rejected using `strip()`
for validation only. Valid field values are preserved exactly as
received, including any surrounding whitespace.

## Classification rules

- Each unique rule contributes its weight once, even if its rule ID
  appears multiple times in the input reasons.
- Duplicate rule IDs do not increase the score or add duplicate entries
  to `contributing_rules`.
- Unknown rule IDs are rejected with `ValueError` rather than silently
  scored as zero.
- Original anomaly reasons, observed values, thresholds, and messages
  are preserved as copies in the alert.
- Alerts are sorted by descending risk score, then ascending domain
  name as a deterministic tie-breaker.
- Findings with no scored rules do not produce alerts.
- Severity summary counts represent **flagged domains**, not individual
  triggered rules.

## Security alert structure

Each alert contains:

- `domain`: affected normalized domain
- `risk_score`: integer heuristic score from 0 to 100
- `severity`: `LOW`, `MEDIUM`, or `HIGH`
- `contributing_rules`: unique rule IDs in documented order
- `reasons`: copied original anomaly reason dictionaries
- `recommendation`: concise investigation guidance

`main.py` escapes all untrusted alert fields before terminal output
using the existing `escape_terminal_text()` function.

## Error handling

`main.py` catches only `TypeError` and `ValueError` raised by
`classify_dns_risk()`. On failure it prints a terminal-safe
classification failure message to stderr and returns exit code 1. It
does not print a successful analysis completion message.

## Configuration

Weights and severity boundaries are read-only constants for this
version. Runtime configuration is intentionally deferred until a
separate issue defines validation, precedence, and regression tests.

## Limitations

- Scores prioritize review; they do not confirm an attack.
- Structural validation does not prove that an anomaly finding is
  genuine or that input traffic is trustworthy.
- Dataset-wide query counts are not rates and depend on capture size
  and duration.
- Entropy and length rules may match legitimate CDN, hashed, or
  encoded names.
- Correlated rules such as `long_domain` and `long_label` measure
  related characteristics, though their combined score remains
  `MEDIUM`.
- Traffic is not correlated by source IP, destination, or time window.
- Attackers can shape domain names to stay below thresholds.
- Risk scores must not be presented as probabilities or confidence
  percentages.

## Testing

Risk classification tests cover all rule combinations, severity
boundaries, duplicate and unknown rules, duplicate domains, malformed
input, whitespace validation, sorting, determinism, mutation
prevention, evidence preservation, safe terminal output, controlled
failure handling, and detector integration.
