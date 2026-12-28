# DNS Anomaly Detection Rules

These rules are heuristics. A finding is an indicator of potentially
suspicious activity, not proof of malicious behavior or an attack.

| Rule | Default | Scope |
|---|---:|---|
| `high_entropy_first_label` | entropy >= 3.5 bits/char and first label >= 8 chars | First DNS label only |
| `long_domain` | domain length >= 50 | Full normalized domain |
| `long_label` | longest label >= 30 | Every label in the domain |
| `high_query_count` | query count >= 50 | Whole input dataset |

## Threshold semantics

- Comparisons are inclusive (`>=`).
- Entropy uses the existing first-label Shannon entropy from `dns_analyzer.py`.
- `long_label` evaluates every label, while entropy remains first-label-only.
- Query counts are **dataset-wide counts**, not time-based rates.
- `flagged_domain_count` counts flagged domains.
- `total_anomalies` counts all triggered rules across flagged domains.

## Configuration and input assumptions

- Thresholds may be overridden with a mapping containing documented string keys.
- Entropy threshold: finite non-negative number.
- Other thresholds: positive integers.
- Booleans, non-finite values, unknown keys, and non-string keys are rejected.
- Extremely large integers that cannot be represented as finite numbers are
  rejected with a clear `ValueError`.
- Detector input is an iterable of mappings with `domain`, `length`, `entropy`,
  and `query_count` fields provided by DNS analysis.
- Each input entry is assumed to represent one unique, normalized domain.
- Default thresholds are read-only; returned threshold mappings are copies.

## Terminal output

- Structured detector results preserve original normalized domain values.
- `main.py` escapes terminal control and formatting characters when displaying
  domain names in both the existing DNS statistics table and the anomaly
  findings section.
- This escaping affects display only, not detector data.

## Limitations

- Entropy is sensitive to label length and alphabet; legitimate hashed/CDN names
  may produce false positives, while lower-diversity encoded names may be missed.
- Long names and labels have legitimate uses; length alone is not proof of abuse.
- Query counts depend on dataset size and duration and do not represent rates.
- Traffic is not grouped by source IP or time window.
- Malformed names are preserved by normalization; findings may need review.
- Anomalies are indicators of potentially suspicious activity, not definitive
  proof of an attack.
