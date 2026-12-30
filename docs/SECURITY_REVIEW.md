# Security Review – Heimdall

**Author:** Albin Lager  
**Course:** Applied Script  
**Review date:** 2026-12-26  
**Review method:** AI-assisted static code analysis  
**AI tool:** OpenCode v2.6.7  
**Model:** DeepSeek V4.1 Flash 1214 Free  
**Agent Skill:** security-review

## 1. Review Objective

The objective of this security review was to identify security weaknesses, evaluate the robustness of Heimdall, and establish priorities for future development.

The review was performed in read-only mode. No files were modified, commands executed, or dependencies installed during the review.

## 2. Executive Summary

The review identified six areas requiring improvement.

| Severity | Findings |
|---|---:|
| Critical | 0 |
| High | 0 |
| Medium | 3 |
| Low / Design limitation | 3 |
| Total | 6 |

No unsafe command execution, hardcoded credentials, or outbound network activity was identified in the reviewed application code.

These findings are based on static analysis and do not constitute a complete security audit.

## 3. Security Findings

### F1 – Unbounded CSV Ingestion

**Severity:** Medium  
**Status:** Open  
**Affected component:** main.py

The application loads the entire CSV file into memory without enforcing resource limits.

**Potential impact:** Excessive memory consumption, CPU usage, and denial of service when processing oversized or malicious input files.

**Recommended mitigation:**

- Implement configurable input size limits.
- Limit the number of processed records.
- Consider streaming CSV processing.
- Limit report output.

### F2 – Missing Input Validation

**Severity:** Medium  
**Status:** Partially mitigated by Issue #21

**Affected components:** main.py, network_analyzer.py, dns_analyzer.py

CSV headers and field values were not sufficiently validated before analysis.
Issue #21 adds mandatory structural validation of headers, record widths,
CSV syntax and essential field values. Semantic value validation and resource
limits remain outside that change.

**Potential impact:** Application crashes, incorrect statistics, misleading reports, and unreliable future detection results.

**Recommended mitigation:**

- Validate required CSV headers.
- Validate IP addresses and port numbers.
- Normalize protocol names.
- Validate DNS names and field lengths.
- Reject malformed records with clear error messages.

### F3 – Unsafe Terminal Output

**Severity:** Medium  
**Status:** Open  
**Affected component:** main.py

Untrusted values from CSV files may be printed directly to the terminal.

**Potential impact:** Terminal escape sequence injection, manipulated reports, and misleading log output.

**Recommended mitigation:**

- Validate untrusted field values.
- Escape or remove terminal control characters.
- Limit displayed field lengths.

### F4 – Incomplete Exception Handling

**Severity:** Low  
**Status:** Partially mitigated  
**Affected component:** main.py

The fix for GitHub Issue #2 handles missing input files. Other expected input errors remain insufficiently handled.

**Recommended mitigation:**

- Handle permission errors.
- Handle invalid file paths.
- Handle malformed CSV files.
- Handle encoding errors.
- Expand regression test coverage.

### F5 – Sensitive Network Telemetry Exposure

**Severity:** Low  
**Status:** Potential risk

Real network traffic may contain sensitive domain names, internal infrastructure information, or user-identifying data.

The current sample dataset contains synthetic network traffic.

**Recommended mitigation:**

- Use synthetic or explicitly authorized network data.
- Avoid publishing real network captures.
- Review screenshots and reports before publication.
- Consider redaction and summary-only output in future versions.

### F6 – DNS Detection Limitations

**Severity:** Low for the current MVP  
**Status:** Planned improvement  
**Affected component:** dns_analyzer.py

The current DNS analyzer calculates descriptive statistics but does not yet classify suspicious activity.

Current limitations include:

- Entropy is calculated only for the first DNS label.
- Entropy is affected by label length.
- Query frequency is not grouped by source IP or time window.
- No configurable detection thresholds exist.
- No risk classification or alerting exists.

These limitations may result in false positives and false negatives when detection functionality is introduced.

**Recommended mitigation:**

- Implement configurable detection rules.
- Combine entropy, domain length, and query frequency.
- Evaluate traffic patterns using synthetic datasets.
- Provide explanations for generated alerts.
- Clearly distinguish suspicious indicators from confirmed attacks.

## 4. Verification of GitHub Issue #2

The AI-assisted implementation introduced controlled exception handling for missing input files.

The solution was manually reviewed by the developer.

| Regression test | Result |
|---|---|
| Existing input file | PASS |
| Missing input file | PASS |

Both automated tests were executed by the developer using Python unittest.

The static security review concluded that the implemented fix was appropriate for the defined scope of Issue #2.

## 5. Remediation Roadmap

| Priority | Improvement | Related finding |
|---|---|---|
| 1 | CSV input validation | F2 |
| 2 | Bounded input processing | F1 |
| 3 | Safe terminal output | F3 |
| 4 | Extended exception handling | F4 |
| 5 | DNS anomaly detection | F6 |
| 6 | Sensitive data protection | F5 |

## 6. Review Limitations

This review was conducted using AI-assisted static analysis.

The review does not guarantee that all security vulnerabilities have been identified. Findings and recommendations must be independently evaluated by the developer.

No penetration testing, comprehensive secret scanning, or resource exhaustion testing was performed as part of this review.

## 7. Conclusion

The security review established a structured foundation for improving Heimdall's security, reliability, and detection capabilities.

Identified findings will be addressed through controlled development, regression testing, human code review, and the GitHub pull request workflow.

## 8. Security Remediation Follow-up

Follow-up date: 2026-12-29

This section records improvements implemented after
the original security review on 2026-12-26.

The original findings are preserved to document
the development and remediation process.

| Finding | Current status | Related work |
|---|---|---|
| F1 - Unbounded CSV ingestion | Open | Future improvement |
| F2 - Missing input validation | Partially mitigated | Issues #8, #9, #7, #21 |
| F3 - Unsafe terminal output | Partially mitigated | Issues #5, #6, #7 |
| F4 - Incomplete exception handling | Partially mitigated | Issues #2, #9, #6, #7, #21 |
| F5 - Sensitive telemetry exposure | Controlled for synthetic data | Data handling policy |
| F6 - DNS detection limitations | Partially mitigated | Issues #5, #6 |

### Implemented Security Improvements

- Protocol and DNS identifier normalization.
- Rejection of empty and header-only input.
- Mandatory CSV header, record-width, syntax and essential-value validation.
- Controlled rejection of malformed CSV without echoing untrusted content.
- Environment and module interface validation.
- Regular-file checks before and after opening input.
- Controlled handling of expected input errors.
- UTF-8 input handling.
- Terminal-safe DNS and security alert output.
- Validation of anomaly findings and risk scores.
- Protection against duplicate-rule score inflation.
- Deterministic regression testing.
- Automated static security analysis.
- Automated repository history secret scanning.

### Automated Security Verification

The GitHub Actions security pipeline introduced
through Issue #18 includes:

| Security control | Verified PR result |
|---|---|
| Bandit | PASS |
| Semgrep | PASS |
| Gitleaks | PASS |
| Regression tests | PASS |

The regression suite contained 123 test methods at that verification.
Issue #21 adds schema-validation tests; the new total requires independent
human verification.

Five Bandit B311 findings were reviewed and accepted
within the synthetic sample generator.

The acceptance is limited to five specific lines
and one specific Bandit rule identifier.

No global B311 suppression or generator exclusion
was introduced.

See [CI Security](CI_SECURITY.md) for the complete
risk acceptance and verification details.

### Repository Protection

The repository uses an active GitHub ruleset named
`Protect main` to protect the default branch.

Implemented controls include:

- Mandatory pull requests.
- Four required automated security and test checks.
- Up-to-date branch requirements before merging.
- Linear commit history.
- Force push protection.
- Branch deletion protection.
- Empty bypass list.

These controls provide technical enforcement of
the repository's automated verification process.

Human review remains an essential part of the
development workflow.

Repository protection complements the existing
AI agent isolation, least-privilege permissions,
regression testing and automated security analysis.

The ruleset configuration has been reviewed.
Merge enforcement must be verified through a
pull request.

### Remaining Security Limitations

- CSV input size and record count are not bounded.
- Structural CSV schema validation is mandatory, but semantic IP, timestamp,
  port and domain validation remains incomplete.
- Strict CSV parsing is not complete RFC 4180 validation.
- Terminal escaping does not cover every possible
  untrusted output field.
- File checks do not completely eliminate TOCTOU races.
- Unexpected programming errors may produce tracebacks.
- Real network telemetry may contain sensitive data.
- Detection thresholds can produce false positives
  and false negatives.
- DNS query counts are dataset-wide rather than
  time-based.
- Detection does not correlate events by source IP.

### Conclusion

Heimdall's security and reliability have improved
through controlled development, human code review,
regression testing and automated security checks.

Remaining findings are documented rather than
hidden or incorrectly classified as resolved.

Passing tests and security scans do not guarantee
that the application is free from vulnerabilities.

This follow-up is a remediation summary, not a
complete independent security audit.