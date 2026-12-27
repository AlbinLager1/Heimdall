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
**Status:** Open  
**Affected components:** main.py, network_analyzer.py, dns_analyzer.py

CSV headers and field values are not sufficiently validated before analysis.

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
