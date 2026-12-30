# Heimdall - Project Vision

Author: Albin Lager
Course: Applied Scripting

## Purpose

Heimdall is a modular network traffic analysis and DNS
anomaly detection tool designed to identify potentially
suspicious network activity.

The project demonstrates practical cybersecurity,
Python scripting, secure software development and
controlled AI-assisted development.

## Target Audience

- Cybersecurity students.
- IT and network security learners.
- Developers exploring network threat detection.
- Security analysts working with synthetic or authorized
  network datasets.

## Current Version - v0.1.0

Implemented features:

- CSV network traffic parsing.
- Network traffic statistics.
- Protocol distribution.
- DNS query frequency analysis.
- Domain length analysis.
- Shannon entropy calculation.
- Rule-based DNS anomaly detection.
- Heuristic risk classification.
- Prioritized security alerts with explanations.
- Command-line help and version flags.
- Environment and startup validation.
- Controlled input error handling.
- Mandatory structural CSV schema validation and malformed-input rejection.
- Reproducible synthetic network traffic generation.
- 141 automated regression tests.
- Automated GitHub Actions security pipeline.
- Controlled AI-assisted development with Agent Skills.

## Architecture

The project maintains a modular architecture separating:

- Environment validation.
- Input processing.
- Data normalization.
- Network analysis.
- DNS analysis.
- Anomaly detection.
- Risk classification.
- Reporting.

## AI Integration

AI supports the development process through:

- Issue identification and analysis.
- Code review.
- Bug fixes.
- Feature development.
- Regression test design.
- Security reviews.
- Technical documentation.

All AI-generated changes require human review,
approval and independent verification.

AI is not part of the runtime detection engine.

## Security Principles

- Least Privilege.
- Separation of Privileges.
- Defense in Depth.
- Human-in-the-Loop.
- Secure development practices.
- Reproducible testing.

## Future Development

The long-term goal is to develop Heimdall into a more
comprehensive Network Intrusion Detection System (NIDS).

Potential future improvements:

- Additional network intrusion detection rules.
- PCAP file support.
- Live packet capture.
- Source-IP and time-window correlation.
- Advanced statistical anomaly detection.
- Configurable detection settings through the CLI.
- Semantic CSV validation and bounded, streaming input processing.
- JSON report export.
- Graphical visualization.
- Machine learning-based detection.

## Limitations

Anomalies are indicators of potentially suspicious
activity, not definitive evidence of an attack.

Risk scores are heuristic prioritization points,
not probabilities or confidence percentages.

Heimdall is an educational security analysis tool,
not a production-ready intrusion detection system.

Only synthetic or explicitly authorized network
data should be processed.