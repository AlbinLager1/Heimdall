# HEIMDALL

### Modular Network Threat Detection System

**Author:** Albin Lager  
**Version:** 0.1.0 (MVP)  
**Language:** Python  
**Environment:** Kali Linux / VS Code  
**Course:** Applied Scripting

## Overview

Heimdall is a modular network traffic analysis tool designed
to support the detection of suspicious network activity.

The long-term goal is to develop a Network Intrusion
Detection System (NIDS) with an integrated DNS Anomaly
Detector.

The current MVP focuses on network statistics and
statistical analysis of DNS queries.

## Current Features

- CSV-based network traffic analysis
- Protocol distribution
- Unique source and destination IP statistics
- DNS query frequency analysis
- Domain length analysis
- Shannon entropy calculation
- Rule-based DNS anomaly indicators with explanations
- Heuristic DNS risk scoring and prioritized security alerts
- Reproducible synthetic test data
- Terminal-based analysis report

## Project Structure

    Heimdall/
    ├── main.py
    ├── environment_validator.py
    ├── normalization.py
    ├── network_analyzer.py
    ├── dns_analyzer.py
    ├── dns_anomaly_detector.py
    ├── risk_classifier.py
    ├── generate_sample.py
    ├── docs/
    │   ├── DNS_DETECTION_RULES.md
    │   └── RISK_CLASSIFICATION.md
    ├── tests/
    ├── samples/
    │   └── network_data.csv
    ├── README.md
    └── .gitignore

## System Requirements

- Python 3.11 or newer.
- The required project modules `network_analyzer`, `dns_analyzer`,
  `dns_anomaly_detector`, and `risk_classifier` must be present and
  provide the expected interfaces.
- A readable, UTF-8 encoded regular CSV input file at
  `samples/network_data.csv`, resolved relative to `main.py`.
- No third-party Python packages and no external dependencies.
- No root or administrator privileges.
- No network-access requirement and no system setting changes.

Startup validates the Python version, imports and validates the
required project modules and interfaces, and checks the input path.
Input checks reduce blocking risks from special files, but a
time-of-check/time-of-use race between the preliminary path check and
opening the file cannot be eliminated completely. The opened file is
checked again with `fstat()`. Symbolic links to readable regular files
are accepted.

`main.py` resolves the input relative to its own location, so it can
be launched from any working directory.

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | Analysis completed successfully. |
| 1 | Input was missing, unreadable, not a regular file, invalid UTF-8, or empty; or a handled analysis failure occurred. |
| 2 | Startup validation failed because of an unsupported Python version, a missing or invalid project module/interface, or a missing `environment_validator.py`. |

Startup and input error messages are written to standard error.
Terminal control characters in error output are escaped.

Handled failures cover the specific environment and input conditions
listed above. Unexpected programming defects are not broadly caught
and may still produce a traceback. CSV schema validation, malformed
CSV handling, and all unexpected analysis failures are not covered by
this startup validation.

## Architecture

    Startup Validation
    (Python version, modules, interfaces)
            |
    Input File Checks
            |
    Network Data (CSV)
            |
       CSV Parser
            |
      +-----+------+
      |            |
    Network       DNS
    Analyzer      Analyzer
      |            |
      |     DNS Anomaly
      |      Detector
      |            |
      |      Risk Classifier
      |            |
      +-----+------+
            |
      Analysis Report

## Installation

    git clone https://github.com/AlbinLager1/Heimdall.git
    cd Heimdall

## Usage

Run the analysis:

    python3 main.py

Generate a new synthetic dataset:

    python3 generate_sample.py

Run automated tests:

    python3 -m unittest discover -s tests -v

Note: The generator overwrites the existing sample CSV file.

Detection rules and thresholds are documented in
`docs/DNS_DETECTION_RULES.md`.
Risk classification and alert prioritization are documented in
`docs/RISK_CLASSIFICATION.md`.

## Automated Security Checks

Pull requests targeting `main` run an automated GitHub Actions security
pipeline with four independent jobs:

- Bandit Python static security analysis.
- Gitleaks repository history secret scanning.
- Semgrep Community Edition static analysis.
- Existing unittest regression suite.

The workflow uses read-only repository permissions, no repository secrets,
pinned tool versions, and immutable commit SHA pins for external actions.
Successful checks do not enforce merge restrictions without repository rules
or branch protection.

See `docs/CI_SECURITY.md` for scan scope, version pins, verification
procedures, the controlled failure demonstration, and limitations.

## Test Data

The included dataset contains 1,000 synthetic network
records.

| Protocol | Records |
|----------|---------|
| TCP      | 450     |
| DNS      | 300     |
| UDP      | 200     |
| ICMP     | 50      |
| Total    | 1000    |

All IP addresses and domain names are intended for
documentation and testing.

No real network traffic or personal information is included.

## Current Limitations

- Only CSV input is supported.
- No live network monitoring.
- No PCAP support.
- Risk classification is heuristic and does not confirm attacks.
- Risk scores are not probabilities or confidence percentages.
- Input validation and error handling are limited.
- The current dataset represents simplified network traffic.

## Roadmap

- [x] Modular project structure
- [x] CSV data parser
- [x] Network traffic statistics
- [x] DNS query analysis
- [x] Shannon entropy
- [x] Synthetic data generator
- [x] DNS anomaly classification
- [x] Heuristic risk classification and security alerts
- [ ] Network intrusion detection rules
- [ ] Configurable detection settings
- [ ] PCAP support
- [ ] JSON report export
- [ ] Automated testing

## Peer Review

Feedback is welcome through GitHub Issues.

Please include:

- Description of the issue
- Steps to reproduce
- Expected behaviour
- Actual behaviour
- Suggested improvement (optional)

## Disclaimer

Heimdall is an educational cybersecurity project under
active development. It is not intended to replace
production-grade intrusion detection systems.

