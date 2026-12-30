# HEIMDALL

### Modular Network Threat Detection System

**Author:** Albin Lager  
**Version:** 0.1.0 (MVP)  
**Course:** Applied Scripting\
**Language:** Python 3.11+\
**Development environment:** Kali Linux / VS Code

## Overview

Heimdall is an educational, modular network traffic analysis and DNS anomaly detection tool. It processes CSV records, calculates network and DNS statistics, identifies suspicious DNS patterns, and prioritizes findings through heuristic risk scoring.

The project is inspired by network intrusion detection systems (NIDS) and DNS-based threat detection. It is intended for cybersecurity students and developers exploring explainable, rule-based detection and secure AI-assisted software development. It is an offline analysis tool, not a production-ready NIDS.

## Features

- CSV-based network traffic analysis and protocol distribution.
- Mandatory structural CSV validation and controlled malformed-input rejection.
- Unique source and destination IP statistics.
- Protocol and DNS identifier normalization.
- DNS query frequency, domain length and Shannon entropy analysis.
- Four explainable DNS anomaly detection rules.
- LOW, MEDIUM and HIGH security alerts with risk scores and recommendations.
- Startup validation, controlled error handling and terminal output escaping in DNS and alert sections.
- Command-line help and version flags.
- Deterministic synthetic test data and automated regression tests.
- Controlled AI-assisted development and automated CI security scanning.

## Architecture

```mermaid
flowchart TD
    A[Command-line arguments] --> B[Environment validation]
    B --> C[Input file checks and CSV parsing]
    C --> D[Network analyzer]
    C --> E[DNS analyzer]
    N[Normalization helpers] -.-> D
    N -.-> E
    E --> F[DNS anomaly detector]
    F --> G[Risk classifier]
    D --> H[Terminal report]
    E --> H
    F --> H
    G --> H
```

## Project Structure

```text
Heimdall/
├── .github/workflows/security.yml
├── .opencode/skills/
│   ├── issue-analysis/SKILL.md
│   ├── security-review/SKILL.md
│   └── test-validation/SKILL.md
├── docs/
│   ├── AI_INTEGRATION.md
│   ├── CI_SECURITY.md
│   ├── DNS_DETECTION_RULES.md
│   ├── RISK_CLASSIFICATION.md
│   └── SECURITY_REVIEW.md
├── samples/network_data.csv
├── tests/
├── AGENTS.md
├── VISION.md
├── main.py
├── environment_validator.py
├── normalization.py
├── network_analyzer.py
├── dns_analyzer.py
├── dns_anomaly_detector.py
├── risk_classifier.py
├── generate_sample.py
├── README.md
└── .gitignore
```

## Installation and Usage

Requirements: Python 3.11 or newer, the complete project modules, and a readable UTF-8 regular CSV file at `samples/network_data.csv`. The application requires no third-party packages, administrator privileges, network access or system setting changes. Git and network access are needed for cloning.

```bash
git clone https://github.com/AlbinLager1/Heimdall.git
cd Heimdall
python3 main.py
```

```bash
python3 main.py --help
python3 main.py --version
```

The input path is resolved relative to `main.py`, not the current working directory. Generate a new synthetic dataset with:

```bash
python3 generate_sample.py
```

**Warning:** The generator overwrites `samples/network_data.csv`.

### Exit Codes

| Code | Meaning |
|---|---|
| 0 | Successful analysis, help or version output. |
| 1 | Handled input or classification failure. |
| 2 | Startup validation failure or invalid command-line arguments. |

Handled input errors include missing, unreadable, non-regular, invalid-UTF-8, empty and header-only files, as well as invalid CSV headers, malformed CSV syntax, incorrect record widths and missing essential field values. Error messages are written to stderr without including raw CSV content or parser exception text. CSV parsing uses strict mode, but strict mode is not complete RFC 4180 validation. Unexpected programming errors are still not comprehensively handled.

## DNS Anomaly Detection

| Rule | Default threshold | Risk points |
|---|---|---:|
| High first-label entropy | Entropy >= 3.5 bits/character and first-label length >= 8 | 35 |
| Long domain | Domain length >= 50 characters | 15 |
| Long label | Longest label >= 30 characters | 25 |
| High query count | Dataset-wide count >= 50 | 25 |

Shannon entropy measures the diversity of characters in the first DNS label. Query frequency is measured across the dataset, not per time window or source IP. Each rule provides an explanation of the observed indicator.

## Risk Classification

Triggered rule weights are summed per flagged domain, with duplicate rule IDs counted once and scores capped at 100.

| Score | Severity |
|---|---|
| 0 | NONE (no alert) |
| 1–24 | LOW |
| 25–49 | MEDIUM |
| 50–100 | HIGH |

Alerts preserve evidence and provide recommendations for investigation. Scores are heuristic prioritization points, not probabilities or proof of compromise.

## Test Data and Verification

The included dataset contains 1,000 synthetic network records using documentation IP ranges and reserved example domains.

| Protocol | Records |
|---|---:|
| TCP | 450 |
| DNS | 300 |
| UDP | 200 |
| ICMP | 50 |
| Total | 1000 |

The normal dataset produced no DNS anomalies or security alerts in manual verification. A separate synthetic anomaly scenario containing 123 records produced five flagged domains, eight triggered rules and five alerts: one LOW, three MEDIUM and one HIGH.

Run the regression suite:

```bash
python3 -m unittest discover -s tests -v
```

The independently verified regression suite now contains **141 passing regression tests**, covering analyzers, normalization, entropy, anomaly detection, risk classification, startup validation, error handling and CSV schema validation. Before Issue #21, the verified baseline contained 123 tests. Test count is not a measurement of code coverage.

## AI-Assisted Development

OpenCode with DeepSeek was used for issue analysis, controlled implementation, security review, regression test design and documentation. AI assists development; it is not part of the runtime detection engine.

The agent operates under a dedicated Linux account in a separate repository clone. Filesystem permissions and restricted tools limit access and shell execution. The agent is not authorized to commit, push or merge changes, and no GitHub credentials are provided to it.

Three project-specific Agent Skills support the workflow:

| Skill | Responsibility |
|---|---|
| issue-analysis | Root-cause analysis and minimal solution proposals. |
| security-review | Identification and assessment of security weaknesses. |
| test-validation | Reproducible regression test design and validation. |

```mermaid
flowchart LR
    A[GitHub issue] --> B[AI read-only analysis]
    B --> C[Human approval]
    C --> D[Scoped implementation]
    D --> E[Human review and tests]
    E --> F[Human commit and PR]
    F --> G[CI checks]
    G --> H[Human merge decision]
```

The developer remains responsible for all final decisions. AI-generated suggestions and test claims require independent verification. See [AI integration](docs/AI_INTEGRATION.md) and [agent instructions](AGENTS.md).

## Automated Security Checks

Pull requests targeting `main` run four independent GitHub Actions jobs:

- Bandit: Python static security analysis.
- Gitleaks: repository history secret scanning.
- Semgrep Community Edition: static security analysis.
- Python 3.11: unittest regression suite.

The workflow uses read-only repository permissions, no repository
secrets, pinned tool versions, and immutable commit SHA pins for
external actions.

The default branch is protected by an active GitHub repository
ruleset named `Protect main`.

The ruleset requires:

- Pull requests before merging.
- All four GitHub Actions security checks to pass.
- Branches to be up to date before merging.
- Linear commit history.
- Protection against force pushes and branch deletion.

The ruleset has an empty bypass list.

Human review remains part of the development workflow.
Passing automated checks does not guarantee that the code
is free from vulnerabilities.

The first security pipeline run reported five Bandit B311 findings in the synthetic data generator. Human review accepted these specific uses of non-cryptographic randomness because they generate reproducible, non-secret test data. Five line-specific B311 annotations were documented without globally disabling the rule. Generated datasets were verified to be identical before and after the change. All four CI jobs subsequently passed on PR #19.

See [CI security documentation](docs/CI_SECURITY.md) for scan scope, version pins, risk acceptance and limitations.

## Security and Limitations

- Offline CSV analysis only; no live capture or PCAP support.
- Heuristic DNS rules can produce false positives and false negatives.
- No source-IP or time-window correlation in DNS detection.
- CSV ingestion is unbounded. Structural schema validation is mandatory, but semantic validation of IP addresses, timestamps, ports and domain names remains incomplete.
- Startup checks reject detected special files and revalidate the opened descriptor, but do not eliminate TOCTOU races. Symlinks to regular files are accepted.
- Terminal escaping is not comprehensive across every possible output field.
- Use only synthetic or explicitly authorized network data; real telemetry may be sensitive.
- AI reviews, automated tests and static scanners do not guarantee security.

## Documentation

- [Project vision](VISION.md)
- [Agent instructions](AGENTS.md)
- [AI integration](docs/AI_INTEGRATION.md)
- [Security review](docs/SECURITY_REVIEW.md)
- [DNS detection rules](docs/DNS_DETECTION_RULES.md)
- [Risk classification](docs/RISK_CLASSIFICATION.md)
- [CI security](docs/CI_SECURITY.md)

## Roadmap

- [x] Modular CSV-based network and DNS analysis
- [x] Synthetic data generation and Shannon entropy
- [x] DNS anomaly detection and heuristic risk classification
- [x] CLI help and version flags
- [x] Startup validation and controlled input error handling
- [x] Mandatory structural CSV schema validation and malformed-input rejection
- [x] Regression testing and automated CI security checks
- [x] Controlled AI-assisted development and Agent Skills
- [ ] Semantic CSV validation and bounded ingestion
- [ ] Additional network intrusion detection rules
- [ ] Configurable detection settings through the CLI
- [ ] PCAP support and live monitoring
- [ ] JSON report export

## Peer Review

Peer contributions are reviewed and tested through GitHub pull requests. The help and version flags were contributed through PR #16. Feedback is welcome through GitHub Issues; include reproduction steps, expected behavior, actual behavior and a suggested improvement if available.

## Demonstration and Verification

### Normal Traffic Analysis

Analysis of 1,000 synthetic network records without
triggering DNS anomalies or security alerts.

![Normal traffic analysis](docs/screenshots/normal-analysis.png)

### DNS Anomaly Detection and Security Alerts

Synthetic anomalous DNS traffic demonstrating rule-based
detection and LOW, MEDIUM and HIGH risk classification.

![Security alerts](docs/screenshots/security-alerts.png)

### Automated Regression Testing

The verified regression suite before Issue #21 contained 123 automated tests.

![Regression tests](docs/screenshots/regression-tests.png)

### Automated Security Pipeline

All four GitHub Actions security and testing jobs passed.

![Successful security pipeline](docs/screenshots/ci-pipeline-pass.png)

The initial pipeline detected five Bandit B311 findings.
These were individually reviewed and documented before
applying narrowly scoped risk acceptance annotations.

![Initial pipeline failure](docs/screenshots/ci-pipeline-fail.png)

### Branch Protection

The main branch is protected by mandatory pull requests
and required security status checks.

![Branch protection](docs/screenshots/branch-protection.png)

### Additional Verification Evidence

- [AI agent isolation](docs/screenshots/agent-isolation.png)
- [AI-assisted development](docs/screenshots/ai-workflow.png)
- [Peer review](docs/screenshots/peer-review.png)
- [Startup validation](docs/screenshots/startup-validation.png)

## Disclaimer

Heimdall is an educational cybersecurity project. It is not intended to replace production-grade intrusion detection systems.
