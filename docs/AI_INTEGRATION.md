# AI Integration – Heimdall

**Author:** Albin Lager  
**Course:** Applied Script  
**AI tool:** OpenCode v2.6.7  
**Model:** DeepSeek V4.1 Flash 1214 Free  
**Environment:** Kali Linux (VirtualBox)

## 1. Purpose

AI is integrated into the development workflow of Heimdall to support:

- GitHub issue analysis.
- Controlled code implementation.
- Security reviews.
- Regression test development.
- Identification of potential weaknesses.
- Technical documentation.

AI acts as a development assistant rather than an autonomous decision-maker. The developer remains responsible for reviewing, approving, testing, and publishing changes.

## 2. Security Architecture

The AI agent operates under a dedicated Linux user account with a separate project workspace.

The environment is designed around the following security principles:

- Least Privilege.
- Separation of Privileges.
- Defense in Depth.
- Human-in-the-Loop.

### Security Controls

| Control | Purpose |
|---|---|
| Dedicated Linux user | Separates the AI agent from the primary development account |
| Separate repository clone | Protects the primary development workspace |
| Restricted filesystem access | Prevents access to protected user files |
| Restricted shell execution | Prevents autonomous command execution through the shell tool |
| Controlled file editing | Requires human approval for code changes |
| No GitHub credentials provided to the agent | Limits authenticated repository operations |
| Human-controlled PR workflow | Changes are reviewed and tested before merging into main |
| Squash merging | Maintains a clean and linear main branch history |
| Human code review | Ensures AI-generated changes are reviewed before publication |

## 3. Agent Configuration

The AI development environment uses the following configuration files:

- `AGENTS.md` – Operational instructions and security restrictions.
- `VISION.md` – Project objectives, scope, and development roadmap.
- `opencode.json` – Tool permissions and access restrictions.
- `.opencode/skills/` – Specialized Agent Skills.

Project instructions guide agent behavior, while operating system permissions and tool restrictions provide additional technical enforcement.

## 4. Agent Skills

Three specialized Agent Skills were developed for Heimdall.

| Skill | Responsibility |
|---|---|
| issue-analysis | Identify root causes and propose minimal, safe fixes |
| security-review | Identify security weaknesses and recommend mitigations |
| test-validation | Design reproducible tests and evaluate test coverage |

All three skills were successfully loaded through OpenCode's skill tool.

## 5. AI-Assisted Development Workflow

1. Identify a problem or GitHub issue.
2. Allow the AI agent to perform read-only analysis.
3. Review the proposed solution.
4. Approve a limited implementation.
5. Review the resulting code changes.
6. Manually execute regression tests.
7. Perform a security review.
8. Transfer approved changes to the primary development workspace.
9. Commit and submit a pull request.
10. Review and merge approved changes.

The AI agent is not authorized to independently commit, push, or merge changes.

## 6. Practical Implementation – GitHub Issue #2

### Problem

Heimdall terminated with an unhandled FileNotFoundError when the input CSV file was missing.

### AI Contribution

The AI agent:

- Identified the root cause.
- Proposed a minimal solution.
- Implemented the approved exception handling.
- Added two automated regression tests.
- Performed a static security review.

### Implemented Solution

- Catch FileNotFoundError.
- Print a clear error message to stderr.
- Return exit code 1 when the input file is missing.
- Return exit code 0 after successful analysis.
- Preserve the existing network and DNS analysis logic.

### Verified Test Results

| Test | Result |
|---|---|
| Existing input file | PASS |
| Missing input file | PASS |

Both automated regression tests were manually executed and verified by the developer.

## 7. Permission Validation

Controlled permission tests were performed to evaluate the agent's restrictions.

The tests demonstrated:

- Denied access to protected directories belonging to the primary Linux user.
- Restricted access to shell execution tools.
- Read-only project analysis.
- Human-controlled file creation and editing.
- Successful loading of specialized Agent Skills.

These tests demonstrate specific security controls but do not constitute a complete security audit or guarantee of isolation.

## 8. Security Review

The AI-assisted static security review identified six improvement areas:

- Unbounded CSV ingestion.
- Missing CSV input validation.
- Unsafe handling of untrusted terminal output.
- Incomplete exception handling.
- Potential exposure of sensitive network telemetry.
- Limitations in DNS anomaly detection.

These findings will guide future development.

## 9. Limitations

AI-generated code and security recommendations may contain errors or incomplete assumptions.

All AI-generated changes must therefore be independently reviewed and tested.

The current AI integration supports the development process. AI is not currently part of Heimdall's runtime network traffic analysis or threat detection engine.

Only synthetic or explicitly authorized network data should be used.

## 10. Conclusion

The AI integration demonstrates how AI-assisted development can be combined with cybersecurity principles, controlled permissions, human oversight, automated testing, and structured Git workflows.

## 11. Development Follow-up

Following the initial AI integration, the controlled
development workflow was applied throughout the project.

| Issue | Development contribution |
|---|---|
| #2 | Missing input file handling |
| #8 | Protocol and DNS identifier normalization |
| #9 | Empty CSV input validation |
| #10 | Core analyzer regression tests |
| #5 | DNS anomaly detection |
| #6 | Risk classification and security alerts |
| #7 | Environment validation and startup checks |
| #18 | Automated CI security pipeline |

### Human Review and Corrections

The developer actively reviewed AI-generated proposals
and implementations rather than accepting them blindly.

Examples of human-review refinements include:

- Correct handling of trailing DNS root dots.
- Detection of whitespace-only CSV input.
- Additional analyzer edge-case regression tests.
- Deterministic test data using reserved domains.
- Terminal control-character escaping.
- Duplicate-rule protection in risk scoring.
- Strict validation of severity configuration.
- Correction of an invalid OSError constructor in a test.
- Narrow, documented acceptance of five Bandit B311
  findings in the synthetic data generator.

These examples demonstrate that AI-generated code
requires independent technical verification.

### Regression Test Development

| Development stage | Passing tests |
|---|---:|
| Issue #8 | 19 |
| Issue #9 | 26 |
| Issue #10 | 42 |
| Issue #5 | 72 |
| Issue #6 | 100 |
| Issue #7 | 123 |

The tests were manually executed and verified by the
human developer.

Test counts represent regression test methods,
not percentage-based source code coverage.

### Continuous Integration

GitHub Actions provides four automated checks:

- Bandit static security analysis.
- Semgrep static security analysis.
- Gitleaks secret scanning.
- Python unittest regression testing.

The initial security pipeline identified five B311
findings in the synthetic data generator.

Following human review, five narrowly scoped and
documented annotations were approved. The generator's
behavior and deterministic output were preserved.

All four CI jobs subsequently passed.

See [CI Security](CI_SECURITY.md) for the detailed
security review, verification and risk acceptance.

### Peer Collaboration

Pull request #16 introduced the --help and --version
command-line flags through a classmate's contribution.

The contribution was reviewed and manually tested
against the latest project version before merging.

All 123 existing regression tests were preserved.

### Final Responsibility

The human developer remains responsible for:

- Selecting and prioritizing issues.
- Approving proposed implementations.
- Reviewing code changes.
- Executing and interpreting tests.
- Evaluating security findings.
- Accepting or rejecting risks.
- Committing, pushing and merging changes.

The AI agent remains a development assistant,
not an autonomous repository maintainer.