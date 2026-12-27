
---
name: security-review
description: Review Heimdall source code for security weaknesses.
---

# Security Review

## Objective

Identify security weaknesses in the project
without modifying source code.

## Review Areas

- Input validation
- File handling
- Exception handling
- Sensitive information exposure
- Unsafe command execution
- Resource exhaustion
- Untrusted network data
- False positives and false negatives

## Expected Output

For each finding, provide:

- Severity: Low, Medium, High or Critical
- Affected file and function
- Description
- Potential impact
- Recommended mitigation

## Restrictions

- Read-only analysis.
- Do not access credentials.
- Do not execute commands.
- Do not modify project files.
- Clearly distinguish confirmed findings
  from potential weaknesses.
