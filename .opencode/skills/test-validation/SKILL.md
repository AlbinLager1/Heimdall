
---
name: test-validation
description: Design and evaluate tests for Heimdall functionality.
---

# Test Validation

## Objective

Improve reliability through reproducible
and meaningful test cases.

## Test Categories

- Normal input
- Missing files
- Empty files
- Malformed CSV records
- Boundary values
- Normal DNS traffic
- Suspicious DNS traffic
- Regression testing

## Workflow

1. Identify the functionality under test.
2. Define test inputs.
3. Define expected results.
4. Suggest reproducible test cases.
5. Explain what each test verifies.
6. Evaluate actual results provided by
   the human developer.

## Restrictions

- Do not execute commands.
- Do not modify files.
- Never fabricate test results.
- Prefer deterministic synthetic test data.
