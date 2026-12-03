---
name: code-intelligence
description: Review AI-written Python code for a bounded set of correctness, security, and maintainability hazards, then validate concrete fixes with project tests. Use for Python changes or code review; do not present static findings as proof that code is secure or correct.
---

# CodeIntelligence

Review generated code by following inputs, state changes, error paths, and tests. Prefer a small reproducible finding with a line number over broad claims.

## Workflow

1. Identify changed files, language, public inputs, trust boundaries, side effects, and project test commands. Scope the review to the user's requested change.
2. For Python, run `scripts/python_quality.py <path>` for syntax validation and the included AST checks. Use `examples/` to see the finding format.
3. Inspect each candidate in context. Confirm whether it is reachable and whether existing safeguards or tests address it; remove false positives from the final report with rationale.
4. Prioritize exploitable security issues and correctness regressions. Propose the smallest repair, then write or update a regression test before applying the fix when practical.
5. Run the targeted tests and relevant full suite. Report only commands actually run and keep untested languages/runtime behavior explicit.

## Scope and limits

- The bundled analyzer is Python-only and checks a small set of AST patterns; it does not resolve imports, types, call graphs, or framework semantics.
- Do not infer that the absence of findings means code is safe.
- Do not run untrusted code during static analysis.
- See [references/rules.md](references/rules.md) for rule meanings and false-positive guidance.
