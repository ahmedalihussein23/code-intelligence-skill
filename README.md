# CodeIntelligence

Run a bounded, read-only Python AST review for selected risky patterns, then confirm each finding in context and verify the repair with tests. This is not an autonomous code fixer or security certification.

## Run

```bash
npx skills add ahmedalihussein23/code-intelligence-skill
python3 scripts/python_quality.py path/to/changed.py --format json --fail-on high
```

Python 3.10+; standard library only. Findings include path, line, rule, severity, and an explanation. Source lines are not copied into the report, and files are parsed but never executed.

## Examples

- `unsafe_sample.py` demonstrates a mutable default, dynamic `eval`, and discarded exception.
- `unsafe_shell.py` demonstrates shell-command construction as a review signal.
- `safer_sample.py` and `safer_subprocess.py` demonstrate corresponding safer patterns.

These examples are static fixtures; none is imported or executed by tests.

## Compatibility

| Target | Status |
|---|---|
| Agent Skills format | Metadata validated locally |
| skills CLI | Public Skills CLI install tested for Codex file placement; runtime behavior inside a live agent was not tested. |
| Codex / Claude Code / Cursor / Copilot / Gemini CLI | Portable skill instructions; individual runtime tests not performed |
| Analyzer | Python AST only; unit tests cover the listed rules and syntax-error handling |

## Competitive position

Superpowers emphasizes methodology and test-driven development; gstack provides production-oriented review, QA, and release workflows. CodeIntelligence contributes a small, deterministic Python AST scanner that can provide line-level leads before human/agent review. It is intentionally narrower than those tool suites and has no measured head-to-head precision or recall benchmark.

## Test

```bash
python3 -m unittest discover -s tests -v
python3 scripts/python_quality.py examples/safer_sample.py --format json
```

## Limits and license

The checker does not understand project-specific APIs, aliases, taint across files, type behavior, or other programming languages. Findings can be false positives and clean scans can miss defects. MIT licensed, no third-party dependencies.
