# Python analyzer rules

The CLI parses but does not execute Python files. It reports syntax errors, bare or broad exception handlers, empty exception handlers, mutable list/dict/set defaults, dynamic `eval`/`exec`, `subprocess` calls with `shell=True`, and `pickle.loads` calls.

Each pattern is a review signal, not a verdict. For example, broad exception handling may be appropriate at a process boundary; `pickle.loads` may be safe only with trusted input. Confirm data provenance, reachability, and intended behavior before changing code. The analyzer does not inspect aliases, imported wrappers, reflection, or non-Python files.
