# Contributing to ThreatScopeX

Thank you for your interest in contributing. ThreatScopeX welcomes useful, evidence-backed changes to its defensive analysis tooling.

## Project layout

- `core/analyzer.py`: current web and CLI built-in detections (`BUILTIN_PATTERNS`, 57 categories).
- `core/correlation.py`: current correlation rules.
- `core/behavioral_chain.py`: behavioral chains.
- `parsers/`: current log parsers.
- `sigma_rules/` and `yara_rules/`: local rule data.
- `app.py` and `cli.py`: current web and command-line entry points.
- `gui.py`: desktop interface for the current application.
- `ThreatscopeX.py`: separate legacy single-file desktop application with its own 308-rule `PATTERNS` dictionary. Do not combine its counts with the current application.

Check for existing rules and tests before adding detections. Include representative synthetic input, expected output, and false-positive considerations. Never commit private logs, credentials, or API keys.

## Changes and testing

Read `SECURITY.md` before reporting a vulnerability. Do not publish sensitive vulnerability details in an issue.

From the repository root, install dependencies and run the same compile and test checks used by CI:

```bash
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m compileall -q .
python -m pytest -q
```

The test suite covers the current application's patterns, CLI, Flask routes, Sigma parsing and matching behavior, exports, and security helpers. It also checks the legacy rule dictionary and runs its CLI sample test when Tkinter is available. The GUI itself is not launched by CI.

Keep documentation accurate about which application is covered, distinguish test-only/offline checks from live integrations, and describe mocks where used.

## Code style

Follow PEP 8 where practical, use descriptive names, comment complex regular expressions, and keep new web-application code in the existing packages. Do not add network access to offline analysis paths without documenting the behavior.

## License

Contributions are distributed under the repository's MIT license (see `LICENSE`).
