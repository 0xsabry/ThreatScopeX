# Contributing to ThreatScopeX

Thank you for your interest in contributing. ThreatScopeX welcomes contributions from the security community.

ThreatScopeX is organized as a modular Python application (`app.py` for the web app and `cli.py` for the CLI), with `ThreatscopeX.py` also present in the repository root.

## Where to contribute

- Detection categories and analysis logic: `core/analyzer.py` (see `BUILTIN_PATTERNS`)
- Event correlation: `core/correlation.py`
- Behavioural chains: `core/behavioral_chain.py`
- Legacy pattern dictionaries: `PATTERNS`, `MITRE_DESCRIPTIONS`, and `CORRELATION_RULES` in `ThreatscopeX.py`
- Sigma rules: `sigma_rules/`
- YARA rules: `yara_rules/`
- Log parsers: `parsers/` (including `parsers/forensic_parsers.py`)
- AI investigation modules: `ai/`
- Reporting and exports: `export/`
- Web application: `app.py`
- CLI: `cli.py`

Check the existing implementation before adding a new rule or feature, and avoid duplicating existing detections.

## Reporting bugs

- Open an issue with a clear description.
- Include the log file type (`.log`, `.txt`, `.evtx`) and your Python version.
- Attach error tracebacks if applicable. Never include real credentials, API keys, or private logs.

## Adding detection rules

1. Fork the repository.
2. Add or update the rule in the relevant module above, following the structure already used there (for `ThreatscopeX.py` rules: `patterns`, `severity`, `weight`, `category`, `desc`, `mitre`).
3. Add the corresponding MITRE technique description if it is new.
4. Include representative input and the expected output.
5. Submit a pull request describing the change and any false-positive considerations.

## Adding Sigma rules

1. Create a `.yml` file in the `sigma_rules/` directory.
2. Follow the [Sigma specification](https://github.com/SigmaHQ/sigma).
3. Include `detection.keywords` for pattern matching where applicable.
4. Submit a pull request.

## Adding correlation rules

1. Add the rule to `core/correlation.py` (or to `CORRELATION_RULES` in `ThreatscopeX.py` if you are changing the legacy implementation), following the existing structure (`name`, `requires`, `severity`, `score_boost`, `desc`).
2. Document which rule IDs it depends on and why.

## Code style

- Follow PEP 8 where practical.
- Use descriptive variable names and keep modules focused.
- Comment complex regex patterns.
- Validate untrusted input, and do not add network calls to offline analysis paths without documenting the behaviour.

## Testing

A formal automated test suite is not yet established for this repository. Until one is added, document the exact commands and sample inputs you used to validate a change. As a minimum syntax check, run:

```bash
python -m py_compile app.py cli.py ThreatscopeX.py
```

and confirm any regex patterns you touched compile without errors.

## License

Contributions are distributed under the repository's MIT license (see `LICENSE`).
