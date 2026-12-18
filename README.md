# ThreatScopeX

ThreatScopeX is a defensive log-analysis and threat-detection application for SOC triage and investigation practice. It combines built-in detections with Sigma rule analysis, event correlation, parsers, and report exports. Findings are leads for analyst review; detections do not establish that an incident occurred.

**Release status:** the latest published release is [v3.0.0](https://github.com/0xsabry/ThreatScopeX/releases/tag/v3.0.0). The current `main` branch contains unreleased development work. The desktop GUI and the additional regression suite are part of that development; they have not been published as a release.

## Current project counts

These counts refer to different code areas and should not be combined:

- 57 built-in detection categories in `core/analyzer.py`.
- 30 correlation rules in `core/correlation.py`.
- 15 behavioral chains in `core/behavioral_chain.py`.
- 50 distinct MITRE ATT&CK technique IDs referenced by the analyzer. Behavioral chains reference 12 tactics; the ATT&CK taxonomy has 14 tactics overall.
- 44 YARA rules across 5 files in `yara_rules/`.

## What it includes

- A command-line interface and Flask web interface for supported log-analysis workflows.
- Windows, Linux, and other log parsers under `parsers/`.
- Built-in detections, correlation rules, behavioral chains, Sigma analysis, and optional YARA scanning.
- JSON, CSV, and STIX exports; PDF and DOCX exports require their optional packages.
- An optional desktop GUI in the current development branch.
- Regression tests for parsing, analysis, Sigma behavior, security helpers, and exports.

See [tests/fixtures/sigma/README.md](tests/fixtures/sigma/README.md) for the Sigma conformance corpus and its documented differences from pySigma. The pySigma comparison is test-only and does not claim event-matching equivalence with a backend.

## Requirements and installation

Python 3.10 or newer is required by the current CI matrix. Install runtime dependencies from the repository root:

```bash
python -m pip install -r requirements.txt
```

For the development and test dependencies, including pySigma's optional semantic cross-check:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The web application can be started with:

```bash
python app.py
```

For available CLI commands and options, run:

```bash
python cli.py --help
```

The interactive desktop GUI is available in the unreleased development branch through the CLI. Check `python cli.py gui --help` before using it; GUI behavior is not covered by the headless CI suite.

## Configuration and data handling

Threat intelligence and AI integrations are optional. Supply any needed API keys through environment variables; never commit keys or real logs. AI transmission is disabled by default (`THREATSCOPE_AI_SEND_DATA=false`), and prompt context is redacted by default when transmission is explicitly enabled (`THREATSCOPE_AI_REDACT=true`). Review the configuration in `config.py` before enabling integrations.

The application processes potentially hostile log content. Use it in a controlled environment, keep it updated, and verify findings against original evidence. The web app is not an authentication or access-control layer; keep it bound to a trusted local interface unless it is protected by a separately configured access-control layer.

## Verification

GitHub Actions runs byte-compilation and the test suite on Python 3.10–3.14. Run the same suite locally with:

```bash
python -m compileall -q .
python -m pytest -q
```

## Separate legacy application

`ThreatscopeX.py` is a retained legacy desktop application with its own 308-rule pattern dictionary. Its rule count is separate from the current web/CLI application's 57 built-in detection categories. CI validates both rule sets; GUI behavior is not exercised by the headless test suite.

## Author

Mohamed Sabry Hamdan (`0xsabry`) · [GitHub](https://github.com/0xsabry) · [Portfolio](https://mohamed-sabry-hamdan.vercel.app/) · [LinkedIn](https://www.linkedin.com/in/mohamed-sabry-hamdan/)

## Contributing and security reports

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change. Report vulnerabilities using the private process in [SECURITY.md](SECURITY.md); do not post sensitive details in public issues. Never include real credentials, API keys, or private logs in a contribution.

## License

ThreatScopeX is distributed under the [MIT License](LICENSE).
