# Contributing to NostrKey for Hermes Agent

Thank you for considering a contribution.

## Code of Conduct

Everyone taking part in this project is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting security issues

Never report a vulnerability in a public issue. Use a private advisory:
https://github.com/HumanjavaEnterprises/nostrkey.app.HA-python.src/security/advisories/new

## Reporting bugs and suggesting features

Use the issue templates at
https://github.com/HumanjavaEnterprises/nostrkey.app.HA-python.src/issues/new/choose and search the
existing issues first. A good report includes a clear title, exact steps to
reproduce, a minimal code example, what you expected and what happened, and your
Python and package version.

## Development setup

Requirements: Python 3.10 or newer.

```bash
git clone https://github.com/<your-username>/nostrkey.app.HA-python.src.git
cd nostrkey.app.HA-python.src
python -m venv .venv && source .venv/bin/activate
pip install cryptography bech32 mnemonic websockets pytest
```

## Before opening a pull request

Run these and make sure they pass:

```bash
python -m pytest -q tests
```

## Pull requests

1. Fork the repo and branch from `main`.
2. Keep each change focused, and add or update tests.
3. Update README.md and CHANGELOG.md when behavior changes.
4. Fill in the pull request template.

## Style

- Python, following the existing code style, with type hints on public APIs.
- Docstrings on public APIs.
- Prefer zero new runtime dependencies.

## License

By contributing, you agree that your contributions are licensed under the MIT License.
