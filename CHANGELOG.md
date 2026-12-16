# Changelog

## [0.2.4] - 2026-12-16

Docs and metadata corrections. No behaviour change.

### Changed

- Re-vendored `nostrkey` 0.3.9 (docstring and metadata corrections only) and regenerated `nostrkey.sha256`.
- Plugin module docstring now says seven tools, matching what `register` exposes.
- Docs no longer describe the underlying SDK as an OpenClaw build.

## [0.2.3] - 2026-12-16

### Security

- **`nostrkey_save` and `nostrkey_load` are confined to `$HERMES_HOME/.nostrkey`.** `filepath` is a file name or path inside that directory. Symlinks are resolved first, and a path that lands outside is refused with an `Invalid path` error. Before, the tools accepted any path the model supplied.
- `$HERMES_HOME/.nostrkey` is created with mode 0700. Identity files and the reveal audit log are created with mode 0600.
- Updated the vendored `nostrkey` package from 0.2.9 to 0.3.8. This brings in the strict NIP-44 padding check, the remote signer fixes, verified relay subscriptions and `wss://` by default. See the core library changelog for the full list.
- Documented the limit of the reveal gate in README.md and SKILL.md: an agent that can read the host environment or `$HERMES_HOME/.env` can read `NOSTRKEY_REVEAL_CODE`, so the gate protects against accidental disclosure, not against an agent with shell access.

### Changed

- The export tools now call the core `Identity.export_nsec` and `Identity.export_seed_phrase`, so there is one implementation of the reveal gate and audit log. The audit log stays at `$HERMES_HOME/.nostrkey/reveal_audit.log` unless the operator sets `NOSTRKEY_AUDIT_LOG`. Two error messages now use the core wording.
- The seed phrase is held on the identity, so loading another identity with `nostrkey_load` no longer leaves the previous identity's seed phrase exportable.

### Added

- `nostrkey.sha256`, a per-file SHA-256 manifest of the vendored package, and a test that fails when the vendored copy drifts from it.
- Unit tests for the path restriction and the reveal gate, and a GitHub Actions workflow that runs the tests on Python 3.10 and 3.12.

## [0.2.2] - 2026-12-16

### Changed

- Adopted the shared open source repo standard: SECURITY.md with private GitHub reporting, CONTRIBUTING.md, CODE_OF_CONDUCT.md, issue and pull request templates, and a Support section in the README. All contact goes through GitHub.
- Punctuation cleanup across docs, comments and messages. No behavior change.

## [0.2.1] - 2026-12-16

### Fixed

- Replaced the retired NostrKeep relay in the `RelayClient` docstring with `wss://relay.nostrkey.com`, the NIP-46 bunker relay (kind 24133). Added a test that fails if a shipped file names the retired relay.
