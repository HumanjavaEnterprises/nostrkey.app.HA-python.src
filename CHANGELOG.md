# Changelog

## [0.2.2] - 2026-12-16

### Changed

- Adopted the shared open source repo standard: SECURITY.md with private GitHub reporting, CONTRIBUTING.md, CODE_OF_CONDUCT.md, issue and pull request templates, and a Support section in the README. All contact goes through GitHub.
- Punctuation cleanup across docs, comments and messages. No behavior change.

## [0.2.1] - 2026-12-16

### Fixed

- Replaced the retired NostrKeep relay in the `RelayClient` docstring with `wss://relay.nostrkey.com`, the NIP-46 bunker relay (kind 24133). Added a test that fails if a shipped file names the retired relay.
