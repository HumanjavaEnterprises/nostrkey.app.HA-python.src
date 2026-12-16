# nostrkey for Hermes: installed ✓

Your Hermes Agent now has 7 tools in the `nostrkey` toolset:

- `nostrkey_generate`: create a fresh keypair
- `nostrkey_whoami`: print loaded npub
- `nostrkey_save`: encrypt + persist to disk
- `nostrkey_load`: decrypt + load from disk
- `nostrkey_sign_event`: sign a Nostr event
- `nostrkey_export_nsec`: gated nsec export
- `nostrkey_export_seed_phrase`: gated seed phrase export

The two export tools need `NOSTRKEY_REVEAL_CODE`; see the README.

## First run

```text
> Generate me a Nostr identity, then save it.
```

The default save location is `$HERMES_HOME/.nostrkey/identity.nostrkey`
(save and load only work inside `$HERMES_HOME/.nostrkey`),
encrypted with the passphrase you supply. If you lose the passphrase the
identity is gone; there is no recovery flow.

## Dependencies

This plugin vendors the `nostrkey` library and depends on:
`cryptography`, `bech32`, `mnemonic`, `websockets`. `plugin.yaml` does
not declare them, so they must already be in the Hermes venv. If imports
fail, run:

```bash
uv pip install cryptography bech32 mnemonic websockets
```

inside the Hermes venv.

## Source

- This plugin: <https://github.com/HumanjavaEnterprises/nostrkey.app.HA-python.src>
- Underlying library (PyPI / OpenClaw): <https://pypi.org/project/nostrkey/>
- Docs: <https://loginwithnostr.com/python-agents>
