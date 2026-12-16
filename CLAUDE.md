# NostrKey for Hermes: dev context

This is the **Hermes Agent** build of nostrkey. Sibling repo:
`~/development/nostrkey.app.OC-python.src` (the standalone Python SDK, which
publishes `pip install nostrkey`).

## What this repo is

A Hermes plugin (per the `plugins/` shape: `plugin.yaml` manifest +
`__init__.py` with `register(ctx)` + `tools.py` with handlers) that
exposes the `nostrkey` library as seven agent tools.

The bundled `nostrkey/` directory is a vendored copy of the core
library from the OC repo. Fix the OC repo first, then re-vendor here.

To re-vendor: copy the OC repo's `src/nostrkey/` over `nostrkey/`
(no `__pycache__`), then regenerate the manifest from the repo root:

```bash
find nostrkey -type f -not -path '*/__pycache__/*' | sort | xargs shasum -a 256 > nostrkey.sha256
```

`tests/test_vendored_nostrkey.py` fails when `nostrkey/` and
`nostrkey.sha256` disagree, so never edit the vendored files in place.

## Layout

```
nostrkey.app.HA-python.src/
├── plugin.yaml              # Hermes manifest
├── __init__.py              # register(ctx): adds plugin dir to sys.path, then registers tools
├── tools.py                 # Schemas + handlers (7 tools)
├── after-install.md         # Shown after `hermes plugins install`
├── SKILL.md                 # Reveal protocol for the agent (version tracks plugin.yaml)
├── nostrkey/                # Vendored core lib (mirror of OC repo's src/nostrkey/)
├── nostrkey.sha256          # Per-file manifest of the vendored copy
├── tests/                   # python -m pytest tests
├── README.md
├── LICENSE
└── CLAUDE.md                # This file
```

## Why sys.path manipulation in __init__.py?

Hermes loads the plugin via `importlib.util.spec_from_file_location`
under namespace `_NS_PARENT.<slug>` with `__path__ = [plugin_dir]`. The
vendored `nostrkey/` package's internal absolute imports
(`from nostrkey.keys import ...`) need `plugin_dir` on `sys.path` to
resolve. The short shim at the top of `__init__.py` does that.

If we ever move to relative imports throughout the vendored package,
the shim can go.

## Handler kwargs convention

Hermes's tool dispatcher injects `task_id`, `user_task`, and
sometimes `parent_agent` into every handler call. All handlers in
this plugin accept `(args, **kw)` to swallow them. Match the
in-tree convention even though the dispatcher is now tolerant.

The dispatcher tolerance is real: `HumanjavaEnterprises/hermes-agent`
PR #1 (merged 2026-05-08, commit `dcc43ef6`) added
`_filter_kwargs_for_handler` so naive `def handler(args)` signatures
no longer raise `TypeError`. But every bundled plugin uses `**kw`;
keep that convention here. Upstream `NousResearch/hermes-agent` PR
not yet opened.

## Tool surface

Module-level singleton holds the current identity for the session; tools
share it. No auto-load on plugin init: the agent must call `generate`
or `load` explicitly.

## Page

User-facing landing page is at https://loginwithnostr.com/python-agents. Source: `~/development/loginwithnostr.landingpage.src/docs/python-agents/`.
