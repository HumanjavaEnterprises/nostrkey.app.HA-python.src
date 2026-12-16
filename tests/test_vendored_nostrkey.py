"""Guard: the vendored nostrkey package must match the recorded manifest."""

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDORED = ROOT / "nostrkey"
MANIFEST = ROOT / "nostrkey.sha256"


def _recorded() -> dict[str, str]:
    recorded = {}
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        digest, name = line.split()
        recorded[name] = digest
    return recorded


def _actual() -> dict[str, str]:
    return {
        path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(VENDORED.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts
    }


def test_vendored_copy_matches_manifest():
    assert _actual() == _recorded(), (
        "vendored nostrkey/ drifted from nostrkey.sha256; re-copy it from the "
        "core repo and regenerate the manifest (see CLAUDE.md)"
    )


def test_plugin_uses_vendored_copy(plugin):
    import nostrkey

    assert Path(nostrkey.__file__).resolve().parent == VENDORED
    assert nostrkey.__version__ == "0.3.9"
