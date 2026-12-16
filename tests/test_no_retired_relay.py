"""Guard: shipped files must not reference the retired relay."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RETIRED = "nostr" + "keep"
SKIP_DIRS = {".git", ".venv", "venv", "dist", "build", "__pycache__", ".pytest_cache", "node_modules"}
SKIP_FILES = {"CHANGELOG.md", "DESIGN-V2.md", Path(__file__).name}


def _shipped_files():
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.name in SKIP_FILES:
            continue
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.relative_to(ROOT).parts):
            continue
        yield path


def test_no_retired_relay():
    hits = []
    for path in _shipped_files():
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if RETIRED in text.lower():
            hits.append(str(path.relative_to(ROOT)))
    assert not hits, f"retired relay referenced in: {hits}"


if __name__ == "__main__":
    test_no_retired_relay()
    print("ok")
