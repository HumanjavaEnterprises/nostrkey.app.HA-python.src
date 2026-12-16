"""Guard: every skill file states the package version."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "venv", "dist", "build", "__pycache__", ".pytest_cache", "node_modules"}
VERSION_SOURCES = (
    ("pyproject.toml", r'^version\s*=\s*"([^"]+)"'),
    ("plugin.yaml", r"^version:\s*(\S+)"),
)


def _package_version():
    for name, pattern in VERSION_SOURCES:
        path = ROOT / name
        if path.is_file():
            return re.search(pattern, path.read_text(encoding="utf-8"), re.M).group(1)
    raise AssertionError("no pyproject.toml or plugin.yaml at the repo root")


def _frontmatter_version(text):
    if not text.startswith("---\n"):
        return None
    match = re.search(r"^version:\s*(\S+)", text.split("\n---", 1)[0], re.M)
    return match.group(1) if match else None


def test_skill_versions_match_package():
    expected = _package_version()
    stale = {}
    for path in ROOT.rglob("*.md"):
        parts = path.relative_to(ROOT).parts
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in parts):
            continue
        found = _frontmatter_version(path.read_text(encoding="utf-8"))
        if found is not None and found != expected:
            stale["/".join(parts)] = found
    assert not stale, f"skill files not at {expected}: {stale}"


if __name__ == "__main__":
    test_skill_versions_match_package()
    print("ok")
