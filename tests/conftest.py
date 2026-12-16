"""Load the plugin the way Hermes does, with a stub for Hermes's tools.registry."""

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = "hermes_plugins.nostrkey"


def _stub_registry() -> None:
    registry = types.ModuleType("tools.registry")
    registry.tool_result = lambda data: json.dumps(data)
    registry.tool_error = lambda message: json.dumps({"error": message})
    package = types.ModuleType("tools")
    package.__path__ = []
    package.registry = registry
    sys.modules["tools"] = package
    sys.modules["tools.registry"] = registry


def _load_plugin():
    _stub_registry()
    spec = importlib.util.spec_from_file_location(
        PLUGIN, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[PLUGIN] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def plugin():
    return _load_plugin()


@pytest.fixture
def hermes_home(tmp_path, monkeypatch):
    home = tmp_path / "hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setenv("NOSTRKEY_AUDIT_LOG", "")
    monkeypatch.delenv("NOSTRKEY_REVEAL_CODE", raising=False)
    return home


@pytest.fixture
def tools(plugin, hermes_home, monkeypatch):
    module = sys.modules[f"{PLUGIN}.tools"]
    monkeypatch.setattr(module, "_current", None)
    return module
