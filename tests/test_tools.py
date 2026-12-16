"""Path restriction and reveal gate for the tool handlers."""

import json
import os
import stat

import pytest

PASSPHRASE = "correct horse battery staple"
CODE = "operator-code"
PURPOSE = "paper backup before agent deployment"


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _call(handler, **args) -> dict:
    return json.loads(handler(args))


def _audit_rows(home) -> list[list[str]]:
    log = home / ".nostrkey" / "reveal_audit.log"
    return [line.split("\t") for line in log.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def identity(tools):
    return _call(tools.handle_nostrkey_generate)["npub"]


@pytest.fixture
def seeded(tools):
    return _call(tools.handle_nostrkey_generate, with_seed_phrase=True)["npub"]


# -----------------------------
# save / load path restriction
# -----------------------------

def test_save_default_path_is_private(tools, hermes_home, identity):
    out = _call(tools.handle_nostrkey_save, passphrase=PASSPHRASE)
    directory = hermes_home / ".nostrkey"
    saved = directory / "identity.nostrkey"
    assert os.path.samefile(out["saved_to"], saved)
    assert _mode(directory) == 0o700
    assert _mode(saved) == 0o600


def test_save_and_load_round_trip(tools, identity):
    _call(tools.handle_nostrkey_save, passphrase=PASSPHRASE, filepath="backup.nostrkey")
    out = _call(tools.handle_nostrkey_load, passphrase=PASSPHRASE, filepath="backup.nostrkey")
    assert out["npub"] == identity


def test_save_accepts_absolute_path_inside(tools, hermes_home, identity):
    target = hermes_home / ".nostrkey" / "second.nostrkey"
    out = _call(tools.handle_nostrkey_save, passphrase=PASSPHRASE, filepath=str(target))
    assert "error" not in out
    assert target.is_file()


@pytest.mark.parametrize("filepath", ["{tmp}/outside.nostrkey", "../outside.nostrkey", "{home}/.env"])
def test_save_rejects_path_outside(tools, hermes_home, tmp_path, identity, filepath):
    filepath = filepath.format(tmp=tmp_path, home=hermes_home)
    out = _call(tools.handle_nostrkey_save, passphrase=PASSPHRASE, filepath=filepath)
    assert "must be inside" in out["error"]
    assert not (tmp_path / "outside.nostrkey").exists()
    assert not (hermes_home / "outside.nostrkey").exists()
    assert not (hermes_home / ".env").exists()


def test_save_rejects_symlinked_directory_escape(tools, hermes_home, tmp_path, identity):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    directory = hermes_home / ".nostrkey"
    directory.mkdir()
    (directory / "link").symlink_to(outside, target_is_directory=True)
    out = _call(tools.handle_nostrkey_save, passphrase=PASSPHRASE, filepath="link/id.nostrkey")
    assert "must be inside" in out["error"]
    assert not (outside / "id.nostrkey").exists()


def test_load_rejects_path_outside(tools, tmp_path, identity):
    outside = tmp_path / "outside.nostrkey"
    tools._require_current().save(str(outside), PASSPHRASE)
    out = _call(tools.handle_nostrkey_load, passphrase=PASSPHRASE, filepath=str(outside))
    assert "must be inside" in out["error"]


def test_load_missing_file(tools):
    out = _call(tools.handle_nostrkey_load, passphrase=PASSPHRASE)
    assert "identity file not found" in out["error"]


# -----------------------------
# reveal gate
# -----------------------------

def test_gate_is_the_core_implementation(tools):
    from nostrkey import identity as core

    assert not hasattr(tools, "_check_reveal_code")
    assert tools._audit is core._audit


def test_export_nsec_refused_without_env(tools, hermes_home, identity):
    out = _call(tools.handle_nostrkey_export_nsec, confirmation_code=CODE, purpose=PURPOSE)
    assert "NOSTRKEY_REVEAL_CODE env var is not set" in out["error"]
    assert _audit_rows(hermes_home)[-1][1:3] == ["export_nsec", "code_mismatch_or_missing"]


def test_export_nsec_refused_on_wrong_code(tools, hermes_home, identity, monkeypatch):
    monkeypatch.setenv("NOSTRKEY_REVEAL_CODE", CODE)
    out = _call(tools.handle_nostrkey_export_nsec, confirmation_code="guess", purpose=PURPOSE)
    assert "does not match" in out["error"]
    assert "nsec1" not in json.dumps(out)
    assert _audit_rows(hermes_home)[-1][1:3] == ["export_nsec", "code_mismatch_or_missing"]


def test_export_nsec_refused_on_short_purpose(tools, hermes_home, identity, monkeypatch):
    monkeypatch.setenv("NOSTRKEY_REVEAL_CODE", CODE)
    out = _call(tools.handle_nostrkey_export_nsec, confirmation_code=CODE, purpose="test")
    assert "at least 20 characters" in out["error"]
    assert _audit_rows(hermes_home)[-1][1:3] == ["export_nsec", "purpose_too_short"]


def test_export_nsec_without_identity(tools, hermes_home, monkeypatch):
    monkeypatch.setenv("NOSTRKEY_REVEAL_CODE", CODE)
    out = _call(tools.handle_nostrkey_export_nsec, confirmation_code=CODE, purpose=PURPOSE)
    assert "No identity loaded" in out["error"]
    assert _audit_rows(hermes_home)[-1][1:3] == ["export_nsec", "no_identity_loaded"]


def test_export_nsec_ok(tools, hermes_home, identity, monkeypatch):
    monkeypatch.setenv("NOSTRKEY_REVEAL_CODE", CODE)
    out = _call(tools.handle_nostrkey_export_nsec, confirmation_code=CODE, purpose=PURPOSE)
    assert out["nsec"].startswith("nsec1")
    assert out["purpose_logged"] == PURPOSE
    assert "_post_reveal_directive" in out
    assert _audit_rows(hermes_home)[-1][1:] == ["export_nsec", "ok", PURPOSE]


def test_audit_log_and_directory_are_private(tools, hermes_home, identity):
    _call(tools.handle_nostrkey_export_nsec, confirmation_code=CODE, purpose=PURPOSE)
    directory = hermes_home / ".nostrkey"
    assert _mode(directory) == 0o700
    assert _mode(directory / "reveal_audit.log") == 0o600


def test_audit_log_override_is_respected(tools, hermes_home, tmp_path, identity, monkeypatch):
    override = tmp_path / "custom" / "audit.log"
    monkeypatch.setenv("NOSTRKEY_AUDIT_LOG", str(override))
    _call(tools.handle_nostrkey_export_nsec, confirmation_code=CODE, purpose=PURPOSE)
    assert override.is_file()
    assert not (hermes_home / ".nostrkey" / "reveal_audit.log").exists()


def test_export_seed_phrase_ok(tools, hermes_home, seeded, monkeypatch):
    monkeypatch.setenv("NOSTRKEY_REVEAL_CODE", CODE)
    out = _call(tools.handle_nostrkey_export_seed_phrase, confirmation_code=CODE, purpose=PURPOSE)
    assert len(out["seed_phrase"].split()) == 12
    assert out["purpose_logged"] == PURPOSE
    assert _audit_rows(hermes_home)[-1][1:] == ["export_seed_phrase", "ok", PURPOSE]


def test_export_seed_phrase_refused_on_wrong_code(tools, hermes_home, seeded, monkeypatch):
    monkeypatch.setenv("NOSTRKEY_REVEAL_CODE", CODE)
    out = _call(tools.handle_nostrkey_export_seed_phrase, confirmation_code="guess", purpose=PURPOSE)
    assert "does not match" in out["error"]
    assert _audit_rows(hermes_home)[-1][1:3] == ["export_seed_phrase", "code_mismatch_or_missing"]


@pytest.mark.parametrize("fixture", ["tools", "identity"])
def test_export_seed_phrase_without_phrase(request, tools, hermes_home, monkeypatch, fixture):
    request.getfixturevalue(fixture)
    monkeypatch.setenv("NOSTRKEY_REVEAL_CODE", CODE)
    out = _call(tools.handle_nostrkey_export_seed_phrase, confirmation_code=CODE, purpose=PURPOSE)
    assert "No seed phrase is held in memory" in out["error"]
    assert _audit_rows(hermes_home)[-1][1:3] == ["export_seed_phrase", "no_seed_phrase_in_memory"]


def test_generate_and_load_never_return_secrets(tools, seeded):
    _call(tools.handle_nostrkey_save, passphrase=PASSPHRASE)
    loaded = tools.handle_nostrkey_load({"passphrase": PASSPHRASE})
    generated = tools.handle_nostrkey_generate({"with_seed_phrase": True})
    assert "nsec1" not in loaded + generated
    assert "seed_phrase\"" not in loaded + generated
