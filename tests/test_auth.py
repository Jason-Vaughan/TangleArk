"""Tests for private Settings password state and ephemeral sessions."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import tangleark.auth as auth_module
from tangleark.auth import (
    AuthError,
    SettingsAuth,
    initialize_fresh_auth,
    reset_settings_password,
)

ROOT_SECRET = "root-secret-" + "x" * 32


def test_fresh_password_state_never_stores_password_or_root_secret(tmp_path: Path) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    initialize_fresh_auth(path)
    auth = SettingsAuth(path, ROOT_SECRET)

    assert auth.public_state() == {"mode": "setup"}
    session = auth.create_password(
        "correct horse battery staple",
        "correct horse battery staple",
        legacy_access_code=None,
    )

    serialized = path.read_text(encoding="utf-8")
    assert "correct horse" not in serialized
    assert ROOT_SECRET not in serialized
    assert json.loads(serialized)["password"]["algorithm"] == "scrypt"
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert auth.authenticate(session.bearer) == session
    assert auth.csrf_valid(session.bearer, session.csrf)
    assert not auth.csrf_valid(session.bearer, "wrong")


def test_missing_state_migrates_existing_access_code_without_breaking_internal_health_auth(
    tmp_path: Path,
) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    auth = SettingsAuth(path, ROOT_SECRET)

    assert auth.public_state() == {"mode": "legacy"}
    assert auth.authenticate(ROOT_SECRET) is not None
    with pytest.raises(AuthError, match="access code"):
        auth.create_password("new password value", "new password value", legacy_access_code="bad")

    session = auth.create_password(
        "new password value", "new password value", legacy_access_code=ROOT_SECRET
    )

    assert auth.public_state() == {"mode": "password"}
    assert auth.authenticate(ROOT_SECRET) is not None
    assert auth.authenticate(session.bearer) == session
    login = auth.login("new password value")
    assert auth.csrf_valid(login.bearer, login.csrf)


def test_legacy_password_creation_is_serialized_and_rate_limited(tmp_path: Path) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    auth = SettingsAuth(path, ROOT_SECRET)

    for _attempt in range(8):
        with pytest.raises(AuthError, match="access code"):
            auth.create_password(
                "new password value", "new password value", legacy_access_code="wrong"
            )
    with pytest.raises(AuthError, match="temporarily unavailable"):
        auth.create_password(
            "new password value", "new password value", legacy_access_code=ROOT_SECRET
        )


def test_ephemeral_session_table_is_bounded(tmp_path: Path) -> None:
    auth = SettingsAuth(tmp_path / "private" / "settings-auth.json", ROOT_SECRET)
    sessions = [auth.login(ROOT_SECRET) for _attempt in range(65)]

    assert auth.authenticate(sessions[0].bearer) is None
    assert auth.authenticate(sessions[-1].bearer) == sessions[-1]


def test_confirmation_policy_and_wrong_password_fail_closed(tmp_path: Path) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    initialize_fresh_auth(path)
    auth = SettingsAuth(path, ROOT_SECRET)

    with pytest.raises(AuthError, match="confirmation"):
        auth.create_password("long enough password", "different password", legacy_access_code=None)
    with pytest.raises(AuthError, match="10 to 256"):
        auth.create_password("short", "short", legacy_access_code=None)
    with pytest.raises(AuthError, match="control"):
        auth.create_password("long password\n", "long password\n", legacy_access_code=None)

    auth.create_password("long enough password", "long enough password", legacy_access_code=None)
    with pytest.raises(AuthError, match="sign-in failed"):
        auth.login("wrong password")


def test_host_local_reset_revokes_revision_and_is_audited(tmp_path: Path) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    audit = tmp_path / "status" / "audit.jsonl"
    initialize_fresh_auth(path)
    auth = SettingsAuth(path, ROOT_SECRET)
    session = auth.create_password(
        "long enough password", "long enough password", legacy_access_code=None
    )

    reset_settings_password(path, audit)

    assert auth.public_state() == {"mode": "setup"}
    assert auth.authenticate(session.bearer) is None
    state_after_reset = path.read_bytes()
    audit_after_reset = audit.read_bytes()
    events = [json.loads(line)["event"] for line in audit.read_text(encoding="utf-8").splitlines()]
    assert events == ["settings_password_reset_prepared", "settings_password_reset_committed"]
    assert ROOT_SECRET not in audit.read_text(encoding="utf-8")

    # Re-entry after a crash following COMMIT is deterministic and does not
    # manufacture a second reset transaction.
    reset_settings_password(path, audit)
    assert path.read_bytes() == state_after_reset
    assert audit.read_bytes() == audit_after_reset


def test_host_local_reset_audit_failure_preserves_state_and_session(tmp_path: Path) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    blocked_audit_parent = tmp_path / "blocked-audit-parent"
    blocked_audit_parent.write_text("not a directory", encoding="utf-8")
    audit = blocked_audit_parent / "audit.jsonl"
    initialize_fresh_auth(path)
    auth = SettingsAuth(path, ROOT_SECRET)
    session = auth.create_password(
        "long enough password", "long enough password", legacy_access_code=None
    )
    prior_serialized = path.read_bytes()

    with pytest.raises(AuthError, match="could not be audited"):
        reset_settings_password(path, audit)

    assert path.read_bytes() == prior_serialized
    assert auth.public_state() == {"mode": "password"}
    assert auth.authenticate(session.bearer) == session


def test_host_local_reset_state_write_failure_leaves_prepare_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    audit = tmp_path / "status" / "audit.jsonl"
    initialize_fresh_auth(path)
    auth = SettingsAuth(path, ROOT_SECRET)
    session = auth.create_password(
        "long enough password", "long enough password", legacy_access_code=None
    )
    prior_serialized = path.read_bytes()
    real_atomic_write = auth_module._atomic_private_write

    def interrupt_state_write(candidate: Path, data: bytes) -> None:
        if candidate == path:
            raise AuthError("simulated state interruption")
        real_atomic_write(candidate, data)

    monkeypatch.setattr(auth_module, "_atomic_private_write", interrupt_state_write)

    with pytest.raises(AuthError, match="state interruption"):
        reset_settings_password(path, audit)

    assert path.read_bytes() == prior_serialized
    assert auth.authenticate(session.bearer) == session
    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert [record["event"] for record in records] == ["settings_password_reset_prepared"]


def test_host_local_reset_repairs_partial_prepare_before_new_transaction(tmp_path: Path) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    audit = tmp_path / "status" / "audit.jsonl"
    initialize_fresh_auth(path)
    auth = SettingsAuth(path, ROOT_SECRET)
    auth.create_password("long enough password", "long enough password", legacy_access_code=None)
    audit.parent.mkdir()
    audit.write_bytes(b'{"event":"settings_password_reset_prepared","txid":"interrupted')

    reset_settings_password(path, audit)

    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert [record["event"] for record in records] == [
        "settings_password_reset_prepared",
        "settings_password_reset_committed",
    ]
    assert len({record["txid"] for record in records}) == 1


def test_host_local_reset_commit_interruption_recovers_same_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    audit = tmp_path / "status" / "audit.jsonl"
    initialize_fresh_auth(path)
    auth = SettingsAuth(path, ROOT_SECRET)
    session = auth.create_password(
        "long enough password", "long enough password", legacy_access_code=None
    )
    real_append_audit = auth_module._append_audit
    commit_interrupted = False

    def interrupt_commit(candidate: Path, event: str, **details: object) -> None:
        nonlocal commit_interrupted
        if event == "settings_password_reset_committed" and not commit_interrupted:
            commit_interrupted = True
            raise AuthError("simulated commit interruption")
        real_append_audit(candidate, event, **details)

    monkeypatch.setattr(auth_module, "_append_audit", interrupt_commit)

    with pytest.raises(AuthError, match="commit interruption"):
        reset_settings_password(path, audit)

    interrupted_state = path.read_bytes()
    state = json.loads(interrupted_state)
    txid = state["reset_audit"]["txid"]
    assert auth.public_state() == {"mode": "setup"}
    assert auth.authenticate(session.bearer) is None
    assert [
        json.loads(line)["event"] for line in audit.read_text(encoding="utf-8").splitlines()
    ] == ["settings_password_reset_prepared"]

    with audit.open("ab") as stream:
        stream.write(b'{"event":"settings_password_reset_committed","txid":"interrupted')
        stream.flush()
        os.fsync(stream.fileno())

    reset_settings_password(path, audit)

    assert path.read_bytes() == interrupted_state
    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert [record["event"] for record in records] == [
        "settings_password_reset_prepared",
        "settings_password_reset_committed",
    ]
    assert {record["txid"] for record in records} == {txid}


def test_symlink_state_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text("{}", encoding="utf-8")
    path = tmp_path / "settings-auth.json"
    path.symlink_to(target)

    with pytest.raises(AuthError, match="opened safely"):
        initialize_fresh_auth(path)
    with pytest.raises(AuthError, match="opened safely"):
        SettingsAuth(path, ROOT_SECRET).public_state()


def test_publicly_readable_state_and_non_regular_lock_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    initialize_fresh_auth(path)
    path.chmod(0o644)
    with pytest.raises(AuthError, match="private regular file"):
        SettingsAuth(path, ROOT_SECRET).public_state()

    path.chmod(0o600)
    lock = path.with_name(f".{path.name}.lock")
    lock.parent.mkdir(exist_ok=True)
    lock.unlink(missing_ok=True)
    os.mkfifo(lock)
    with pytest.raises(AuthError, match="lock must be a regular file"):
        SettingsAuth(path, ROOT_SECRET).create_password(
            "long enough password", "long enough password", legacy_access_code=None
        )


def test_existing_or_raced_fresh_state_is_validated_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "private" / "settings-auth.json"
    path.parent.mkdir()
    path.write_text("{}\n", encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(AuthError, match="state is invalid"):
        initialize_fresh_auth(path)

    path.unlink()
    target = tmp_path / "attacker.json"
    target.write_text("{}\n", encoding="utf-8")
    real_open = auth_module.os.open
    raced = False

    def racing_open(candidate, flags, mode=0o777, *, dir_fd=None):
        nonlocal raced
        if Path(candidate) == path and flags & os.O_EXCL and not raced:
            raced = True
            path.symlink_to(target)
        if dir_fd is None:
            return real_open(candidate, flags, mode)
        return real_open(candidate, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(auth_module.os, "open", racing_open)
    with pytest.raises(AuthError, match="opened safely"):
        initialize_fresh_auth(path)
