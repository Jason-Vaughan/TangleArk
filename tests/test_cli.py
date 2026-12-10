"""Tests for the TangleArk command-line interface."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

import tangleark.__main__ as cli_module
from tangleark.__main__ import main

ROOT = Path(__file__).parents[1]


def test_registry_validate_command_succeeds() -> None:
    """The CLI accepts the checked-in registry."""
    assert main(["registry", "validate", str(ROOT / "collections.yaml")]) == 0


def test_registry_validate_command_reports_failure(tmp_path: Path) -> None:
    """The CLI returns a stable non-zero code for an invalid registry."""
    registry_path = tmp_path / "collections.yaml"
    registry_path.write_text("schema_version: 1\ncollections: []\n", encoding="utf-8")
    assert main(["registry", "validate", str(registry_path)]) == 2


def test_settings_password_reset_command_uses_explicit_host_paths(
    tmp_path: Path, monkeypatch
) -> None:
    observed: dict[str, Path] = {}

    def reset(auth_state: Path, audit_log: Path) -> None:
        observed.update(auth_state=auth_state, audit_log=audit_log)

    monkeypatch.setattr(cli_module, "reset_settings_password", reset)
    auth_state = tmp_path / "private" / "settings-auth.json"
    audit_log = tmp_path / "status" / "audit.jsonl"

    assert (
        main(
            [
                "manager",
                "reset-settings-password",
                "--auth-state",
                str(auth_state),
                "--audit-log",
                str(audit_log),
            ]
        )
        == 0
    )
    assert observed == {"auth_state": auth_state, "audit_log": audit_log}


def test_archive_fetch_command_passes_configured_safety_paths(tmp_path: Path, monkeypatch) -> None:
    """The CLI forwards explicit budget, storage and validator configuration."""
    observed = {}

    def acquire(registry_path, collection_id, **kwargs):
        observed.update(
            registry_path=registry_path,
            collection_id=collection_id,
            **kwargs,
        )
        return SimpleNamespace(
            collection_id=collection_id,
            version="2026-01",
            size_bytes=7,
            sha256="a" * 64,
            archive_path=tmp_path / "archive" / "fixture.zim",
        )

    monkeypatch.setattr(cli_module, "acquire_collection", acquire)
    result = main(
        [
            "archive",
            "fetch",
            "fixture",
            "--registry",
            str(tmp_path / "registry.yaml"),
            "--archive-root",
            str(tmp_path / "archive"),
            "--staging-root",
            str(tmp_path / "staging"),
            "--budget-bytes",
            "1000",
            "--zimcheck",
            "/tools/zimcheck",
            "--zimcheck-timeout",
            "30",
            "--status-json",
            str(tmp_path / "status" / "update.json"),
        ]
    )

    assert result == 0
    assert observed == {
        "registry_path": tmp_path / "registry.yaml",
        "collection_id": "fixture",
        "archive_root": tmp_path / "archive",
        "staging_root": tmp_path / "staging",
        "budget_bytes": 1000,
        "zimcheck_executable": "/tools/zimcheck",
        "zimcheck_timeout": 30.0,
        "status_path": tmp_path / "status" / "update.json",
    }


def test_upgrade_command_is_dry_run_by_default(tmp_path: Path, monkeypatch) -> None:
    observed = {}

    def perform_upgrade(project_root, target_tag, **kwargs):
        observed.update(project_root=project_root, target_tag=target_tag, **kwargs)
        return SimpleNamespace(
            previous_commit="a" * 40,
            target_commit="b" * 40,
            target_tag=target_tag,
            backup_path=tmp_path / "backup",
        )

    monkeypatch.setattr(cli_module, "upgrade", perform_upgrade)

    arguments = [
        "upgrade",
        "v0.2.0",
        "--project-root",
        str(tmp_path),
        "--expected-commit",
        "b" * 40,
        "--trusted-fingerprint",
        "ABC",
        "--trusted-fingerprint",
        "DEF",
        "--previous-tag",
        "v0.1.0",
        "--previous-commit",
        "a" * 40,
    ]
    assert main(arguments) == 0
    assert observed == {
        "project_root": tmp_path,
        "target_tag": "v0.2.0",
        "backup_root": None,
        "execute": False,
        "expected_commit": "b" * 40,
        "trusted_fingerprints": {"ABC", "DEF"},
        "previous_tag": "v0.1.0",
        "previous_commit": "a" * 40,
    }


def test_upgrade_cli_requires_authentication_inputs(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(["upgrade", "v0.2.0", "--project-root", str(tmp_path)])


def test_setup_cli_forwards_dangerous_bind_opt_in(tmp_path: Path, monkeypatch) -> None:
    observed: dict[str, object] = {}

    def fake_preflight(*_args, **kwargs):
        observed.update(kwargs)
        return SimpleNamespace(architecture="x86_64", port=8080)

    monkeypatch.setattr(cli_module, "preflight", fake_preflight)
    monkeypatch.setattr(cli_module, "configure", lambda *_args, **_kwargs: tmp_path / ".env")
    assert (
        main(
            [
                "setup",
                "--project-root",
                str(tmp_path),
                "--archive-root",
                str(tmp_path / "archive"),
                "--bind-address",
                "0.0.0.0",
                "--dangerous-bind-override",
            ]
        )
        == 0
    )
    assert observed["bind_address"] == "0.0.0.0"
    assert observed["dangerous_bind_override"] is True
