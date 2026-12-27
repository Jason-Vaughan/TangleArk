"""Tests for the TangleArk command-line interface."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

import tangleark.__main__ as cli_module
from tangleark.__main__ import main
from tangleark.setup import SetupPlan

ROOT = Path(__file__).parents[1]


def test_registry_validate_command_succeeds() -> None:
    """The CLI accepts the checked-in registry."""
    assert main(["registry", "validate", str(ROOT / "collections.yaml")]) == 0


def test_registry_validate_command_reports_failure(tmp_path: Path) -> None:
    """The CLI returns a stable non-zero code for an invalid registry."""
    registry_path = tmp_path / "collections.yaml"
    registry_path.write_text("schema_version: 1\ncollections: []\n", encoding="utf-8")
    assert main(["registry", "validate", str(registry_path)]) == 2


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


def test_setup_cli_forwards_dangerous_bind_opt_in(tmp_path: Path, monkeypatch, caplog) -> None:
    observed: dict[str, object] = {}
    caplog.set_level("INFO")

    def fake_preflight(*_args, **kwargs):
        observed.update(kwargs)
        return SimpleNamespace(architecture="x86_64", port=8080)

    monkeypatch.setattr(cli_module, "preview_setup", lambda *_args, **_kwargs: "Preview")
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
                "--yes",
            ]
        )
        == 0
    )
    assert observed["bind_address"] == "0.0.0.0"
    assert observed["dangerous_bind_override"] is True
    assert "did not start services" in caplog.text
    assert "add --execute" in caplog.text
    assert "http://" not in caplog.text
    assert "127.0.0.1:8081" not in caplog.text


@pytest.mark.parametrize("hostname", ["localhost", "reader.example"])
def test_setup_first_search_only_after_start(tmp_path, monkeypatch, caplog, hostname):
    """Offer an offline check after startup without guessing a remote browser URL."""
    plan = SimpleNamespace(architecture="arm64", port=8181)
    monkeypatch.setattr(cli_module, "preflight", lambda *a, **kw: plan)
    monkeypatch.setattr(cli_module, "preview_setup", lambda *a, **kw: "Plan")
    monkeypatch.setattr(cli_module, "configure", lambda *a, **kw: tmp_path / ".env")
    caplog.set_level("INFO")
    args = [
        "setup",
        "--archive-root",
        str(tmp_path),
        "--execute",
        "--yes",
        "--hostname",
        hostname,
        "--port",
        "8181",
    ]

    def fail_start(value):
        raise cli_module.SetupError("Startup failed")

    monkeypatch.setattr(cli_module, "start", fail_start)
    assert main(args) == 2
    assert "copper-orchid" not in caplog.text
    assert "Setup started" not in caplog.text

    caplog.clear()
    monkeypatch.setattr(cli_module, "start", lambda value: None)
    assert main(args) == 0
    assert "copper-orchid" in caplog.text
    assert "familiar title" in caplog.text
    assert "Repeat offline" in caplog.text
    assert "Open Libraries" in caplog.text
    if hostname == "localhost":
        assert "Open http://localhost:8181/" in caplog.text
        assert "http://localhost:8181/settings/" in caplog.text
    else:
        assert "configured browser address" in caplog.text
        assert "http://" not in caplog.text


@pytest.mark.parametrize("execute", [False, True])
@pytest.mark.parametrize(
    ("flags", "answer", "code"),
    [
        (["--preview"], None, 0),
        ([], None, 2),
        ([], "", 1),
        ([], "no", 1),
        ([], EOFError, 1),
        ([], KeyboardInterrupt, 1),
        ([], " YES ", 0),
        (["--yes"], None, 0),
    ],
)
def test_setup_consent(monkeypatch, tmp_path, capsys, execute, flags, answer, code):
    """Only affirmative approval permits writes after the selected mode is shown."""
    plan = SimpleNamespace(architecture="x86_64", port=8080)
    actions = []
    monkeypatch.setattr(cli_module, "preflight", lambda *a, **kw: plan)
    monkeypatch.setattr(cli_module.sys.stdin, "isatty", lambda: answer is not None)
    monkeypatch.setattr(cli_module.sys.stdout, "isatty", lambda: answer is not None)

    def preview(value, **kw):
        assert value is plan
        assert kw == {"execute": execute, "hostname": "localhost"}
        actions.append("preview")
        return "Plan ready"

    def confirm(prompt):
        assert answer is not None
        assert "Plan ready" in capsys.readouterr().out
        if isinstance(answer, type):
            raise answer()
        return answer

    monkeypatch.setattr(cli_module, "preview_setup", preview)
    monkeypatch.setattr("builtins.input", confirm)
    monkeypatch.setattr(cli_module, "configure", lambda *a, **kw: actions.append("configure"))
    monkeypatch.setattr(cli_module, "start", lambda value: actions.append("start"))
    args = ["setup", "--archive-root", str(tmp_path), *flags]
    if execute:
        args.append("--execute")
    assert main(args) == code
    if answer is None:
        assert "Plan ready" in capsys.readouterr().out
    expected = ["preview"]
    if code == 0 and "--preview" not in flags:
        expected.append("configure")
        if execute:
            expected.append("start")
    assert actions == expected


@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "installed"])
def test_setup_cancel_preserves_disk_state(tmp_path, monkeypatch, capsys, existing):
    """Exercise the real preview and configuration boundary without host probes."""
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    (deploy / "compose.yaml").write_bytes(b"services: {}\n")
    archive = tmp_path / "archive"
    if existing:
        archive.mkdir()
        (archive / "active-books.zim").write_bytes(b"installed")
        (deploy / ".env").write_bytes(b"TANGLEARK_RUNTIME_MODE=offline\n")

    plan = SetupPlan(
        project_root=tmp_path,
        archive_root=archive,
        staging_root=tmp_path / "staging",
        status_root=deploy / "status",
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000_000_000,
        docker="docker",
        systemctl="systemctl",
    )
    monkeypatch.setattr(cli_module, "preflight", lambda *a, **kw: plan)
    monkeypatch.setattr(cli_module.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli_module.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli_module, "start", lambda plan: pytest.fail("unexpected startup"))

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    prompted = False

    def cancel(prompt):
        nonlocal prompted
        prompted = True
        assert "Setup preview - configure and start" in capsys.readouterr().out
        raise KeyboardInterrupt

    def snapshot():
        return {
            path.relative_to(tmp_path): (
                path.stat().st_mode,
                path.stat().st_ino,
                path.read_bytes() if path.is_file() else None,
            )
            for path in tmp_path.rglob("*")
        }

    monkeypatch.setattr("builtins.input", cancel)
    before = snapshot()
    assert main(["setup", "--archive-root", str(archive), "--execute"]) == 1
    assert prompted
    assert snapshot() == before


@pytest.mark.parametrize("flags", [["--preview", "--yes"], ["--y"]])
def test_setup_rejects_ambiguous_consent(tmp_path, flags):
    """An abbreviated approval or a conflicting preview must never apply changes."""
    with pytest.raises(SystemExit):
        main(["setup", "--archive-root", str(tmp_path), *flags])
