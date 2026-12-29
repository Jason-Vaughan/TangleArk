"""Exercise interrupted v0.1.2 rollback without running any installed services."""

import json
import stat
from pathlib import Path
from unittest.mock import Mock

import pytest

import tangleark.upgrade as upgrade

_V012 = "d9b20f528496476ad84b0c60fe62be98e5dd1ef2"


def _snapshot(root: Path) -> dict[Path, tuple[int, bytes | None]]:
    return {
        path.relative_to(root): (
            path.lstat().st_mode,
            path.read_bytes() if stat.S_ISREG(path.lstat().st_mode) else None,
        )
        for path in (root, *root.rglob("*"))
    }


@pytest.mark.parametrize("interruption", ["wrong-root", "failed-deploy", "failed-health"])
def test_recovery_preserves_install_settings_and_independent_backup_on_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interruption: str
) -> None:
    base = tmp_path.resolve()
    prior = base / "installed"
    software = base / "software"
    config = software / "config"
    backup = base / "independent-backup"
    target = software / "releases" / ("b" * 40)
    for directory in (prior / "deploy", config, backup, target):
        directory.mkdir(parents=True, mode=0o700)
    (prior / "deploy/compose.yaml").write_bytes(b"services: {}\n")
    (prior / "collections.yaml").write_bytes(b"collections: []\n")
    library = prior / "library"
    library.mkdir()
    (library / "book.epub").write_bytes(b"synthetic prior library content")
    env = config / "deploy.env"
    env.write_bytes(b"ARCHIVE_HOST=archive.invalid\n")
    env.chmod(0o600)
    (backup / "deploy.env").write_bytes(b"ARCHIVE_HOST=previous.invalid\n")
    (backup / "library.tar").write_bytes(b"synthetic independent archive")
    protected = (prior, config, backup)
    before = [_snapshot(root) for root in protected]

    current = software / "current"
    current.symlink_to(target)
    unit = base / "tangleark-manager.service"
    unit.write_bytes(b"prior manager")
    unit_backup = software / "unit-backup"
    presence = upgrade._snapshot_unit_set(unit, unit_backup)
    unit.write_bytes(b"interrupted manager")
    upgrade._record_unit_set_ownership(unit, unit_backup)
    anchor = software / "rollback-root.json"
    anchor.write_text(json.dumps({"previous_root": str(prior)}), encoding="utf-8")
    journal = software / "transaction.json"
    installed_at = "2026-12-01T00:00:00+00:00"
    record = {
        "schema": 1,
        "phase": "switched",
        "previous_root": str(prior),
        "previous_current": None,
        "previous_version": "v0.1.2",
        "previous_commit": _V012,
        "previous_installed_at": installed_at,
        "target": str(target),
        "unit_presence": presence,
        "timer_enabled": False,
        "timer_active": False,
    }
    journal.write_text(json.dumps(record), encoding="utf-8")

    evidence = (journal, anchor, unit_backup, target)
    saved_evidence = [_snapshot(path) for path in evidence]

    deploy, health, timer = Mock(), Mock(), Mock()
    monkeypatch.setattr(upgrade, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(upgrade, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade, "_deploy", deploy)
    monkeypatch.setattr(upgrade, "_health_check_release", health)
    monkeypatch.setattr(upgrade, "_restore_timer_state", timer)

    def assert_pending():
        timer.assert_not_called()
        assert [_snapshot(path) for path in evidence] == saved_evidence
        assert [_snapshot(root) for root in protected] == before

    if interruption == "wrong-root":
        with pytest.raises(upgrade.UpgradeError, match="journal is invalid"):
            upgrade.recover_archive_upgrade(software, backup)
        deploy.assert_not_called()
        health.assert_not_called()
        assert current.readlink() == target
        assert unit.read_bytes() == b"interrupted manager"
    else:
        failed_step = deploy if interruption == "failed-deploy" else health
        failed_step.side_effect = upgrade.UpgradeError(interruption)
        with pytest.raises(upgrade.UpgradeError, match=interruption):
            upgrade.recover_archive_upgrade(software, prior)
        deploy.assert_called_once()
        assert deploy.call_args.args[0] == prior
        assert deploy.call_args.kwargs["env_path"] == env
        if failed_step is deploy:
            health.assert_not_called()
        else:
            health.assert_called_once()
        failed_step.side_effect = None
        assert unit.read_bytes() == b"prior manager"
        assert not current.is_symlink()

    assert_pending()

    # Count only calls made by the fresh recovery attempt.
    deploy.reset_mock()
    health.reset_mock()

    def verify_retry(*args, **kwargs):
        deploy.assert_called_once()
        assert_pending()

    health.side_effect = verify_retry
    assert upgrade.recover_archive_upgrade(software, prior) == {
        "version": "v0.1.2",
        "commit": _V012,
        "installed_at": installed_at,
    }
    deploy.assert_called_once()
    assert deploy.call_args.kwargs["env_path"] == env
    assert deploy.call_args.args[0] == prior
    assert deploy.call_args.kwargs["allow_pull"] is False
    assert deploy.call_args.kwargs["authenticated_rollback_commit"] == _V012
    health.assert_called_once_with(prior, "v0.1.2", _V012, env_path=env)
    timer.assert_called_once()
    assert unit.read_bytes() == b"prior manager"
    assert not current.is_symlink()
    assert not any(path.exists() for path in evidence)
    assert upgrade.recover_archive_upgrade(software, prior) is None
    assert [_snapshot(root) for root in protected] == before
