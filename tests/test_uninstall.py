"""Synthetic evidence and isolated temporary files. No Docker or systemd."""

import os
import stat
from dataclasses import replace
from functools import partial
from io import StringIO
from subprocess import TimeoutExpired

import pytest

from tangleark import setup
from tangleark.setup import SetupError
from tangleark.uninstall import (
    HELPER,
    MANAGER,
    TIMER,
    Container,
    Endpoint,
    Installation,
    Inventory,
    SettingsEvidence,
    Target,
    Unit,
    _trusted_directory,
    classify_preview,
    parse_settings_evidence,
    read_settings_evidence,
    write_preview,
)

ROOT = "/example/ark"
DEPLOY = ROOT + "/deploy"
TARGET = Target(ROOT, 1001, "/custom/config")
STAMP = "2026-01-01T00:00:00+00:00"
PYTHON = "/example/bin/python"
COMMON = (ROOT, DEPLOY + "/.env", PYTHON, "v0.2.1", "a" * 40, STAMP)
ARCHIVE = "/storage/archive"
STAGING = "/storage/staging"
STATUS = "/storage/status"
PORTS = (("8080/tcp", "127.0.0.1", 9123),)
SECRET = "do-not-print\nPreview complete. Nothing changed."


def unit(name, bindings, active):
    source = "/custom/config/tangleark-managed/" + name
    return Unit(
        name,
        "active" if active else "inactive",
        name != HELPER,
        source,
        source,
        reviewed_source=True,
        effective_matches_source=True,
        enablement_matches_links=True,
        no_overrides=True,
        no_pending_jobs=True,
        bindings=bindings,
    )


def inventory(*, overlay=False, mode="online", running=True):
    configs = (DEPLOY + "/compose.yaml",)
    digests = ("6a3427a51455af00e4996cf1ddc52b6d0e3ec571d349125f126966521c644989",)
    kiwix = (
        "ghcr.io/kiwix/kiwix-serve:3.8.2@sha256:"
        "e478554a9920412eeb5ce1d73f24e4b28445ebed233187cdd03c623c32be46a5"
    )
    caddy = (
        "docker.io/library/caddy:2.11.9-alpine@sha256:"
        "003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
    )
    if overlay:
        configs += (DEPLOY + "/compose.offline.yaml",)
        digests += ("57aad1b5b64616f5db06dd0f330ec9136f153d081ecc9e2fe419c0c60d64d3f8",)
        kiwix = "sha256:53480067dff613f07b9ee0ced8c663092ed6f612c015f0830936f6aa058b17d7"
        caddy = "sha256:5813f7eb9b94fac4970f9f576695fe1ed1d53d41586fd3eaa350caf7c4627d9c"
    installation = Installation(
        TARGET,
        "c" * 64,
        True,
        True,
        "ark",
        STAMP,
        mode,
        ARCHIVE,
        STAGING,
        STATUS,
        "127.0.0.1",
        9123,
        PYTHON,
        "v0.2.1",
        "a" * 40,
        overlay,
        digests,
    )
    state = "running" if running else "exited"
    containers = (
        Container(
            "kiwix",
            "1" * 64,
            state,
            "ark",
            DEPLOY,
            configs,
            kiwix,
            False,
            ((ARCHIVE, "/data", True), (DEPLOY + "/ui/index.html", "/ui/index.html", True)),
            True,
            ("ark_archive",),
            (),
            (),
        ),
        Container(
            "caddy",
            "2" * 64,
            state,
            "ark",
            DEPLOY,
            configs,
            caddy,
            False,
            ((DEPLOY + "/Caddyfile", "/etc/caddy/Caddyfile", True), (STATUS, "/srv/status", True)),
            True,
            ("ark_edge", "ark_archive"),
            PORTS,
            PORTS if running else (),
        ),
    )
    units = (
        unit(
            MANAGER, (*COMMON, ROOT + "/collections.yaml", ARCHIVE, STAGING, STATUS, mode), running
        ),
        unit(HELPER, (*COMMON, STATUS, "/storage/software"), False),
        unit(TIMER, (HELPER,), running),
    )
    return Inventory(
        installation,
        Endpoint("daemon", True, True, True, True),
        Endpoint("bus", True, True, True, True),
        Endpoint(":1.10", True, True, True, True),
        containers,
        units,
        enumeration_complete=True,
        no_conflicting_consumers=True,
        no_legacy_or_backup_links=True,
        transactions_idle=True,
    )


def refused(first, reason):
    result = classify_preview(TARGET, first, first)
    assert result.exit_code == 1 and result.retry
    assert reason in " ".join(result.blockers)
    assert result.candidates == ()
    assert SECRET not in repr(result)
    assert result.retained == classify_preview(TARGET, inventory(), inventory()).retained


@pytest.mark.parametrize(
    ("mode", "overlay"), [("online", False), ("offline", False), ("offline", True)]
)
def test_complete_repeatable_inventory(mode, overlay, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    with monkeypatch.context() as guard:
        for function in (
            "builtins.open",
            "os.open",
            "socket.socket",
            "subprocess.Popen",
            "os.mkdir",
            "os.unlink",
            "os.rename",
        ):
            guard.setattr(function, forbidden)
        first = inventory(mode=mode, overlay=overlay)
        last = inventory(mode=mode, overlay=overlay)
        result = classify_preview(TARGET, first, last)
        assert first == last and result == classify_preview(TARGET, last, first)
    assert result.exit_code == 0
    assert result.candidates == (TIMER, MANAGER, "1" * 64, "2" * 64)
    assert len(result.observed) == 5
    assert any("restart" in w for w in result.warnings)
    for preserved in ("rollback", "trash", "hard links", "partial downloads", "settings"):
        assert preserved in " ".join(result.retained)


@pytest.mark.parametrize("field", ["archive", "staging", "status"])
@pytest.mark.parametrize("prefix", ["/storage", "/alternate"])
def test_preview_rejects_software_storage_overlap(field, prefix):
    first = inventory()
    overrides = {"status": prefix + "/status", field: prefix + "/software"}
    item = replace(first.installation, **overrides)
    refused(replace(first, installation=item), "Unsafe or mismatched installation paths")


def test_caddy_network_order_can_change_between_reads():
    # Compose declares edge first. A collector can enumerate archive first.
    first = inventory()
    kiwix, caddy = first.containers
    other = replace(caddy, networks=("ark_archive", "ark_edge"))
    last = replace(first, containers=(kiwix, other))
    for before, after in ((first, last), (last, first)):
        preview = classify_preview(TARGET, before, after)
        assert preview.exit_code == 0 and caddy.identifier in preview.candidates


def test_inactive_and_partial_stop_do_not_infer_removal():
    stopped = inventory(running=False)
    result = classify_preview(TARGET, stopped, stopped)
    assert result.exit_code == 0 and not result.candidates
    assert any(TIMER in w for w in result.warnings)
    mixed = replace(stopped, containers=(inventory().containers[0], stopped.containers[1]))
    result = classify_preview(TARGET, mixed, mixed)
    assert result.exit_code == 0 and result.candidates == ("1" * 64,)
    assert result.retained == classify_preview(TARGET, inventory(), inventory()).retained


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"installation": None}, "Missing installation"),
        ({"docker": None}, "Docker"),
        ({"user_bus": None}, "session bus"),
        ({"systemd": None}, "systemd"),
        ({"transactions_idle": False}, "transaction"),
        ({"no_conflicting_consumers": False}, "consumers"),
        ({"no_legacy_or_backup_links": False}, "backup"),
        ({"enumeration_complete": False}, "Incomplete"),
        ({"containers": (None,)}, "Malformed"),
        ({"units": ()}, "missing"),
    ],
)
def test_incomplete_inventory(changes, reason):
    refused(replace(inventory(), **changes), reason)


@pytest.mark.parametrize(
    "changes",
    [
        {"running": False},
        {"exclusive": False},
        {"owner": ""},
        {"activation_excluded": False},
        {"is_local": False},
    ],
)
@pytest.mark.parametrize("backend", ["systemd", "docker", "user_bus"])
def test_unknown_or_activatable_backend(backend, changes):
    first = inventory()
    endpoint = replace(getattr(first, backend), **changes)
    refused(replace(first, **{backend: endpoint}), "non-activating")


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"target": replace(TARGET, root="/foreign")}, "paths"),
        ({"target": replace(TARGET, uid=0)}, "owner"),
        ({"archive": "/tmp/../archive"}, "paths"),
        ({"staging": "relative"}, "paths"),
        ({"safe_paths": False}, "paths"),
        ({"fingerprint": ""}, "identity"),
        ({"unique_complete_settings": False}, "settings"),
        ({"mode": SECRET}, "settings"),
        ({"project": "_invalid"}, "settings"),
        ({"installed_at": STAMP.replace("T", "\n")}, "timestamp"),
        ({"installed_at": "yesterday"}, "timestamp"),
        ({"installed_at": "2026-10-11"}, "time zone"),
        ({"commit": "abcd"}, "release"),
        ({"port": 0}, "port"),
        ({"address": "localhost"}, "address"),
        ({"compose_digests": ("f" * 64,)}, "digest"),
        ({"overlay_selected": True}, "selection"),
    ],
)
def test_invalid_authorities(changes, reason):
    first = inventory()
    refused(replace(first, installation=replace(first.installation, **changes)), reason)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"directory": "/other/deploy"}, "identity"),
        ({"project": "other"}, "identity"),
        ({"configs": ()}, "labels"),
        ({"identifier": "1" * 64}, "Conflicting"),
        ({"identifier": "123"}, "identity"),
        ({"one_off": True}, "identity"),
        ({"image": SECRET}, "image"),
        ({"configured": ()}, "port"),
        ({"effective": (("8080/tcp", "0.0.0.0", 9123),)}, "port"),
        ({"networks": ("foreign",)}, "networks"),
        ({"networks": ("ark_edge", "ark_archive", "ark_edge")}, "networks"),
        ({"networks": ("ark_edge",)}, "networks"),
        ({"state": "restarting"}, "unstable"),
        ({"other_mounts_verified": False}, "mounts"),
        ({"binds": ()}, "mounts"),
    ],
)
def test_foreign_or_unstable_container(changes, reason):
    first = inventory()
    kiwix, caddy = first.containers
    refused(replace(first, containers=(kiwix, replace(caddy, **changes))), reason)


def test_collisions_and_writable_archive():
    first = inventory(mode="offline", overlay=True)
    kiwix, caddy = first.containers
    for bad, reason in [
        ((kiwix,), "caddy missing"),
        ((kiwix, caddy, kiwix), "Multiple kiwix"),
        ((kiwix, caddy, replace(kiwix, service=SECRET)), "Unexpected"),
        ((replace(kiwix, configs=kiwix.configs[::-1]), caddy), "labels"),
        ((replace(kiwix, binds=((ARCHIVE, "/data", False), kiwix.binds[1])), caddy), "mounts"),
    ]:
        refused(replace(first, containers=bad), reason)


@pytest.mark.parametrize(
    ("index", "changes", "reason"),
    [
        (0, {"no_overrides": False}, "overridden"),
        (0, {"direct_link_target": SECRET}, "link"),
        (0, {"bindings": (*COMMON, "/foreign")}, "foreign"),
        (0, {"enablement_matches_links": False}, "enablement"),
        (1, {"fragment": "/tmp/old"}, "fragment"),
        (1, {"state": "active"}, "busy"),
        (1, {"bindings": (*COMMON, STATUS, "/foreign")}, "foreign"),
        (1, {"reviewed_source": False}, "foreign"),
        (1, {"enabled": True}, "enablement"),
        (2, {"bindings": (MANAGER,)}, "foreign"),
        (2, {"no_pending_jobs": False}, "pending"),
        (2, {"effective_matches_source": False}, "stale"),
        (2, {"state": "failed"}, "unstable"),
    ],
)
def test_inconsistent_units(index, changes, reason):
    first = inventory()
    units = list(first.units)
    units[index] = replace(units[index], **changes)
    refused(replace(first, units=tuple(units)), reason)


def test_races_missing_reads_and_clean_retry():
    first = inventory()
    for last in (
        None,
        replace(first, docker=replace(first.docker, owner="replacement")),
        replace(first, systemd=replace(first.systemd, owner=":1.11")),
        replace(first, installation=replace(first.installation, fingerprint="d" * 64)),
        replace(
            first,
            containers=(replace(first.containers[0], identifier="3" * 64), first.containers[1]),
        ),
        replace(first, transactions_idle=1),
        inventory(running=False),
    ):
        result = classify_preview(TARGET, first, last)
        assert result.exit_code == 1 and not result.candidates
        assert result.observed and result.retry
    assert classify_preview(TARGET, None, first).exit_code == 1
    assert classify_preview(TARGET, first, inventory()).exit_code == 0


def test_well_known_bus_name_cannot_prove_the_running_owner():
    first = inventory()
    refused(
        replace(first, systemd=replace(first.systemd, owner="org.freedesktop.systemd1")),
        "unique user systemd",
    )


def test_active_timer_risk_even_without_enablement():
    first = inventory()
    manager, helper, timer = first.units
    first = replace(first, units=(manager, helper, replace(timer, enabled=False)))
    result = classify_preview(TARGET, first, first)
    assert result.exit_code == 0
    assert any("Active timer" in warning for warning in result.warnings)


def test_complete_report_has_two_reads_and_only_selected_fields():
    calls = []
    first = inventory()
    result = StringIO()

    def observe(target):
        calls.append(target)
        return replace(first, docker=replace(first.docker, owner="private-daemon-detail"))

    assert write_preview(TARGET, observe, result) == 0
    assert calls == [TARGET, TARGET]
    text = result.getvalue()
    assert text.startswith("Preview only. Nothing changed.")
    assert "Installation: ark v0.2.1" in text and ROOT in text
    assert "private-daemon-detail" not in text and ARCHIVE not in text and PYTHON not in text
    for container in first.containers:
        assert f"{container.service} container {container.identifier}" in text
    assert "Always retained:" in text and "rollback" in text and "Next:" in text
    assert text.splitlines()[-1] == "Preview complete. Nothing changed."


def test_inactive_report_and_refusal_are_distinct():
    result = StringIO()
    assert write_preview(TARGET, lambda _: inventory(running=False), result) == 0
    assert "Already inactive" in result.getvalue()
    first = inventory()
    second = replace(first, transactions_idle=False)
    for last in (second, None):
        snapshots = iter([first, last])
        result = StringIO()
        assert write_preview(TARGET, lambda _, reads=snapshots: next(reads), result) == 1
        text = result.getvalue()
        assert "No stops proposed" in text and "repeat both inventory reads" in text
        assert "Preview complete. Nothing changed." not in text.splitlines()
        assert all(c.identifier not in text for c in first.containers)


@pytest.mark.parametrize("bad", ["yes", None, 1, 2, (), 0])
def test_malformed_overlay_cannot_publish_candidates(bad):
    first = inventory(mode="offline", overlay=True)
    invalid = replace(first, installation=replace(first.installation, overlay_selected=bad))
    refused(invalid, "Unverified Compose")


@pytest.mark.parametrize("root", ["relative", "/a/../b", "/", "/x\n" + SECRET, "/" + "a" * 4096])
def test_invalid_root_never_probes_or_echoes_input(root):
    out = StringIO()
    assert write_preview(replace(TARGET, root=root), lambda _: pytest.fail("probe"), out) == 2
    assert not out.getvalue()


@pytest.mark.parametrize(
    "failure", [OSError, TimeoutError, ValueError, SetupError, partial(TimeoutExpired, timeout=1)]
)
@pytest.mark.parametrize("when", [1, 2])
def test_read_failure_never_exposes_exception_or_actions(failure, when):
    calls = 0

    def observe(_):
        nonlocal calls
        calls += 1
        if calls == when:
            raise failure(SECRET)
        return inventory()

    out = StringIO()
    assert write_preview(TARGET, observe, out) == 1
    assert calls == when
    assert "Preview complete." not in out.getvalue()
    assert "No stops proposed" in out.getvalue() and "do-not-print" not in out.getvalue()
    assert "A future stop" not in out.getvalue()


@pytest.mark.parametrize("stage", ["read1", "read2", "before", "partial", "marker", "flush"])
def test_cancel_never_retries_output_and_next_run_is_independent(stage):
    events = []

    def checkpoint(event):
        events.append(event)
        if stage == event:
            raise KeyboardInterrupt

    def observe(_):
        checkpoint("read1" if not events else "read2")
        return inventory()

    class Interrupted(StringIO):
        def write(self, text):
            if text.startswith("Preview complete."):
                checkpoint("marker")
            else:
                checkpoint("before")
                super().write(text[:5])
                checkpoint("partial")
                return 5 + super().write(text[5:])
            return super().write(text)

        def flush(self):
            checkpoint("flush")

    out = Interrupted()
    assert write_preview(TARGET, observe, out) == 130
    assert events[-1] == stage and events.count(stage) == 1
    assert ("Preview complete. Nothing changed." in out.getvalue().splitlines()) == (
        stage == "flush"
    )
    retry = StringIO()
    assert write_preview(TARGET, lambda _: inventory(), retry) == 0
    assert retry.getvalue().endswith("Preview complete. Nothing changed.\n")


@pytest.mark.parametrize("stage", ["body", "marker", "flush", "short"])
def test_output_failures_do_not_report_success(stage):
    class Broken(StringIO):
        def write(self, text):
            if stage == "short":
                return super().write(text[:5])
            if stage == ("marker" if text.startswith("Preview complete.") else "body"):
                raise BrokenPipeError(SECRET)
            return super().write(text)

        def flush(self):
            if stage == "flush":
                raise BrokenPipeError(SECRET)

    out = Broken()
    assert write_preview(TARGET, lambda _: inventory(), out) == 1
    assert "do-not-print" not in out.getvalue()


def test_refusal_never_echoes_untrusted_installation_fields():
    first = inventory()
    invalid = replace(first, installation=replace(first.installation, project=SECRET))
    out = StringIO()
    assert write_preview(TARGET, lambda _: invalid, out) == 1
    assert "do-not-print" not in out.getvalue()
    assert "Preview complete." not in out.getvalue()
    assert "No stops proposed" in out.getvalue()


def test_cancel_during_report_construction_keeps_output_empty(monkeypatch):
    def cancel(*_):
        raise KeyboardInterrupt

    out = StringIO()
    with monkeypatch.context() as guard:
        guard.setattr("tangleark.uninstall._report", cancel)
        assert write_preview(TARGET, lambda _: inventory(), out) == 130
    assert out.getvalue() == ""
    assert write_preview(TARGET, lambda _: inventory(), out) == 0


@pytest.fixture
def settings_tree(tmp_path):
    """A private deployment with deliberately sensitive synthetic bytes."""
    root = tmp_path.resolve() / "ark"
    deploy = root / "deploy"
    deploy.mkdir(parents=True)
    root.chmod(0o700)
    deploy.chmod(0o700)
    path = deploy / ".env"
    path.write_bytes(b"PRIVATE=do-not-print\n")
    path.chmod(0o600)
    return replace(TARGET, root=str(root), uid=os.getuid()), path


def test_settings_requires_exact_target_before_access(settings_tree, monkeypatch):
    target, _ = settings_tree

    class Derived(Target):
        pass

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", lambda *a, **kw: pytest.fail("unexpected open"))
        assert read_settings_evidence(object()) is None
        assert read_settings_evidence(Derived(target.root, target.uid, target.config_root)) is None


@pytest.mark.parametrize("credential", ["getuid", "geteuid"])
def test_settings_rejects_mismatched_credentials(settings_tree, monkeypatch, credential):
    target, _ = settings_tree
    with monkeypatch.context() as patch:
        patch.setattr(os, credential, lambda: target.uid + 1)
        patch.setattr(os, "open", lambda *a, **kw: pytest.fail("unexpected open"))
        assert read_settings_evidence(target) is None


@pytest.mark.parametrize(
    ("owner", "mode", "ancestor", "selected"),
    [
        (0, 0o755, True, False),
        (0, 0o775, False, False),
        (0, 0o1777, True, False),
        (1000, 0o700, True, True),
        (1000, 0o1777, False, False),
        (1001, 0o755, False, False),
        (1001, 0o1777, False, False),
    ],
)
def test_settings_ancestor_policy(owner, mode, ancestor, selected):
    info = os.stat_result((stat.S_IFDIR | mode, 1, 1, 1, owner, 0, 0, 0, 0, 0))
    assert _trusted_directory(info, 1000, selected=False) is ancestor
    assert _trusted_directory(info, 1000, selected=True) is selected


@pytest.mark.parametrize("mode", [0o770, 0o707])
def test_settings_rejects_writable_ancestor_before_read(settings_tree, monkeypatch, mode):
    target, path = settings_tree
    ancestor = path.parents[2]
    ancestor.chmod(mode)
    # Even a replacement containing an otherwise valid private tree is unsafe.
    root = path.parents[1]
    root.rename(ancestor / "original")
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_bytes(b"PRIVATE=substitute\n")
    path.chmod(0o600)
    with monkeypatch.context() as patch:
        patch.setattr(os, "read", lambda *a: pytest.fail("unsafe read"))
        assert read_settings_evidence(target) is None


@pytest.mark.parametrize("component", ["filesystem", "ancestor"])
def test_settings_rejects_foreign_directory_before_read(settings_tree, monkeypatch, component):
    target, path = settings_tree
    ancestor = path.parents[2].stat()
    fstat = os.fstat
    first = True

    def foreign(fd):
        nonlocal first
        info = fstat(fd)
        substitute = first if component == "filesystem" else os.path.samestat(info, ancestor)
        first = False
        if substitute:
            fields = list(info)
            fields[stat.ST_UID] = target.uid + 1
            return os.stat_result(fields)
        return info

    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", foreign)
        patch.setattr(os, "read", lambda *a: pytest.fail("unsafe read"))
        assert read_settings_evidence(target) is None


def test_settings_rechecks_ancestor_after_read(settings_tree, monkeypatch):
    target, path = settings_tree
    read = os.read

    def change_mode(fd, size):
        data = read(fd, size)
        path.parents[2].chmod(0o770)
        return data

    with monkeypatch.context() as patch:
        patch.setattr(os, "read", change_mode)
        assert read_settings_evidence(target) is None


def test_settings_fingerprint_and_redaction(settings_tree):
    target, path = settings_tree
    original = path.read_bytes()
    first = read_settings_evidence(target)
    assert first is not None and first.contents == original
    assert "do-not-print" not in repr(first)
    assert read_settings_evidence(target) == first
    assert path.read_bytes() == original
    path.rename(path.with_name("backup"))
    path.write_bytes(original)
    path.chmod(0o600)
    second = read_settings_evidence(target)
    assert second is not None and second.fingerprint != first.fingerprint
    path.write_bytes(b"PRIVATE=changed\n")
    third = read_settings_evidence(target)
    assert third is not None and third.fingerprint != second.fingerprint


@pytest.mark.parametrize(
    "kind",
    [
        "missing",
        "empty",
        "oversize",
        "link",
        "hardlink",
        "fifo",
        "directory",
        "public",
        "deploy",
        "root",
        "uid",
        "dotdot",
    ],
)
def test_settings_refuse_unsafe_inputs(settings_tree, kind):
    target, path = settings_tree
    if kind in ("missing", "link", "fifo", "directory"):
        path.rename(path.with_name("saved"))
    if kind == "empty":
        path.write_bytes(b"")
    elif kind == "oversize":
        path.write_bytes(b"x" * 65537)
    elif kind == "link":
        path.symlink_to("saved")
    elif kind == "hardlink":
        os.link(path, path.with_name("alias"))
    elif kind == "fifo":
        os.mkfifo(path, 0o600)
    elif kind == "directory":
        path.mkdir()
    elif kind == "public":
        path.chmod(0o644)
    elif kind == "deploy":
        path.parent.chmod(0o777)
    elif kind == "root":
        path.parent.parent.chmod(0o770)
    elif kind == "uid":
        target = replace(target, uid=target.uid + 1)
    elif kind == "dotdot":
        target = replace(target, root=target.root + "/../ark")
    assert read_settings_evidence(target) is None


@pytest.mark.parametrize("depth", [0, 1, 2])
def test_settings_refuse_linked_directories(settings_tree, depth):
    target, path = settings_tree
    directory = path.parents[depth]
    if depth == 2:
        alias = directory / "alias"
        alias.symlink_to(directory, target_is_directory=True)
        target = replace(target, root=str(alias / "ark"))
    else:
        saved = directory.rename(directory.with_name("saved"))
        directory.symlink_to(saved, target_is_directory=True)
    assert read_settings_evidence(target) is None


@pytest.mark.parametrize(
    "event",
    ["replace", "root", "deploy", "short", "interrupt", "error", "close", "interrupt-close"],
)
def test_settings_races_release_every_descriptor(settings_tree, monkeypatch, event, capsys):
    target, path = settings_tree
    original_open, original_read, original_close = os.open, os.read, os.close
    live = set()
    failed_close = False

    def track(*args, **kwargs):
        fd = original_open(*args, **kwargs)
        live.add(fd)
        return fd

    def close(fd):
        nonlocal failed_close
        live.remove(fd)
        original_close(fd)
        if event in ("close", "interrupt-close") and not failed_close:
            failed_close = True
            raise OSError(SECRET)

    def race(fd, size):
        data = original_read(fd, size)
        if event == "close":
            return data
        if event == "short":
            return data[:-1]
        if event in ("interrupt", "interrupt-close"):
            raise KeyboardInterrupt
        if event == "error":
            raise OSError(SECRET)
        node = {"replace": path, "root": path.parents[1], "deploy": path.parent}[event]
        saved = node.rename(node.with_name("saved"))
        node.symlink_to(saved)
        return data

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", track)
        patch.setattr(os, "close", close)
        patch.setattr(os, "read", race)
        if event in ("interrupt", "interrupt-close"):
            with pytest.raises(KeyboardInterrupt):
                read_settings_evidence(target)
        else:
            assert read_settings_evidence(target) is None
    assert not live
    if event in ("close", "interrupt-close"):
        assert failed_close
        assert capsys.readouterr() == ("", "")
        assert read_settings_evidence(target) is not None


_AUTHORITIES = {
    "COMPOSE_PROJECT": "ark-1",
    "RELEASE_INSTALLED_AT": STAMP,
    "RUNTIME_MODE": "offline",
    "ARCHIVE_PATH": ARCHIVE,
    "STAGING_PATH": STAGING,
    "STATUS_PATH": STATUS,
    "DANGEROUS_BIND_ADDRESS_OVERRIDE": "127.0.0.1",
    "PORT": "9123",
}


def _evidence(fields=None, extra=b""):
    fields = _AUTHORITIES if fields is None else fields
    data = "".join(f"TANGLEARK_{key}={value}\n" for key, value in fields.items())
    return SettingsEvidence("c" * 64, data.encode() + extra, ROOT)


def test_parse_private_settings(monkeypatch, capsys):
    def deny(*args, **kwargs):
        pytest.fail("unexpected host operation")

    evidence = _evidence(
        extra=(
            b'# synthetic\n\nTANGLEARK_COMPOSE_COMMAND="/private/do-not-print compose"\n'
            b"TANGLEARK_HOSTNAME=localhost\nTANGLEARK_CONTENT_HOSTNAME=content.localhost\n"
            b"TANGLEARK_BROWSER_MANAGER_URL=http://localhost:9123/settings/\n"
            b"TANGLEARK_BROWSER_CONTENT_ORIGIN=http://content.localhost:9123\n"
            b"TANGLEARK_MANAGER_ORIGIN=http://localhost:9123\n"
            b'TANGLEARK_MANAGER_RELOAD_COMMAND="sudo -n docker compose restart kiwix"\n'
        )
    )
    with monkeypatch.context() as patch:
        for name in ("builtins.open", "os.open", "os.system", "subprocess.Popen", "socket.socket"):
            patch.setattr(name, deny)
        parsed = parse_settings_evidence(evidence)
        assert parsed is not None
        assert parsed == parse_settings_evidence(evidence)
        assert parse_settings_evidence(_evidence(extra=b"TANGLEARK_PORT=do-not-print\n")) is None
    assert parsed.fingerprint == evidence.fingerprint
    assert (parsed.project, parsed.installed_at, parsed.mode) == ("ark-1", STAMP, "offline")
    assert (parsed.archive, parsed.staging, parsed.status) == (ARCHIVE, STAGING, STATUS)
    assert (parsed.address, parsed.port) == ("127.0.0.1", 9123)
    assert "do-not-print" not in repr(parsed) + repr(evidence)
    assert ARCHIVE not in repr(parsed)
    assert capsys.readouterr() == ("", "")


def test_parse_pinned_settings(settings_tree):
    target, path = settings_tree
    path.write_bytes(
        _evidence(
            dict(
                _AUTHORITIES,
                RUNTIME_MODE="online",
                ARCHIVE_PATH='"/archive files"',
                RELEASE_INSTALLED_AT="2026-01-02T12:34:56.123456Z",
                DANGEROUS_BIND_ADDRESS_OVERRIDE="::1",
                PORT="65535",
            )
        ).contents
    )
    evidence = read_settings_evidence(target)
    parsed = parse_settings_evidence(evidence)
    assert parsed is not None
    assert (parsed.archive, parsed.address, parsed.mode) == ("/archive files", "::1", "online")
    assert read_settings_evidence(target) == evidence


@pytest.mark.parametrize("key", _AUTHORITIES)
def test_require_exactly_one_authority(key):
    fields = _AUTHORITIES.copy()
    original = fields.pop(key)
    assert parse_settings_evidence(_evidence(fields)) is None
    for value in ("", original, "other"):
        assert (
            parse_settings_evidence(_evidence(extra=f"TANGLEARK_{key}={value}\n".encode())) is None
        )


@pytest.mark.parametrize(
    ("key", "invalid"),
    [
        ("COMPOSE_PROJECT", ["-ark", "A", "a.b", "a" * 64]),
        (
            "RELEASE_INSTALLED_AT",
            [
                "2026-01-01",
                "2026-02-29T00:00:00Z",
                STAMP[:-6],
                "2026-01-01T00:00:00+00:60",
                STAMP + "Z",
            ],
        ),
        ("RUNTIME_MODE", ["Online", "auto", "offline "]),
        (
            "ARCHIVE_PATH",
            [
                "/",
                "relative",
                "//root",
                "/a//b",
                "/a/./b",
                "/a/../b",
                "/a/",
                "/storage",
                STATUS,
                STAGING + "/nested",
                "/mnt/Pat's",
                '"/mnt/Pat\'s $HOME"',
                "/a$HOME",
                "/a\\b",
                "/" + "x" * 256,
            ],
        ),
        ("STATUS_PATH", [ARCHIVE + "/data", '"/a "']),
        ("STAGING_PATH", [ARCHIVE, "/staging/.."]),
        (
            "DANGEROUS_BIND_ADDRESS_OVERRIDE",
            [
                "localhost",
                "0:0:0:0:0:0:0:1",
                "127.0.00.1",
                "224.0.0.1",
                "255.255.255.255",
                "::ffff:127.0.0.1",
                "fe80::1%dev",
            ],
        ),
        ("PORT", ["", "0", "65536", "080", "+80", "\uff18\uff10", "1" * 4000]),
    ],
)
def test_refuse_invalid_authorities(key, invalid):
    for value in invalid:
        assert parse_settings_evidence(_evidence({**_AUTHORITIES, key: value})) is None


@pytest.mark.parametrize(
    ("field", "path"),
    [
        ("ARCHIVE_PATH", "/srv/software"),
        ("ARCHIVE_PATH", "/srv/software/data"),
        ("STAGING_PATH", "/srv/software"),
        ("STAGING_PATH", "/srv/software/partial"),
        ("STATUS_PATH", "/srv/software"),
    ],
)
def test_settings_refuse_overlap_with_derived_software_root(field, path):
    values = {**_AUTHORITIES, "STATUS_PATH": "/srv/status", field: path}
    assert parse_settings_evidence(_evidence(values)) is None


@pytest.mark.parametrize("field", ["archive", "staging", "status"])
@pytest.mark.parametrize(
    "path",
    [
        "/storage/trust",
        DEPLOY + "/trust/release-signing-key.asc",
        ROOT + "/.github/release-signing-key.asc",
        ROOT + "/collections.yaml",
        ROOT,
        DEPLOY,
        DEPLOY + "/.env",
        DEPLOY + "/compose.yaml",
        DEPLOY + "/compose.offline.yaml",
        DEPLOY + "/Caddyfile/child",
        DEPLOY + "/ui",
        DEPLOY + "/ui/index.html",
    ],
)
def test_protected_paths_refused_by_parser_and_preview(field, path):
    values = {**_AUTHORITIES, field.upper() + "_PATH": path}
    assert parse_settings_evidence(_evidence(values)) is None
    first = inventory()
    item = replace(first.installation, **{field: path})
    refused(replace(first, installation=item), "Unsafe or mismatched installation paths")


@pytest.mark.parametrize("field", ["ARCHIVE_PATH", "STAGING_PATH"])
def test_signing_trust_follows_external_status(field):
    values = {
        **_AUTHORITIES,
        "STATUS_PATH": "/external/status",
        field: "/external/trust/release-signing-key.asc",
    }
    assert parse_settings_evidence(_evidence(values)) is None


def test_reader_binds_deploy_checks_to_selected_root(settings_tree):
    target, path = settings_tree
    values = {**_AUTHORITIES, "ARCHIVE_PATH": str(path.parent / "compose.yaml")}
    path.write_bytes(_evidence(values).contents)
    evidence = read_settings_evidence(target)
    assert evidence is not None
    assert evidence.root == target.root and target.root not in repr(evidence)
    assert parse_settings_evidence(evidence) is None


def test_deploy_siblings_and_similar_names_remain_valid():
    values = {
        **_AUTHORITIES,
        "ARCHIVE_PATH": DEPLOY + "/trust-archive",
        "STAGING_PATH": DEPLOY + "/.env-staging",
        "STATUS_PATH": DEPLOY + "/status",
    }
    assert parse_settings_evidence(_evidence(values)) is not None


def test_software_prefix_is_not_a_path_collision():
    values = {**_AUTHORITIES, "ARCHIVE_PATH": "/storage/software-archive"}
    assert parse_settings_evidence(_evidence(values)) is not None


@pytest.mark.parametrize(
    "extra",
    [
        b"\xff",
        b"#\x00",
        b"#\x1b",
        b"#\r\n",
        b"bad line",
        b"COMPOSE_FILE=/other",
        b"export TANGLEARK_PORT=1",
        b"TANGLEARK_PORT =80",
        b" TANGLEARK_PORT=80",
        b"TANGLEARK_HOSTNAME=x\nTANGLEARK_HOSTNAME=x",
        b'TANGLEARK_HOSTNAME="unclosed',
        b"TANGLEARK_HOSTNAME=a # comment",
        b'TANGLEARK_HOSTNAME="a"junk',
        b"TANGLEARK_COMPOSE_COMMAND=$(do-not-print)",
        b"TANGLEARK_HOSTNAME=`id`",
        b"TANGLEARK_MANAGER_RELOAD_COMMAND=run;bad",
        b"#" * 4097,
        b"#\n" * 32768,
    ],
)
def test_reject_ambiguous_files(extra, capsys):
    assert parse_settings_evidence(_evidence(extra=extra)) is None
    assert capsys.readouterr() == ("", "")


def test_refuse_invalid_evidence():
    assert parse_settings_evidence(None) is None
    assert parse_settings_evidence(replace(_evidence(), fingerprint="do-not-print")) is None
    assert parse_settings_evidence(replace(_evidence(), contents=bytearray())) is None


@pytest.mark.parametrize(
    ("mode", "hostname", "port", "address"),
    [
        ("online", "localhost", 8080, "127.0.0.1"),
        ("offline", "ark.example.test", 9123, "0.0.0.0"),
        ("online", "ark.example.test", 9443, "::"),
        ("offline", "localhost", 8181, "8.8.8.8"),
    ],
)
def test_setup_settings_round_trip(
    settings_tree, monkeypatch, capsys, mode, hostname, port, address
):
    target, path = settings_tree
    root = path.parents[1]
    (path.parent / "compose.yaml").write_text("services: {}\n")
    if mode == "online":
        path.unlink()  # A fresh setup defaults to online.
    else:
        path.write_text("TANGLEARK_RUNTIME_MODE=offline\nTANGLEARK_COMPOSE_PROJECT=ark-1\n")
    plan = setup.SetupPlan(
        project_root=root,
        archive_root=root / "mnt" / "Pat's Library",
        staging_root=root / "mnt" / "staging",
        status_root=path.parent / "status",
        bind_address=address,
        port=port,
        architecture="x86_64",
        free_bytes=0,
        docker="/opt/Private Docker/bin/docker",
        systemctl="/unused/systemctl",
    )

    def deny(*args, **kwargs):
        pytest.fail("unexpected host operation")

    # The serving fixture is unrelated to the deployment settings writer.
    monkeypatch.setattr(setup, "install_fixture", lambda plan: None)
    for name in ("os.system", "subprocess.Popen", "socket.socket"):
        monkeypatch.setattr(name, deny)
    assert setup.configure(plan, hostname=hostname) == path
    evidence = read_settings_evidence(target)
    assert evidence is not None
    assert b"TANGLEARK_HOSTNAME=" + hostname.encode() + b"\n" in evidence.contents
    assert b"'/opt/Private Docker/bin/docker' compose" in evidence.contents
    parsed = parse_settings_evidence(evidence)
    assert parsed is not None
    assert (parsed.mode, parsed.port, parsed.address) == (mode, port, address)
    assert (
        parsed.project == "ark-1" if mode == "offline" else parsed.project.startswith("tangleark-")
    )
    assert (parsed.archive, parsed.staging, parsed.status) == (
        str(plan.archive_root),
        str(plan.staging_root),
        str(plan.status_root),
    )
    assert parsed.fingerprint == evidence.fingerprint
    assert read_settings_evidence(target) == evidence
    for private in ("Pat's Library", "Private Docker", address, hostname):
        assert private not in repr(parsed) + repr(evidence)
    assert capsys.readouterr() == ("", "")


def test_literal_apostrophes_and_quoted_command_tokens():
    fields = dict(
        _AUTHORITIES,
        ARCHIVE_PATH='"' + "/mnt/Pat's Library" + '"',
        STAGING_PATH='"/mnt/Pat\'s Staging"',
        STATUS_PATH='"/mnt/Pat\'s Status"',
        MANAGER_RELOAD_COMMAND="\"sudo -n '/opt/Docker Tools/docker' compose restart kiwix\"",
    )
    parsed = parse_settings_evidence(_evidence(fields))
    assert parsed is not None
    assert parsed.archive == "/mnt/Pat's Library"
    assert parsed.staging == "/mnt/Pat's Staging"
    assert parsed.status == "/mnt/Pat's Status"


@pytest.mark.parametrize(
    "extra",
    [
        b"TANGLEARK_HOSTNAME",
        b'TANGLEARK_HOSTNAME="Pat\'s"',
        b"TANGLEARK_COMPOSE_COMMAND='/opt/Docker Tools/docker'",
        b'TANGLEARK_COMPOSE_COMMAND="\'/opt/Docker Tools/docker compose"',
        b"TANGLEARK_COMPOSE_COMMAND=\"'/opt/Docker Tools/docker'x compose\"",
        b"TANGLEARK_COMPOSE_COMMAND=\"'' compose\"",
        b"TANGLEARK_COMPOSE_COMMAND=\"'/opt/$HOME/docker' compose\"",
        b"TANGLEARK_COMPOSE_COMMAND=\"'/opt/$(id)/docker' compose\"",
        b"TANGLEARK_COMPOSE_COMMAND=\"'/opt/Bad\\ Path/docker' compose\"",
        b"TANGLEARK_MANAGER_RELOAD_COMMAND=\"'/opt/Bad; Path/docker' compose\"",
    ],
)
def test_reject_malformed_command_and_optional_fields(extra, capsys):
    assert parse_settings_evidence(_evidence(extra=extra)) is None
    assert capsys.readouterr() == ("", "")
