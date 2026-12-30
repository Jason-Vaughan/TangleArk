"""Synthetic evidence and isolated temporary files. No Docker or systemd."""

import os
import socket
import stat
import sys
from dataclasses import replace
from functools import partial
from io import StringIO
from pathlib import PurePosixPath
from subprocess import TimeoutExpired
from types import SimpleNamespace

import pytest

from tangleark import setup, uninstall
from tangleark.setup import SetupError
from tangleark.uninstall import (
    HELPER,
    MANAGER,
    TIMER,
    Consumer,
    Container,
    Endpoint,
    Installation,
    Inventory,
    Mount,
    SettingsEvidence,
    StorageBinding,
    StorageEvidence,
    StorageObject,
    StorageRole,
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


def inventory(
    *,
    overlay=False,
    mode="online",
    running=True,
    archive=ARCHIVE,
    staging=STAGING,
    status=STATUS,
    **layout,
):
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
        archive,
        staging,
        status,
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
            ((archive, "/data", True), (DEPLOY + "/ui/index.html", "/ui/index.html", True)),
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
            ((DEPLOY + "/Caddyfile", "/etc/caddy/Caddyfile", True), (status, "/srv/status", True)),
            True,
            ("ark_edge", "ark_archive"),
            PORTS,
            PORTS if running else (),
        ),
    )
    units = (
        unit(
            MANAGER, (*COMMON, ROOT + "/collections.yaml", archive, staging, status, mode), running
        ),
        unit(
            HELPER,
            (
                *COMMON,
                status,
                str(PurePosixPath(status).parent / "software"),
                str(PurePosixPath(status).parent / "trust/release-signing-key.asc"),
            ),
            False,
        ),
        unit(TIMER, (HELPER,), running),
    )
    snapshot = Inventory(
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

    return physical(snapshot, **layout)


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
    mixed = physical(
        replace(stopped, containers=(inventory().containers[0], stopped.containers[1]))
    )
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
        return physical(replace(first, docker=replace(first.docker, owner="private-daemon-detail")))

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
def anchor_tree(tmp_path):
    root = tmp_path / "checkout"
    deploy = root / "deploy"
    deploy.mkdir(parents=True)
    root.chmod(0o700)
    deploy.chmod(0o700)
    leaf = deploy / ".env"
    leaf.write_bytes(b"x")
    leaf.chmod(0o600)
    return root, deploy, leaf


@pytest.fixture
def anchor_fd(anchor_tree):
    if sys.platform != "linux" or not hasattr(os, "O_PATH") or not os.getuid():
        pytest.skip("native anchor walk requires unprivileged Linux O_PATH")
    fd = os.open(anchor_tree[0], os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


def anchor_tuple(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@pytest.mark.parametrize("size", [1, 65536])
def test_anchor_native(anchor_tree, anchor_fd, size, capsys):
    root, _, leaf = anchor_tree
    (root / "sibling").touch()
    leaf.write_bytes(b"x" * size)
    expected = uninstall._AnchorSample(*(anchor_tuple(p.lstat()) for p in anchor_tree))
    for _ in range(2):
        sample = uninstall._sample_anchors(anchor_fd, os.getuid())
        assert sample == expected and str(expected.settings) not in repr(sample)
        assert anchor_tuple(os.fstat(anchor_fd)) == expected.checkout
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("index", [1, 2])
@pytest.mark.parametrize("kind", ["missing", "redirect", "dangling"])
def test_anchor_names(anchor_tree, anchor_fd, index, kind):
    child = anchor_tree[index]
    target = child.with_name("other")
    child.rename(target)
    if kind != "missing":
        child.symlink_to("other" if kind == "redirect" else "absent")
    assert uninstall._sample_anchors(anchor_fd, os.getuid()) is None


@pytest.mark.parametrize("kind", ["fifo", "directory", "socket", "hardlink", "empty", "large"])
def test_anchor_invalid_leaf(anchor_tree, anchor_fd, kind):
    root, _, leaf = anchor_tree
    if kind == "hardlink":
        (root / "alias").hardlink_to(leaf)
    elif kind in ("empty", "large"):
        leaf.write_bytes(b"" if kind == "empty" else b"x" * 65537)
    else:
        leaf.unlink()
        if kind == "fifo":
            os.mkfifo(leaf, 0o600)
        elif kind == "directory":
            leaf.mkdir()
        else:
            with socket.socket(socket.AF_UNIX) as local:
                local.bind(str(leaf))
    assert uninstall._sample_anchors(anchor_fd, os.getuid()) is None


@pytest.mark.parametrize("index", [1, 2])
@pytest.mark.parametrize("late", [False, True])
def test_anchor_swap(anchor_tree, anchor_fd, monkeypatch, index, late):
    child = anchor_tree[index]
    named = []

    def swap():
        child.rename(child.with_name("old"))
        if index == 1:
            child.mkdir(mode=0o700)
        else:
            child.write_bytes(b"y")
            child.chmod(0o600)

    def observe(name, **kwargs):
        named.append(name)
        if late and name == child.name and named.count(name) == 2:
            swap()
        return os.stat(name, **kwargs)

    def acquire(name, flags, **kwargs):
        if not late and name == child.name:
            swap()
        return os.open(name, flags, **kwargs)

    class Native:
        stat = staticmethod(observe)
        open = staticmethod(acquire)
        supports_dir_fd = frozenset({observe, acquire})
        supports_follow_symlinks = frozenset({observe})

        def __getattr__(self, key):
            return getattr(os, key)

    monkeypatch.setattr(uninstall, "os", Native())
    assert uninstall._sample_anchors(anchor_fd, os.getuid()) is None
    assert named.count(child.name) == (2 if late else 1)


class AnchorCalls:
    """Strict Linux syscall model for portable fault injection. No real descriptor access."""

    O_PATH = 1
    O_NOFOLLOW = 2
    O_CLOEXEC = 4
    O_DIRECTORY = 8

    def __init__(self, tree):
        self.rows = [dict(vars_for_stat(p.lstat()), st_uid=501) for p in tree]
        self.supports_dir_fd = {self.stat, self.open}
        self.supports_follow_symlinks = {self.stat}
        self.calls = []
        self.owned = []
        self.closed = []
        self.fail = None
        self.error = OSError
        self.changes = {}

    def getuid(self):
        return 501

    def geteuid(self):
        return 501

    def record(self, op):
        self.calls.append(op)
        if len(self.calls) == self.fail:
            raise self.error(SECRET)

    def dup(self, fd):
        assert fd == 10
        self.record("dup")
        self.owned.append(11)
        return 11

    def open(self, name, flags, *, dir_fd):
        assert (dir_fd, name, flags) in ((11, "deploy", 15), (12, ".env", 7))
        self.record("open")
        self.owned.append(dir_fd + 1)
        return dir_fd + 1

    def metadata(self, index):
        row = self.rows[index] | self.changes.get(len(self.calls), {})
        return SimpleNamespace(**row)

    def stat(self, name, *, dir_fd, follow_symlinks):
        assert follow_symlinks is False
        assert (dir_fd, name) in ((11, "deploy"), (12, ".env"))
        self.record(name)
        return self.metadata(dir_fd - 10)

    def fstat(self, fd):
        assert fd in self.owned
        self.record(fd)
        return self.metadata(fd - 11)

    def close(self, fd):
        self.closed.append(fd)
        self.record("close")


def vars_for_stat(info):
    return {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}


@pytest.fixture
def anchor_calls(anchor_tree, monkeypatch):
    calls = AnchorCalls(anchor_tree)
    monkeypatch.setattr(uninstall, "os", calls)
    monkeypatch.setattr(uninstall, "sys", SimpleNamespace(platform="linux"))
    return calls


def test_anchor_budget_and_preview_isolation(anchor_calls):
    sample = uninstall._sample_anchors(10, 501)
    assert sample is not None
    assert anchor_calls.calls == [
        "dup",
        11,
        "deploy",
        "open",
        12,
        ".env",
        "open",
        13,
        ".env",
        13,
        "deploy",
        12,
        11,
        "close",
        "close",
        "close",
    ]
    assert anchor_calls.closed == [13, 12, 11]
    good = inventory()
    check_pair(good, good, allowed=True)
    blocked(replace(good, storage=sample))
    blocked(replace(good, storage=None))
    check_pair(good, None)
    check_pair(good, inventory(status=DEPLOY + "/status"))


@pytest.mark.parametrize("step", range(1, 17))
@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt])
def test_anchor_cleanup(anchor_calls, step, error, capsys):
    anchor_calls.fail = step
    anchor_calls.error = error
    if error is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            uninstall._sample_anchors(10, 501)
    else:
        assert uninstall._sample_anchors(10, 501) is None
    assert anchor_calls.closed == anchor_calls.owned[::-1]
    assert capsys.readouterr() == ("", "")


def test_anchor_arguments(anchor_calls):
    for fd, uid in ((True, 501), (-1, 501), (10, True), (10, 0), (10, 502)):
        assert uninstall._sample_anchors(fd, uid) is None
    anchor_calls.geteuid = lambda: 502
    assert uninstall._sample_anchors(10, 501) is None
    assert not anchor_calls.calls


@pytest.mark.parametrize(
    "key",
    [
        "O_PATH",
        "O_NOFOLLOW",
        "O_DIRECTORY",
        "O_CLOEXEC",
        "supports_dir_fd",
        "supports_follow_symlinks",
    ],
)
def test_anchor_capabilities(anchor_calls, key):
    setattr(anchor_calls, key, set() if key.startswith("supports") else 0)
    assert uninstall._sample_anchors(10, 501) is None
    assert not anchor_calls.calls


class AnchorCallsUnavailable:
    def __getattr__(self, name):
        pytest.fail(f"unexpected OS access: {name}")


def test_anchor_non_linux(monkeypatch):
    monkeypatch.setattr(uninstall, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(uninstall, "os", AnchorCallsUnavailable())
    assert uninstall._sample_anchors(10, 501) is None


@pytest.mark.parametrize("step", [2, 3, 6])
@pytest.mark.parametrize("field", ["st_uid", "st_dev", "st_mode"])
def test_anchor_trust(anchor_calls, step, field):
    index = {2: 0, 3: 1, 6: 2}[step]
    row = anchor_calls.rows[index]
    mask = 0o040 if step == 6 else 0o002
    row[field] += mask if field == "st_mode" else 1
    assert uninstall._sample_anchors(10, 501) is None


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("bit", [0o100, 0o400])
def test_anchor_directory_access(anchor_calls, index, bit):
    anchor_calls.rows[index]["st_mode"] &= ~bit
    assert uninstall._sample_anchors(10, 501) is None


@pytest.mark.parametrize(("source", "dest"), [(0, 1), (0, 2), (1, 2)])
def test_anchor_alias(anchor_calls, source, dest):
    anchor_calls.rows[dest]["st_ino"] = anchor_calls.rows[source]["st_ino"]
    assert uninstall._sample_anchors(10, 501) is None


def test_anchor_special_mode(anchor_calls):
    anchor_calls.rows[2]["st_mode"] |= stat.S_ISUID
    assert uninstall._sample_anchors(10, 501) is None


@pytest.mark.parametrize("step", [5, 8, 9, 10, 11, 12, 13])
@pytest.mark.parametrize("field", ["st_mode", "st_uid", "st_nlink", "st_size", "st_ctime_ns"])
def test_anchor_drift(anchor_calls, step, field):
    anchor_calls.changes[step] = {field: -1}
    assert uninstall._sample_anchors(10, 501) is None
    assert anchor_calls.closed == anchor_calls.owned[::-1]


@pytest.mark.parametrize("change", ["stable", "rename", "replace", "link", "dangling"])
def test_anchor_binding_native(anchor_tree, anchor_fd, monkeypatch, change):
    """Exercise a real pinned parent and mutate its entry while the checkout stays open."""
    root = anchor_tree[0]
    old = root.with_name("old")
    original = uninstall._sample_anchors
    observed = []

    def sample(fd, uid):
        """Leave the original tree intact behind a changed name."""
        observed.append(fd)
        if change != "stable":
            root.rename(old)
            if change == "replace":
                root.mkdir(mode=0o700)
            elif change == "link":
                root.symlink_to(old)
        return original(fd, uid)

    monkeypatch.setattr(uninstall, "_sample_anchors", sample)
    if change == "dangling":
        root.rename(old)
        root.symlink_to("missing")
    parent = os.open(root.parent, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = anchor_tuple(os.fstat(parent))
        result = uninstall._sample_named_checkout(parent, os.getuid())
        assert anchor_tuple(os.fstat(parent))[:2] == before[:2]
        assert len(observed) == int(change != "dangling")
        if change == "stable":
            assert result == original(anchor_fd, os.getuid()) and result is not None
        else:
            assert result is None
    finally:
        os.close(parent)


class BindingCalls(AnchorCalls):
    """Extend the anchor model with borrowed parent 8, duplicate 9 and checkout 10."""

    def dup(self, fd):
        """Delegate the inner checkout duplication to the existing model."""
        if fd != 8:
            return super().dup(fd)
        self.record("parent")
        self.owned.append(9)
        return 9

    def open(self, name, flags, *, dir_fd):
        """Require a fixed lookup and all four directory flags."""
        if dir_fd != 9:
            return super().open(name, flags, dir_fd=dir_fd)
        assert (name, flags) == ("checkout", 15)
        self.record("checkout open")
        self.owned.append(10)
        return 10

    def stat(self, name, *, dir_fd, follow_symlinks):
        """Forbid traversal through the checkout name."""
        if dir_fd != 9:
            return super().stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        assert name == "checkout" and follow_symlinks is False
        self.record(name)
        return self.metadata(0)

    def fstat(self, fd):
        """Model parent and checkout identities independently."""
        if fd not in (9, 10):
            return super().fstat(fd)
        assert fd in self.owned
        self.record(fd)
        return self.metadata(-1 if fd == 9 else 0)


@pytest.fixture
def binding_calls(anchor_tree, monkeypatch):
    """Install a portable model with private synthetic parent metadata."""
    calls = BindingCalls(anchor_tree)
    calls.rows.append(dict(vars_for_stat(anchor_tree[0].parent.lstat()), st_uid=501))
    monkeypatch.setattr(uninstall, "os", calls)
    monkeypatch.setattr(uninstall, "sys", SimpleNamespace(platform="linux"))
    return calls


def test_anchor_binding_budget(binding_calls):
    """Bracket the inner walk with name and descriptor checks."""
    assert uninstall._sample_named_checkout(8, 501) is not None
    assert binding_calls.calls[:6] == ["parent", 9, "checkout", "checkout open", "checkout", 10]
    assert binding_calls.calls[6] == "dup"
    assert binding_calls.calls[22:] == ["checkout", 10, 9, "close", "close"]
    assert binding_calls.closed == [13, 12, 11, 10, 9]


@pytest.mark.parametrize("step", range(1, 28))
@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt])
def test_anchor_binding_cleanup(binding_calls, step, error, capsys):
    """Release every acquired descriptor once, even on nested failure."""
    binding_calls.fail = step
    binding_calls.error = error
    if error is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            uninstall._sample_named_checkout(8, 501)
    else:
        assert uninstall._sample_named_checkout(8, 501) is None
    assert binding_calls.closed == binding_calls.owned[::-1]
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("step", [2, 3, 5, 6, 23, 24, 25])
@pytest.mark.parametrize("field", ["st_uid", "st_mode", "st_dev"])
def test_anchor_binding_mismatch(binding_calls, step, field):
    """Reject untrusted components, device boundaries and changed observations."""
    binding_calls.changes[step] = {field: -1}
    assert uninstall._sample_named_checkout(8, 501) is None
    assert binding_calls.closed == binding_calls.owned[::-1]


@pytest.mark.parametrize("step", [5, 6, 23, 24, 25])
def test_anchor_binding_substitution(binding_calls, step):
    """Reject a different inode even if all other metadata matches."""
    binding_calls.changes[step] = {"st_ino": -1}
    assert uninstall._sample_named_checkout(8, 501) is None
    assert binding_calls.closed == binding_calls.owned[::-1]


def test_anchor_binding_wrong_sample(binding_calls, monkeypatch):
    """Even a consistent inner sample must describe this checkout."""
    original = uninstall._sample_anchors

    def wrong(fd, uid):
        """Return an unrelated checkout identity."""
        result = original(fd, uid)
        return replace(result, checkout=result.deploy)

    monkeypatch.setattr(uninstall, "_sample_anchors", wrong)
    assert uninstall._sample_named_checkout(8, 501) is None
    assert binding_calls.closed == binding_calls.owned[::-1]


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


def physical(
    snapshot,
    *,
    binds=(),
    dedicated=False,
    filesystem=None,
    private_manager=False,
    absent=(),
    namespace="host",
    root_id="M0",
    settings_id="settings-file",
):
    """Build a synthetic host and separate running views without consulting the classifier."""
    item = snapshot.installation
    parent = str(PurePosixPath(item.status).parent)
    paths = {
        "checkout": ROOT,
        "deploy": DEPLOY,
        "settings": DEPLOY + "/.env",
        "archive": item.archive,
        "staging": item.staging,
        "status": item.status,
        "software": parent + "/software",
        "trust": parent + "/trust",
        "key": parent + "/trust/release-signing-key.asc",
        "signing": ROOT + "/.github/release-signing-key.asc",
        "collections": ROOT + "/collections.yaml",
        "compose": DEPLOY + "/compose.yaml",
        "overlay": DEPLOY + "/compose.offline.yaml",
        "caddy": DEPLOY + "/Caddyfile",
        "ui": DEPLOY + "/ui/index.html",
    }
    if parent != DEPLOY:
        paths["deploy-trust"] = DEPLOY + "/trust"
    mounts = [Mount(namespace, root_id, None, "/", "F0", "/", "rw", "private")]
    if dedicated:
        mounts.append(Mount(namespace, "disk", root_id, "/storage", "F1", "/", "rw", "private"))
    if filesystem:
        mounts.append(Mount(namespace, "extra", root_id, filesystem, "F2", "/", "rw", "private"))
    for name, source in binds:
        mounts.append(Mount(namespace, name, root_id, paths[name], "F0", source, "rw", "private"))
    objects = {}
    roles = {}
    leaves = {}

    def add(space, path, kind, *, settings=False):
        if (space, path) not in objects:
            number = len(objects) + 1
            if settings and settings_id != "settings-file":
                number += 100
            key = settings_id if settings else f"object-{number}"
            objects[space, path] = StorageObject(
                key,
                space,
                number,
                1,
                kind,
                1001,
                0o600 if kind == "file" else 0o755,
                frozenset({1001}),
                "stable",
                1,
                frozenset({path}),
            )
        return objects[space, path].key

    for name, raw in paths.items():
        path = PurePosixPath(raw)
        missing = path.name if name in absent else None
        if missing:
            path = path.parent
        refs = []
        for component in (*reversed(path.parents), path):
            m = next(m for m in reversed(mounts) if component.is_relative_to(m.point))
            location = PurePosixPath(m.origin) / component.relative_to(m.point)
            for ancestor in reversed(location.parents):
                add(m.space, str(ancestor), "directory")
            kind = "directory"
            if (
                component == path
                and not missing
                and name
                in {
                    "settings",
                    "key",
                    "signing",
                    "collections",
                    "compose",
                    "overlay",
                    "caddy",
                    "ui",
                }
            ):
                kind = "file"
            is_settings = name == "settings" and component == path
            key = add(m.space, str(location), kind, settings=is_settings)
            refs.append((key, m.key))
        roles[name] = StorageRole(name, raw, tuple(refs), tuple(refs), missing)
        leaves[name] = m.space, str(location)

    def leaf(name):
        return roles[name].walk[-1][0]

    def pin(name):
        obj = objects[leaves[name]]
        return (obj.space, obj.inode, obj.generation)

    item = replace(
        item,
        checkout_object=pin("checkout"),
        settings_object=pin("settings"),
        fingerprint="c" * 64
        if settings_id == "settings-file"
        and (item.archive, item.staging, item.status) == (ARCHIVE, STAGING, STATUS)
        else "d" * 64,
    )
    binding = StorageBinding(
        TARGET,
        leaf("checkout"),
        settings_id,
        item.fingerprint,
        item.project,
        (item.version, item.commit),
        (snapshot.docker.owner, snapshot.user_bus.owner, snapshot.systemd.owner),
        namespace,
        "revision",
        "revision",
        frozenset(
            {"walks", "mounts", "aliases", "links", "consumers", "subtrees", "budget", "pins"}
        ),
    )
    consumers = []
    for container in snapshot.containers:
        for source, dest, _ in container.binds:
            name = next(n for n, p in paths.items() if p == source)
            view = None
            if container.state == "running":
                view = container.service, name
                mounts.append(Mount(*view, None, dest, *leaves[name], "ro", "private"))
            consumers.append(
                Consumer(container.identifier, container.state, name, dest, "ro", leaf(name), view)
            )
    for service in snapshot.units[:2]:
        for name in (
            "checkout",
            "settings",
            "collections",
            "status",
            "software",
            "key",
            "archive",
            "staging",
        ):
            if paths[name] in service.bindings:
                view = (namespace, roles[name].walk[-1][1]) if service.state == "active" else None
                access = "ro" if name in {"checkout", "settings", "collections", "key"} else "rw"
                if private_manager and service.name == MANAGER and view:
                    view = ("manager-ns", "mount-" + name)
                    mounts.append(Mount(*view, None, paths[name], *leaves[name], access, "private"))
                consumers.append(
                    Consumer(
                        service.name, service.state, name, paths[name], access, leaf(name), view
                    )
                )
    return replace(
        snapshot,
        installation=item,
        storage=StorageEvidence(
            binding, tuple(objects.values()), tuple(mounts), tuple(roles.values()), tuple(consumers)
        ),
    )


def storage_change(snapshot, **changes):
    return replace(snapshot, storage=replace(snapshot.storage, **changes))


def change_row(snapshot, table, index, **changes):
    rows = list(getattr(snapshot.storage, table))
    rows[index] = replace(rows[index], **changes)
    return storage_change(snapshot, **{table: tuple(rows)})


def check_pair(first, last, *, allowed=False):
    preview = classify_preview(TARGET, first, last)
    reads = iter((first, last))
    output = StringIO()
    code = write_preview(TARGET, lambda _: next(reads), output)
    text = output.getvalue()
    assert code == preview.exit_code == int(not allowed)
    assert text.count("Preview complete. Nothing changed.") == int(allowed)
    assert "do-not-print" not in text + repr(preview)
    baseline = classify_preview(TARGET, inventory(), inventory())
    assert preview.retained == baseline.retained
    if allowed:
        assert preview.candidates == baseline.candidates and preview.candidates
        assert preview.warnings == baseline.warnings
    else:
        assert not preview.candidates and preview.retry and "No stops proposed" in text


def blocked(snapshot):
    good = inventory()
    for first, last in ((snapshot, snapshot), (good, snapshot), (snapshot, good)):
        check_pair(first, last)


@pytest.mark.parametrize(
    "layout",
    [
        {},
        {"status": DEPLOY + "/status"},
        {"filesystem": ROOT},
        {"filesystem": DEPLOY + "/status", "status": DEPLOY + "/status"},
        {"private_manager": True},
        {"private_manager": True, "binds": (("staging", "/scratch/stage"),)},
        {"dedicated": True, "archive": "/storage/my archive", "staging": "/storage/new items"},
        {"binds": (("staging", "/scratch/stage"),)},
        {"staging": ARCHIVE + "-old"},
        {"absent": ("overlay", "deploy-trust")},
    ],
)
def test_storage_layouts(layout):
    first = inventory(**layout)
    last = storage_change(
        first,
        **{
            table: getattr(first.storage, table)[::-1]
            for table in ("roles", "objects", "mounts", "consumers")
        },
    )
    check_pair(first, last, allowed=True)


@pytest.mark.parametrize(
    ("role", "source"),
    [
        ("staging", ARCHIVE),
        ("staging", ARCHIVE + "/partial"),
        ("staging", "/storage"),
        ("deploy-trust", "/storage/trust"),
        ("software", STATUS),
        ("archive", ROOT + "/.github"),
        ("archive", DEPLOY + "/trust"),
    ],
)
def test_backing_overlap(role, source):
    blocked(inventory(binds=((role, source),)))


@pytest.mark.parametrize(
    "required",
    [
        PYTHON,
        *(TARGET.config_root + "/tangleark-managed/" + n for n in (MANAGER, HELPER, TIMER)),
        *(TARGET.config_root + "/systemd/user/" + n for n in (MANAGER, HELPER, TIMER)),
        TARGET.config_root + "/systemd/user/default.target.wants/" + MANAGER,
        TARGET.config_root + "/systemd/user/timers.target.wants/" + TIMER,
    ],
)
def test_required_installation_files(required):
    for conflict in (required, required + "/child", str(PurePosixPath(required).parent)):
        blocked(inventory(archive=conflict))
        blocked(inventory(binds=(("staging", conflict),)))
    # The host conflict remains even when a bind redirects the entire tree.
    blocked(inventory(archive=required, binds=(("archive", "/scratch/data"),)))
    sibling = inventory(archive=required + "-archive", binds=(("staging", required + "-stage"),))
    check_pair(sibling, sibling, allowed=True)


@pytest.mark.parametrize("name, target", [(MANAGER, "default"), (TIMER, "timers")])
def test_disabled_unit_retains_only_direct_link(name, target):
    user = TARGET.config_root + "/systemd/user/"

    def disabled(snapshot):
        units = tuple(replace(u, enabled=False) if u.name == name else u for u in snapshot.units)
        return replace(snapshot, units=units)

    blocked(disabled(inventory(archive=user + name)))
    blocked(disabled(inventory(binds=(("staging", user + name),))))
    unused = user + target + ".target.wants/" + name
    for snapshot in (inventory(archive=unused), inventory(binds=(("staging", unused),))):
        first = disabled(snapshot)
        assert classify_preview(TARGET, first, first).exit_code == 0


def test_storage_links():
    good = inventory()
    locations = frozenset({ARCHIVE + "/data", ARCHIVE + "/active/data"})
    link = StorageObject(
        "linked", "F0", 500, 1, "file", 1001, 0o600, frozenset({1001}), "stable", 2, locations
    )
    linked = storage_change(good, objects=(*good.storage.objects, link))
    check_pair(linked, linked, allowed=True)
    blocked(change_row(linked, "objects", -1, links=3))
    blocked(
        change_row(
            linked, "objects", -1, locations=frozenset({ARCHIVE + "/data", STAGING + "/data"})
        )
    )
    blocked(
        change_row(
            good,
            "objects",
            next(i for i, o in enumerate(good.storage.objects) if o.key == "settings-file"),
            links=2,
            locations=frozenset({DEPLOY + "/.env", ARCHIVE + "/copy"}),
        )
    )


def test_storage_requires_complete_consistent_rows():
    good = inventory()
    evidence = good.storage
    blocked(replace(good, storage=None))
    for table in ("roles", "objects", "mounts", "consumers"):
        rows = getattr(evidence, table)
        blocked(storage_change(good, **{table: rows[:-1]}))
        blocked(storage_change(good, **{table: (*rows, rows[0])}))
    for scope in evidence.binding.coverage:
        blocked(
            storage_change(
                good,
                binding=replace(evidence.binding, coverage=evidence.binding.coverage - {scope}),
            )
        )
    for mutation in (
        dict(after="drift"),
        dict(namespace=SECRET),
        dict(settings="replacement"),
        dict(target=replace(TARGET, uid=True)),
        dict(endpoints=("foreign", "bus", ":1.10")),
    ):
        blocked(storage_change(good, binding=replace(evidence.binding, **mutation)))
    blocked(change_row(good, "roles", 0, recheck=()))
    blocked(change_row(good, "roles", 0, path=SECRET))
    blocked(change_row(good, "mounts", 0, origin=None))
    blocked(change_row(good, "mounts", 0, parent="M0"))
    blocked(change_row(good, "mounts", 0, propagation="shared"))
    blocked(change_row(good, "objects", 0, inode=True))
    blocked(change_row(good, "objects", 0, uid=True))
    blocked(change_row(good, "objects", 0, change=SECRET))
    blocked(storage_change(good, objects=evidence.objects * 30))
    blocked(inventory(absent=("settings",)))
    blocked(inventory(overlay=True, absent=("overlay",)))
    blocked(inventory(absent=("trust",)))
    missing = inventory(absent=("overlay",))
    overlay = next(i for i, role in enumerate(missing.storage.roles) if role.name == "overlay")
    blocked(change_row(missing, "roles", overlay, absent_name="denied"))
    blocked(inventory(dedicated=True, staging="/scratch/staging"))


def test_storage_object_trust_and_identity():
    good = inventory()

    def index(path):
        return next(i for i, o in enumerate(good.storage.objects) if path in o.locations)

    for path, mutation in (
        ("/example", dict(kind="symlink")),
        ("/example", dict(mode=0o311)),
        ("/", dict(uid=0, mode=0o711, writers=frozenset({0}))),
        (ARCHIVE, dict(kind="magic")),
        (STAGING, dict(uid=0)),
        (STATUS, dict(writers=frozenset({1001, 2000}))),
        (DEPLOY, dict(mode=0o777)),
        (DEPLOY + "/.env", dict(mode=0o644)),
        (DEPLOY + "/.env", dict(inode=999)),
        (ROOT, dict(generation=5)),
        (ROOT, dict(mode=0o311)),
        (DEPLOY, dict(mode=0o311)),
        (DEPLOY, dict(mode=0o644)),
        (STAGING, dict(inode=good.storage.objects[index(ARCHIVE)].inode)),
    ):
        blocked(change_row(good, "objects", index(path), **mutation))
    other = inventory(settings_id="other")
    blocked(replace(good, storage=replace(other.storage, binding=good.storage.binding)))
    search_only = change_row(good, "objects", index("/storage"), mode=0o311)
    check_pair(search_only, search_only, allowed=True)
    sticky = change_row(good, "objects", index("/example"), uid=0, mode=0o1777)
    check_pair(sticky, sticky, allowed=True)
    blocked(change_row(good, "objects", index(ARCHIVE), uid=0, mode=0o1777))
    blocked(inventory(staging=ARCHIVE + "/partial"))


@pytest.mark.parametrize(
    ("namespace", "point", "source", "access"),
    [
        ("host", ARCHIVE + "/nested", "/", "rw"),
        ("host", STAGING + "/nested", "/other", "ro"),
        ("host", DEPLOY + "/.env", "/private", "ro"),
        ("host", "/foreign", ARCHIVE, "rw"),
        ("kiwix", "/data/nested", "/other", "ro"),
    ],
)
def test_unknown_mounts(namespace, point, source, access):
    good = inventory()
    mount = Mount(
        namespace,
        "extra",
        "M0" if namespace == "host" else None,
        point,
        "F1" if source == "/" else "F0",
        source,
        access,
        "private",
    )
    blocked(storage_change(good, mounts=(*good.storage.mounts, mount)))


def test_effective_consumers_and_existing_blockers():
    good = inventory()
    for mutation in (
        dict(source="stale"),
        dict(access="rw"),
        dict(resource="foreign"),
        dict(view=None),
        dict(destination="/elsewhere"),
    ):
        blocked(change_row(good, "consumers", 0, **mutation))
    blocked(change_row(good, "mounts", 1, origin=STAGING))
    blocked(change_row(good, "mounts", 1, access="rw"))
    blocked(change_row(good, "consumers", -1, view=("host", "M0")))
    blocked(change_row(inventory(running=False), "consumers", 0, view=("host", "M0")))
    blocked(replace(good, docker=replace(good.docker, is_local=False)))
    blocked(replace(good, units=(replace(good.units[0], no_overrides=False), *good.units[1:])))


def test_individually_valid_observations_must_agree():
    good = inventory()
    for other in (
        change_row(good, "objects", 0, generation=2),
        change_row(good, "objects", 0, uid=0),
        change_row(good, "objects", 0, mode=0o750),
        inventory(root_id="other"),
        inventory(namespace="other"),
        inventory(settings_id="other"),
        inventory(absent=("overlay",)),
        inventory(binds=(("staging", "/other"),)),
    ):
        check_pair(other, other, allowed=True)
        check_pair(good, other)
        check_pair(other, good)


@pytest.mark.parametrize("point", [ROOT + "/.github", DEPLOY, DEPLOY + "/ui"])
def test_checkout_rejects_nested_filesystems(point):
    """Even matching walks and consumer origins cannot authorize a split checkout."""
    blocked(inventory(filesystem=point))


def test_archive_file_cannot_be_an_ancestor():
    """Check both names of one file and names supplied by different rows."""
    good = inventory()

    def linked(number, *names):
        return StorageObject(
            str(number),
            "F0",
            number,
            1,
            "file",
            1001,
            0o600,
            frozenset({1001}),
            "stable",
            2,
            frozenset(ARCHIVE + "/" + name for name in names),
        )

    objects = good.storage.objects
    child = linked(500, "data/sub/child", "other")
    sibling = linked(501, "database", "copy")
    valid = storage_change(good, objects=(*objects, child, sibling))
    check_pair(valid, valid, allowed=True)
    blocked(storage_change(good, objects=(*objects, linked(500, "data", "data/child"))))
    parent = linked(501, "data", "copy")
    for pair in ((parent, child), (child, parent)):
        blocked(storage_change(good, objects=(*objects, *pair)))


@pytest.mark.parametrize("status", [STATUS, DEPLOY + "/status"])
def test_helper_requires_retained_trust_key(status):
    """Match the derived helper argument and the inactive pinned key together."""
    good = inventory(status=status)
    manager, helper, timer = good.units
    key = str(PurePosixPath(status).parent / "trust/release-signing-key.asc")
    assert helper.bindings[-1] == key
    check_pair(good, good, allowed=True)
    for suffix in ((), (ROOT + "/.github/release-signing-key.asc",)):
        stale = replace(helper, bindings=helper.bindings[:-1] + suffix)
        blocked(replace(good, units=(manager, stale, timer)))
    rows = good.storage.consumers
    i = next(i for i, c in enumerate(rows) if c.resource == HELPER and c.role == "key")
    blocked(storage_change(good, consumers=rows[:i] + rows[i + 1 :]))
    for changes in (
        dict(access="rw"),
        dict(view=("host", "M0")),
        dict(source=good.storage.binding.settings),
        dict(destination=STATUS),
    ):
        blocked(change_row(good, "consumers", i, **changes))


@pytest.mark.parametrize("path", [ARCHIVE, STAGING, STATUS, "/storage/software"])
def test_mutable_storage_requires_effective_access(path):
    """Mode, effective writer set and host mount must all permit writes."""
    good = inventory(private_manager=True)
    i = next(i for i, o in enumerate(good.storage.objects) if path in o.locations)
    private = change_row(good, "objects", i, mode=0o700)
    check_pair(private, private, allowed=True)
    for changes in (
        dict(mode=0o555, writers=frozenset()),
        dict(mode=0o555),
        dict(mode=0o655),
        dict(mode=0o355),
        dict(writers=frozenset({0})),
    ):
        blocked(change_row(good, "objects", i, **changes))
    disk = (
        inventory(filesystem=path, private_manager=True)
        if path not in (ARCHIVE, STAGING)
        else inventory(dedicated=True, private_manager=True)
    )
    check_pair(disk, disk, allowed=True)
    blocked(change_row(disk, "mounts", 1, access="ro"))


def test_storage_traversal_and_read_access():
    """Check host and hidden bind ancestry and root-owned public inputs."""
    good = inventory(binds=(("staging", "/scratch/stage"),))
    for path in ("/scratch", "/example", "/storage", "/storage/trust"):
        i = next(i for i, o in enumerate(good.storage.objects) if path in o.locations)
        blocked(change_row(good, "objects", i, mode=0o644))
        blocked(change_row(good, "objects", i, uid=0, mode=0o700, writers=frozenset({0})))
    i = next(
        i
        for i, o in enumerate(good.storage.objects)
        if "/storage/trust/release-signing-key.asc" in o.locations
    )
    public = change_row(good, "objects", i, uid=0, mode=0o644, writers=frozenset({0}))
    check_pair(public, public, allowed=True)
    blocked(change_row(public, "objects", i, mode=0o600))


def test_manager_namespace_requires_exact_effective_views():
    """Reject mixed, shared, stale, writable-input and incomplete unit views."""
    good = inventory(private_manager=True)
    mounts = good.storage.mounts
    rows = good.storage.consumers

    def mount_index(role):
        return next(i for i, m in enumerate(mounts) if m.key == "mount-" + role)

    i = mount_index("archive")
    for changes in (
        dict(origin=STAGING),
        dict(space="F2"),
        dict(point=STATUS),
        dict(access="ro"),
        dict(parent="M0"),
    ):
        blocked(change_row(good, "mounts", i, **changes))
    blocked(change_row(good, "mounts", mount_index("settings"), access="rw"))
    extra = replace(mounts[i], key="extra", point=ARCHIVE + "/nested")
    blocked(storage_change(good, mounts=(*mounts, extra)))
    k = next(k for k, c in enumerate(rows) if c.resource == MANAGER and c.role == "archive")
    for namespace in ("host", "different"):
        view = (namespace, "M0" if namespace == "host" else mounts[i].key)
        changed = change_row(good, "consumers", k, view=view)
        other = () if namespace == "host" else (replace(mounts[i], namespace=namespace),)
        blocked(storage_change(changed, mounts=mounts[:i] + other + mounts[i + 1 :]))
    shared = storage_change(
        good,
        mounts=tuple(
            replace(m, namespace="kiwix") if m.namespace == "manager-ns" else m for m in mounts
        ),
        consumers=tuple(
            replace(c, view=("kiwix", c.view[1])) if c.resource == MANAGER else c for c in rows
        ),
    )
    blocked(shared)
    check_pair(good, inventory())
