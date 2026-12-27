"""Synthetic, normalized evidence only. No Docker, systemd or filesystem fixtures."""

from dataclasses import replace

import pytest

from tangleark.uninstall import (
    HELPER,
    MANAGER,
    TIMER,
    Container,
    Endpoint,
    Installation,
    Inventory,
    Target,
    Unit,
    classify_preview,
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
