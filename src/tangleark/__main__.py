"""Command-line interface for TangleArk."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Sequence
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from tangleark.backup import (
    BackupError,
    assess_resilience,
    initialize_restic_repository,
    load_backup_config,
    run_backup,
)
from tangleark.fetch import (
    DEFAULT_BUDGET_BYTES,
    DEFAULT_ZIMCHECK_TIMEOUT_SECONDS,
    AcquisitionError,
    acquire_collection,
)
from tangleark.library import LibraryError, adopt_snapshot
from tangleark.manager import (
    ManagerConfig,
    ManagerError,
    parse_reload_command,
    serve,
)
from tangleark.registry import RegistryError, load_and_validate_registry
from tangleark.setup import SetupError, configure, preflight, preview_setup, start
from tangleark.software_update import (
    SoftwareUpdateError,
    import_local_release,
    rollback_local_release,
    run_update_helper,
)
from tangleark.upgrade import UpgradeError, upgrade

LOGGER = logging.getLogger("tangleark")


def build_parser() -> argparse.ArgumentParser:
    """Build the TangleArk command-line argument parser."""
    parser = argparse.ArgumentParser(prog="tangleark")
    subcommands = parser.add_subparsers(dest="command", required=True)

    registry_parser = subcommands.add_parser("registry", help="work with collections.yaml")
    registry_commands = registry_parser.add_subparsers(dest="registry_command", required=True)
    validate_parser = registry_commands.add_parser("validate", help="validate a registry")
    validate_parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path("collections.yaml"),
        help="registry path (default: collections.yaml)",
    )

    archive_parser = subcommands.add_parser("archive", help="acquire verified ZIM archives")
    archive_commands = archive_parser.add_subparsers(dest="archive_command", required=True)
    fetch_parser = archive_commands.add_parser(
        "fetch",
        help="fetch, verify, validate, and atomically promote one collection",
    )
    fetch_parser.add_argument("collection_id", help="registry collection identifier")
    fetch_parser.add_argument(
        "--registry",
        type=Path,
        default=Path("collections.yaml"),
        help="registry path (default: collections.yaml)",
    )
    fetch_parser.add_argument(
        "--archive-root",
        type=Path,
        default=Path("archive"),
        help="promoted archive root (default: archive)",
    )
    fetch_parser.add_argument(
        "--staging-root",
        type=Path,
        default=Path(".staging"),
        help="partial transfer root on the archive filesystem (default: .staging)",
    )
    fetch_parser.add_argument(
        "--budget-bytes",
        type=int,
        default=DEFAULT_BUDGET_BYTES,
        help=f"maximum archive and staging bytes (default: {DEFAULT_BUDGET_BYTES})",
    )
    fetch_parser.add_argument(
        "--zimcheck",
        default="zimcheck",
        help="path to the pinned zimcheck executable (default: zimcheck)",
    )
    fetch_parser.add_argument(
        "--zimcheck-timeout",
        type=float,
        default=DEFAULT_ZIMCHECK_TIMEOUT_SECONDS,
        help="maximum zimcheck seconds (default: 86400)",
    )
    fetch_parser.add_argument(
        "--status-json",
        type=Path,
        help="atomically publish local acquisition progress as JSON for the web UI",
    )
    adopt_parser = archive_commands.add_parser(
        "adopt", help="copy an existing verified snapshot into the managed archive"
    )
    adopt_parser.add_argument("collection_id", help="registry collection identifier")
    adopt_parser.add_argument("version", help="verified snapshot version")
    adopt_parser.add_argument("--source-directory", type=Path, required=True)
    adopt_parser.add_argument("--archive-root", type=Path, required=True)
    adopt_parser.add_argument(
        "--activate", action="store_true", help="expose the adopted snapshot to Kiwix"
    )
    adopt_parser.add_argument(
        "--replace-active-path",
        type=Path,
        help="validate this legacy path while retaining it for explicit cleanup",
    )

    backup_parser = subcommands.add_parser("backup", help="back up archives and deployment state")
    backup_commands = backup_parser.add_subparsers(dest="backup_command", required=True)
    init_parser = backup_commands.add_parser(
        "init", help="initialize the restic repository after target preflight"
    )
    init_parser.add_argument(
        "--config",
        type=Path,
        default=Path("deploy/backup/backup.toml"),
        help="backup definition (default: deploy/backup/backup.toml)",
    )
    init_parser.add_argument(
        "--execute",
        action="store_true",
        help="initialize the repository; without this flag only show the validated command",
    )
    run_parser = backup_commands.add_parser("run", help="run safe backup stages")
    run_parser.add_argument(
        "--config",
        type=Path,
        default=Path("deploy/backup/backup.toml"),
        help="backup definition (default: deploy/backup/backup.toml)",
    )
    run_parser.add_argument(
        "--execute",
        action="store_true",
        help="perform the backup; without this flag both stages are dry runs",
    )
    status_parser = backup_commands.add_parser("status", help="report backup resilience")
    status_parser.add_argument(
        "--config",
        type=Path,
        default=Path("deploy/backup/backup.toml"),
        help="backup definition (default: deploy/backup/backup.toml)",
    )
    status_parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    setup_parser = subcommands.add_parser(
        "setup", allow_abbrev=False, help="preflight and start a Linux deployment"
    )
    setup_parser.add_argument("--project-root", type=Path, default=Path.cwd())
    setup_parser.add_argument("--archive-root", type=Path, required=True)
    setup_parser.add_argument("--bind-address", default="127.0.0.1")
    setup_parser.add_argument(
        "--dangerous-bind-override",
        action="store_true",
        help="acknowledge exposure risk for a wildcard or globally routable bind address",
    )
    setup_parser.add_argument("--hostname", default="localhost")
    setup_parser.add_argument("--port", type=int, default=8080)
    setup_parser.add_argument("--minimum-free-bytes", type=int, default=2_000_000_000)
    setup_parser.add_argument("--zimcheck", default="zimcheck")
    setup_parser.add_argument(
        "--compose-command",
        help='no-shell Compose prefix, for example "sudo -n /usr/bin/docker compose"',
    )
    setup_parser.add_argument("--execute", action="store_true", help="pull and start containers")

    consent = setup_parser.add_mutually_exclusive_group()
    consent.add_argument(
        "--preview", action="store_true", help="show planned changes and exit without applying them"
    )
    consent.add_argument(
        "--yes", action="store_true", help="approve the displayed setup changes without prompting"
    )

    upgrade_parser = subcommands.add_parser(
        "upgrade", help="upgrade to an immutable release tag with automatic rollback"
    )
    upgrade_parser.add_argument("target_tag", help="release tag such as v0.1.0")
    upgrade_parser.add_argument("--project-root", type=Path, default=Path.cwd())
    upgrade_parser.add_argument("--backup-root", type=Path)
    upgrade_parser.add_argument(
        "--expected-commit", required=True, help="full SHA the signed target tag must peel to"
    )
    upgrade_parser.add_argument(
        "--trusted-fingerprint",
        action="append",
        required=True,
        help="trusted signer fingerprint; repeat to trust more than one signer",
    )
    upgrade_parser.add_argument(
        "--previous-tag", required=True, help="authenticated tag currently deployed"
    )
    upgrade_parser.add_argument(
        "--previous-commit",
        required=True,
        help="full SHA of the authenticated release currently deployed",
    )
    upgrade_parser.add_argument(
        "--execute",
        action="store_true",
        help="switch and deploy; without this flag validate and create a configuration backup",
    )

    manager_parser = subcommands.add_parser("manager", help="run the local operator service")
    manager_commands = manager_parser.add_subparsers(dest="manager_command", required=True)
    serve_parser = manager_commands.add_parser("serve", help="serve the local management UI")
    serve_parser.add_argument("--registry", type=Path, default=Path("collections.yaml"))
    serve_parser.add_argument("--archive-root", type=Path, default=Path("archive"))
    serve_parser.add_argument("--staging-root", type=Path, default=Path("staging"))
    serve_parser.add_argument("--status-json", type=Path, default=Path("deploy/status/update.json"))
    serve_parser.add_argument("--audit-log", type=Path, default=Path("deploy/status/audit.jsonl"))
    serve_parser.add_argument("--archive-origin", default="http://127.0.0.1:8080")
    serve_parser.add_argument("--archive-host-header", default="localhost")
    serve_parser.add_argument("--manager-origin", default="http://127.0.0.1:8081")
    serve_parser.add_argument("--deploy-root", type=Path, default=Path("deploy"))
    serve_parser.add_argument("--project-root", type=Path, default=Path.cwd())
    serve_parser.add_argument("--zimcheck", default="zimcheck")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8081)
    serve_parser.add_argument("--unix-socket", type=Path)
    serve_parser.add_argument("--offline", action="store_true")
    helper_parser = subcommands.add_parser("software-update-helper", help=argparse.SUPPRESS)
    helper_parser.add_argument("--project-root", type=Path, required=True)
    helper_parser.add_argument("--status-root", type=Path, required=True)
    helper_parser.add_argument("--release-root", type=Path, required=True)
    helper_parser.add_argument("--current-version", required=True)
    helper_parser.add_argument("--current-commit", required=True)
    helper_parser.add_argument("--current-installed-at", required=True)
    helper_parser.add_argument("--trust-key", type=Path, required=True)
    helper_parser.add_argument("--config-path", type=Path, required=True)
    import_parser = subcommands.add_parser(
        "software-update-import",
        help="import an authenticated amd64/x86_64 offline-update bundle",
    )
    import_parser.add_argument("--project-root", type=Path, required=True)
    import_parser.add_argument("--status-root", type=Path, required=True)
    import_parser.add_argument("--release-root", type=Path, required=True)
    import_parser.add_argument("--archive", type=Path, required=True)
    import_parser.add_argument("--checksum", type=Path, required=True)
    import_parser.add_argument("--provenance", type=Path, required=True)
    import_parser.add_argument(
        "--signed-tag-bundle",
        type=Path,
        required=True,
        help="separately published signed-tag bundle outside the offline payload directory",
    )
    import_parser.add_argument("--trust-key", type=Path, required=True)
    import_parser.add_argument("--tag", required=True)
    import_parser.add_argument("--current-version", default=_installed_release_tag())
    import_parser.add_argument("--current-commit", required=True)
    import_parser.add_argument("--current-installed-at", required=True)
    import_parser.add_argument(
        "--bundle",
        type=Path,
        required=True,
        help="publisher bundle directory (v0.1 offline assets require amd64/x86_64)",
    )
    rollback_parser = subcommands.add_parser("software-update-rollback")
    rollback_parser.add_argument("--project-root", type=Path, required=True)
    rollback_parser.add_argument("--status-root", type=Path, required=True)
    rollback_parser.add_argument("--release-root", type=Path, required=True)
    rollback_parser.add_argument("--trust-key", type=Path, required=True)
    rollback_parser.add_argument("--current-version", default=_installed_release_tag())
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the TangleArk CLI and return a process exit code."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = build_parser().parse_args(argv)

    if args.command == "registry" and args.registry_command == "validate":
        try:
            registry = load_and_validate_registry(args.path)
        except RegistryError as error:
            LOGGER.error("%s", error)
            return 2

        collections = registry["collections"]
        enabled_count = sum(collection["enabled"] for collection in collections)
        LOGGER.info(
            "Valid registry: %d collection(s), %d enabled (%s)",
            len(collections),
            enabled_count,
            args.path,
        )
        return 0

    if args.command == "archive" and args.archive_command == "fetch":
        try:
            result = acquire_collection(
                args.registry,
                args.collection_id,
                archive_root=args.archive_root,
                staging_root=args.staging_root,
                budget_bytes=args.budget_bytes,
                zimcheck_executable=args.zimcheck,
                zimcheck_timeout=args.zimcheck_timeout,
                status_path=args.status_json,
            )
        except (AcquisitionError, RegistryError) as error:
            LOGGER.error("%s", error)
            return 2

        LOGGER.info(
            "Promoted %s %s (%d bytes, sha256=%s) to %s",
            result.collection_id,
            result.version,
            result.size_bytes,
            result.sha256,
            result.archive_path,
        )
        return 0

    if args.command == "archive" and args.archive_command == "adopt":
        try:
            snapshot = adopt_snapshot(
                args.archive_root,
                args.source_directory,
                args.collection_id,
                args.version,
                activate=args.activate,
                replace_active_path=args.replace_active_path,
            )
        except (LibraryError, OSError) as error:
            LOGGER.error("%s", error)
            return 2
        LOGGER.info(
            "Adopted %s %s (%d bytes) at %s%s",
            snapshot.collection_id,
            snapshot.version,
            snapshot.size_bytes,
            snapshot.path,
            " and activated it" if snapshot.active else "",
        )
        return 0

    if args.command == "backup":
        try:
            config = load_backup_config(args.config)
            if args.backup_command == "init":
                command = initialize_restic_repository(config, execute=args.execute)
                mode = "initialized" if args.execute else "validated init plan"
                LOGGER.info("Restic repository %s", mode)
                LOGGER.info("restic argv: %s", list(command))
                return 0
            if args.backup_command == "run":
                plan = run_backup(config, execute=args.execute)
                mode = "executed" if args.execute else "dry run"
                LOGGER.info("Backup %s succeeded: rsync and restic", mode)
                LOGGER.info("rsync argv: %s", list(plan.rsync))
                LOGGER.info("restic argv: %s", list(plan.restic))
                return 0
            if args.backup_command == "status":
                status = assess_resilience(config)
                print(json.dumps(status.to_dict(), indent=2) if args.json else status.human())
                return 0
        except BackupError as error:
            LOGGER.error("%s", error)
            return 2

    if args.command == "setup":
        try:
            plan = preflight(
                args.project_root,
                args.archive_root,
                bind_address=args.bind_address,
                port=args.port,
                minimum_free_bytes=args.minimum_free_bytes,
                zimcheck_executable=args.zimcheck,
                compose_command=args.compose_command,
                dangerous_bind_override=args.dangerous_bind_override,
            )
            print(preview_setup(plan, execute=args.execute, hostname=args.hostname), flush=True)
            if args.preview:
                return 0
            if not args.yes:
                if not sys.stdin.isatty() or not sys.stdout.isatty():
                    LOGGER.error("Review setup with --preview, then pass --yes to apply.")
                    return 2
                try:
                    answer = input("Apply these changes? [y/N] ")
                except (EOFError, KeyboardInterrupt):
                    answer = ""
                if answer.strip().lower() not in {"y", "yes"}:
                    LOGGER.info("Setup cancelled before configuration.")
                    return 1
            configure(plan, hostname=args.hostname)
            if args.execute:
                start(plan)
                LOGGER.info("Setup started for %s.", plan.architecture)
                if args.hostname == "localhost":
                    LOGGER.info(
                        "Open http://localhost:%d/ on this computer. "
                        "Settings: http://localhost:%d/settings/",
                        plan.port,
                        plan.port,
                    )
                else:
                    LOGGER.info("Open the reader at your configured browser address.")
                LOGGER.info(
                    "Try a search. In the small demo, search for copper-orchid and open the "
                    "result. If you already have an offline library, search for a familiar "
                    "title instead. Repeat offline to check that you can still read it."
                )
                LOGGER.info(
                    "Open Libraries to choose a full offline library. "
                    "Check its download size before installing."
                )
            else:
                LOGGER.info(
                    "Setup configured for %s. This run did not start services. "
                    "To start them, repeat setup with the same options and add --execute.",
                    plan.architecture,
                )
            return 0
        except SetupError as error:
            LOGGER.error("%s", error)
            return 2

    if args.command == "upgrade":
        try:
            result = upgrade(
                args.project_root,
                args.target_tag,
                backup_root=args.backup_root,
                execute=args.execute,
                expected_commit=args.expected_commit,
                trusted_fingerprints=set(args.trusted_fingerprint),
                previous_tag=args.previous_tag,
                previous_commit=args.previous_commit,
            )
        except UpgradeError as error:
            LOGGER.error("%s", error)
            return 2
        LOGGER.info(
            "%s release %s (%s); previous commit %s; configuration backup: %s",
            "Deployed" if args.execute else "Validated",
            result.target_tag,
            result.target_commit,
            result.previous_commit,
            result.backup_path,
        )
        return 0

    if args.command == "manager" and args.manager_command == "serve":
        manager_origin = os.environ.get("TANGLEARK_MANAGER_ORIGIN", args.manager_origin)
        try:
            runtime_mode = os.environ.get("TANGLEARK_RUNTIME_MODE", "offline")
            if runtime_mode not in {"online", "offline"}:
                raise ManagerError("TANGLEARK_RUNTIME_MODE must be online or offline")
            reload_value = os.environ.get("TANGLEARK_MANAGER_RELOAD_COMMAND")
            reload_command = (
                parse_reload_command(reload_value)
                if reload_value
                else ("docker", "compose", "restart", "--no-deps", "kiwix")
            )
            serve(
                ManagerConfig(
                    registry_path=args.registry,
                    archive_root=args.archive_root,
                    staging_root=args.staging_root,
                    status_path=args.status_json,
                    audit_path=args.audit_log,
                    archive_origin=args.archive_origin,
                    archive_host_header=args.archive_host_header,
                    manager_origin=manager_origin,
                    offline_mode=args.offline or runtime_mode == "offline",
                    deploy_root=args.deploy_root,
                    browser_manager_url=os.environ.get("TANGLEARK_BROWSER_MANAGER_URL") or None,
                    zimcheck_executable=args.zimcheck,
                    reload_command=reload_command,
                    reload_socket=Path(os.environ["TANGLEARK_KIWIX_RELOAD_SOCKET"])
                    if os.environ.get("TANGLEARK_KIWIX_RELOAD_SOCKET")
                    else None,
                    project_root=args.project_root,
                    release_tag=os.environ.get("TANGLEARK_RELEASE_TAG", _installed_release_tag()),
                    release_commit=os.environ.get("TANGLEARK_RELEASE_COMMIT", ""),
                    release_installed_at=os.environ.get(
                        "TANGLEARK_RELEASE_INSTALLED_AT", "Unknown"
                    ),
                    preview_label=os.environ.get("TANGLEARK_PREVIEW_LABEL") or None,
                ),
                host=args.host,
                port=args.port,
                unix_socket=args.unix_socket,
            )
        except (ManagerError, OSError) as error:
            LOGGER.error("%s", error)
            return 2
        return 0

    if args.command == "software-update-helper":
        try:
            run_update_helper(
                project_root=args.project_root,
                status_root=args.status_root,
                release_root=args.release_root,
                current_version=args.current_version,
                current_commit=args.current_commit,
                current_installed_at=args.current_installed_at,
                trust_key=args.trust_key,
                config_path=args.config_path,
            )
        except (SoftwareUpdateError, OSError) as error:
            LOGGER.error("%s", error)
            return 2
        return 0

    if args.command == "software-update-import":
        try:
            import_local_release(
                project_root=args.project_root,
                status_root=args.status_root,
                release_root=args.release_root,
                archive=args.archive,
                checksum=args.checksum,
                provenance=args.provenance,
                source_repo=args.signed_tag_bundle,
                trust_key=args.trust_key,
                tag=args.tag,
                current_version=args.current_version,
                current_commit=args.current_commit,
                current_installed_at=args.current_installed_at,
                bundle_root=args.bundle,
            )
        except (SoftwareUpdateError, OSError) as error:
            LOGGER.error("%s", error)
            return 2
        return 0

    if args.command == "software-update-rollback":
        try:
            rollback_local_release(
                project_root=args.project_root,
                status_root=args.status_root,
                release_root=args.release_root,
                trust_key=args.trust_key,
                current_version=args.current_version,
            )
        except (SoftwareUpdateError, OSError) as error:
            LOGGER.error("%s", error)
            return 2
        return 0

    raise AssertionError("argparse accepted an unhandled command")


def _installed_release_tag() -> str:
    try:
        return f"v{version('tangleark')}"
    except PackageNotFoundError:
        return "Unknown"


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
