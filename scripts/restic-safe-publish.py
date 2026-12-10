#!/usr/bin/env python3
"""Descriptor-anchored, no-follow publication for the restic installer.

A shell script re-resolving a pathname for every step (open the directory,
then separately cp/chmod/mv a file inside it) leaves a window in which a
same-UID process can swap a path component between those lookups. This
module instead walks to the target directory one component at a time with
``O_NOFOLLOW`` relative to the previously opened directory's file
descriptor, refuses any symlink it encounters along the way (except the
exact, pre-validated macOS system aliases ``/tmp`` and ``/var``, resolved
once up front rather than trusted in place), and publishes the file by
creating a uniquely named temporary entry inside that held-open directory,
writing and ``fsync``-ing it through its own descriptor, and only then
renaming it into place -- all relative to the same directory descriptor,
never by re-resolving the directory's pathname.

Honest limit: POSIX has no syscall that renames "the file this descriptor
points at" by descriptor alone; ``renameat`` still takes the temporary
entry's *name*. A same-UID attacker who can write into the already-held,
already-validated directory could in principle unlink that exact temporary
name and replace it between this process finishing its write and calling
rename. This is irreducible in any tool built on POSIX filesystem calls,
not specific to this script. What this module adds on top of the
irreducible gap is detection: after the rename, it reopens the published
name through the same directory descriptor and verifies its digest matches
what this process wrote, and removes it and reports failure if not, rather
than silently trusting whatever landed there. Separately, a held-open
directory descriptor is itself immune to the directory's own pathname
being replaced during publication (the write still lands in the original
directory), but a later, separate caller that looks the destination up
again by its ordinary pathname would not be -- it would find whatever now
sits there. This module also checks, right before reporting success, that
the original pathname still names the same directory it published into.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import os
import secrets
import stat
import subprocess
import sys
from pathlib import PurePosixPath

_CHUNK_SIZE = 1024 * 1024

_KNOWN_ALIASES = {
    "tmp": "private/tmp",
    "var": "private/var",
}


class SafePublishError(Exception):
    """A publication step could not be completed safely."""


class SubstitutionDetected(SafePublishError):
    """The published name's content did not match what this process wrote."""


def resolve_known_aliases(path: str) -> str:
    """Rewrite a leading /tmp or /var through its one validated real target.

    Only these two specific, root-owned macOS system aliases are ever
    substituted, each only when it resolves to exactly the expected
    target -- a narrow, explicit allowlist, never a general "trust any
    root-owned symlink" rule. On a platform where /tmp or /var is an
    ordinary directory rather than a symlink (e.g. Linux), there is
    nothing to substitute: the path is left unchanged and the ordinary
    O_NOFOLLOW walk handles it like any other real directory. Anything
    else that turns out to be a symlink is refused later by that walk.
    """
    parts = PurePosixPath(path).parts
    if len(parts) < 2 or parts[0] != "/" or parts[1] not in _KNOWN_ALIASES:
        return path
    alias = parts[1]
    alias_path = "/" + alias
    expected_target = _KNOWN_ALIASES[alias]
    try:
        info = os.lstat(alias_path)
    except OSError as exc:
        raise SafePublishError(f"{alias_path} could not be inspected: {exc}") from exc
    if not stat.S_ISLNK(info.st_mode):
        return path

    try:
        actual_target = os.readlink(alias_path)
    except OSError as exc:
        raise SafePublishError(f"{alias_path} could not be inspected: {exc}") from exc
    if info.st_uid != 0 or actual_target != expected_target:
        raise SafePublishError(
            f"{alias_path} is not the expected validated system alias "
            f"(root-owned symlink to {expected_target!r})"
        )
    remainder = parts[2:]
    return str(PurePosixPath("/", *expected_target.split("/"), *remainder))


def open_dir_chain(path: str) -> int:
    """Return an open fd for `path`, walking component-by-component with
    O_NOFOLLOW relative to each prior directory fd. A missing component is
    created fresh (so it cannot have been a pre-planted symlink); any
    existing component that is a symlink is refused.
    """
    resolved = resolve_known_aliases(path)
    parts = PurePosixPath(resolved)
    if not parts.is_absolute():
        raise SafePublishError(f"path must be absolute: {path}")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts.parts[1:]:
            fd = _step_into(fd, part)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _step_into(parent_fd: int, name: str) -> int:
    """Open `name` under `parent_fd` with O_NOFOLLOW, creating it if absent.

    Never closes `parent_fd` on a failure path -- the caller's single
    cleanup block owns that, so an fd is never closed twice.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        next_fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, 0o700, dir_fd=parent_fd)
            try:
                next_fd = os.open(name, flags, dir_fd=parent_fd)
            except OSError as exc2:
                raise SafePublishError(
                    f"could not open directory component {name!r}: {exc2}"
                ) from exc2
        elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
            # ELOOP (Linux) or ENOTDIR (macOS/BSD) are both what O_NOFOLLOW
            # plus O_DIRECTORY report for an existing symlink component;
            # ENOTDIR can also mean a plain non-directory file sits there,
            # which is refused for the same reason either way.
            raise SafePublishError(
                f"path component is a symlink or not a directory: {name!r}"
            ) from exc
        else:
            raise SafePublishError(f"could not open directory component {name!r}: {exc}") from exc
    # Reached on the first os.open succeeding outright, or after the ENOENT
    # branch's mkdir-then-retry succeeded -- either way next_fd is valid and
    # no exception propagated past this point.
    os.close(parent_fd)
    return next_fd


def _run_sync_hook(checkpoint: str, *args: str) -> None:
    """Invoke a test-only synchronization hook, if explicitly enabled.

    Inert in any production invocation: both the test-override sentinel
    and the hook path itself must be set, and CI explicitly unsets both.
    The hook runs to completion (a plain blocking call) before this
    process continues, which is what makes a race test against it
    deterministic rather than timing-dependent.
    """
    if os.environ.get("RESTIC_AUTH_ALLOW_TEST_OVERRIDES") != "1":
        return
    hook = os.environ.get("RESTIC_AUTH_TEST_SYNC_HOOK")
    if not hook:
        return
    subprocess.run([hook, checkpoint, *args], check=False)


def _sha256_fd(fd: int) -> str:
    """Hash the bytes currently reachable from `fd`'s start."""
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while True:
        chunk = os.read(fd, _CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def _copy_fd(src_fd: int, dst_fd: int) -> None:
    """Copy all bytes from `src_fd` (from its start) to `dst_fd`."""
    os.lseek(src_fd, 0, os.SEEK_SET)
    while True:
        chunk = os.read(src_fd, _CHUNK_SIZE)
        if not chunk:
            break
        os.write(dst_fd, chunk)


def publish_file(
    dir_fd: int,
    final_name: str,
    source_path: str,
    mode: int,
    checkpoint_prefix: str,
    resolved_dir_path: str,
) -> None:
    """Publish `source_path`'s bytes as `final_name` inside `dir_fd`.

    `resolved_dir_path` is passed to the sync hooks only, as context an
    external test process can act on by pathname (it has no fd of its own
    into this process) -- the publish logic below never re-resolves or
    reopens it, only ever using the already-open `dir_fd`.

    Raises SafePublishError (including the SubstitutionDetected subclass)
    on any failure. Never removes anything but the single temporary entry
    this call itself created.
    """
    source_fd = os.open(source_path, os.O_RDONLY)
    try:
        expected_digest = _sha256_fd(source_fd)
        _run_sync_hook(f"{checkpoint_prefix}-opened", resolved_dir_path, final_name)

        temp_name = f".{final_name}.{os.getpid()}.{secrets.token_hex(8)}"
        temp_fd = os.open(
            temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dir_fd
        )
        try:
            _copy_fd(source_fd, temp_fd)
            os.fchmod(temp_fd, mode)
            os.fsync(temp_fd)
        finally:
            os.close(temp_fd)
    finally:
        os.close(source_fd)

    _run_sync_hook(f"{checkpoint_prefix}-staged", resolved_dir_path, temp_name)

    os.replace(temp_name, final_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)

    # A same-UID attacker who replaced the staged temp entry (see the
    # module docstring's honest limit) could have replaced it with a
    # symlink rather than a regular file with different content. Opening
    # it O_NOFOLLOW then raises OSError (not a digest mismatch) -- that is
    # still a failed verification, not an unhandled crash, and it still
    # means something untrusted is sitting at final_name that must be
    # removed. unlink() never follows a symlink (it removes the directory
    # entry itself), so this is safe to do through dir_fd regardless of
    # what final_name turned out to be.
    try:
        verify_fd = os.open(final_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        _remove_untrusted_final_entry(dir_fd, final_name)
        raise SubstitutionDetected(
            f"{final_name!r} could not be safely reopened after publication "
            f"(likely replaced with a symlink or other non-regular entry): {exc}"
        ) from exc
    try:
        actual_digest = _sha256_fd(verify_fd)
    finally:
        os.close(verify_fd)
    if actual_digest != expected_digest:
        _remove_untrusted_final_entry(dir_fd, final_name)
        raise SubstitutionDetected(
            f"{final_name!r} did not match the bytes this process wrote; removed"
        )


def _remove_untrusted_final_entry(dir_fd: int, final_name: str) -> None:
    """Remove `final_name` from `dir_fd` without following it, best-effort.

    unlink() operates on the directory entry itself, never on whatever a
    symlink there points at, and never recurses -- the one case this
    cannot clear by itself is final_name having become a directory, which
    unlink correctly refuses (EISDIR); that is reported, not silently
    retried with something recursive.
    """
    try:
        os.unlink(final_name, dir_fd=dir_fd)
    except OSError as exc:
        raise SubstitutionDetected(
            f"{final_name!r} is untrusted after publication and could not be removed: {exc}"
        ) from exc


def _verify_pathname_still_refers_to(dir_fd: int, target: str) -> None:
    """Confirm `target` still names the exact directory `dir_fd` is open on.

    A held-open fd protects the bytes this process writes from a pathname
    swap elsewhere, but it does not by itself protect a later, separate
    caller that looks `target` up again by name: if an ancestor was
    replaced during publication, that caller would find whatever now sits
    at `target`, not what this process just published. This closes that
    by checking the two identify the same inode before reporting success.
    """
    dir_stat = os.fstat(dir_fd)
    try:
        path_stat = os.stat(target)
    except OSError as exc:
        raise SafePublishError(f"{target!r} no longer exists after publication: {exc}") from exc
    if (path_stat.st_dev, path_stat.st_ino) != (dir_stat.st_dev, dir_stat.st_ino):
        raise SubstitutionDetected(
            f"{target!r} no longer refers to the directory this process "
            "published into -- an ancestor was replaced during publication"
        )


def _command_publish_output(args: argparse.Namespace) -> int:
    """Publish the validated restic binary into the output directory."""
    target = str(args.dest_dir)
    resolved = resolve_known_aliases(target)
    dir_fd = open_dir_chain(target)
    try:
        publish_file(dir_fd, args.name, str(args.source), 0o755, "output", resolved)
        _verify_pathname_still_refers_to(dir_fd, target)
    finally:
        os.close(dir_fd)
    return 0


def _command_publish_cache(args: argparse.Namespace) -> int:
    """Publish the validated compressed asset into its digest-named cache dir."""
    target = str(PurePosixPath(args.cache_dir) / args.digest_dir)
    resolved = resolve_known_aliases(target)
    dir_fd = open_dir_chain(target)
    try:
        publish_file(dir_fd, args.name, str(args.source), 0o644, "cache", resolved)
        _verify_pathname_still_refers_to(dir_fd, target)
    finally:
        os.close(dir_fd)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Return the restic-safe-publish command parser."""
    parser = argparse.ArgumentParser(description="Descriptor-anchored restic publication")
    subparsers = parser.add_subparsers(dest="command", required=True)

    output = subparsers.add_parser("publish-output")
    output.add_argument("--source", required=True)
    output.add_argument("--dest-dir", required=True)
    output.add_argument("--name", required=True)
    output.set_defaults(func=_command_publish_output)

    cache = subparsers.add_parser("publish-cache")
    cache.add_argument("--source", required=True)
    cache.add_argument("--cache-dir", required=True)
    cache.add_argument("--digest-dir", required=True)
    cache.add_argument("--name", required=True)
    cache.set_defaults(func=_command_publish_cache)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one publish command."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SafePublishError as exc:
        print(f"restic-safe-publish: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
