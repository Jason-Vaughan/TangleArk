# Backup and resilience status

Wave 1 defines two complementary backups:

- `rsync` copies immutable promoted archives to `archives/` on an external target. It uses
  checksums, stays on the archive source filesystem, and never uses `--delete` or another
  destructive synchronization option.
- `restic` snapshots configuration, acquisition manifests, and future cache/state paths. Its
  repository must live below the same verified external target. Credentials stay outside the
  repository in `RESTIC_PASSWORD_FILE`. That file must be a regular file owned by the current
  user, must not be a symlink, and must not grant group or other access. Backup and device tools
  are resolved from approved system directories without trusting ambient `PATH`. A tool symlink is
  accepted only when its canonical target stays below a versioned Homebrew Cellar root; arbitrary
  symlink targets are rejected. Only restic receives the credential, through an inherited
  descriptor rather than its original pathname. Restic also receives a randomized private cache
  directory that is removed after each command. Other tools receive an empty environment.

Copy `deploy/backup/backup.example.toml` to `deploy/backup/backup.toml` and replace every
placeholder. Paths are deployment configuration; TangleArk does not assume a hostname, mount,
disk, or credential. Record stable whole-device identifiers from `diskutil info` (macOS) or
`lsblk` (Linux) as the source and target physical-device attestations. The identifiers must be
different; separate partitions on one disk do not qualify. Record one physical-device identifier
for every restic source as well. The target must already be mounted at the exact configured mount
point, must be a different filesystem and physical device from every protected source, and must
not overlap them.
The restic repository and rsync archive destination must be distinct, and no restic source may
overlap the external target.
Both backup tools and the independent evidence inventory use one-filesystem traversal. Content on
a distinct nested filesystem is omitted. A same-filesystem bind mount is included as ordinary
source content; remove it from the protected tree if it is not intended to be backed up. Configure
distinct nested filesystems as separate, individually attested restic sources. Rsync repeats its
one-filesystem option as defense in depth.
The repository, archive destination, and receipt directory are each checked against the target
filesystem before execution. Write directories are then opened component by component without
following symlinks. Rsync and restic run relative to those held directory descriptors, and receipt
publication uses directory-relative atomic operations, so a pathname swap cannot redirect a write.

## Initialize a new target

Restic repositories require one explicit initialization. First validate the exact command and
all target safety checks without changing the target, then cross the execute boundary once:

```bash
export RESTIC_PASSWORD_FILE=/secure/path/restic-password
uv run tangleark backup init --config deploy/backup/backup.toml
uv run tangleark backup init --config deploy/backup/backup.toml --execute
```

Do not repeat `init` for an existing repository. Restic refuses to initialize over one.

## Safe dry run

Dry run is the default. It performs target preflight and invokes both tools in their dry-run
modes; `--execute` is the explicit boundary for writing backup content.

```bash
export RESTIC_PASSWORD_FILE=/secure/path/restic-password
uv run tangleark backup run --config deploy/backup/backup.toml
uv run tangleark backup status --config deploy/backup/backup.toml
uv run tangleark backup status --config deploy/backup/backup.toml --json
```

Only after inspecting the dry run should the host owner execute:

```bash
uv run tangleark backup run --config deploy/backup/backup.toml --execute
```

An executed run records success only after both rsync and restic return zero, restic reports
the created snapshot identifier, and an immediate temporary `restic restore --verify` reproduces
the defined portable evidence for every configured source: content bytes, path and object type,
POSIX mode and ownership, and in-tree hardlink topology. ACLs, extended attributes, filesystem
flags, sparse-file layout, and subsecond timestamp precision are not part of the C4 portable
evidence contract; modification times are compared at portable whole-second precision. Active
exclusion patterns are rejected before either tool runs; the configured excludes file must remain
blank or comment-only in this release. This keeps successful-backup evidence complete until
exclusion selection can be proven independently.
The target mount is held open for the full operation and revalidated before rsync, before restic,
and after both stages to reject mount swaps before another write. A missing target,
ordinary directory that is not a mount, symlink, filesystem root, overlapping path, target on
the source filesystem, repository outside the target, or missing excludes file fails closed.
The configured exclusion file is retained as an explicit future policy boundary, but TangleArk
does not yet reinterpret restic's ordered pattern language.

## Honest resilience status

Until an independent mounted target passes preflight **and** an executed two-stage backup has
a matching success receipt, both status formats report `single_copy` and explicitly say the
deployment is not resilient to source-disk failure. A dry run never changes that status.
The receipt is bound to the canonical configuration (including the exclusion policy), SHA-256
content inventories for the source and copied archives, the full configured restic sources, and
the restic snapshot identifier.
The configured restic source contents—including directories, symlink targets, portable POSIX
metadata, and hardlink topology—are bound as well, using inventories captured both before and
after execution. Status fails back to `single_copy` if configuration, archive, or state content
changes; copied archives disappear; the snapshot is missing from restic's JSON listing; or
`restic check --read-data` cannot validate repository data. Each status check also restores and
inventories the receipt's exact snapshot again, so edited receipt JSON cannot bind current source
state to an unrelated snapshot. Status holds the same descriptor-anchored target directories used
by backup execution, including while restic creates its repository lock.
These are full integrity checks and can take substantial time for large archives and repositories.

`backup_present` means a separate target and successful rsync/restic run were verified. It does
not claim restore readiness: `restore_tested` remains false in Wave 1. Real restore evidence is
deferred until the operator supplies an independent backup target and performs the backup and
restore exercise documented for that deployment. Protected source volumes are never backup
targets.
