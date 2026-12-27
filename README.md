# TangleArk

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/horizon/assets/horizontal-dark.svg">
  <img src="docs/brand/horizon/assets/horizontal-light.svg" width="320" alt="TangleArk — an open book beneath a rising sun">
</picture>

*Preserving human knowledge. Independent of the internet.*

## What if the internet went away tomorrow?

You might have food, water and a flashlight ready. What would you use to look something up?

TangleArk is your offline bookshelf. Download reference libraries while you’re connected,
then browse and search them on your own computer without internet access. It’s free and
open source.

### What can I read?

- **Wikipedia** — look up a place, a person or how something works.
- **Wikibooks** — learn a skill with textbooks and practical guides.
- **Wikivoyage** — plan a trip with travel guides from around the world.

These libraries are available in English. The Wikibooks and Wikivoyage editions omit pictures.
Each download is a snapshot. You can see its date in **Libraries** and update it when you’re
back online.

**What’s next?** We plan to add more libraries and let you ask questions using AI running
on your own computer. Today you can browse and search without an AI model.

### Try it on Linux

Start with the included demonstration library. Full libraries download separately, so check
available storage before choosing one. TangleArk uses [Kiwix](https://kiwix.org) to read
the downloaded archives.

[Check requirements and install](#turnkey-linux-setup) · [Download a release](https://github.com/Jason-Vaughan/TangleArk/releases/latest) · [Suggest a library](https://github.com/Jason-Vaughan/TangleArk/issues/new)

**Keep TangleArk on a trusted network.** Anyone who can reach Settings can manage libraries
and updates. Keep archive content on its separate origin.

## Status

**v0.2.1** introduces The Horizon artwork and a reader that expands with your window.
You can browse, install, search and remove offline libraries from the reader. Help includes a locally cached list of planned features. TangleArk has no built-in public tunnel.

**Existing v0.1.2 installations.** Keep the current installation, its private configuration
and a separate backup until migration has been verified. The v0.1.2 updater expects its
original deployment layout. Do not use it to install v0.2.x. The rollback checks
in this version apply when the new updater restores a retained v0.1.2 slot.

See the [roadmap](docs/roadmap.md) for architecture, capacity and planned work.
See [GitHub Releases](https://github.com/Jason-Vaughan/TangleArk/releases) for signed downloads.
The historical v0.1.2 examples below illustrate the verification process.

### Capability and support matrix

| Tier | Current capability | Support boundary |
|---|---|---|
| **Implemented and tested** | English Wikipedia registry validation; resumable acquisition; SHA-256 and pinned `zimcheck` gates; atomic promotion/adoption; Kiwix/Caddy browsing and search; the local manager; backup verification; tagged upgrades | Covered by the repository test suite. The current registry and schema support English (`en`) only. |
| **Optional external prerequisites** | Turnkey service installation, container serving, real ZIM validation, backup execution and fixture regeneration | Require the documented host tools: Linux/systemd for turnkey setup, Docker Compose, `zim-tools` 3.8.0, rsync/restic, or `zimwriterfs` 3.8.0 as applicable. These tools are not vendored. |
| **Release validated** | The v0.1.2 source package, clean-host setup path, offline browse/search stack and authenticated updater | Exact-head CI, independent review, extracted-package hygiene, real `zim-tools` validation and clean-host offline proof are required release gates. |
| **Planned/configurable** | Spanish and additional collections; retrieval/MCP; grounded AI research UI; broader update and operations automation | Spanish is not offered by the current registry or schema. Future collection languages and all AI/RAG features require explicit registry/schema work, tests and security review. |

## Development setup

TangleArk requires Python 3.11 or newer. With
[`uv`](https://docs.astral.sh/uv/getting-started/installation/) installed:

```bash
uv sync --extra dev
uv run tangleark registry validate collections.yaml
uv run pytest
uv run ruff check .
```

### Turnkey Linux setup

On a clean systemd-based Linux host with Docker Engine, its Compose plugin, Python 3.11+, `uv`,
a working user service manager, and `zimcheck` from pinned `zim-tools` 3.8.0, install from an exact
tagged Git checkout and run:

```bash
git clone --branch <release-tag> https://github.com/Jason-Vaughan/TangleArk.git
cd TangleArk
uv sync --locked
uv run tangleark setup --archive-root "$HOME/.local/share/tangleark/archive" --execute
```

In the development version, setup shows the planned destinations, free space, permissions
and service changes before writing files. Type `yes` to proceed or press Enter to cancel.
Use `--preview` to inspect the plan without applying it. Include `--execute` in the preview
to see service changes. Without `--execute`, approval still writes configuration and can
install the demo. For unattended setup, review the same arguments first, then replace
`--preview` with `--yes`. Older releases may write configuration without a prompt.

The command checks Linux architecture, Docker Compose, systemd, the listener, available storage,
and the exact `zim-tools 3.8.0` validator; generates a mode-0600 `deploy/.env`; installs the tiny
offline fixture on an empty host; pulls the digest-pinned images; waits for the stack to become
healthy; and installs and health checks a hardened `tangleark-manager.service` user unit. It is
idempotent and preserves installation preferences. The browser is then at
`http://localhost:8080/`, with credential-free Settings and library controls at
`http://localhost:8080/settings/`. The manager has no TCP listener; Caddy reaches it through a
local Unix socket. If `zimcheck` is outside `PATH`, pass its absolute path with
`--zimcheck`.

**Try your first offline search.** On a fresh installation, open the reader and
search the small built-in demo for `copper-orchid`. Open the result and look for
“copper-orchid beacon”. If you already have a library, search for a familiar
title instead. On the computer running TangleArk, disconnect from the internet,
reload the reader and repeat the search. Open the result again before reconnecting.
The demo works without downloading Wikipedia.

Choose **Libraries** beside the active library name to select, install, or remove libraries
and check the local snapshot date. The same control in Settings opens the drawer directly.
Use **Install** or **Remove** on the library's catalog card.
You can also choose **Remove** beside an installed title. Check the size before confirming.
The drawer checks for newly published, approved libraries when opened, after an update
check, and every 30 seconds while visible. Adding an option does not download it.
The reader switches away from a removed selection. Keep one library online for Kiwix.
After removal, **Install** returns all versions without downloading. The displayed size is the
library size. Recoverable files and shared archives still occupy disk space.

For container deployments, the manager can use a host-owned Unix socket specified by
`TANGLEARK_KIWIX_RELOAD_SOCKET`. The service must accept only `RELOAD` followed by a
newline and EOF, restart only the fixed Kiwix instance, and return `OK` followed by a
newline on success. Restrict socket access to the manager. Never mount the Docker socket.
A shared archive without a managed snapshot directory needs a read-only reference file
at `/opt/tangleark-reference/active-<collection-id>.zim` pointing to the same inode as
the active archive. Removing this library moves only the reader's link into Trash.

To install a full library, use the manager described below or the archive command. Full English
Wikipedia requires roughly 128 GB for the final snapshot plus safe staging headroom.

Release upgrades resolve the exact commit behind an immutable version tag, back up the mode-0600
deployment environment outside the checkout, pull the new digest-pinned images, and deploy with
Compose forbidden from pulling anything else during startup. First validate the target and inspect
the reported backup path, then execute it:

```bash
uv run tangleark upgrade <release-tag>
uv run tangleark upgrade <release-tag> --execute
```

If configuration validation, image pull, container startup, or health checks fail, the command
switches back to the prior exact commit, restores the configuration backup, and redeploys the prior
release. The checkout must have no modified tracked files; archives and generated runtime state
remain outside the checkout and are not replaced by a software upgrade.

The operator-owned `TANGLEARK_RUNTIME_MODE` in `deploy/.env` is the durable authority for software
update networking. `online` permits the separate updater helper to use its narrow GitHub transport;
`offline` (ARK mode) permits only authenticated local import and rollback. A missing, unreadable, or
invalid value fails closed as Offline in the helper even when the manager has never started. Set the
value through deployment configuration and reinstall/restart the units; the manager does not cache
or override it. The automatic-update preference is **On** when its preference record is missing,
both on fresh installs and after migration; choosing Off writes an explicit durable record.

Offline import requires three public release files: the attested payload, its unchanged checksum,
and separate signed-tag evidence. The
`tangleark-TAG-offline.tar.gz` is built with its final public name and promoted byte-for-byte from
the pre-tag workflow. It contains the exact release archive and checksum, candidate provenance, a
complete `wheels/`
wheelhouse, the exported hash-locked `requirements.lock` used to select only those local wheels,
and `images/*.tar` containing every digest-pinned OCI image named by the signed Compose file. Its
precomputed `.sha256` file is promoted unchanged. The separately attested
`tangleark-TAG.signed-tag.bundle` supplies the signed tag evidence and must remain outside the
extracted payload directory. The payload manifest digest must appear once as
`TangleArk-Offline-Manifest-SHA256` in that signed tag annotation.
The amd64 wheelhouse includes and is network-isolation-tested against every supported CPython ABI,
3.11 through 3.14.
**Offline-update architecture:** the v0.1 offline-update asset is explicitly amd64/x86_64-only,
and import rejects every other host architecture before loading an image. Ordinary online
installation continues to support both x86_64 and arm64.

### Coming soon

In connected mode, opening **Help → Coming soon** checks the public TangleArk GitHub
issues through the local manager. The open panel checks the manager every minute.
The manager checks GitHub at most once every 15 minutes while in use. It keeps the
last successful list on disk for disconnected use. Offline mode makes no requests
to GitHub. No repository token or reader information is sent.

Use the **Planned feature** issue template. Open issues labeled `enhancement` from
the owner, members, or collaborators appear here. Close an issue or remove its label
to retire it. The reader shows up to 20 entries from the newest 100 matches.
The original Wikipedia and library management milestones are already
in the MVP and excluded. Pull requests and malformed entries are skipped.

Under `## Coming soon`, put a short heading on its own line (80 characters maximum),
then one plain sentence (220 characters maximum). Keep links, Markdown and technical
details outside this section. Older issues use their title and the first sentence
under `## What` or `## Goal`.


Authenticated arm64 offline-update bundles are tracked in
[GitHub issue #18](https://github.com/Jason-Vaughan/TangleArk/issues?q=is%3Aissue+18). Until that issue is
closed in a release, arm64 operators must use the authenticated online update path.
The release workflows reproducibly build and attest the unchanged payload with
`scripts/build-offline-update-bundle.sh`; the pre-tag workflow reports the digest that the release
signer must put in the tag. The final workflow does not extract or repack the published payload; it
publishes the signed-tag bundle as separate evidence. Import authenticates both assets together,
rejects signed evidence inserted into the payload directory and any missing/extra/changed payload
file. It creates a fresh target virtual environment, installs only binary dependencies selected by
the manifested `requirements.lock` with required hashes from the wheelhouse, installs the
authenticated local source without dependency resolution or build isolation, and checks its
dependencies and installed version. Every installation step uses
`--offline --no-cache --no-index --no-python-downloads`; activation then loads the OCI archives and
verifies every signed image digest. It never pulls or uses a package cache. Ordinary import rejects
replay, downgrade, and prerelease tags. A prior authenticated release is restored separately with
`software-update-rollback`; the manager Settings page exposes the same explicit action when a
durable last-known-good selection exists.

After verifying the publisher-supplied outer checksum and extracting the unchanged payload archive,
one local command imports it with the separate signed evidence (paths shown explicitly so no ambient
repository, cache, or evidence is selected):

```bash
cd /media
sha256sum -c tangleark-v0.1.2-offline.tar.gz.sha256
tar -xzf tangleark-v0.1.2-offline.tar.gz
```

```bash
uv run tangleark software-update-import \
  --bundle /media/tangleark-v0.1.2-offline \
  --archive /media/tangleark-v0.1.2-offline/tangleark-v0.1.2.tar.gz \
  --checksum /media/tangleark-v0.1.2-offline/tangleark-v0.1.2.tar.gz.sha256 \
  --provenance /media/tangleark-v0.1.2-offline/tangleark-v0.1.2.provenance.json \
  --signed-tag-bundle /media/tangleark-v0.1.2.signed-tag.bundle \
  --trust-key /var/lib/tangleark/trust/release-signing-key.asc \
  --tag v0.1.2 --project-root /srv/tangleark/current \
  --status-root /var/lib/tangleark/status --release-root /var/lib/tangleark/software \
  --current-version v0.1.1 --current-commit FULL_40_CHARACTER_SHA \
  --current-installed-at 2026-12-01T00:00:00+00:00
```

`TANGLEARK_COMPOSE_PROJECT` is also durable operator-owned configuration. Fresh installations get a
collision-resistant project name; migration preserves the historical `tangleark` identity. Every
setup, upgrade, recovery, rollback, and health path passes the exact name with `--project-name` and
refuses an identity already owned by another Compose configuration, so installations cannot address
each other's containers, networks, volumes, or environment.

Release bundles are generated only from a tag that resolves to the current exact commit. The
candidate flag is reserved for CI's pre-tag extracted-source smoke test and must not be used for a
published release. The attached bundle is a reproducible source snapshot; in-place upgrades use
the tagged Git checkout described above so they retain the release history and remote:

```bash
./scripts/build-release-bundle.sh v0.1.2
```

The supported release artifact is this Git archive bundle, not a Python sdist or PyPI package. A
push of the exact annotated, signed `v0.1.2` tag builds the same bundle, verifies authenticated
provenance, and records GitHub artifact attestation for it; verify the downloaded bundle with
`gh attestation verify tangleark-v0.1.2.tar.gz -R Jason-Vaughan/TangleArk`. The reviewed release
public key for v0.1.1 and later has fingerprint
`FEA22F2ABAB00E7DB017556F139A02DEA33E9491` and is stored at
`.github/release-signing-key.asc`. v0.1.0 was signed by the prior release identity; v0.1.1 rotates
that identity because its private custody was lost. The checksum remains an integrity check and is
not a substitute for authenticated provenance.

`collections.yaml` is the product registry. Its bundled JSON Schema and semantic validator
reject unknown fields, duplicate IDs, unsupported languages, unsafe source URL templates,
invalid sizes or priorities, and missing source or licensing metadata. It includes the English Wikipedia
maxi archive; validation does not download it. Spanish remains a
planned, configurable collection and is not accepted by the current schema.

### Archive acquisition

The fetch command streams to a resumable `.part` file, verifies the official sibling SHA-256,
runs every `zimcheck` 3.8.0 check, and atomically exposes the archive only after the validation
policy passes:

```bash
uv run tangleark archive fetch wikipedia_en_all_maxi \
  --archive-root /path/on/archive-filesystem/archive \
  --staging-root /path/on/archive-filesystem/staging \
  --budget-bytes 900000000000 \
  --zimcheck /path/to/zimcheck \
  --zimcheck-timeout 86400 \
  --status-json /srv/tangleark/status/update.json
```

Staging and archive roots must be on the same filesystem so promotion is atomic. Budget
accounting includes existing promoted archives, all staged files and the remaining incoming
bytes, plus a small bounded transfer-metadata reserve; it runs before transfer and immediately
before promotion. Archive and staging roots must not overlap. An archive-wide process lock
prevents concurrent fetches from racing the budget, checksum or promotion gates.

A partial transfer resumes against the recorded mirror (falling back to the registry URL) only
when the server honors the exact byte range and supplies a matching strong ETag or Last-Modified
validator. Otherwise it restarts from byte zero rather than appending. If a process exits during
promotion, the next run restores the hidden promotion file to staging and passes it through the
checksum and `zimcheck` gates again instead of redownloading or exposing it.

The checksum protects integrity in transit and at rest, but it is published beside the archive
and is not a cryptographic signature proving publisher authenticity. `zimcheck` independently
validates ZIM structure before promotion. Structural, metadata, empty-content, redirect, checksum,
and unexpected validation findings are hard failures. Official archives may contain bounded
dangling internal links or redundant items; the policy records those known content-quality
findings without treating them as structural corruption, but rejects them if they exceed the
policy bounds: 10,000 reported links, 5,000 affected articles, or 10,000 redundant entries. The
resulting `manifest.json` records the policy, counts, checks, and
report digest, while the normalized full evidence is retained as `zimcheck-report.json` beside
the promoted archive.

An existing snapshot already produced by this verified acquisition path can be adopted into the
served archive tree without re-downloading it. The command streams one local copy while calculating
SHA-256 to bind the new inode to its manifest, validates the bounded digest-bound zimcheck report,
requires enough free space for the full ZIM, and publishes the new read-only inode atomically.
The old source and legacy served names are retained for explicit operator cleanup, so an already-open
writer or path swap cannot mutate the installed snapshot or trick adoption into deleting another
file. To validate a legacy root-level served link while activating the new snapshot:

```bash
uv run tangleark archive adopt wikipedia_en_all_maxi 2026-08 \
  --source-directory /srv/tangleark/acquired/wikipedia_en_all_maxi/2026-08 \
  --archive-root /srv/tangleark/archive \
  --activate \
  --replace-active-path /srv/tangleark/archive/wikipedia_en_all_maxi_2026-08.zim
```

Adoption does not re-run `zimcheck` or use the network, but the local copy needs additional capacity
equal to the ZIM and can take time. The legacy and source paths remain until the operator performs
the ordered cleanup below. The resulting stable Kiwix book path uses `active-<collection-id>`.

When the retained legacy name is itself inside Kiwix's served root, remove that served name **after
adoption succeeds but before restarting Kiwix**; otherwise Kiwix may see the old and new names for
the same book. Retain the source-directory ZIM through browser proofs and the chosen soak period so
rollback can restore the old served name without a download. Remove that source copy only after the
operator accepts the new snapshot and rollback posture.

Wave 1 development must not download a large archive without fresh explicit operator approval.
The default registry points at roughly 164 GB of content. Default tests use a synthetic local
payload and fake HTTP server. An opt-in integration test generates its own tiny ZIM and runs the
official tools when `TANGLEARK_ZIMCHECK` and `TANGLEARK_ZIMWRITERFS` are set. No AI service is
part of the archive path.

### Offline serving

The Compose stack pins Kiwix 3.8.2 and Caddy 2.11.9 by immutable multi-platform image digest.
Kiwix has no published host port or outbound route and shares an internal archive network with Caddy.
Caddy alone also joins a non-masqueraded edge bridge that supports its one published listener while
denying outbound internet traffic; `/ask`, `/api`, and `/admin` return an explicit `503` until later
waves provide those services.

```bash
cp deploy/.env.example deploy/.env
# Edit the archive path, listener and hostname in deploy/.env.
docker compose --env-file deploy/.env -f deploy/compose.yaml pull
docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --wait --pull never
```

The default listener is `127.0.0.1:8080`. Promoted archives are mounted read-only, both
containers use read-only root filesystems with all capabilities dropped, and archive serving makes
no external request. Container probes and deployment network policy cover distinct layers. See
[`docs/deploy/serve.md`](docs/deploy/serve.md) for configuration, validation, LAN binding, health
checks, and the generated-fixture smoke test.

When `--status-json` points into `TANGLEARK_STATUS_PATH`, the home page polls that local file and
shows download percentage and final verification state. The status route is served by the local
deployment and does not contact Wikipedia or any other internet service from the browser.

### Library manager and v1 network boundary

Management runs as a durable user service behind the trusted app origin because archive HTML is
confined to the separate content origin. Turnkey setup enables it automatically. Inspect or restart
it with:

```bash
systemctl --user status tangleark-manager.service
systemctl --user restart tangleark-manager.service
```

Open `http://localhost:8080/settings/`. Settings and library controls are immediately usable without a
username, password, access code, browser session, or unlock step.
The manager lists offered and installed snapshots, invokes the existing verified acquisition path,
can take a snapshot offline, roll back to an older installed snapshot, and moves removals to
recoverable local trash. Mutations still require the exact matching manager origin, and the
manager exposes no TCP listener. The default unit grants writes only to the configured
archive, staging, and status directories, runs as the
unprivileged user with `NoNewPrivileges`, prevents creation of new
set-ID files, and restarts after recoverable failures. It omits systemd capability directives
because applying them in a user service depends on unprivileged user namespaces and can prevent
the service from starting; `NoNewPrivileges` prevents the process from gaining capabilities or
other privileges through `execve`.

If the manager service account cannot access Docker directly, set the exact no-shell command
`TANGLEARK_MANAGER_RELOAD_COMMAND="sudo -n /usr/bin/docker compose restart --no-deps kiwix"`.
For only that exact form, the generated unit adds `/run/sudo` to its writable paths, bounds
capabilities to `CAP_DAC_OVERRIDE`, `CAP_SETGID`, and `CAP_SETUID`, permits the set-ID transition,
and disables systemd's `NoNewPrivileges` so `sudo -n` can operate and Docker Compose can read a
mode-0600 operator-owned `deploy/.env`. The operator must pair it with a non-interactive sudoers
rule limited to that exact command; other reload shapes are rejected. Do not grant general Docker
or sudo access merely for convenience. Operator-run setup and tagged upgrades have a separate
`TANGLEARK_COMPOSE_COMMAND`/`--compose-command` prefix when a host requires it; those broader
deployment commands require their own explicit privilege policy.

The browser does not guess a manager or content address. Remote readiness keeps the trusted
TangleArk shell, its Libraries drawer, Settings, and the manager API on one HTTPS app origin while
serving Kiwix/ZIM article content from a distinct content hostname. `TANGLEARK_BROWSER_MANAGER_URL`
must name the credential-free `/settings/` route on the app origin,
`TANGLEARK_MANAGER_ORIGIN` must name that app origin for Host/Origin/CSRF checks, and
`TANGLEARK_CONTENT_HOSTNAME` and `TANGLEARK_BROWSER_CONTENT_ORIGIN` must name the separate
hostile-content origin, including its externally visible port. The content origin is never
CORS-authorized for manager mutations. Missing, mismatched, or collapsed origins fail setup
readiness clearly. Publishing these values does not create ingress routes; the two-origin proxy
remains a separately approved deployment concern. Local administration uses the app origin's
`/settings/` route, which proxies to the manager's local Unix socket.

The catalog includes Wikipedia, Practical Cooking, Emergency Preparedness UK and two
English editions without pictures, [Wikivoyage](https://en.wikivoyage.org/wiki/Wikivoyage:Copyleft)
and [Wikibooks](https://en.wikibooks.org/wiki/Wikibooks:Copyrights). Publishing a new catalog
adds choices under **Libraries**. Each download starts only when you choose **Install**.
For registry sizes, use the exact byte count from the archive's Kiwix Metalink file and
verify it against the mirror response. The OPDS feed may round the size.

**Check for updates** makes a
bounded server-side request to Kiwix's public OPDS catalog, matches the exact reviewed archive
family and flavour, and reports a newer version and byte size when one exists. The browser remains
fully offline and never contacts Kiwix. Installing an update still downloads a complete immutable
ZIM because Kiwix does not publish incremental patches for this pack; resumable transfer avoids
restarting an interrupted download, while checksum, pinned `zimcheck`, staging, atomic promotion,
and rollback gates remain unchanged.

V1 does not start, configure, or expose a public tunnel. Archive serving remains loopback by default;
setup accepts an explicit concrete LAN bind through its bind validation, while wildcard binds also
require the dangerous override. The manager remains reachable only through the app-origin Caddy
route and its local Unix socket in either case. Optional remote sharing outside the v1 core is deferred to
the [post-v1 roadmap](docs/roadmap.md#6-roadmap).

### Backup and resilience

TangleArk defines non-destructive rsync backup of immutable archives and restic snapshots of
configuration, manifests, and future cache/state. Examples default to dry run, contain no
credentials or fixed deployment paths, and reject missing, unmounted, overlapping, or
same-filesystem targets. Operator-verified physical-device identifiers are required for the
archive, target, and every restic source; partitions on the same disk do not qualify. Until an
independent target and a successful two-stage backup are both
verified, status is explicitly `single_copy` and not resilient to source-disk failure.
Status performs full archive SHA-256 and restic data-integrity checks, so it can take substantial
time on a large deployment.
Executed backups also perform an immediate verified temporary restore of the new snapshot and
require its content, object types, portable POSIX metadata, and hardlink topology to match before
recording success. Active restic exclusion patterns fail before either backup stage runs in this
release.

```bash
cp deploy/backup/backup.example.toml deploy/backup/backup.toml
# Configure paths and RESTIC_PASSWORD_FILE. Initialize a new restic repository once.
uv run tangleark backup init --config deploy/backup/backup.toml
uv run tangleark backup init --config deploy/backup/backup.toml --execute
# Then inspect the dry run and status.
uv run tangleark backup run --config deploy/backup/backup.toml
uv run tangleark backup status --config deploy/backup/backup.toml --json
```

See [`docs/deploy/backup.md`](docs/deploy/backup.md) for target safety checks, execution, and
the intentionally deferred external-SSD restore exercise.

## Licence

Original TangleArk code and documentation: [MIT](LICENSE). Third-party components and every
knowledge collection keep their own licences; the collection registry records each collection.
See [third-party notices](THIRD_PARTY_NOTICES.md), the [security policy](SECURITY.md), the
[contribution guide](CONTRIBUTING.md), the [brand guidelines](docs/brand/README.md),
and the [code of conduct](CODE_OF_CONDUCT.md).
