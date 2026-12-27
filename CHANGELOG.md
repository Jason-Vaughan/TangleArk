# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed
- Move the Visual Works credit under the TangleArk logo in the reader and Settings.
- Linux setup shows planned changes and asks before writing configuration. Use
  `--preview` for inspection or `--yes` to approve unattended setup.
- Setup explains how to start services after configuration and suggests a first
  offline search after startup.

### Fixed
- Check the saved download origin before reusing a completed partial archive.
- Stop setup before writing configuration if the installed demo fails its integrity check.

### Internal
- Require an open listener and fresh permission for each reader request in the
  sharing model. Keep display-only status separate from content permission.
- Check active library versions after simulated activation interruptions and explicit rollback.
- Model opt-in, revocation and reader cleanup in memory. LAN sharing remains disabled.
- Configure Testament for Linux container tests and macOS backup tests. Keep checkout identity checks local.

## [0.2.1] - 2026-12-24

### Changed
- Apply The Horizon artwork and reader colors to search, library controls and Settings.
  The [brand kit](docs/brand/README.md) includes the original files and visual guide.
- Center the navigation while letting the reader expand with the window. Wikipedia
  and Be Ready UK use the extra space on larger screens.

## [0.2.0] - 2026-12-23

### Added
- Install and remove libraries from the Libraries drawer. Removing a library keeps a
  recoverable copy on disk so Install can bring it back without another download.
- Browse available titles by category, check for new editions, or import a matching
  local ZIM file. The catalog now includes English Wikibooks and Wikivoyage without pictures.
- Switch Help topics in place. Coming soon reads open GitHub enhancements when connected
  and keeps the last successful list for offline use.

### Fixed
- Recognize the exact v0.1.2 deployment during rollback and verify its local manager
  identity and search results before declaring recovery complete.
- Keep removal available for versioned and active-link reader entries, and restore
  the last working version if file verification fails after activation.
- Roll back interrupted library moves on restart and verify active Kiwix links against
  the installed version on disk.
- Recognize existing reader archives, including pinned shared Wikipedia files, so the
  catalog no longer offers a duplicate download.
- Install authenticated offline updates from the manifested hash-locked requirements and local
  wheelhouse without following registry URLs from `uv.lock`, while preserving online updates and
  prior-slot rollback behavior.

### Changed
- Keep the active library linked beside Libraries and move offline snapshot details into
  the drawer. Open that drawer directly from Settings.

### Removed
- Settings no longer requires a password or access code. Anyone who can reach the trusted
  app can manage libraries and updates. Restrict access to trusted users. Archive content
  stays on a separate origin, and changes require the exact app origin.

## [0.1.2] - 2026-12-10

### Added
- Let a fresh operator create and confirm a Settings password in the local UI, migrate an existing
  Settings access code without exposing it, and perform an audited host-local password reset
  without recovery codes.
- Add authenticated automatic software updates with a default-On preference, explicit On/Off and
  Check now controls, atomic activation, automatic failure rollback, and zero-egress Offline/ARK
  import and rollback.
- Publish an authenticated amd64/x86_64 offline-update bundle while retaining normal authenticated
  online updates for arm64; track authenticated arm64 offline-update bundles as future work.
- Promote shipped updater behavior into offline Help while keeping downloadable libraries, maps,
  ARK mode guidance, and arm64 offline-update bundles clearly labeled as coming soon.

### Security
- Store only a private salted scrypt verifier outside release slots and public status data; issue
  bounded in-memory browser sessions with an independent CSRF value and no cookie, browser-storage,
  or query-string credentials.
- Bind software-update discovery, download, import, activation, and rollback to authenticated
  release evidence while keeping library acquisition a separate administrator action.

## [0.1.1] - 2026-12-10

### Added
- Refine the offline-library browser header around the TangleArk and active-library identities,
  keep the installed Wikipedia snapshot visible, and provide an always-available local Help and
  privacy-preserving support-report flow.
- Allow authenticated content-update checks to bind an install to the exact reviewed collection,
  version and byte size while keeping local import and offline browsing available.
- Accept authenticated extracted release trees for setup only when their regular, non-symlink
  Compose bytes match the release-bound digest.
- Require a fail-closed release evidence envelope bound to the exact tag, full commit, artifact
  digest, attestation, CI, independent reviews, clean-host acceptance and rollback receipts.

### Fixed
- Prevent an older successful content check from repopulating the cache after a newer failed check.
- Preserve one-click reader Back behavior when Help opens, redact additional local-path and secret
  forms in support previews, and avoid redacting benign troubleshooting prose.

### Security
- Reject duplicate or mutable review evidence URLs, traversal and lookalike GitHub authorities,
  synthetic review routes, and any evidence fetch not pinned to an immutable allowed URL shape.
- Keep internal CI origin accommodation out of the public projection; public validation accepts
  only the canonical public repository origin.
- Rotate the v0.1.1 release-signing identity from the v0.1.0 identity because the prior private
  custody was lost; pin the replacement public key and fail closed unless its exact fingerprint is
  the sole imported release identity.

## [0.1.0] - 2026-12-10

### Internal
- Add the public security, contribution, conduct, third-party notice, fixture-provenance and
  capability-support documentation required for a public release; exclude local lifecycle state
  from version control and source packages.

### Fixed
- Generate a least-privilege manager unit that can execute the documented exact non-interactive
  sudo reload, including reading the operator-owned mode-0600 Compose environment, while denying
  broader reload commands.
- Authenticate the stable release tag against the reviewed release public key, bind it to the exact
  checked-out commit, verify authenticated bundle provenance, and retain the bundle, checksum and
  provenance as a short-lived Actions artifact before attestation.
- Use one archive-wide mutation lease for acquisition and lifecycle actions, display the manager's
  real transfer-progress fields, and always settle unexpected background acquisition failures.
- Resolve release bundles only through the Git tag namespace so a same-named branch cannot
  masquerade as a release tag; document the Git-based installation required for in-place upgrade.
- Require pinned `zim-tools` 3.8.0 during clean-host setup and pass its resolved `zimcheck` path to
  the durable manager service.
- Distinguish bounded content-quality findings in official ZIM archives from structural failures:
  all eleven pinned `zimcheck` checks still run, every non-allowlisted finding remains fatal, and
  promotion now retains a digest-bound full JSON validation report.
- Treat update-status publishing as best-effort telemetry so a permission or filesystem error in
  the web UI status path can never abort an archive transfer or its integrity gates.
- Preserve every byte received under a validator-matched partial response across transient
  timeouts and mirror fallback, and retry archive acquisition with bounded exponential backoff.

### Added
- Generate GitHub artifact attestation for the final Git archive bundle when the exact `v0.1.0`
  tag is pushed, using least-privilege OIDC and attestation permissions.
- Run the real ZIM generation and validation integration against the official `zim-tools` 3.8.0
  container image pinned by immutable digest.
- Same-filesystem adoption of previously verified archive snapshots without downloading ZIM bytes,
  including a digest-bound copy into a new read-only inode and race-safe activation that cannot
  publish or automatically delete a swapped or pre-open mutable source.
- Separate no-shell commands for operator-run Compose deployment and the manager's exact Kiwix
  reload, supporting an operator-approved narrow non-interactive sudoers policy on restricted hosts.
- Bounded official-Kiwix OPDS discovery for the English Wikipedia pack, with exact archive-family
  and flavour matching and safe handoff of newer version/size metadata to the existing verified
  acquisition path.
- Persistent product-level browser chrome with installed-library selection, library-scoped search,
  framed article navigation, browser history, and compact snapshot readiness in the header.
- A loopback-only authenticated library manager with catalog, verified install/update, activation,
  rollback, offline controls, recoverable removal, capacity and transfer-time disclosure, durable
  operation state, and fail-closed audit records.
- Transactional tagged-release upgrades with configuration backup, exact-tag checkout, locked
  dependency installation, pinned-image deployment, health checks, and automatic rollback.
- Local archive-update progress snapshots and a home-page panel that polls the deployment for
  download, verification, validation, promotion, failure, and ready state without external browser
  requests.
- Reusable TangleArk product/library wordmark treatment and accessible green interface tokens for
  links, actions, progress, focus, and future non-Wikipedia collections.
- Credential-free rsync/restic backup definitions with default dry-run behavior, independent
  target preflight, non-destructive command construction, success receipts, and honest
  machine/human-readable single-copy resilience reporting.
- Digest-pinned Kiwix/Caddy Compose stack with egress-blocked runtime networks, read-only archive
  mount, hardened containers, reserved future-service routes, health checks, configurable listener
  settings, and a generated-fixture browse/search and runtime-egress smoke test.
- Budget-enforced, mirror-aware resumable archive acquisition with official SHA-256 filename
  binding, pinned and timeout-bounded `zimcheck` validation, an archive-wide run lock, recovery
  from interrupted promotion, refusal of disabled collections, atomic promotion and acquisition
  manifests.
- Wave 1 collection registry for the English Wikipedia maxi archive, with a bundled JSON Schema,
  Python validation CLI, tests, CI and documented development setup. Spanish remains planned and
  requires a reviewed registry and schema change before it is supported.
- Wave 0 planning: portable architecture, configurable storage and capacity model, technology
  selection, collection licensing notes and six-wave roadmap (`docs/roadmap.md`).
- Source survey of Kiwix/ZIM releases, sizes, licences and retrieval tooling as of 2026-11-24
  (`docs/research/2026-11-24-kiwix-zim-rag-survey.md`).

### Security
- Disable guessed browser-to-manager links unless deployment publishes a validated manager origin.
- Keep remote update discovery pinned to the official OPDS endpoint while deriving archive and
  checksum URLs exclusively from the reviewed local registry templates.
- Keep manager audit logs mode 0600 and launch configured reload commands with a minimal
  environment that cannot inherit unrelated credentials.
- Separate the read-only archive origin from the authenticated manager origin; require bearer
  authentication plus exact-origin CSRF checks for every manager mutation.
- Keep archive serving egress-blocked, manager binding loopback-only, and generated secrets mode
  0600.

### Removed
- Built-in Cloudflare/public-tunnel runtime, manager controls, CLI/deploy activation, and dedicated
  tests. V1 remains local/LAN-only; optional future remote sharing is deferred to the post-v1
  roadmap.
