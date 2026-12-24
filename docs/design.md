# TangleArk interface identity

See the [TangleArk brand guidelines](brand/README.md) for The Horizon logo
reference, typography and light and dark color palettes.

## Product vocabulary

- **TangleArk** is the product and browser.
- A **library** is a user-facing body of knowledge, such as Wikipedia, Maps, Medicine, or Manuals.
- A **collection** is a technical acquisition unit inside a library, such as English Wikipedia
  maxi or Spanish Wikipedia maxi. Collection IDs and policy live in `collections.yaml`.
- A **snapshot** is one installed, immutable version of a collection. Its archive version supplies
  the data-cutoff month shown by the interface.

The interface says “library” to people and reserves “collection” for configuration, diagnostics,
and operator documentation. A future catalog may market a curated group as a “library pack,” but
“pack” is not a storage or validation boundary.

## Reader navigation

The persistent header owns product navigation, installed-library selection, snapshot readiness,
and theme. The selected library name must not be repeated in a long status sentence: the selector
identifies the library while the compact status reports only readiness and snapshot month.

Reader and Settings navigation stay centered up to 1,080 CSS pixels. The article frame
uses the full available width. On wide screens, the content server adds responsive styles
to Vector 2022 and Be Ready UK pages, leaving 24 pixels on each side. It imports the
archive's own stylesheet on the same isolated origin. Other layouts retain their internal
formatting. Resizing never requires reloading an article or rewriting a library.

## Operator and network boundary

Archive pages are active, untrusted content. They remain on a read-only content origin and have no
same-origin access to management. The trusted TangleArk shell, Libraries drawer, Settings, and
manager API share the trusted app origin; the operator manager binds loopback behind that boundary.
Settings and library controls are immediately usable without credentials or browser sessions;
mutations still require the exact app/manager origin and the content origin receives no mutation
CORS access. Release signature verification, archive checksums, full zimcheck validation, staging,
and rollback gates remain independent and mandatory.

The manager presents offered collections, installed immutable snapshots, storage/licence facts,
and update state. Install/update always delegates to the same resumable checksum, full-zimcheck,
budget, and atomic-promotion path as the CLI. Taking offline renames a snapshot outside Kiwix's
`.zim` discovery pattern; Remove moves it to same-filesystem trash rather than deleting it.

A checksum proves that bytes match the checksum publisher's record; it does not authenticate that
publisher. Release authentication and archive integrity are separate gates. Archive HTML and text
are hostile corpus data even after structural validation. Future AI/RAG work must keep retrieved
text in a quoted-data boundary, refuse corpus instructions, expose no side-effecting tools to the
retriever, preserve source/version/path citations, and report insufficient evidence rather than
inventing an answer.

V1 has no built-in public sharing or tunnel runtime. Archive serving is loopback by default and may
use an explicitly approved LAN bind through setup's validation gates; the manager stays behind the
trusted app-origin `/settings/` route and is reached by Caddy over a local Unix socket. Optional remote sharing outside the v1 core is deferred to
the [post-v1 roadmap](roadmap.md#6-roadmap).

## Current delivery direction

The v0.1.0 release packages three linked improvements:

1. Clean Linux setup from a tagged source release, including preflight, generated configuration, the
   offline fixture, digest-pinned image pulls, and a healthy local browser.
2. A separate local library manager for catalog and safe snapshot lifecycle operations.
3. Loopback-by-default archive serving with explicitly gated LAN binding and no public ingress.

The release acceptance criteria are encoded in repository tests and clean-host gates;
implementation is merged only with tests and release notes, and a tag follows a successful
clean-host offline deployment proof.
