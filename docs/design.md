# TangleArk interface identity

TangleArk is the product brand. The library name follows it as a contrasting serif label, so the
same shell can identify future collections such as TangleArk Medical or TangleArk Maps without
turning one collection into the product identity.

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

| Token | Light UI | Dark UI | Use |
|---|---|---|---|
| TangleArk green | `#176B47` | `#67D39A` | Library label, links, actions, progress and ready state |
| Green hover | `#0F5738` | `#8DE3B3` | Interactive hover state |
| Focus | `#4AA779` | `#9CE8BE` | Keyboard focus ring |

The `TangleArk` mark remains in the primary interface text color. The current library label uses
TangleArk green and a Linux Libertine/Georgia/Times serif stack with small-cap styling, echoing the
Wikipedia wordmark without making Wikipedia the parent brand. All interface colors are defined as
CSS custom properties in `deploy/ui/index.html`; links, buttons and progress indicators must reuse
those tokens rather than introducing one-off colors.

The persistent header owns product navigation, installed-library selection, snapshot readiness,
and theme. The selected library name must not be repeated in a long status sentence: the selector
identifies the library while the compact status reports only readiness and snapshot month.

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
