# Contributing to TangleArk

Thank you for helping make offline knowledge safer and easier to operate. Participation is governed
by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before opening a change

Open or link a GitHub issue for behavior changes, security work, deferred features and public claim
changes. Keep pull requests narrow. Do not include private deployment inventory, credentials,
generated lifecycle state, large archives or data that cannot be redistributed.

The current product supports English only. Spanish and other languages are planned/configurable,
not implemented. Update the capability matrix in [`README.md`](README.md) whenever a change moves a
feature between planned, prerequisite-dependent, acceptance-pending and implemented/tested tiers.

## Development setup

TangleArk requires Python 3.11 or newer and uses `uv`:

```bash
uv sync --extra dev
uv run tangleark registry validate collections.yaml
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

Run focused tests while developing, then the complete suite before requesting review. Changes to
release content must also run the release-hygiene scanner and inspect an extracted source package.
Tests must not download production archives or contact private services.

## Pull requests

- Branch from the current reviewed `origin/main`; do not rewrite shared history.
- Add tests with implementation and update `CHANGELOG.md` under the repository's existing
  `[Unreleased]` convention.
- Keep security claims precise: checksum integrity is not publisher authentication, and passing a
  container probe is not proof of every host-network policy.
- Preserve loopback defaults, separate privileged origins and the hostile-corpus boundary.
- Update public documentation and `THIRD_PARTY_NOTICES.md` when dependencies, images, tools or
  redistribution terms change.
- Include the exact test commands and commit SHA in the pull request. Do not merge your own change
  when independent review is required.

## Closing issues at publication

Link each change to the issues it addresses. The release owner closes an issue as
**completed** as soon as all its acceptance criteria are verified. If delivery is
required, verify the published build first. A preview alone cannot satisfy a release
requirement.

At every publication, compare the shipped changes with the linked issues. Close any
completed issues still open and verify their closed state on GitHub before reporting
publication complete. Keep partial or unverified issues open and record what remains.
This keeps **Help → Coming soon** in sync with delivered features.

## Fixture provenance

The tracked ZIM fixture is generated only from repository-authored synthetic content. Its exact
generator, tool version, licence, digest and review procedure are recorded in
[`tests/fixtures/README.md`](tests/fixtures/README.md). A regenerated binary must update that record,
pass pinned `zimcheck`, and receive review; arbitrary `.zim` files must not be committed.

## Reporting security issues

Do not open a public issue for a vulnerability. Follow [`SECURITY.md`](SECURITY.md) and use a private
GitHub security advisory.
