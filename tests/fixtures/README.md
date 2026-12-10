# Serving fixture provenance

`tangleark_fixture.zim` is a synthetic smoke-test artifact, not a copy of a public website or
knowledge archive.

| Field | Value |
|---|---|
| Generator | `scripts/generate-serve-fixture.py` |
| Generator input | One repository-authored HTML page and one programmatically generated 48×48 PNG |
| Generation tool | Official `zimwriterfs` from `zim-tools` 3.8.0 |
| Validation tool | Official `zimcheck` from `zim-tools` 3.8.0 |
| Artifact size | 60,703 bytes |
| SHA-256 | `a36bd6cbca9227b8f2428aa542b0c3f5e5c919d797d0bdcd346287a4bbe70b4c` |
| Content licence | TangleArk MIT License (`../../LICENSE`) |
| Third-party content | None |

The generator writes its inputs into a new temporary directory, invokes the pinned tool and removes
the temporary source tree afterward. It does not use the network. Recreate the artifact with:

```bash
./scripts/generate-serve-fixture.py \
  --zimwriterfs /path/to/zimwriterfs-3.8.0 \
  --output tests/fixtures/tangleark_fixture.zim
```

`zimwriterfs` may emit container metadata that prevents byte-for-byte reproduction across builds.
The script is the reproducible source recipe; the reviewed committed artifact is bound by the size
and SHA-256 above. Before committing a regenerated artifact, verify the tool version, run every
check with JSON output, inspect the report, update this record, and obtain review:

```bash
/path/to/zimcheck-3.8.0 --version
/path/to/zimcheck-3.8.0 -A -J -W 1 tests/fixtures/tangleark_fixture.zim
shasum -a 256 tests/fixtures/tangleark_fixture.zim
```

The repository-wide `*.zim` ignore remains in force. `tests/fixtures/.gitignore` admits only this
named artifact so unrelated archives cannot be added accidentally.
