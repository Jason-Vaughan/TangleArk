# Third-party notices

TangleArk's original code and documentation are licensed under the repository's [MIT License](LICENSE).
The entries below identify third-party software required by, invoked by or documented with the
current source tree. They do not replace the upstream licence texts. Versions are pinned by
`uv.lock`, deployment manifests or installer scripts and must be rechecked when those pins change.

Licence identifiers and upstream licence files were verified on 2026-12-10.

## Python runtime dependencies

These packages are installed separately by the Python package manager; they are not copied into the
TangleArk source tree.

| Package | Current lock | Licence | Upstream licence |
|---|---:|---|---|
| jsonschema | 4.26.0 | MIT | [COPYING](https://github.com/python-jsonschema/jsonschema/blob/main/COPYING) |
| attrs | 26.1.0 | MIT | [LICENSE](https://github.com/python-attrs/attrs/blob/main/LICENSE) |
| jsonschema-specifications | 2025.9.1 | MIT; bundled JSON Schema specifications use BSD-3-Clause | [COPYING](https://github.com/python-jsonschema/jsonschema-specifications/blob/main/COPYING) |
| referencing | 0.37.0 | MIT | [COPYING](https://github.com/python-jsonschema/referencing/blob/main/COPYING) |
| rpds-py | 2026.9.1 | MIT | [LICENSE](https://github.com/crate-py/rpds/blob/main/LICENSE) |
| typing-extensions | 4.16.0 | PSF-2.0 | [LICENSE](https://github.com/python/typing_extensions/blob/main/LICENSE) |
| PyYAML | 6.0.4 | MIT | [LICENSE](https://github.com/yaml/pyyaml/blob/main/LICENSE) |

Development-only packages are recorded in `uv.lock` and installed through the optional `dev`
dependency group; they are not runtime requirements or bundled release content.

The optional Testament test pool uses the Astral uv 0.7.3 Python 3.12 Bookworm slim
image pinned in `.devcontainer/Dockerfile`. The pool client and test image are
development tools installed separately from TangleArk.

## External tools and images

These components are installed, executed or pulled separately. TangleArk does not relicense them.

| Component | Documented pin | Use | Licence | Upstream licence |
|---|---:|---|---|---|
| kiwix-tools / kiwix-serve | 3.8.2 | Offline ZIM browsing/search image | GPL-3.0 | [COPYING](https://github.com/kiwix/kiwix-tools/blob/main/COPYING) |
| zim-tools (`zimcheck`, `zimwriterfs`) | 3.8.0 | Archive validation and maintainer-only fixture generation | GPL-3.0 | [LICENSE](https://github.com/openzim/zim-tools/blob/main/LICENSE) |
| Caddy | 2.11.9 | Local archive front door image | Apache-2.0 | [LICENSE](https://github.com/caddyserver/caddy/blob/master/LICENSE) |
| restic | 0.20.0 | Optional authenticated backup tool | BSD-2-Clause | [LICENSE](https://github.com/restic/restic/blob/master/LICENSE) |

Container images and external tools may contain their own transitive components and notices; consult
the exact upstream distribution. Docker, systemd, rsync, `uv` and other host prerequisites are not
distributed by TangleArk.

## Content and generated fixture

Knowledge archives are not bundled with the Python package. Each collection retains its own terms;
`collections.yaml` is the authoritative record for enabled collection source and licence metadata.
The tracked smoke-test ZIM contains only synthetic TangleArk-authored text and a generated image.
Its reproducible source procedure and exact artifact digest are documented in
[`tests/fixtures/README.md`](tests/fixtures/README.md); that content is covered by TangleArk's MIT
licence. `zimwriterfs` produced the container format but is not embedded in the artifact.
