# Serve verified archives offline

TangleArk serves promoted ZIM archives through Kiwix behind Caddy. The runtime publishes one
listener: Caddy. Kiwix has no published host port and its only container network is the internal,
egress-blocked archive network. Caddy also joins an edge bridge so Docker can publish its listener
to the host. IP masquerading is disabled on that bridge. The stack contains no AI service and its
configured browsing and search paths target only local Kiwix routes. The portable smoke test proves
only that neither runtime container can reach its fixed public-IP probe; it does not prove that no
other external request is possible. In particular, it does not prove denial of every Docker
host-gateway, LAN, private overlay, DNS, IPv6, or alternate-protocol route. Deployment network
policy remains the boundary for those destinations, and acceptance must test it against controlled
sinks without probing real private services. A clean-host acceptance environment must deny its
configured external routes while proving that approved clients can still browse and search. That
end-to-end test complements, rather than replaces, the container-network checks here.

An unpublished container port is not a firewall boundary against processes already running on the
Docker host. On native Linux, a privileged or suitably routed host process may be able to reach a
bridge-network container IP directly. The C3 boundary guarantees that Kiwix has no published port,
is not attached to the edge network, and cannot initiate outbound traffic. Deployment network
policy plus the clean-host acceptance test provide the outer boundary.

## Configuration

Copy the tracked example and edit the copy:

```bash
cp deploy/.env.example deploy/.env
```

| Variable | Default | Purpose |
|---|---|---|
| `TANGLEARK_ARCHIVE_PATH` | `../archive` | Host directory containing only promoted `.zim` files |
| `TANGLEARK_STATUS_PATH` | `./status` | Host directory containing acquisition `update.json` |
| `TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE` | `127.0.0.1` | Explicit override for the exact host interface on which Caddy publishes its port |
| `TANGLEARK_PORT` | `8080` | Host port mapped to Caddy's fixed internal port 8080 |
| `TANGLEARK_HOSTNAME` | `localhost` | HTTP hostname accepted by Caddy |

The archive directory is mounted read-only. Point it at the acquisition command's archive root,
not its staging root. The default loopback bind is safe for local validation. Directly setting
`TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE` bypasses the safe default and is intentionally named as
a dangerous operation: Compose cannot distinguish a reviewed unicast address from `0.0.0.0` or
`::`. The setup command accepts loopback, private, and link-local addresses without an override,
but requires `--dangerous-bind-override` for wildcard or globally routable addresses. That flag is
only an explicit acknowledgement of the exposure risk; it does not add authentication or create a
firewall rule. Setup and upgrade callers reject multicast, reserved, and other non-unicast
addresses. For LAN use, select the host's private LAN address and name explicitly; for example:

```dotenv
TANGLEARK_ARCHIVE_PATH=/srv/tangleark/archive
TANGLEARK_STATUS_PATH=/srv/tangleark/status
TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE=192.0.2.10
TANGLEARK_PORT=8080
TANGLEARK_HOSTNAME=archive.example.net
```

Do not add a Kiwix port mapping. Caddy reserves `/ask`, `/api`, and `/admin` (including their
subpaths) with a clear `503` response so later services cannot accidentally fall through to
archive content.

Archive documents under `/content/**` are hostile content. Caddy applies a deny-by-default content
policy that blocks external connections, form submission, objects, and base-URL rewriting while
allowing the same-site, data, and blob resource types required by reviewed ZIMs. It is compatible
with the browser shell's sandboxed reader frame, which does not grant same-origin identity, forms,
downloads, popups, or top navigation. The two `/status/*.json` projections receive `no-store`,
`nosniff`, `no-referrer`, and a deny-by-default content policy. No manager route exists in Caddy.

The Kiwix welcome page is replaced by the tracked `deploy/ui/index.html` file through
`--customIndex`. It provides a product-level offline browser, follows the device's light or dark
preference by default, and includes a persistent System/Dark/Light toggle. The file is mounted
read-only and contains no remote assets. It discovers installed libraries from Kiwix's local OPDS
catalog, lets the reader select one, and scopes local XML search to that archive. Result elements
are built with text nodes instead of inserting archive-supplied HTML.

Search results open inside a same-origin reader frame so the TangleArk header, selected library,
theme, and Back/Search/Open controls remain available while following article links. Browser
history records article navigation; opening an article in a standalone tab remains available.
Direct Kiwix content URLs intentionally continue to return the original archive page without the
shell.

The header reads Kiwix's local OPDS catalog and displays the selected library plus a compact
`Ready · Mon YYYY` snapshot status. The later download or deployment time is deliberately not
presented as content freshness. Before a versioned archive is promoted, the status identifies a
local fixture without implying a production snapshot is installed.

Pass `--status-json /srv/tangleark/status/update.json` to `tangleark archive fetch` to publish an
atomic local progress snapshot. Caddy exposes only that file at `/status/update.json`; the home
page polls it every five seconds and shows the target version, downloaded and expected bytes,
percentage, and whether the update is downloading, verifying, validating, or paused. Once the
update is ready, the progress panel disappears and the compact header status remains. The status
directory is mounted read-only into Caddy and is never exposed as a browsable directory.

The custom index controls the landing and search experience only. Article presentation remains
part of the verified ZIM archive. Current openZIM Wikipedia snapshots may honor the device color
scheme through their embedded Vector theme; verify that behavior against each promoted archive
rather than rewriting archive responses at the proxy.

The reusable product/library wordmark and green interface palette are documented in
[`docs/design.md`](../design.md).

## Validate and start

Pulling is a separate, explicit preparation step. Once the images and archives exist locally,
startup uses `--pull never` and the running services use only their internal network.

```bash
project_root=$(pwd -P)
docker compose --env-file "$project_root/deploy/.env" --project-directory "$project_root" \
  -f "$project_root/deploy/compose.yaml" config --quiet
docker compose --env-file "$project_root/deploy/.env" --project-directory "$project_root" \
  -f "$project_root/deploy/compose.yaml" pull
docker compose --env-file "$project_root/deploy/.env" --project-directory "$project_root" \
  -f "$project_root/deploy/compose.yaml" up -d --wait --pull never
docker compose --env-file "$project_root/deploy/.env" --project-directory "$project_root" \
  -f "$project_root/deploy/compose.yaml" ps
```

Both images have reviewed version tags and immutable multi-platform manifest digests:

- `ghcr.io/kiwix/kiwix-serve:3.8.2`
- `docker.io/library/caddy:2.11.9-alpine`

Both services run with read-only root filesystems, all Linux capabilities dropped, and
`no-new-privileges`. Kiwix uses the image's non-root `user`; Caddy uses numeric uid/gid 65532 and
writable in-memory directories only. Health checks exercise each service through its intended
network boundary.

Stop the stack without touching archives:

```bash
project_root=$(pwd -P)
docker compose --env-file "$project_root/deploy/.env" --project-directory "$project_root" \
  -f "$project_root/deploy/compose.yaml" down
```

## Fixture smoke test

The tracked 59 KB fixture was generated with official `zimwriterfs` 3.8.0 from redistributable
test content and validated by `zimcheck` 3.8.0. The smoke runner copies it to a temporary archive
directory, starts the already-cached images with `--pull never`, and proves:

- article browsing through Caddy;
- full-text search through Caddy;
- local acquisition-progress JSON through Caddy;
- explicit `503` responses for all reserved route namespaces;
- no published Kiwix port and exactly one published Caddy port; and
- an internal Kiwix network plus a one-container edge network for Caddy's published port; and
- failure of the fixed public-IP HTTP probe from both runtime containers.

```bash
project_root=$(pwd -P)
docker compose --env-file "$project_root/deploy/.env" --project-directory "$project_root" \
  -f "$project_root/deploy/compose.yaml" pull
./scripts/smoke-serve.sh
```

Set `TANGLEARK_SMOKE_PORT` if port 18080 is already occupied. The runner always tears down its
temporary project and archive directory.

To regenerate the fixture, supply the pinned `zimwriterfs` 3.8.0 executable:

```bash
./scripts/generate-serve-fixture.py \
  --zimwriterfs /path/to/zimwriterfs \
  --output tests/fixtures/tangleark_fixture.zim
```

Regeneration is a maintainer operation. Review and validate the resulting binary with the same
version of `zimcheck` before committing it.

## Privileged service origins

Archive pages are untrusted content. `/api` and `/admin` are placeholders returning `503`, not
future same-origin service endpoints. Settings already uses a separate loopback listener; any
remote publication must use a dedicated HTTPS origin distinct from the reader/archive origin so
JavaScript in a ZIM cannot make exact-origin mutation requests to it. Any future privileged service
must preserve that origin split.
The accepted decision and migration constraint are recorded in
[`ADR 0002`](../decisions/0002-separate-privileged-service-origin.md).
