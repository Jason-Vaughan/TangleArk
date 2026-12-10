#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compose_file="$repo_root/deploy/compose.yaml"
fixture="$repo_root/tests/fixtures/tangleark_fixture.zim"
smoke_root=$(mktemp -d "${TMPDIR:-/tmp}/tangleark-serve.XXXXXX")
project_name="tangleark-smoke-$$"
host_port=${TANGLEARK_SMOKE_PORT:-18080}

cleanup() {
    TANGLEARK_ARCHIVE_PATH="$smoke_root/archive" \
    TANGLEARK_STATUS_PATH="$smoke_root/status" \
    TANGLEARK_BIND_ADDRESS=127.0.0.1 \
    TANGLEARK_PORT="$host_port" \
    TANGLEARK_HOSTNAME=localhost \
        docker compose --project-name "$project_name" --file "$compose_file" down --volumes \
        --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$smoke_root"
}
trap cleanup EXIT HUP INT TERM

if [ ! -f "$fixture" ]; then
    echo "missing smoke fixture: $fixture" >&2
    exit 1
fi

mkdir -p "$smoke_root/archive" "$smoke_root/status"
cp "$fixture" "$smoke_root/archive/tangleark_fixture.zim"
printf '%s\n' '{"schema_version":1,"state":"downloading","collection_id":"wikipedia_en_all_maxi","target_version":"2026-08","downloaded_bytes":31854521912,"expected_bytes":127418087648,"percent":25.0,"updated_at":"2026-11-29T00:00:00+00:00"}' \
    >"$smoke_root/status/update.json"

compose() {
    TANGLEARK_ARCHIVE_PATH="$smoke_root/archive" \
    TANGLEARK_STATUS_PATH="$smoke_root/status" \
    TANGLEARK_BIND_ADDRESS=127.0.0.1 \
    TANGLEARK_PORT="$host_port" \
    TANGLEARK_HOSTNAME=localhost \
        docker compose --project-name "$project_name" --file "$compose_file" "$@"
}

# Images may be prefetched with `docker compose pull`; the actual smoke phase never pulls.
compose config --quiet
compose up --detach --wait --pull never

base_url="http://127.0.0.1:$host_port"
curl --fail --silent --show-error --header "Host: localhost" "$base_url/" \
    | tee "$smoke_root/index.html" >/dev/null
grep -F "TangleArk Offline Wikipedia" "$smoke_root/index.html" >/dev/null
grep -F 'id="theme-toggle"' "$smoke_root/index.html" >/dev/null
grep -F 'id="archive-status"' "$smoke_root/index.html" >/dev/null
grep -F 'id="update-panel"' "$smoke_root/index.html" >/dev/null
echo "offline themed index passed"

curl --fail --silent --show-error --header "Host: localhost" \
    "$base_url/status/update.json" \
    | grep -F '"percent":25.0' >/dev/null
echo "local archive update status passed"

curl --fail --silent --show-error --header "Host: localhost" \
    "$base_url/content/tangleark_fixture/index.html" \
    | grep -F "copper-orchid beacon" >/dev/null
curl --fail --silent --show-error --header "Host: localhost" \
    "$base_url/search?pattern=copper-orchid&books.name=tangleark_fixture" \
    | grep -F "TangleArk Offline Fixture" >/dev/null
echo "browse and full-text search passed"

for path in /ask /ask/example /api /api/example /admin /admin/example; do
    status=$(curl --silent --output "$smoke_root/reserved.txt" --write-out '%{http_code}' \
        --header "Host: localhost" "$base_url$path")
    test "$status" = 503
    grep -F "route reserved" "$smoke_root/reserved.txt" >/dev/null
done
echo "reserved routes passed"

kiwix_container=$(compose ps --quiet kiwix)
caddy_container=$(compose ps --quiet caddy)
test -n "$kiwix_container"
test -n "$caddy_container"
test -z "$(docker port "$kiwix_container")"
test "$(docker port "$caddy_container" 8080/tcp)" = "127.0.0.1:$host_port"
echo "published-port boundary passed"

archive_network="${project_name}_archive"
edge_network="${project_name}_edge"
test "$(docker network inspect "$archive_network" --format '{{.Internal}}')" = true
test "$(docker network inspect "$edge_network" --format '{{.Internal}}')" = false
test "$(docker network inspect "$edge_network" --format '{{len .Containers}}')" -eq 1
echo "network boundary passed"

if docker exec "$kiwix_container" wget -T 2 -q --spider http://1.1.1.1; then
    echo "Kiwix unexpectedly reached an external address" >&2
    exit 1
fi
if docker exec "$caddy_container" wget -T 2 -q --spider http://1.1.1.1; then
    echo "Caddy unexpectedly reached an external address" >&2
    exit 1
fi
echo "runtime outbound-network denial passed"

echo "TangleArk serving smoke test passed on $base_url"
