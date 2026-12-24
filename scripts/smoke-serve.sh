#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compose_file="$repo_root/deploy/compose.yaml"
fixture="$repo_root/tests/fixtures/tangleark_fixture.zim"
smoke_root=$(mktemp -d "${TMPDIR:-/tmp}/tangleark-serve.XXXXXX")
project_name="tangleark-smoke-$$"
host_port=${TANGLEARK_SMOKE_PORT:-18080}
content_hostname=content.localhost
content_origin="http://$content_hostname:$host_port"
app_origin="http://localhost:$host_port"
manager_pid=

cleanup() {
    if [ -n "$manager_pid" ]; then
        kill "$manager_pid" >/dev/null 2>&1 || true
        wait "$manager_pid" >/dev/null 2>&1 || true
    fi
    TANGLEARK_ARCHIVE_PATH="$smoke_root/archive" \
    TANGLEARK_STATUS_PATH="$smoke_root/status" \
    TANGLEARK_BIND_ADDRESS=127.0.0.1 \
    TANGLEARK_PORT="$host_port" \
    TANGLEARK_HOSTNAME=localhost \
    TANGLEARK_CONTENT_HOSTNAME="$content_hostname" \
    TANGLEARK_BROWSER_CONTENT_ORIGIN="$content_origin" \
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

TANGLEARK_MANAGER_ORIGIN="$app_origin" \
TANGLEARK_BROWSER_MANAGER_URL="$app_origin/settings/" \
TANGLEARK_RUNTIME_MODE=offline \
    uv run --python 3.12 tangleark manager serve \
    --registry "$repo_root/collections.yaml" \
    --archive-root "$smoke_root/archive" \
    --staging-root "$smoke_root/staging" \
    --status-json "$smoke_root/status/update.json" \
    --audit-log "$smoke_root/status/audit.jsonl" \
    --unix-socket "$smoke_root/status/manager.sock" \
    --archive-origin "http://127.0.0.1:$host_port" \
    --archive-host-header "$content_hostname" \
    --deploy-root "$repo_root/deploy" \
    --project-root "$repo_root" \
    --offline >"$smoke_root/manager.log" 2>&1 &
manager_pid=$!
attempt=0
while [ ! -S "$smoke_root/status/manager.sock" ]; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 100 ] || ! kill -0 "$manager_pid" 2>/dev/null; then
        cat "$smoke_root/manager.log" >&2
        echo "manager Unix socket did not become ready" >&2
        exit 1
    fi
    sleep 0.1
done

compose() {
    TANGLEARK_ARCHIVE_PATH="$smoke_root/archive" \
    TANGLEARK_STATUS_PATH="$smoke_root/status" \
    TANGLEARK_BIND_ADDRESS=127.0.0.1 \
    TANGLEARK_PORT="$host_port" \
    TANGLEARK_HOSTNAME=localhost \
    TANGLEARK_CONTENT_HOSTNAME="$content_hostname" \
    TANGLEARK_BROWSER_CONTENT_ORIGIN="$content_origin" \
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

curl --fail --silent --show-error --header "Host: localhost:$host_port" \
    "$base_url/settings/api/status" | grep -F '"offline_mode": true' >/dev/null
curl --fail --silent --show-error --header "Host: localhost:$host_port" \
    --header "Origin: $app_origin" --header "Content-Type: application/json" \
    --data '{"automatic":true}' "$base_url/settings/api/software-updates/preference" \
    | grep -F '"automatic": true' >/dev/null
hostile_status=$(curl --silent --output "$smoke_root/hostile-post.json" \
    --write-out '%{http_code}' --header "Host: localhost:$host_port" \
    --header "Origin: $content_origin" --header "Content-Type: text/plain" \
    --data '{}' "$base_url/settings/api/software-updates/check")
test "$hostile_status" = 403
grep -F '"error": "origin rejected"' "$smoke_root/hostile-post.json" >/dev/null
echo "app-origin manager proxy and hostile-content rejection passed"

redirect_headers="$smoke_root/content-redirect.txt"
redirect_status=$(curl --silent --output /dev/null --dump-header "$redirect_headers" \
    --write-out '%{http_code}' --header "Host: localhost:$host_port" \
    "$base_url/content/tangleark_fixture/index.html")
test "$redirect_status" = 307
grep -i -F "Location: $content_origin/content/tangleark_fixture/index.html" \
    "$redirect_headers" >/dev/null

curl --fail --silent --show-error --header "Host: $content_hostname:$host_port" \
    "$base_url/content/tangleark_fixture/index.html" \
    | grep -F "copper-orchid beacon" >/dev/null
curl --fail --silent --show-error --header "Host: localhost" \
    "$base_url/search?pattern=copper-orchid&books.name=tangleark_fixture" \
    | grep -F "TangleArk Offline Fixture" >/dev/null
echo "browse and full-text search passed"

# The fixture has no Vector stylesheet. Only the wrapper should return CSS.
layout_url="$base_url/content/tangleark_fixture/_res_/vector-2022.css"
curl --fail --silent --show-error --header "Host: $content_hostname:$host_port" \
    "$layout_url" >"$smoke_root/layout.css"
grep -F '@import url("?ta-original=1")' "$smoke_root/layout.css" >/dev/null
curl --silent --show-error --header "Host: $content_hostname:$host_port" \
    "$layout_url?ta-original=1" >"$smoke_root/archive-response"
if grep -F '@import url("?ta-original=1")' "$smoke_root/archive-response" >/dev/null; then
    echo "Reader stylesheet recursively imports itself" >&2
    exit 1
fi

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
