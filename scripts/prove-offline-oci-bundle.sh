#!/bin/sh
set -eu

offline=${1:-}
source_root=${2:-}
dind_image=${TANGLEARK_DIND_IMAGE:-}
if [ -z "$offline" ] || [ -z "$source_root" ] || [ -z "$dind_image" ]; then
  echo "usage: TANGLEARK_DIND_IMAGE=IMAGE $0 OFFLINE_DIRECTORY EXTRACTED_SOURCE" >&2
  exit 2
fi
test -f "$offline/offline-bundle.manifest.json"
test -f "$source_root/deploy/compose.yaml"

temporary=$(mktemp -d)
daemon_root=/tangleark-proof
name="tangleark-offline-proof-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM
mkdir "$temporary/socket" "$temporary/archive" "$temporary/status"
cp "$source_root/tests/fixtures/tangleark_fixture.zim" "$temporary/archive/fixture.zim"
cat >"$temporary/deploy.env" <<EOF
TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE=127.0.0.1
TANGLEARK_PORT=18080
TANGLEARK_HOSTNAME=localhost
TANGLEARK_ARCHIVE_PATH=$daemon_root/archive
TANGLEARK_STAGING_PATH=$daemon_root/staging
TANGLEARK_STATUS_PATH=$daemon_root/status
TANGLEARK_COMPOSE_PROJECT=tangleark-offline-proof
EOF

docker pull "$dind_image"
docker run --detach --privileged --network none --name "$name" \
  --volume "$temporary:$daemon_root" \
  --volume "$source_root:$source_root:ro" \
  "$dind_image" dockerd --host="unix://$daemon_root/socket/docker.sock" --storage-driver=vfs \
  >"$temporary/container-id"
socket="unix://$temporary/socket/docker.sock"
attempt=0
until DOCKER_HOST="$socket" docker info >/dev/null 2>&1; do
  if [ -S "$temporary/socket/docker.sock" ]; then
    sudo chmod 0666 "$temporary/socket/docker.sock"
  fi
  attempt=$((attempt + 1))
  test "$attempt" -lt 60 || { docker logs "$name"; exit 1; }
  sleep 1
done

python3 - "$offline" >"$temporary/images" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
manifest = json.loads((root / "offline-bundle.manifest.json").read_text(encoding="utf-8"))
images = sorted(entry["path"] for entry in manifest["files"] if entry.get("role") == "image")
if not images or any(not path.startswith("images/") or not path.endswith(".tar") for path in images):
    raise SystemExit("manifest has no safe OCI image archive list")
actual = sorted(path.relative_to(root).as_posix() for path in (root / "images").glob("*.tar"))
if images != actual:
    raise SystemExit("manifest-declared OCI archives do not equal the bundle payload")
print("\n".join(str(root / path) for path in images))
PY
test -s "$temporary/images"
while IFS= read -r image; do
  DOCKER_HOST="$socket" docker image load --input "$image"
done <"$temporary/images"

compose() {
  DOCKER_HOST="$socket" docker compose \
    --project-name tangleark-offline-proof \
    --env-file "$temporary/deploy.env" \
    --file "$source_root/deploy/compose.yaml" \
    --project-directory "$source_root/deploy" "$@"
}
compose config --quiet
compose up --detach --wait --pull never
test "$(compose ps --status running --services | sort)" = "$(printf '%s\n' caddy kiwix)"
containers=$(DOCKER_HOST="$socket" docker ps --quiet \
  --filter label=com.docker.compose.project=tangleark-offline-proof)
test -n "$containers"
for container in $containers; do
  test "$(DOCKER_HOST="$socket" docker inspect --format '{{.State.Health.Status}}' "$container")" = healthy
done
compose down --volumes
printf '%s\n' "clean networkless daemon loaded the offline OCI payload and Compose used --pull never"
