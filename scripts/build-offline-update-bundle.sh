#!/bin/sh
set -eu

tag=${1:-}
mode=${2:-}
case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "usage: $0 vMAJOR.MINOR.PATCH [--candidate]" >&2; exit 2 ;;
esac
if [ -n "$mode" ] && [ "$mode" != "--candidate" ]; then
  echo "usage: $0 vMAJOR.MINOR.PATCH [--candidate]" >&2
  exit 2
fi

root=$(git rev-parse --show-toplevel)
cd "$root"
test "$(uname -m)" = x86_64 || {
  echo "offline-update bundle production currently supports x86_64/amd64 only" >&2
  exit 1
}
name="tangleark-$tag"
bundle="dist/$name-offline"
archive="dist/$name.tar.gz"
checksum="$archive.sha256"
provenance="dist/$name.provenance.json"
for required in "$archive" "$checksum" "$provenance"; do
  test -f "$required" || { echo "missing release evidence: $required" >&2; exit 1; }
done
rm -rf "$bundle"
mkdir -p "$bundle/wheels" "$bundle/images"
cp "$archive" "$checksum" "$provenance" "$bundle/"

# The wheelhouse is resolved from the exact lock, with hashes enforced by pip.
requirements="$bundle/requirements.lock"
uv export --locked --no-dev --group offline-build --no-emit-project --format requirements-txt \
  --output-file "$requirements"
for python_version in 3.11 3.12 3.13 3.14; do
  target_python=$(uv python find --no-project --managed-python --no-python-downloads \
    "$python_version")
  download_environment="$bundle/.pip-download-$python_version"
  rm -rf "$download_environment"
  "$target_python" -m venv "$download_environment"
  "$download_environment/bin/python" -m pip download --require-hashes --only-binary=:all: \
    --platform manylinux2014_x86_64 --implementation cp \
    --python-version "$python_version" --abi "cp3${python_version#3.}" \
    --dest "$bundle/wheels" --requirement "$requirements"
  rm -rf "$download_environment"
done

# Save each digest-pinned image separately so the signed manifest can reject
# missing, substituted, or extra payloads deterministically.
images_tsv="$bundle/.images.tsv"
compose_json="$bundle/.compose.json"
offline_compose_json="$bundle/.compose.offline.json"
docker compose --file deploy/compose.yaml config --format json >"$compose_json"
docker compose --file deploy/compose.yaml --file deploy/compose.offline.yaml \
  config --format json >"$offline_compose_json"
python3 - "$compose_json" "$offline_compose_json" "$images_tsv" <<'PY'
import json
import pathlib
import re
import sys

base_document = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
offline_document = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
services = base_document.get("services") if isinstance(base_document, dict) else None
offline_services = (
    offline_document.get("services") if isinstance(offline_document, dict) else None
)
images = {
    service: value.get("image")
    for service, value in services.items()
    if isinstance(service, str) and isinstance(value, dict)
} if isinstance(services, dict) else {}
offline_ids = {
    service: value.get("image")
    for service, value in offline_services.items()
    if isinstance(service, str) and isinstance(value, dict)
} if isinstance(offline_services, dict) else {}
if not images or any(
    not isinstance(image, str)
    or re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", image) is None
    for image in images.values()
):
    raise SystemExit("Compose images must all be digest pinned")
if set(offline_ids) != set(images) or any(
    not isinstance(image_id, str)
    or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None
    for image_id in offline_ids.values()
):
    raise SystemExit("reviewed offline Compose IDs must exactly cover the base services")
path = pathlib.Path(sys.argv[3])
path.write_text(
    "".join(
        f"images/image-{index}.tar\t{service}\t{images[service]}\t{offline_ids[service]}\n"
        for index, service in enumerate(sorted(images), 1)
    ),
    encoding="utf-8",
)
PY
resolved_tsv="$bundle/.images.resolved.tsv"
: >"$resolved_tsv"
while IFS="$(printf '\t')" read -r relative service image expected_id; do
  docker pull --platform linux/amd64 "$image"
  test "$(docker image inspect --format '{{.Architecture}}' "$image")" = amd64 || {
    echo "offline-update image is not amd64: $image" >&2
    exit 1
  }
  docker image inspect --format '{{json .RepoDigests}}' "$image" |
    python3 -c 'import json, sys; expected=sys.argv[1]; values=json.load(sys.stdin); raise SystemExit(0 if expected in values else "pulled image does not retain its exact digest identity")' "$image"
  image_id=$(docker image inspect --format '{{.Id}}' "$image")
  test "$image_id" = "$expected_id" || {
    echo "pulled image config ID does not match deploy/compose.offline.yaml: $image" >&2
    exit 1
  }
  docker image save --output "$bundle/$relative" "$image_id"
  printf '%s\t%s\t%s\t%s\n' "$relative" "$service" "$image" "$image_id" >>"$resolved_tsv"
done < "$images_tsv"

python3 - "$bundle" "$tag" "$resolved_tsv" <<'PY'
import hashlib
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
tag = sys.argv[2]
identities = {}
for line in pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").splitlines():
    path, service, identity, image_id = line.split("\t")
    identities[path] = (service, identity, image_id)
roles = {
    "requirements.lock": "requirements",
    f"tangleark-{tag}.tar.gz": "archive",
    f"tangleark-{tag}.tar.gz.sha256": "checksum",
    f"tangleark-{tag}.provenance.json": "provenance",
}
files = []
temporary = {
    ".compose.json",
    ".compose.offline.json",
    ".images.tsv",
    ".images.resolved.tsv",
}
for path in sorted(
    item for item in root.rglob("*") if item.is_file() and item.name not in temporary
):
    relative = path.relative_to(root).as_posix()
    role = roles.get(relative, "wheel" if relative.startswith("wheels/") else "image")
    data = path.read_bytes()
    entry = {"path": relative, "role": role, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    if role == "image":
        entry["service"], entry["identity"], entry["image_id"] = identities[relative]
    files.append(entry)
manifest = {
    "schema": "tangleark.offline-update-bundle/2",
    "tag": tag,
    "architecture": "amd64",
    "files": files,
}
(root / "offline-bundle.manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
rm "$compose_json" "$offline_compose_json" "$images_tsv" "$resolved_tsv"

manifest_sha=$(python3 - "$bundle/offline-bundle.manifest.json" <<'PY'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)
printf '%s\n' "TangleArk-Offline-Manifest-SHA256: $manifest_sha"
