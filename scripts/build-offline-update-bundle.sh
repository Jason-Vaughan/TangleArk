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
  download_root=$(mktemp -d "${TMPDIR:-/tmp}/tangleark-pip-$python_version.XXXXXX")
  target_python=$(uv --directory "$download_root" python find \
    --no-project --managed-python --no-python-downloads "$python_version")
  download_environment="$download_root/venv"
  "$target_python" -m venv "$download_environment"
  "$download_environment/bin/python" -m pip download --require-hashes --only-binary=:all: \
    --platform manylinux2014_x86_64 --implementation cp \
    --python-version "$python_version" --abi "cp3${python_version#3.}" \
    --dest "$bundle/wheels" --requirement "$requirements"
  rm -rf "$download_root"
done

# Save each digest-pinned image separately so the signed manifest can reject
# missing, substituted, or extra payloads deterministically.
images_tsv="$bundle/.images.tsv"
python3 - deploy/compose.yaml "$images_tsv" <<'PY'
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
images = re.findall(r"^\s*image:\s*([^\s]+)\s*$", text, re.MULTILINE)
if not images or any("@sha256:" not in image for image in images):
    raise SystemExit("Compose images must all be digest pinned")
path = pathlib.Path(sys.argv[2])
path.write_text("".join(f"images/image-{index}.tar\t{image}\n" for index, image in enumerate(images, 1)), encoding="utf-8")
PY
while IFS="$(printf '\t')" read -r relative image; do
  docker pull --platform linux/amd64 "$image"
  test "$(docker image inspect --format '{{.Architecture}}' "$image")" = amd64 || {
    echo "offline-update image is not amd64: $image" >&2
    exit 1
  }
  docker image save --output "$bundle/$relative" "$image"
done < "$images_tsv"

python3 - "$bundle" "$tag" "$images_tsv" <<'PY'
import hashlib
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
tag = sys.argv[2]
identities = {}
for line in pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").splitlines():
    path, identity = line.split("\t", 1)
    identities[path] = identity
roles = {
    "requirements.lock": "requirements",
    f"tangleark-{tag}.tar.gz": "archive",
    f"tangleark-{tag}.tar.gz.sha256": "checksum",
    f"tangleark-{tag}.provenance.json": "provenance",
}
files = []
for path in sorted(item for item in root.rglob("*") if item.is_file() and item.name != ".images.tsv"):
    relative = path.relative_to(root).as_posix()
    role = roles.get(relative, "wheel" if relative.startswith("wheels/") else "image")
    data = path.read_bytes()
    entry = {"path": relative, "role": role, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    if role == "image":
        entry["identity"] = identities[relative]
    files.append(entry)
manifest = {
    "schema": "tangleark.offline-update-bundle/1",
    "tag": tag,
    "architecture": "amd64",
    "files": files,
}
(root / "offline-bundle.manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
rm "$images_tsv"

manifest_sha=$(python3 - "$bundle/offline-bundle.manifest.json" <<'PY'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)
printf '%s\n' "TangleArk-Offline-Manifest-SHA256: $manifest_sha"
