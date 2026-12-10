#!/bin/sh
set -eu

version=${1:-}
mode=${2:-}
if ! printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$'; then
  echo "usage: $0 vMAJOR.MINOR.PATCH[-rc.N] [--candidate]" >&2
  exit 2
fi
if [ -n "$mode" ] && [ "$mode" != "--candidate" ]; then
  echo "usage: $0 vMAJOR.MINOR.PATCH[-rc.N] [--candidate]" >&2
  exit 2
fi

root=$(git rev-parse --show-toplevel)
cd "$root"
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "tracked files are modified; refusing release bundle" >&2
  exit 1
fi

archive_ref=HEAD
if [ "$mode" != "--candidate" ]; then
  # A branch may reuse the version string. Only refs/tags/$version is a release.
  tag_ref="refs/tags/$version"
  if ! tag_commit=$(git rev-parse --verify "$tag_ref^{commit}" 2>/dev/null); then
    if git show-ref --verify --quiet "refs/heads/$version"; then
      echo "release tag does not exist: $version (branch refs/heads/$version is not a release tag)" >&2
    else
      echo "release tag does not exist: $version" >&2
    fi
    exit 1
  fi
  head_commit=$(git rev-parse HEAD)
  if [ "$tag_commit" != "$head_commit" ]; then
    echo "release tag $version does not point at HEAD $head_commit" >&2
    exit 1
  fi
  # Archive the commit captured above. The tag ref can move before git archive.
  archive_ref=$tag_commit
fi

name="tangleark-$version"
mkdir -p dist
# Drop tracked .tangleclaw metadata from the published archive. The commit tree
# SHA still names the full tree; provenance records this exclusion separately.
git archive --format=tar.gz --prefix="$name/" --output="dist/$name.tar.gz" \
  "$archive_ref" -- . ":(exclude).tangleclaw"
(
  cd dist
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$name.tar.gz" >"$name.tar.gz.sha256"
  else
    shasum -a 256 "$name.tar.gz" >"$name.tar.gz.sha256"
  fi
)
echo "$root/dist/$name.tar.gz"
