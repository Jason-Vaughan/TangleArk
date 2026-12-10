#!/bin/sh
# Installs a pinned, publisher-authenticated restic binary for CI's real-tool
# backup tests. Never falls back to `brew install restic` or any other
# unauthenticated source: a checksum match alone proves byte integrity, not
# that the bytes came from restic's maintainer, so this verifies a GPG
# signature from a pinned key fingerprint before trusting any checksum.
#
# Residual trust boundary: this script still runs on a GitHub-hosted runner
# image (see RESTIC_AUTH_RUNNER_IMAGE_NOTE below); that host supply chain is
# not authenticated here and is a separate, documented residual risk.
#
# Publication (the cache asset and the output binary) is delegated to
# restic-safe-publish.py, which walks to the destination directory with
# O_NOFOLLOW relative to each directory's own file descriptor rather than
# re-resolving a pathname at every step, and publishes through a held-open
# descriptor with a post-publish digest check. See that script's own
# module docstring for the honest limit of what descriptor-relative
# operations can and cannot guarantee on POSIX.
set -eu

RESTIC_AUTH_RUNNER_IMAGE_NOTE="CI should pin a named macOS image (e.g. macos-26) rather than macos-latest; the runner image itself is an unauthenticated residual trust boundary this script does not cover."

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

# The trust anchor (version, pinned fingerprint, key file, base URL) only
# ever comes from caller-supplied env vars when RESTIC_AUTH_ALLOW_TEST_OVERRIDES
# is explicitly "1". Without it, ambient RESTIC_AUTH_VERSION/etc. left over
# from an unrelated step, a polluted runner environment, or a copy-pasted
# invocation cannot silently change what this script authenticates against
# in a production (CI) invocation -- only an invocation that opts in, as the
# test suite does, can override the pin.
if [ "${RESTIC_AUTH_ALLOW_TEST_OVERRIDES:-}" = "1" ]; then
    version=${RESTIC_AUTH_VERSION:-0.20.0}
    pinned_fingerprint=${RESTIC_AUTH_PINNED_FINGERPRINT:-CF8F18F2844575973F79D4E191A6868BD3F7A907}
    key_file=${RESTIC_AUTH_KEY_FILE:-"$script_dir/restic-release-signing-key.asc"}
    base_url=${RESTIC_AUTH_BASE_URL:-"https://github.com/restic/restic/releases/download/v$version"}
else
    version=0.20.0
    pinned_fingerprint=CF8F18F2844575973F79D4E191A6868BD3F7A907
    key_file="$script_dir/restic-release-signing-key.asc"
    base_url="https://github.com/restic/restic/releases/download/v$version"
fi
cache_dir=${RESTIC_AUTH_CACHE_DIR:-"${XDG_CACHE_HOME:-$HOME/.cache}/tangleark/restic"}
out_dir=${RESTIC_AUTH_OUT_DIR:-"$cache_dir/bin"}

# version is interpolated into a URL, a filename, and a grep pattern below,
# so a stray "/", "..", space, or regex/shell metacharacter in it could
# redirect a path or change what a pattern matches. Keep it to a plain
# dotted-identifier shape.
case "$version" in
    "")
        echo "restic-auth: version is empty; refusing" >&2
        exit 1
        ;;
    -*)
        echo "restic-auth: version '$version' must not start with '-'; refusing" >&2
        exit 1
        ;;
    *[!0-9A-Za-z._-]*)
        echo "restic-auth: version '$version' contains disallowed characters; refusing" >&2
        exit 1
        ;;
esac

if [ ! -f "$key_file" ]; then
    echo "restic-auth: pinned key file not found: $key_file" >&2
    exit 1
fi

# A symlinked cache/output directory itself would be an obviously broken
# invocation -- fail fast and cheaply here before doing any network/GPG
# work. restic-safe-publish.py performs the real, stronger validation
# (every ancestor component, not just this leaf) when it is actually
# invoked further down.
reject_unsafe_dir() {
    path="$1"
    if [ -L "$path" ]; then
        echo "restic-auth: $path is a symlink; refusing" >&2
        exit 1
    fi
    if [ -e "$path" ] && [ ! -d "$path" ]; then
        echo "restic-auth: $path exists and is not a plain directory; refusing" >&2
        exit 1
    fi
}

reject_unsafe_dir "$cache_dir"
reject_unsafe_dir "$out_dir"

restic_safe_publish="$script_dir/restic-safe-publish.py"
if [ ! -x "$restic_safe_publish" ]; then
    echo "restic-auth: missing publication helper: $restic_safe_publish" >&2
    exit 1
fi

os_name=$(uname -s | tr '[:upper:]' '[:lower:]')
arch_name=$(uname -m)
case "$arch_name" in
    x86_64) arch_name=amd64 ;;
    arm64|aarch64) arch_name=arm64 ;;
    *)
        echo "restic-auth: unsupported architecture: $arch_name" >&2
        exit 1
        ;;
esac
asset="restic_${version}_${os_name}_${arch_name}.bz2"

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/restic-auth.XXXXXX")
gnupg_home=$(mktemp -d "${TMPDIR:-/tmp}/restic-auth-gnupg.XXXXXX")
cleanup() {
    rm -rf "$work_dir" "$gnupg_home"
}
trap cleanup EXIT HUP INT TERM

export GNUPGHOME="$gnupg_home"
chmod 700 "$gnupg_home"

echo "restic-auth: importing pinned signing key from $key_file" >&2
if ! gpg --batch --quiet --import "$key_file" >"$work_dir/import.log" 2>&1; then
    cat "$work_dir/import.log" >&2
    echo "restic-auth: failed to import pinned key" >&2
    exit 1
fi

imported_fingerprint=$(gpg --batch --list-keys --with-colons 2>/dev/null \
    | awk -F: '$1=="pub"{p=1;next} $1=="sub"{p=0;next} $1=="fpr" && p==1 {print $10; p=0}')
fingerprint_count=$(printf '%s\n' "$imported_fingerprint" | grep -c .)
if [ "$fingerprint_count" -ne 1 ]; then
    echo "restic-auth: expected exactly one imported key, found $fingerprint_count; refusing" >&2
    exit 1
fi
if [ "$imported_fingerprint" != "$pinned_fingerprint" ]; then
    echo "restic-auth: imported key fingerprint $imported_fingerprint does not match pinned fingerprint $pinned_fingerprint; refusing" >&2
    exit 1
fi

echo "restic-auth: fetching authenticated checksums for restic $version" >&2
curl --fail --silent --show-error --location --output "$work_dir/SHA256SUMS" \
    "$base_url/SHA256SUMS"
curl --fail --silent --show-error --location --output "$work_dir/SHA256SUMS.asc" \
    "$base_url/SHA256SUMS.asc"

# --status-fd gives machine-readable records on a dedicated stream instead of
# gpg's human-readable (locale-dependent, format-not-guaranteed) diagnostics,
# which this script never parses. Exactly one VALIDSIG is required, with no
# other signature-status record present, and either its signing-key or
# primary-key fingerprint field must equal the pinned fingerprint exactly.
if ! gpg --batch --status-fd 1 --verify "$work_dir/SHA256SUMS.asc" "$work_dir/SHA256SUMS" \
        >"$work_dir/verify.status" 2>"$work_dir/verify.human"; then
    cat "$work_dir/verify.human" >&2
    echo "restic-auth: signature verification failed; refusing unauthenticated checksums" >&2
    exit 1
fi
if grep -Eq '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|KEYREVOKED|KEYEXPIRED|NO_PUBKEY) ' \
        "$work_dir/verify.status"; then
    cat "$work_dir/verify.status" >&2
    echo "restic-auth: unexpected negative signature status present; refusing" >&2
    exit 1
fi
validsig_count=$(grep -c '^\[GNUPG:\] VALIDSIG ' "$work_dir/verify.status" || true)
if [ "$validsig_count" -ne 1 ]; then
    cat "$work_dir/verify.status" >&2
    echo "restic-auth: expected exactly one VALIDSIG status record, found $validsig_count; refusing" >&2
    exit 1
fi
validsig_line=$(grep '^\[GNUPG:\] VALIDSIG ' "$work_dir/verify.status")
signing_fingerprint=$(printf '%s\n' "$validsig_line" | awk '{print $3}')
primary_fingerprint=$(printf '%s\n' "$validsig_line" | awk '{print $12}')
if [ "$signing_fingerprint" != "$pinned_fingerprint" ] && [ "$primary_fingerprint" != "$pinned_fingerprint" ]; then
    cat "$work_dir/verify.status" >&2
    echo "restic-auth: VALIDSIG fingerprint does not match pinned fingerprint $pinned_fingerprint; refusing" >&2
    exit 1
fi
echo "restic-auth: SHA256SUMS authenticated against $pinned_fingerprint" >&2

expected_digest=$(grep " $asset\$" "$work_dir/SHA256SUMS" | awk '{print $1}' || true)
digest_line_count=$(printf '%s\n' "$expected_digest" | grep -c . || true)
if [ "$digest_line_count" -ne 1 ]; then
    echo "restic-auth: expected exactly one authenticated checksum entry for $asset, found $digest_line_count; refusing" >&2
    exit 1
fi
if ! printf '%s\n' "$expected_digest" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "restic-auth: authenticated checksum for $asset is not exactly one lowercase 64-hex digest; refusing" >&2
    exit 1
fi

# Only the compressed asset is ever cached, and only once it, its
# decompression, and its reported version have all been validated below --
# never before. Reuse re-validates the cached bytes against this run's
# freshly authenticated expected_digest -- never against a locally written
# sidecar -- so an attacker able to write into the cache directory cannot
# plant a forged binary by also forging a sidecar: there is no sidecar, and
# the only root of trust is the signed checksum this run just re-verified.
#
# A cache hit is read exactly once: the shared cached_asset path is copied
# into a private work_dir file in a single operation, that private copy is
# hashed, and -- if and only if the hash matches -- every later step
# (decompression, version probe) reads that same private copy, never the
# shared path again. Hashing cached_asset in place and separately reopening
# it later for decompression would leave a check-then-use window in which
# the shared path's content could be swapped between the two opens; copying
# once up front and working only from the private copy closes that window.
final_dir="$cache_dir/restic-$version-$expected_digest"
cached_asset="$final_dir/$asset"
cache_candidate="$work_dir/cached-asset-candidate"

cache_hit=false
if [ -e "$cached_asset" ] && [ ! -L "$cached_asset" ]; then
    rm -f "$cache_candidate"
    if cp -- "$cached_asset" "$cache_candidate" 2>/dev/null \
            && [ "$(sha256_of "$cache_candidate")" = "$expected_digest" ]; then
        echo "restic-auth: reusing authenticated cached asset $cached_asset" >&2
        asset_path="$cache_candidate"
        needs_cache_publish=false
        cache_hit=true
    fi
fi

if [ "$cache_hit" != true ]; then
    # No pathname-recursive delete of final_dir here: it is derived from
    # caller-supplied cache_dir, and rm -rf on it would recursively follow
    # whatever that pathname resolves to at this exact moment -- a symlinked
    # or replaced ancestor could redirect it well outside the cache tree.
    # Nothing needs to be removed first: restic-safe-publish.py's publish
    # step below authenticates the fresh download on its own merits and
    # atomically replaces the asset entry by name, so any stale or wrong
    # content already there is safely overwritten, never trusted meanwhile.
    if [ -e "$final_dir" ]; then
        echo "restic-auth: cached asset failed authenticated digest recheck; re-fetching" >&2
    fi
    echo "restic-auth: downloading $asset" >&2
    curl --fail --silent --show-error --location --output "$work_dir/$asset" \
        "$base_url/$asset"

    actual_digest=$(sha256_of "$work_dir/$asset")
    if [ "$actual_digest" != "$expected_digest" ]; then
        echo "restic-auth: digest mismatch for $asset (expected $expected_digest, got $actual_digest); refusing" >&2
        exit 1
    fi
    echo "restic-auth: digest verified for $asset" >&2
    asset_path="$work_dir/$asset"
    needs_cache_publish=true
fi

bunzip2 -k -c "$asset_path" >"$work_dir/restic"
chmod +x "$work_dir/restic"

version_output=$("$work_dir/restic" version 2>/dev/null) || {
    echo "restic-auth: installed binary failed to execute; refusing" >&2
    exit 1
}
installed_version=$(printf '%s\n' "$version_output" | awk '{print $2; exit}')
if [ "$installed_version" != "$version" ]; then
    echo "restic-auth: installed binary reports version '$installed_version', expected pinned version '$version'; refusing" >&2
    exit 1
fi
echo "restic-auth: confirmed installed binary reports pinned version $version" >&2

if [ "$needs_cache_publish" = true ]; then
    final_dir_name="restic-$version-$expected_digest"
    if "$restic_safe_publish" publish-cache \
            --source "$asset_path" --cache-dir "$cache_dir" \
            --digest-dir "$final_dir_name" --name "$asset"; then
        echo "restic-auth: published authenticated asset to cache" >&2
    else
        echo "restic-auth: cache publication failed or detected a substitution; continuing without persisting to cache" >&2
    fi
fi

reject_unsafe_dir "$out_dir"
if ! "$restic_safe_publish" publish-output \
        --source "$work_dir/restic" --dest-dir "$out_dir" --name restic; then
    echo "restic-auth: output publication failed or detected a substitution; refusing" >&2
    exit 1
fi
echo "restic-auth: installed restic $version (asset digest $expected_digest) to $out_dir/restic" >&2
echo "$out_dir"
