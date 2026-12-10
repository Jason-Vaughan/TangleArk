#!/bin/sh
set -eu

scope=user
if [ "${1:-}" = "--system" ]; then
  scope=system
  shift
fi
root=${1:-"$HOME/.local/share/tangleark-sandbox-proof"}
managed="$root/tangleark-managed"
unrelated="$root/unrelated-user-units"
mkdir -p "$managed" "$unrelated"
printf '%s\n' old >"$managed/tangleark-manager.service"
printf '%s\n' protected >"$unrelated/other.service"

if [ "$scope" = system ]; then
  set -- sudo systemd-run
else
  set -- systemd-run --user
fi
"$@" --quiet --wait --pipe --collect \
  --property=Type=oneshot \
  --property=ProtectSystem=strict \
  --property=ProtectHome=read-only \
  --property="ReadWritePaths=$managed" \
  /bin/sh -eu -c '
    managed=$1
    unrelated=$2
    temp="$managed/.tangleark-manager.service.proof"
    printf "%s\n" new >"$temp"
    mv "$temp" "$managed/tangleark-manager.service"
    denied="$unrelated/.other.service.proof"
    if printf "%s\n" hostile >"$denied" 2>/dev/null; then
      echo "sandbox unexpectedly wrote an unrelated unit" >&2
      exit 1
    fi
  ' proof "$managed" "$unrelated"

test "$(cat "$managed/tangleark-manager.service")" = new
test "$(cat "$unrelated/other.service")" = protected
test ! -e "$unrelated/.other.service.proof"
printf '%s\n' "systemd sandbox proved dedicated atomic replace and unrelated-unit denial"
