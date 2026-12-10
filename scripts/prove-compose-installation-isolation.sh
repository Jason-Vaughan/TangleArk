#!/bin/sh
set -eu

live_project=${1:-}
demo_project=${2:-}
demo_env=${3:-}
demo_compose=${4:-}
if [ -z "$live_project" ] || [ -z "$demo_project" ] || [ -z "$demo_env" ] || [ -z "$demo_compose" ]; then
  echo "usage: $0 LIVE_PROJECT DISTINCT_DEMO_PROJECT DEMO_ENV DEMO_COMPOSE" >&2
  exit 2
fi
test "$live_project" != "$demo_project"

temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT HUP INT TERM
live_ids_before="$temporary/live-ids-before"
live_ids_after="$temporary/live-ids-after"
live_shape_before="$temporary/live-shape-before"
live_shape_after="$temporary/live-shape-after"

docker ps -aq --filter "label=com.docker.compose.project=$live_project" | sort >"$live_ids_before"
test -s "$live_ids_before"
while IFS= read -r container; do
  docker inspect --format '{{json .Id}} {{json .Config}} {{json .Mounts}}' "$container"
done <"$live_ids_before" >"$live_shape_before"

compose() {
  docker compose --project-name "$demo_project" --env-file "$demo_env" \
    --file "$demo_compose" --project-directory "$(dirname "$demo_compose")" "$@"
}
compose config --quiet
compose up -d --wait --pull never
demo_ids=$(docker ps -aq --filter "label=com.docker.compose.project=$demo_project")
test -n "$demo_ids"
for container in $demo_ids; do
  test "$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project" }}' "$container")" = "$demo_project"
done

docker ps -aq --filter "label=com.docker.compose.project=$live_project" | sort >"$live_ids_after"
while IFS= read -r container; do
  docker inspect --format '{{json .Id}} {{json .Config}} {{json .Mounts}}' "$container"
done <"$live_ids_after" >"$live_shape_after"
cmp "$live_ids_before" "$live_ids_after"
cmp "$live_shape_before" "$live_shape_after"
printf '%s\n' "distinct Compose project proved; live IDs/config/mounts unchanged"
