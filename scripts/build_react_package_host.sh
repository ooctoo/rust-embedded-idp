#!/usr/bin/env bash
# Pack and install the SDK in a new project with its own lock, outside this repo.
set -euo pipefail
if [[ $# != 1 || "$1" != /* || -e "$1" || -L "$1" ]]; then
  echo "usage: $0 ABSOLUTE_NEW_OUTPUT_DIRECTORY (build web first)" >&2
  exit 2
fi
output="$1"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixture="$root/examples/react-package-host"
host="$(mktemp -d /tmp/idp-package-host.XXXXXXXX)"
trap 'rm -rf -- "$host"' EXIT
cp "$fixture"/{package.json,pnpm-lock.yaml,consumer.tsx,tsconfig.json,smoke.mjs} "$host/"
cp "$root/web/embedded/tenant-member-demo"/{index.html,main.jsx} "$host/"
archive="$(npm pack --ignore-scripts --quiet --pack-destination "$host" "$root/web/embedded")"
pnpm --dir "$host" install --frozen-lockfile --ignore-scripts
# Only the archive is new; reuse the fixture's locked peer dependency graph.
pnpm --dir "$host" add --offline --ignore-scripts "./$archive"
pnpm --dir "$host" exec tsc -p tsconfig.json
node "$host/smoke.mjs"
pnpm --dir "$host" exec vite build --base /__idp-embedded-demo/ --outDir "$output"
