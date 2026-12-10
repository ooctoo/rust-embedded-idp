#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

build_from_source="${IDP_DOCKER_BUILD:-0}"
if [[ "${1:-}" == "--build" ]]; then
    build_from_source=1
    shift
fi
if [[ $# != 1 || -z "$1" ]]; then
    echo "Usage: scripts/docker_quickstart.sh [--build] ADMIN_EMAIL (password prompted, or one line on stdin)" >&2
    exit 2
fi
docker compose -f compose.yaml version >/dev/null
config=.local/docker/db.env
mkdir -p -- .local/docker
if [[ ! -e "$config" ]]; then
    tmp="$(mktemp "${config}.tmp.XXXXXX")"
    trap 'rm -f -- "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    db_password="$(LC_ALL=C od -An -N32 -v -tx1 /dev/urandom | tr -d '[:space:]')"
    [[ "$db_password" =~ ^[a-f0-9]{64}$ ]]
    printf 'POSTGRES_PASSWORD=%s\n' "$db_password" > "$tmp"
    unset db_password
    # A second setup must not replace the database's initial password.
    ln "$tmp" "$config" || [[ -s "$config" ]]
    rm -f -- "$tmp"
    trap - EXIT HUP INT TERM
fi

if [[ "$build_from_source" == "1" ]]; then
    docker compose -f compose.yaml build idp </dev/null
else
    docker compose -f compose.yaml pull idp </dev/null
fi
docker compose -f compose.yaml up -d --wait --wait-timeout 90 db </dev/null
if [[ -t 0 ]]; then
    printf 'Choose the platform administrator password: ' >&2
    IFS= read -rs admin_password
    printf '\n' >&2
    printf '%s\n' "$admin_password" | docker compose -f compose.yaml run --rm -T --no-deps idp bootstrap "$1"
    unset admin_password
else
    docker compose -f compose.yaml run --rm -T --no-deps idp bootstrap "$1"
fi
docker compose -f compose.yaml up -d --wait --wait-timeout 90 idp </dev/null
echo "Open the local platform console at http://127.0.0.1:${IDP_DOCKER_PORT:-9200}/"
