#!/usr/bin/env bash
# Real smoke test. Use only a disposable checkout and its private Compose project.
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ -e .local/docker/db.env ]]; then
    echo "Docker smoke test needs a fresh checkout without an existing Docker setup." >&2
    exit 2
fi
export COMPOSE_PROJECT_NAME="idp-docker-smoke-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
export IDP_DOCKER_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
export IDP_DOCKER_BUILD=1
export IDP_DOCKER_IMAGE="rust-embedded-idp-smoke:local"
test_dir="$(mktemp -d)"
cleanup() {
    status=$?
    if [[ "$status" -ne 0 ]]; then
        docker compose -f compose.yaml ps -a || true
    fi
    if ! docker compose -f compose.yaml down -v --remove-orphans >/dev/null 2>&1; then
        status=1
    fi
    rm -rf -- "$test_dir"
    rm -f -- .local/docker/db.env
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# Synthetic credentials stay in memory and stdin rather than shell arguments.
email=docker-smoke@example.test
password=DockerSmoke-only-fixture-218
printf '%s\n' "$password" | scripts/docker_quickstart.sh "$email"
db_container="$(docker compose -f compose.yaml ps -q db)"
[[ -n "$db_container" ]]
docker inspect --format '{{json .HostConfig.PortBindings}}' "$db_container" \
    | python3 -c 'import json,sys; assert not json.load(sys.stdin), "PostgreSQL must not publish a host port"'
verify() {
    IDP_SMOKE_PASSWORD="$password" python3 - "$email" "$test_dir/jwks.json" "$1" <<'PY'
import json
import os
import pathlib
import re
import sys
import urllib.request

email, key_path, phase = sys.argv[1:]
origin = f"http://127.0.0.1:{os.environ['IDP_DOCKER_PORT']}"

def fetch(path, payload=None):
    headers = {}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers = {
            "Content-Type": "application/json",
            "Origin": origin,
            "X-Embedded-Idp-Browser": "1",
        }
    return urllib.request.urlopen(
        urllib.request.Request(origin + path, data=data, headers=headers), timeout=10
    )

with fetch("/readyz") as response:
    assert response.status == 200
with fetch("/") as response:
    html = response.read().decode()
    script = re.search(r'<script\b[^>]+src="(/assets/[^"]+\.js)"', html)
    assert script, "Vite management script missing from container"
with fetch(script.group(1)) as response:
    assert response.status == 200 and response.read(1)
with fetch("/.well-known/openid-configuration") as response:
    assert json.load(response)["issuer"] == origin
with fetch("/oidc/jwks") as response:
    keys = json.load(response)["keys"]
    assert keys and keys[0]["kty"] == "RSA"
file = pathlib.Path(key_path)
if phase == "before":
    file.write_text(json.dumps(keys))
else:
    assert json.loads(file.read_text()) == keys, "signing identity changed after restart"
with fetch("/api/admin/auth/browser/login", {
    "email": email, "password": os.environ["IDP_SMOKE_PASSWORD"]
}) as response:
    assert response.status == 200
    session = json.load(response)
    assert session["session"]["session_id"]
    assert "HttpOnly" in response.headers["Set-Cookie"]
print(f"PASS Docker quickstart: {phase} restart (ready, UI, issuer, keys, administrator login)")
PY
}
verify before
docker compose -f compose.yaml down
docker compose -f compose.yaml up -d --wait --wait-timeout 90
verify after
