"""Disposable UI-B browser fixtures. Never reads repository .env files.

Build the Web app, embedded-idp-app and bootstrap_local_postgres example first.
Pass --image for an installed PostgreSQL 18 image; no image is pulled. The
returned state.json is owner-only and contains disposable test credentials.
"""
import argparse
import base64
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGET = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
BINARY = TARGET / "debug/embedded-idp-app"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--image", help="explicit installed PostgreSQL 18 image")
parser.add_argument("--borrow-database", action="store_true", help="use the disposable database supplied by the parent runner")
parser.add_argument("--isolated-cookies", action="store_true", help="distinct existing Cookie names for same-browser multi-port coexistence")
parser.add_argument("--cleanup", type=pathlib.Path, help="private state.json returned by this script")
args = parser.parse_args()


def cleanup(file):
    file = file.resolve()
    state = json.loads(file.read_text())
    directory = file.parent
    if (not directory.name.startswith("idp-ui-b-") or
            directory.parent != pathlib.Path(tempfile.gettempdir()).resolve() or
            pathlib.Path(state["dir"]).resolve() != directory or
            not re.fullmatch(r"idp-ui-b-[a-f0-9]+", state["fixture_id"] if state.get("borrowed_database") else state["container"])):
        raise ValueError("Not an owned disposable UI-B fixture")
    container_missing = True
    if not state.get("borrowed_database"):
        inspected = subprocess.run([
            "docker", "inspect", "--format", '{{index .Config.Labels "idp.ui-b.fixture"}}', state["container"]
        ], capture_output=True, text=True, timeout=10)
        container_missing = inspected.returncode != 0
        if container_missing:
            # Distinguish a confirmed absent container from a Docker outage. A
            # daemon failure here raises and retains the private recovery files.
            remaining = subprocess.check_output([
                "docker", "ps", "-aq", "--filter", "name=^/" + state["container"] + "$"
            ], text=True, timeout=10).strip()
            if remaining:
                raise ValueError("Could not verify the existing container ownership label")
        elif inspected.stdout.strip() != str(directory):
            raise ValueError("Container fixture ownership label does not match")
    for host in state["hosts"].values():
        config = pathlib.Path(host["config"]).resolve()
        if config.parent != directory:
            raise ValueError("Host configuration is outside the fixture directory")
        # On Linux a pidfd pins the process while its command is checked; it
        # prevents signalling a recycled PID. macOS retains the exact unique
        # config-path check and refuses ambiguous ownership.
        pidfd = None
        try:
            if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
                try:
                    pidfd = os.pidfd_open(host["pid"])
                except ProcessLookupError:
                    continue
            command = subprocess.run(["ps", "-p", str(host["pid"]), "-o", "command="],
                                     capture_output=True, text=True, timeout=2).stdout
            if not command:
                continue
            if str(BINARY) not in command or str(config) not in command:
                raise ValueError("Host PID has been reused; refusing to terminate it")
            try:
                if pidfd is not None:
                    signal.pidfd_send_signal(pidfd, signal.SIGTERM)
                else:
                    os.kill(host["pid"], signal.SIGTERM)
            except ProcessLookupError:
                pass
        finally:
            if pidfd is not None:
                os.close(pidfd)
    deadline = time.monotonic() + 10
    for host in state["hosts"].values():
        while True:
            command = subprocess.run(["ps", "-p", str(host["pid"]), "-o", "command="], capture_output=True, text=True, timeout=2).stdout
            if not command:
                break
            if str(BINARY) not in command or host["config"] not in command:
                raise ValueError("Host PID changed while waiting; fixture retained")
            if time.monotonic() >= deadline:
                raise TimeoutError("Host has not exited; fixture retained for inspection")
            time.sleep(.1)
    if not container_missing:
        subprocess.run(["docker", "rm", "-f", "-v", state["container"]], check=True, stdout=subprocess.DEVNULL, timeout=30)
    shutil.rmtree(directory)
    print("Cleaned UI-B hosts and private fixture files")


if args.cleanup:
    cleanup(args.cleanup)
    raise SystemExit()
if bool(args.image) == args.borrow_database:
    parser.error("choose either --image or --borrow-database")
if args.image:
    subprocess.run(["docker", "image", "inspect", args.image], check=True, stdout=subprocess.DEVNULL, timeout=30)
os.umask(0o077)
directory = pathlib.Path(tempfile.mkdtemp(prefix="idp-ui-b-")).resolve()
fixture_id = "idp-ui-b-" + uuid.uuid4().hex[:10]
container = os.environ["IDP_UI_PG_CONTAINER"] if args.borrow_database else fixture_id
password = "UiB-" + uuid.uuid4().hex + "aA!"
db_password = uuid.uuid4().hex
clean_env = {key: value for key, value in os.environ.items() if not key.startswith("EMBEDDED_IDP_")}
children = []


def journal():
    # Persist ownership before external effects and after each host starts so a
    # caller can recover partial preparation after cancellation or timeout.
    (directory / "state.json").write_text(json.dumps({
        "dir": str(directory), "container": container, "fixture_id": fixture_id, "borrowed_database": args.borrow_database,
        "hosts": {str(index): {"pid": child.pid, "config": str(child.args[-1])}
                  for index, child in enumerate(children)},
    }))


journal()


def run(command, env=None, input=None):
    result = subprocess.run(command, cwd=ROOT, env=env or clean_env, input=input, text=True, capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError("Fixture command failed: " + command[0] + "; " + result.stderr[-600:])
    return result.stdout.strip()


def start(mode, schema, label, policy, mount="/identity", ui="/console"):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = "http://127.0.0.1:" + str(port)
    config = {
        "version": 1,
        "runtime": {"tenancy_mode": mode, "bind_addr": "127.0.0.1:" + str(port), "issuer": origin,
                    "signing_key_file": "key.der", "signing_algorithm": "RS256", "postgres": {"connection": {
                        "uri_ref": {"env": "UI_B_DATABASE_URI"}, "schema_name": schema, "tls_mode": "disable"}},
                    "http": {"browser_origin": origin}},
        "management": {"login_entry": label, "client_id": "management-ui-b", "tenant_policy": policy,
                       "mount_prefix": mount, "browser": {"cookie_name": "idp_ui_b_" + label if args.isolated_cookies else "idp_ui_b"}, "ui": {"base_path": ui}},
        "business_entries": [],
    }
    file = directory / (label + ".json")
    file.write_text(json.dumps(config))
    if args.borrow_database and label in ("enabled", "disabled"):
        sql = f"select module_version from {schema}.access_state where singleton"
        inspect = ["docker", "exec", container, "psql", "-At", "-U", db_role, "-d", db_name, "-c", sql]
        if run(inspect) != "tenant_v7":
            raise ValueError("V4 rehearsal requires a tenant_v7 source")
        run([str(BINARY), "v4-schema", "upgrade", "--config", str(file)], {**clean_env, "UI_B_DATABASE_URI": uri})
        if run(inspect) != "tenant_v8":
            raise ValueError("V4 schema upgrade failed")
    with (directory / (label + ".log")).open("w") as log:
        child = subprocess.Popen([str(BINARY), "--config", str(file)], cwd=directory,
                                 env={**clean_env, "UI_B_DATABASE_URI": uri}, stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=log, start_new_session=True)
    children.append(child)
    journal()
    for _ in range(200):
        if child.poll() is not None:
            raise RuntimeError("Host exited: " + label + "; see private fixture log")
        try:
            with urllib.request.urlopen(origin + "/readyz", timeout=.5):
                return {"mode": mode, "label": label, "origin": origin, "mount": mount, "ui": ui,
                        "cookie_name": config["management"]["browser"]["cookie_name"],
                        "pid": child.pid, "config": str(file)}
        except (OSError, urllib.error.URLError):
            time.sleep(.1)
    raise RuntimeError("Host readiness timeout: " + label)


def api(host, path, method="GET", data=None, token=None, target=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if target:
        headers["X-Embedded-Idp-Tenant-Id"] = target
    request = urllib.request.Request(host["origin"] + host["mount"] + "/admin" + path,
                                     data=None if data is None else json.dumps(data).encode(),
                                     headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response) if response.status != 204 else None


try:
    if args.borrow_database:
        uri = os.environ["IDP_UI_FIXTURE_PG_URI"]
        parsed = urlsplit(uri)
        db_name = parsed.path.removeprefix("/")
        if (parsed.hostname != "127.0.0.1" or not re.fullmatch(r"idp_e2e_[0-9a-f]{20}", db_name)
                or parsed.username != db_name):
            raise ValueError("Expected a dedicated loopback test database")
        db_role = db_name
        version = run(["docker", "exec", container, "psql", "-At", "-U", db_role, "-d", db_name, "-c", "show server_version"])
    else:
        db_role = db_name = "uib"
        env_file = directory / "postgres.env"
        env_file.write_text("POSTGRES_USER=uib\nPOSTGRES_DB=uib\nPOSTGRES_PASSWORD=" + db_password + "\n")
        run(["docker", "run", "--pull=never", "-d", "--name", container, "--label", "idp.ui-b.fixture=" + str(directory),
             "--env-file", str(env_file), "-p", "127.0.0.1::5432", args.image])
        for _ in range(100):
            # The image's temporary initialization server accepts Unix sockets before
            # CREATE DATABASE. Wait for the final TCP listener instead.
            if subprocess.run(["docker", "exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "uib", "-d", "uib"], capture_output=True, timeout=10).returncode == 0:
                break
            time.sleep(.2)
        version = run(["docker", "exec", container, "psql", "-At", "-U", "uib", "-d", "uib", "-c", "show server_version"])
        if not version.startswith("18."):
            raise ValueError("PostgreSQL 18 fixture required")
        port = json.loads(run(["docker", "inspect", container]))[0]["NetworkSettings"]["Ports"]["5432/tcp"][0]["HostPort"]
        uri = "postgresql://uib:" + db_password + "@127.0.0.1:" + port + "/uib"
    (directory / "key.der").write_bytes(base64.b64decode((ROOT / "crates/embedded-idp-security/tests/fixtures/rsa_3072_key_1.pk8.b64").read_text()))
    hosts, schemas = {}, {}
    for mode in ["enabled", "disabled"]:
        schema = "uib_" + mode + "_" + uuid.uuid4().hex[:10]
        schemas[mode] = schema
        env = {**clean_env, "EMBEDDED_IDP_APP_PG_URI": uri, "EMBEDDED_IDP_APP_PG_SCHEMA": schema,
               "EMBEDDED_IDP_APP_PG_TLS_MODE": "disable", "EMBEDDED_IDP_APP_TENANCY_MODE": mode}
        env["EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM"] = "ML-DSA-44"
        run([str(TARGET / "debug/examples/bootstrap_local_postgres"), "--access-schema"], env)
        run([str(BINARY), "bootstrap-admin", "--email", "admin@example.test", "--password-stdin"], env, password + "\n")
        sql = (f"insert into {schema}.oidc_clients(client_id,client_name,redirect_uris_json,client_type,pkce_required,created_at_epoch) "
               "values ('management-ui-b','UI B management','[\"http://127.0.0.1/callback\"]','public_desktop',true,1);")
        run(["docker", "exec", "-i", container, "psql", "-v", "ON_ERROR_STOP=1", "-U", db_role, "-d", db_name], input=sql)
        hosts[mode] = start(mode, schema, mode, {"kind": "fixed", "tenant_id": "0"},
                            mount="/identity" if mode == "enabled" else "/gateway", ui="/console" if mode == "enabled" else "/manage")
    enabled = hosts["enabled"]
    token = api(enabled, "/auth/login", "POST", {"email": "admin@example.test", "password": password})["tokens"]["access_token"]
    for tenant in ["tenant-a", "tenant-b", "tenant-c", ".", ".."]:
        api(enabled, "/tenants", "POST", {"tenant_id": tenant, "name": "UI B " + tenant, "allow_registration": False,
                                          "administrator": {"kind": "new", "email": {".": "dot@example.test", "..": "dotdot@example.test"}.get(tenant, tenant + "@example.test"), "password": password}}, token)
    subject = api(enabled, "/accounts", token=token, target="tenant-a")["items"][0]["account_id"]
    api(enabled, "/members/" + subject + "/bind", "POST", {}, token, "tenant-c")
    api(enabled, "/members/" + subject + "/bind", "POST", {}, token, "tenant-b")
    second = api(enabled, "/accounts", token=token, target="tenant-b")["items"]
    candidate = next(row["account_id"] for row in second if row["email"] == "tenant-b@example.test")
    api(enabled, "/members/" + candidate + "/bind", "POST", {}, token, "tenant-a")
    api(enabled, "/access/security-admins/" + subject, "POST", None, token, "tenant-b")
    for tenant in [".", ".."]:
        api(enabled, "/members/" + subject + "/bind", "POST", {}, token, tenant)
        api(enabled, "/access/security-admins/" + subject, "POST", None, token, tenant)
    hosts["fixed"] = start("enabled", schemas["enabled"], "fixed", {"kind": "fixed", "tenant_id": "tenant-a"})
    hosts["choose"] = start("enabled", schemas["enabled"], "choose", {"kind": "choose"})
    state = {"dir": str(directory), "container": container, "fixture_id": fixture_id, "borrowed_database": args.borrow_database, "db_uri": uri, "password": password,
             "hosts": hosts, "schemas": schemas, "pg_version": version}
    (directory / "state.json").write_text(json.dumps(state))
    print(json.dumps({"fixture_file": str(directory / "state.json"), "postgres_version": version,
                      "hosts": {key: host["origin"] + host["ui"] + "/" for key, host in hosts.items()}}))
except BaseException:
    # Persist even partially started hosts so the normal ownership-checked
    # --cleanup command can recover a failed preparation later.
    (directory / "state.json").write_text(json.dumps({
        "dir": str(directory), "container": container, "fixture_id": fixture_id, "borrowed_database": args.borrow_database,
        "hosts": {str(index): {"pid": child.pid, "config": str(child.args[-1])}
                  for index, child in enumerate(children)},
    }))
    children_stopped = True
    for child in children:
        try:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            children_stopped = False
    # Keep ownership/configuration/logs when cleanup cannot be confirmed. Never
    # delete the database files while a fixture host may still be running.
    if children_stopped:
        try:
            # Even a failed docker run can mean a name collision: use the same
            # ownership check as normal cleanup before removing any container.
            cleanup(directory / "state.json")
        except Exception:
            print("Fixture cleanup failed; private files retained at " + str(directory), file=sys.stderr)
    else:
        print("Fixture host did not exit; container and private files retained at " + str(directory), file=sys.stderr)
    raise
