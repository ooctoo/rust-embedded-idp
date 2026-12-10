"""Exercise the upstream decision contract with real PG, OIDC and an isolated report process."""

import argparse
import base64
from contextlib import ExitStack
from shared_postgres_fixture import database
import hashlib
from http.client import HTTPConnection, HTTPSConnection
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlencode, urlsplit, parse_qs
import uuid

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
APP = TARGET / "debug/embedded-idp-app"
BOOTSTRAP = TARGET / "debug/examples/bootstrap_local_postgres"
CALLBACK = "http://127.0.0.1/callback"
SERVICE = "/api/admin/integration/services"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def uid():
    return str(uuid.uuid4())


def run(cmd, *, data=None, env=None, binary=False):
    p = subprocess.run(
        cmd, input=data, env=env, cwd=ROOT, capture_output=True, timeout=75, text=not binary
    )
    require(p.returncode == 0, "fixture command failed: " + Path(cmd[0]).name)
    return p.stdout.strip() if not binary else p.stdout


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http(origin, method, path, data=None, headers=None, form=False, tls=None):
    u = urlsplit(origin)
    connection = (HTTPSConnection(u.hostname, u.port, timeout=15, context=tls)
                  if u.scheme == "https" else HTTPConnection(u.hostname, u.port, timeout=15))
    try:
        h = dict(headers or {})
        body = None
        if data is not None:
            body = urlencode(data) if form else json.dumps(data)
            h["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        connection.request(method, path, body, h)
        r = connection.getresponse()
        raw = r.read()
        return (
            r.status,
            json.loads(raw)
            if raw and r.getheader("content-type", "").startswith("application/json")
            else {},
            dict(r.getheaders()),
        )
    finally:
        connection.close()


def expected(result, status, label):
    code, body, _ = result
    if code not in ((status,) if isinstance(status, int) else status):
        # Error identifiers are allowlisted to avoid logging user-provided fields or credentials.
        reason = body.get("error", body.get("code", "")) if isinstance(body, dict) else ""
        safe = (
            reason
            if isinstance(reason, str) and reason.replace("_", "").isalpha() and len(reason) < 50
            else ""
        )
        raise RuntimeError(f"{label}: HTTP {code} {safe}")
    return body


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)


class ReferenceHost:
    def __init__(self, directory, origin, env, binary=APP):
        self.directory = directory
        self.origin = origin
        self.env = env
        self.binary = binary
        self.process = None

    def start(self):
        self.stop()
        self.process = subprocess.Popen(
            [self.binary, "--config", self.directory / "config.json"],
            env=self.env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(200):
            require(self.process.poll() is None, "reference host exited during startup")
            try:
                if http(self.origin, "GET", "/readyz")[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.1)
        raise RuntimeError("reference host readiness timeout")

    def stop(self):
        if self.process:
            stop(self.process)




class Products:
    def __init__(self, image, directory, host):
        self.host = host
        self.calls = []
        self.reads = []
        self.decision_ids = []
        self.cidfile = directory / "product.id"
        self.p = subprocess.Popen(
            [
                "docker",
                "run",
                "--pull=never",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,mode=1777",
                "--cap-drop",
                "ALL",
                "--log-driver",
                "none",
                "--cidfile",
                str(self.cidfile),
                "-i",
                "-v",
                str(ROOT / "examples/http-report-product") + ":/app:ro",
                "-v",
                str(ROOT / "scripts/integration_decisions_product_fixture.mjs") + ":/fixture.mjs:ro",
                image,
                "node",
                "/fixture.mjs",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        try:
            require(self.recv().get("ready") is True, "product fixture did not start")
        except BaseException:
            self.close()
            raise

    def recv(self):
        with selectors.DefaultSelector() as selector:
            selector.register(self.p.stdout, selectors.EVENT_READ)
            require(selector.select(30), "product timed out")
            line = self.p.stdout.readline()
        require(bool(line), "product stopped")
        return json.loads(line)

    def send(self, obj):
        self.p.stdin.write(json.dumps(obj) + "\n")
        self.p.stdin.flush()

    def op(self, op, **args):
        self.send({"op": op, **args})
        while True:
            msg = self.recv()
            if "forward" in msg:
                request = msg["forward"]
                status, body, headers = http(
                    self.host.origin,
                    "POST",
                    "/integration/v1/decisions",
                    request["body"],
                    {"Authorization": request["service"]},
                )
                request_id = str(uuid.UUID(headers["x-request-id"]))
                self.decision_ids.append({"request_id": request_id, "idp_status": status})
                self.calls.append((status, [r["decision"] for r in body.get("results", [])]))
                self.send({"forwardResult": {"status": status, "body": body}})
            else:
                require("result" in msg, "product fixture operation failed")
                return msg["result"]

    def read(self, token, *, status, slot="old", path="/api/reports/sample-report"):
        before = len(self.calls)
        r = self.op("read", token=token, slot=slot, path=path)
        observed = [code for code,_ in self.calls[before:]]
        require(r["status"] == status, f"{slot}: expected product HTTP {status}; observed {r['status']}; IDP statuses={observed}")
        self.reads.append(r["status"])
        require("no-store" in r["cache"], "missing cache policy")
        if status != 200:
            require(r["body"] == {}, "error includes report data")
        return r["body"]

    def close(self):
        if self.cidfile.is_file() and self.p.poll() is None:
            cid = self.cidfile.read_text().strip()
            if len(cid) == 64 and all(c in "0123456789abcdef" for c in cid):
                run(["docker", "kill", cid])
        stop(self.p)
        self.p.stdin.close()
        self.p.stdout.close()


def prepare_host(directory, host, db, password, result, previous_host=None):
    cid, uri = db.container, db.uri
    conf = {
        "version": 2,
        "runtime": {
            "tenancy_mode": "enabled",
            "bind_addr": urlsplit(host.origin).netloc,
            "issuer": host.origin,
            "signing_key_file": "key.der",
            "signing_algorithm": "RS256",
            "http": {"browser_origin": host.origin},
            "postgres": {
                "connection": {
                    "uri_ref": {"env": "DECISIONS_PG_URI"},
                    "schema_name": "acceptance",
                    "tls_mode": "disable",
                }
            },
            "integration_decisions": {
                "admin_enabled": True,
                "decisions_enabled": True,
                "token_profiles": ["reports-web"],
            },
        },
        "management": {
            "login_entry": "management",
            "client_id": "management",
            "tenant_policy": {"kind": "fixed", "tenant_id": "0"},
            "mount_prefix": "/api",
        },
        "business_entries": [
            {
                "login_entry": client,
                "client_id": client,
                "tenant_policy": {"kind": "choose"},
                "mount_prefix": "/" + client,
                "oidc": {"enabled": True},
            }
            for client in ["reports-web", "other-web"]
        ],
    }
    (directory / "config.json").write_text(json.dumps(conf))
    # A fresh fixture key is also used to issue signature-valid negative test tokens.
    run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:3072",
            "-out",
            str(directory / "key.pem"),
        ]
    )
    run(
        [
            "openssl",
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            str(directory / "key.pem"),
            "-outform",
            "DER",
            "-out",
            str(directory / "key.der"),
        ]
    )
    cli_env = {
        **host.env,
        "EMBEDDED_IDP_APP_PG_URI": uri,
        "EMBEDDED_IDP_APP_PG_SCHEMA": "acceptance",
        "EMBEDDED_IDP_APP_PG_TLS_MODE": "disable",
        "EMBEDDED_IDP_APP_TENANCY_MODE": "enabled",
        "EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM": "ML-DSA-44",
    }
    run([BOOTSTRAP, "--access-schema"], env=cli_env)
    inspect = db.psql()
    version_query = ["-c", "select module_version from acceptance.access_state where singleton"]
    source_version = run([*inspect, *version_query])
    require(source_version == "tenant_v7", "V4 upgrade fixture must begin at tenant_v7")
    run(
        [APP, "bootstrap-admin", "--email", "admin@example.test", "--password-stdin"],
        data=password + "\n",
        env=cli_env,
    )
    for client in ["management", "reports-web", "other-web"]:
        sql = (
            "insert into acceptance.oidc_clients(client_id,client_name,redirect_uris_json,client_type,pkce_required,created_at_epoch) "
            f"values ('{client}','{client}','[\"{CALLBACK}\"]','public_desktop',true,1);"
        )
        run(db.psql(), data=sql)
    # Compare complete logical contents in memory. pg_dump's fixed restrict key
    # makes repeated PG18 dumps deterministic. Neither dump enters the report.
    dump = [
        "docker", "exec", cid, "pg_dump", "-U", db.admin,
        "--schema=acceptance", "--no-owner", "--no-acl", "--restrict-key=IDPDisposableFixture", db.name,
    ]
    # The source snapshot contains real bootstrap and OIDC rows. Restore it
    # into a second database so the rollback exercise cannot alter the candidate.
    config_path = directory / "config.json"
    if previous_host:
        # Both startup attempts use identical configuration, signing key, port
        # and data. The previous host has no dependency on the new optional API.
        previous_config = json.loads(config_path.read_text())
        del previous_config["runtime"]["integration_decisions"]
        config_path.write_text(json.dumps(previous_config))
        previous = ReferenceHost(directory, host.origin, host.env, previous_host)
        try:
            previous.start()
        finally:
            previous.stop()
    source_snapshot = run(dump, binary=True)
    v4_cli = [APP, "v4-schema"]
    config = ["--config", directory / "config.json"]
    run([*v4_cli, "preflight", *config], env=host.env)
    require(source_snapshot == run(dump, binary=True), "preflight changed tenant_v7")
    run([*v4_cli, "upgrade", *config], env=host.env)
    run([*v4_cli, "check", *config], env=host.env)
    upgraded_version = run([*inspect, *version_query])
    require(upgraded_version == "tenant_v8", "unexpected V4 database layout")
    if previous_host:
        refused = subprocess.run(
            [previous_host, "--config", config_path], env=host.env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15,
        )
        require(refused.returncode != 0 and b"database is not ready" in refused.stderr,
                "previous host did not reject the upgraded layout")
        config_path.write_text(json.dumps(conf))
    run(db.psql(db.restore), data=f"SET ROLE {db.name};\n".encode() + source_snapshot, binary=True)
    require(run([*db.psql(db.restore), *version_query]) == source_version,
            "restored backup has unexpected schema version")
    require(run([*dump[:-1], db.restore], binary=True) == source_snapshot,
            "restored backup differs from tenant_v7 source")
    result["schemaRehearsal"] = {
        "source": source_version, "candidate": upgraded_version,
        "preflightReadOnly": True, "sourceBackupRestored": True,
    }
    if previous_host:
        restore_uri = urlsplit(db.uri)._replace(path="/" + db.restore).geturl()
        restored_host = ReferenceHost(directory,host.origin,{**host.env,"DECISIONS_PG_URI":restore_uri},previous_host)
        config_path.write_text(json.dumps(previous_config))
        try:
            restored_host.start()
            expected(http(host.origin, "POST", "/api/admin/auth/login",
                {"email":"admin@example.test","password":password}),200,"restored v7 management login")
        finally:
            restored_host.stop()
            config_path.write_text(json.dumps(conf))
        result["schemaRehearsal"]["previousHost"] = {
            "binarySha256": hashlib.sha256(previous_host.read_bytes()).hexdigest(),
            "readyOnSource": True, "refusedCandidate": True, "managementLoginOnRestoredSource": True,
        }
    before = hashlib.sha256(run(dump, binary=True)).digest()
    before_init = subprocess.run(
        [APP, "--config", directory / "config.json"],
        cwd=ROOT,
        env=host.env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=15,
    )
    require(
        before_init.returncode != 0 and b"integration-decisions-init" in before_init.stderr,
        "enabled host did not fail with explicit preparation guidance",
    )
    require(
        before == hashlib.sha256(run(dump, binary=True)).digest(),
        "failed startup changed the unprepared database",
    )
    result["wiring"] = {
        "missing_schema": "startup refused; CLI guidance present; logical dump unchanged"
    }
    run([APP, "integration-decisions-init", "--config", directory / "config.json"], env=host.env)
    host.start()


def check_mounts(host, admin, result):
    path = host.directory / "config.json"
    original = path.read_text()
    settings = json.loads(original)["runtime"]["integration_decisions"]
    headers = {"Authorization": "Bearer " + admin, "x-embedded-idp-tenant-id": "tenant-a"}
    sample = {
        "token_profile": "reports-web",
        "business_id": "reports",
        "subject_token": "fixture-only",
        "checks": [{"resource_type": "report", "action": "read", "resource_id": "sample-report"}],
    }
    try:
        for label, management, decisions in [
            ("absent", False, False),
            ("management_only", True, False),
            ("decisions_only", False, True),
        ]:
            host.stop()
            conf = json.loads(original)
            if not (management or decisions):
                del conf["runtime"]["integration_decisions"]
            else:
                conf["runtime"]["integration_decisions"] = {
                    **settings,
                    "admin_enabled": management,
                    "decisions_enabled": decisions,
                }
            path.write_text(json.dumps(conf))
            host.start()
            admin_status = http(host.origin, "GET", SERVICE, headers=headers)[0]
            reply = http(host.origin, "POST", "/integration/v1/decisions", sample)
            require(admin_status == (200 if management else 404), label + " management mount mismatch")
            expected(reply, 401 if decisions else 404, label + " decision mount")
            if decisions:
                require(
                    reply[1].get("error") == "invalid_service_credential", "missing service auth check"
                )
            result["wiring"][label] = {"management_status": admin_status, "decisions_status": reply[0]}
    finally:
        host.stop()
        path.write_text(original)
        host.start()


def oidc(host, client, password, tenant, email, scope="openid"):
    """Obtain the actual access token via authorization-code/PKCE, retaining the ID token separately."""
    origin = host.origin
    selection = expected(
        http(origin, "POST", "/" + client + "/auth/login", {"email": email, "password": password}),
        200,
        "business login",
    )
    require(selection["status"] == "tenant_selection_required", "unexpected tenant login result")
    selected = expected(
        http(
            origin,
            "POST",
            "/" + client + "/auth/tenant-selection/complete",
            {"tenant_id": tenant},
            {"Authorization": "TenantSelection " + selection["selection_ticket"]},
        ),
        200,
        "tenant selection",
    )
    verifier = secrets.token_urlsafe(48)
    state = uid()
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client,
            "redirect_uri": CALLBACK,
            "scope": scope,
            "state": state,
            "nonce": uid(),
            "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()),
            "code_challenge_method": "S256",
        }
    )
    response = http(
        origin,
        "GET",
        "/oidc/authorize?" + query,
        headers={"Authorization": "Bearer " + selected["tokens"]["access_token"]},
    )
    expected(response, (302, 303, 307), "authorize")
    location = urlsplit(response[2]["location"])
    require(
        (location.scheme, location.netloc, location.path) == ("http", "127.0.0.1", "/callback"),
        "wrong callback",
    )
    callback = parse_qs(location.query)
    require(callback["state"] == [state] and len(callback["code"]) == 1, "invalid OIDC state/code")
    return expected(
        http(
            origin,
            "POST",
            "/oidc/token",
            {
                "grant_type": "authorization_code",
                "code": callback["code"][0],
                "client_id": client,
                "redirect_uri": CALLBACK,
                "code_verifier": verifier,
            },
            form=True,
        ),
        200,
        "OIDC exchange",
    )


def fixture_invalid_token(token, key, *, expired=False):
    # Produce the negative control under the disposable fixture's own key.
    # Both controls keep a valid signature; only audience or validity dates change.
    head, claims, _ = token.split(".")
    payload = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
    if expired:
        timestamp = int(time.time()) - 3600
        payload.update(iat=timestamp - 600, nbf=timestamp - 600, exp=timestamp)
    else:
        payload["aud"] = "fixture-other-recipient"
    message = (head + "." + b64(json.dumps(payload, separators=(",", ":")).encode())).encode()
    signature = run(["openssl", "dgst", "-sha256", "-sign", str(key)], data=message, binary=True)
    return message.decode() + "." + b64(signature)


def cases(host, products, directory, password, db, result):
    tenant = "tenant-a"
    email = "synthetic-reader@example.test"
    admin = expected(
        http(
            host.origin,
            "POST",
            "/api/admin/auth/login",
            {"email": "admin@example.test", "password": password},
        ),
        200,
        "platform login",
    )["tokens"]["access_token"]

    def api(method, path, status, data=None, target=tenant, business=None):
        headers = {"Authorization": "Bearer " + admin}
        if target:
            headers["x-embedded-idp-tenant-id"] = target
        if business:
            headers["x-embedded-idp-business-id"] = business
        return expected(http(host.origin, method, path, data, headers), status, method + " " + path)

    for t in ["tenant-a", "tenant-b"]:
        api(
            "POST",
            "/api/admin/tenants",
            201,
            {
                "tenant_id": t,
                "name": t,
                "allow_registration": False,
                "administrator": {"kind": "new", "email": t + "@example.test", "password": password},
            },
            target=None,
        )
    check_mounts(host, admin, result)
    account = api(
        "POST",
        "/api/admin/platform/accounts",
        200,
        {"tenant_id": tenant, "email": email, "password": password},
        target=None,
    )["account"]["account_id"]
    api("POST", "/api/admin/members/" + account + "/bind", 200, {}, target="tenant-b")
    api(
        "POST",
        "/api/admin/access/permissions",
        (200, 201),
        {"resource_type": "report", "action": "read", "description": "Read one report"},
        business="reports",
    )
    role = api(
        "POST",
        "/api/admin/access/roles",
        (200, 201),
        {"key": "report_reader", "name": "Report reader"},
        business="reports",
    )["role"]
    api(
        "PUT",
        "/api/admin/access/roles/" + role["role_id"] + "/permissions",
        200,
        {
            "expected_version": role["version"],
            "permissions": [{"resource_type": "report", "action": "read"}],
        },
        business="reports",
    )
    bindings = "/api/admin/access/subjects/" + account + "/role-bindings"

    def grant():
        return api(
            "POST",
            bindings,
            (200, 201),
            {
                "role_id": role["role_id"],
                "resource_type": "report",
                "scope": {"kind": "instance", "resource_id": "sample-report"},
            },
            business="reports",
        )["binding"]["binding_id"]

    def issue(name, read_user_info=False):
        request = {
            "request_id": uid(),
            "name": name,
            "bindings": [{"business_id": "reports", "token_profile": "reports-web"}],
        }
        if read_user_info:
            request["read_user_info"] = True
        return request, api("POST", SERVICE, 201, request)

    _, issued = issue("report-product")
    sid = SERVICE + "/" + issued["service_id"]
    cred = sid + "/credentials/"

    def rotate(old, overlap):
        return api(
            "POST", cred + old + "/rotate", 201, {"request_id": uid(), "overlap_seconds": overlap}
        )

    user = oidc(host, "reports-web", password, tenant, email)
    u1 = user["access_token"]

    def decide(secret, token, business="reports", profile="reports-web"):
        return http(
            host.origin,
            "POST",
            "/integration/v1/decisions",
            {
                "business_id": business,
                "token_profile": profile,
                "subject_token": token,
                "checks": [
                    {"resource_type": "report", "action": "read", "resource_id": "sample-report"}
                ],
            },
            {"Authorization": "Bearer " + secret},
        )

    def record(case, evidence):
        result["cases"].append(
            {
                "id": case,
                "status": "passed",
                "evidence": evidence,
                "decisions": products.decision_ids.copy(),
                "report_statuses": products.reads.copy(),
            }
        )
        products.decision_ids.clear()
        products.reads.clear()
        print(case + " passed", flush=True)

    products.op("start", slot="old", secret=issued["credential_secret"])
    products.read(u1, status=403)
    require(products.calls == [(200, ["deny"])], "initial read did not issue exactly one deny")
    record("E01", "one decision, HTTP 403")
    binding = grant()

    def userinfo(secret, token, **fields):
        return http(host.origin, "POST", "/integration/v1/userinfo",
                    {"business_id": "reports", "token_profile": "reports-web", "subject_token": token, **fields},
                    {"Authorization": "Bearer " + secret})

    expected(userinfo(issued["credential_secret"], u1), 403, "decision-only service")
    _, profile_service = issue("reader-profile", read_user_info=True)
    profile_secret = profile_service["credential_secret"]
    profile = expected(userinfo(profile_secret, u1), 200, "current user profile")
    require(profile["tenant_id"] == tenant and profile["business_id"] == "reports"
            and profile["account_id"] == account and profile["email"] == email, "wrong current user")
    require(any(row["role_id"] == role["role_id"] and row["scope_kind"] == "instance"
                and row["resource_id"] == "sample-report"
                and {"resource_type": "report", "action": "read"} in row["permissions"]
                for row in profile["roles"]), "profile lost instance-bound role or permission")
    expected(userinfo(profile_secret, u1, account_id=account), 400, "userinfo rejects subject override")
    expected(userinfo(profile_secret, u1, business_id="unregistered"), 403, "userinfo rejects another business")
    expected(userinfo(profile_secret, u1, token_profile="other-web"), 403, "userinfo rejects another profile")
    first = products.read(u1, status=200)
    require(first["tenant_id"] == tenant and first["body"] == "Synthetic A1", "wrong first report")
    products.read(u1, status=403, path="/api/reports/other-report")
    require(products.calls[1:] == [(200, ["allow"]), (200, ["deny"])], "incorrect detail decisions")
    record("E02", "same user token: granted instance 200, adjacent instance 403")
    listing = products.read(u1, status=200, path="/api/reports")
    require(
        listing["items"] == [first] and products.calls[-1] == (200, ["allow", "deny"]),
        "mixed list leaked a report",
    )
    record("E03", "one batch, two decisions, one visible report")
    products.read(u1, status=200)
    n = len(products.calls)
    products.op("link", enabled=False)
    products.read(u1, status=503)
    require(len(products.calls) == n, "disconnected read unexpectedly reached IDP")
    products.op("link", enabled=True)
    products.read(u1, status=200)
    record("E04", "last allowed read fails closed during disconnect and succeeds after reconnection")
    api("DELETE", "/api/admin/access/role-bindings/" + binding, (200, 204), business="reports")
    commit = time.monotonic_ns()
    count_before_read = len(products.calls)
    read_started = time.monotonic_ns()
    products.read(u1, status=403)
    require(products.calls[count_before_read:] == [(200, ["deny"])], "revoke did not affect first read")
    changed = expected(userinfo(profile_secret, u1), 200, "current profile after role revocation")
    require(all(row["role_id"] != role["role_id"] for row in changed["roles"]), "stale profile role")
    record(
        "E05", {"status": 403, "commit_ack_ns": commit, "first_read_start_ns": read_started, "reads": 1}
    )
    grant()
    ub = oidc(host, "reports-web", password, "tenant-b", email)
    expected(userinfo(profile_secret, ub["access_token"]), 403, "userinfo rejects another tenant")
    profile_path = SERVICE + "/" + profile_service["service_id"]
    api("POST", profile_path + "/credentials/" + profile_service["credential_id"] + "/revoke", 200, {"request_id": uid()})
    expected(userinfo(profile_secret, u1), 401, "revoked service cannot read profile")
    products.read(ub["access_token"], status=403)
    require(products.read(u1, status=200) == first, "same ID acquired other tenant data")
    for biz, profile in [("unregistered", "reports-web"), ("reports", "other-web")]:
        require(
            expected(decide(issued["credential_secret"], u1, biz, profile), 403, "service scope")[
                "error"
            ]
            == "service_scope_denied",
            "scope error not distinguished",
        )
    record("E06", "wrong tenant, business or profile rejected; same-ID tenant A content verified")
    other = oidc(host, "other-web", password, tenant, email)
    invalidated = oidc(host, "reports-web", password, tenant, email)
    expected(
        http(
            host.origin,
            "POST",
            "/reports-web/auth/logout",
            {"refresh_token": invalidated["refresh_token"], "client_id": "reports-web"},
            form=True,
        ),
        (200, 204),
        "business logout",
    )
    for sample in [
        user["id_token"],
        admin,
        other["access_token"],
        invalidated["access_token"],
        fixture_invalid_token(u1, directory / "key.pem"),
        fixture_invalid_token(u1, directory / "key.pem", expired=True),
    ]:
        products.read(sample, status=401)
        require(
            expected(decide(issued["credential_secret"], sample), 401, "user rejection")["error"]
            == "invalid_subject_token",
            "wrong invalid user token response",
        )
    products.op("start", slot="invalid", secret="synthetic-invalid")
    products.read(u1, slot="invalid", status=503)
    require(
        expected(decide("synthetic-invalid", u1), 401, "service rejection")["error"]
        == "invalid_service_credential",
        "wrong service failure",
    )
    record(
        "E07",
        "ID token, management, wrong client/audience, expired token and revoked session rejected; invalid service maps to 503",
    )
    new = rotate(issued["credential_id"], 120)
    products.op("start", slot="new", secret=new["credential_secret"])
    products.read(u1, status=200)
    products.read(u1, status=200, slot="new")
    api("POST", cred + issued["credential_id"] + "/revoke", 200, {"request_id": uid()})
    products.read(u1, status=503)
    products.read(u1, status=200, slot="new")
    # Natural retirement is checked at the server deadline without cleanup or writes.
    recent = rotate(new["credential_id"], 1)
    until = recent["old_valid_until_unix_secs"]
    require(abs(until - time.time()) < 5, "unexpected overlap cutoff")
    time.sleep(max(0, until + 0.05 - time.time()))
    products.read(u1, status=503, slot="new")
    products.op("start", slot="current", secret=recent["credential_secret"])
    products.read(u1, status=200, slot="current")
    record(
        "E08",
        "both credentials during overlap, early retirement, natural cutoff and replacement success",
    )
    latest = rotate(recent["credential_id"], 120)
    products.op("start", slot="latest", secret=latest["credential_secret"])
    products.read(u1, status=200, slot="current")
    products.read(u1, status=200, slot="latest")
    api("POST", sid + "/disable", 200, {"request_id": uid()})
    for slot in ["current", "latest"]:
        products.read(u1, status=503, slot=slot)
    host.start()
    for slot in ["current", "latest"]:
        products.read(u1, status=503, slot=slot)
    record("E09", "disabled both active and overlapping credentials; rejection survives host restart")
    replay_request, lost = issue("response-loss")
    replay = api("POST", SERVICE, 409, replay_request)
    require(
        replay.get("error") == "secret_already_issued"
        and replay.get("credential_id") == lost["credential_id"],
        "lost response replay mismatch",
    )
    lost_path = SERVICE + "/" + lost["service_id"]
    details = api("GET", lost_path, 200)
    require(
        len(details["credentials"]) == 1
        and lost["credential_secret"] not in json.dumps([details, replay])
        and "credential_secret" not in details["credentials"][0],
        "metadata or replay disclosed secret or duplicated issuance",
    )
    api(
        "POST",
        lost_path + "/credentials/" + lost["credential_id"] + "/revoke",
        200,
        {"request_id": uid()},
    )
    repaired = api("POST", lost_path + "/credentials", 201, {"request_id": uid()})
    require(
        repaired["credential_id"] != lost["credential_id"]
        and expected(decide(repaired["credential_secret"], u1), 200, "recovered service")["results"][0][
            "decision"
        ]
        == "allow",
        "lost secret recovery failed",
    )
    audit = json.loads(run(db.psql(), data="select json_agg(e) from acceptance.integration_credential_events e;"))
    receipt = [e for e in audit if e["request_id"] == replay_request["request_id"]]
    require(
        len(receipt) == 1 and receipt[0]["issued_id"] == lost["credential_id"],
        "issuance missing from audit or recorded twice",
    )
    disclosed = json.dumps(audit)
    require(
        all(
            secret not in disclosed
            for secret in [lost["credential_secret"], repaired["credential_secret"], u1, admin]
        ),
        "credential material present in audit",
    )
    read_only_check(host, admin, lost_path, repaired["credential_id"])
    record("E10", "read-only scope, single-use issuance, replay metadata, revocation and reissue")
    isolation = products.op("check-isolation", host=db.address)
    cid = products.cidfile.read_text().strip()
    mode = run(["docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", cid])
    require(
        mode == "none" and isolation["databaseReachable"] is False, "product can reach IDP database"
    )
    record(
        "E11",
        {
            "product": "standalone Node standard library",
            "networkMode": mode,
            "databaseReachable": False,
        },
    )


    enterprise_cases(host, directory, password, account, email, tenant, admin, result)


def enterprise_cases(host, directory, password, account, email, tenant, admin, result):
    def command(args, **kwargs):
        return run(["openssl", *map(str,args)], **kwargs)

    ca_key, ca_pem, ca_der = (directory / f"application-ca.{suffix}" for suffix in ("key","pem","der"))
    command(["req","-new","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=Fixture CA",
             "-keyout",ca_key,"-out",ca_pem,"-addext","basicConstraints=critical,CA:TRUE",
             "-addext","keyUsage=critical,keyCertSign,cRLSign"])
    command(["x509","-in",ca_pem,"-outform","DER","-out",ca_der])

    def certificate(name, san, usage):
        key, csr, pem, der, config = (directory / f"{name}.{suffix}" for suffix in ("key","csr","pem","der","ext"))
        command(["req","-new","-newkey","rsa:2048","-nodes","-subj",f"/CN={name}","-keyout",key,"-out",csr])
        # RFC 5280 profile: strict verifiers (Python 3.13+ defaults) require key usage on the CA
        # and an authority key identifier on every leaf.
        config.write_text(f"subjectAltName={san}\nextendedKeyUsage={usage}\nbasicConstraints=CA:FALSE\n"
                          "keyUsage=critical,digitalSignature,keyEncipherment\n"
                          "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        command(["x509","-req","-in",csr,"-CA",ca_pem,"-CAkey",ca_key,"-set_serial",str(secrets.randbits(124)),
                 "-days","2","-extfile",config,"-out",pem])
        command(["x509","-in",pem,"-outform","DER","-out",der])
        return key,pem,der

    server_key, _, server_der = certificate("fixture-oauth-server","IP:127.0.0.1","serverAuth")
    server_key_der = directory / "fixture-oauth-server-key.der"
    command(["pkcs8","-topk8","-nocrypt","-in",server_key,"-outform","DER","-out",server_key_der])
    first_key, first_pem, first_der = certificate("fixture-product-old","DNS:product.fixture.test","clientAuth")
    next_key, next_pem, next_der = certificate("fixture-product-new","DNS:product.fixture.test","clientAuth")
    no_cert = ssl.create_default_context(cafile=str(ca_pem))
    first_context = ssl.create_default_context(cafile=str(ca_pem))
    first_context.load_cert_chain(first_pem,first_key)
    next_context = ssl.create_default_context(cafile=str(ca_pem))
    next_context.load_cert_chain(next_pem,next_key)

    bind = f"127.0.0.1:{port()}"
    tls_origin = "https://" + bind
    issuer = host.origin + "/integration/oauth"
    config_path = directory / "config.json"
    config = json.loads(config_path.read_text())
    config["runtime"]["integration_decisions"].update({
        "enforce_user_grants":True,"usage_enabled":True,
        "binding_options":[{"tenant_id":tenant,"business_id":"reports","token_profile":"reports-web"}],
        "user_preauthorizations":[{"tenant_id":tenant,"account_id":account,"token_profile":"reports-web",
                                  "scopes":["profile","email","integration.entitlements"]}],
        "oauth":{"issuer":issuer,"audience":"https://reports.fixture.test/api","private_key_jwt":True,
                 "mtls":{"external_origin":tls_origin,"bind_addr":bind,"certificate_der_file":str(server_der),"key_der_file":str(server_key_der),
                         "client_ca_der_file":str(ca_der)}},
    })
    host.stop()
    config_path.write_text(json.dumps(config))
    run([APP,"integration-decisions-init","--config",config_path],env=host.env)
    host.start()
    headers = {"Authorization":"Bearer " + admin,"x-embedded-idp-tenant-id":tenant}

    def api(method,path,status,body=None):
        return expected(http(host.origin,method,path,body,headers),status,method+" "+path)

    def record(name):
        result.setdefault("applicationCases",[]).append(name)

    token_path = "/integration/oauth/token"
    discovered = expected(http(host.origin,"GET","/.well-known/oauth-authorization-server/integration/oauth"),200,"OAuth metadata")
    require(discovered["issuer"] == issuer and discovered["token_endpoint"] == issuer+"/token"
            and discovered["mtls_endpoint_aliases"]["token_endpoint"] == tls_origin+"/integration/oauth/token"
            and set(discovered["token_endpoint_auth_methods_supported"]) ==
            {"client_secret_basic","private_key_jwt","tls_client_auth"}, "OAuth metadata differs from the mounted profile")

    preview = api("GET","/api/admin/integration/binding-options?business_id=reports&token_profile=reports-web",200)
    bound = {"business_id":"reports","token_profile":"reports-web",
             "expected":{name:preview[name] for name in ("client_id","issuer","audience")}}
    registered_scopes = ["decisions.check","userinfo.profile","userinfo.email","userinfo.entitlements"]
    issued = api("POST",SERVICE,201,{"request_id":uid(),"name":"OAuth enterprise fixture","bindings":[dict(bound,scopes=registered_scopes)]})
    service = issued["service_id"]
    path = SERVICE + "/" + service
    direct = issued["credential_secret"]
    old_user = oidc(host,"reports-web",password,tenant,email)["access_token"]
    user = oidc(host,"reports-web",password,tenant,email,"openid profile email integration.entitlements")["access_token"]
    def info(credential, subject, fields=None):
        data = {"business_id":"reports","token_profile":"reports-web","subject_token":subject}
        if fields is None:
            endpoint = "/integration/v1/userinfo"
        else:
            endpoint = "/integration/v2/userinfo"
            data["fields"] = fields
        return http(host.origin,"POST",endpoint,data,{"Authorization":"Bearer " + credential})

    expected(info(direct,old_user,["profile"]),403,"no user grant")
    expected(info(direct,user),200,"complete user grants")
    selected = expected(info(direct,user,["profile"]),200,"profile fields")
    require(set(selected) == {"tenant_id","business_id","account_id","display_name"},"user info disclosed extra fields")
    grant = {"business_id":"reports","token_profile":"reports-web","scopes":["decisions.check","userinfo.profile","userinfo.entitlements"]}
    api("PUT",path+"/grants",200,{"request_id":uid(),"expected_version":1,"bindings":[grant]})
    expected(info(direct,user,["email"]),403,"email permission removed")
    expected(info(direct,user),403,"legacy route applies removal")
    expected(info(direct,user,["profile"]),200,"profile still allowed")
    record("scoped_userinfo_and_immediate_grant_removal")

    def mode(name, method, version):
        return api("PUT",path+"/authentication",200,{"mode":name,"method":method,"expected_version":version,
                   "confirmed":True,"request_id":uid(),"reason":"Fixture product deployment"})["version"]
    def basic_token():
        authorization = "Basic " + base64.b64encode((service+":"+direct).encode()).decode()
        return expected(http(host.origin,"POST",token_path,{"grant_type":"client_credentials"},
                             {"Authorization":authorization},form=True),200,"standard form client_credentials")["access_token"]
    basic_version = mode("dual","client_secret_basic",1)
    basic = basic_token()

    decision_body = {"business_id":"reports","token_profile":"reports-web","subject_token":user,
                     "checks":[{"resource_type":"report","action":"read","resource_id":"sample-report"}]}
    def decision(token, code, transport=None):
        response = http(tls_origin if transport else host.origin,"POST","/integration/v1/decisions",
                        decision_body,{"Authorization":"Bearer "+token},tls=transport)
        result = expected(response,code,"application resource")
        if code == 401 and token.startswith("idpa1."):
            require(response[2].get("www-authenticate") == 'Bearer error="invalid_token"',"missing OAuth challenge")
        return result
    decision(basic,200)
    decision(direct,200)
    sibling_dir = directory / "oauth-sibling"
    sibling_dir.mkdir()
    sibling_origin = "http://127.0.0.1:" + str(port())
    sibling_cfg = json.loads(json.dumps(config))
    sibling_cfg["runtime"]["bind_addr"] = urlsplit(sibling_origin).netloc
    sibling_cfg["runtime"]["http"]["browser_origin"] = sibling_origin
    sibling_cfg["runtime"]["signing_key_file"] = str(directory / "key.der")
    sibling_cfg["runtime"]["integration_decisions"]["oauth"]["mtls"]["bind_addr"] = f"127.0.0.1:{port()}"
    (sibling_dir / "config.json").write_text(json.dumps(sibling_cfg))
    sibling = ReferenceHost(sibling_dir,sibling_origin,host.env)
    with ExitStack() as processes:
        processes.callback(sibling.stop)
        sibling.start()
        def on_sibling(token, code):
            return expected(http(sibling_origin,"POST","/integration/v1/decisions",decision_body,
                                 {"Authorization":"Bearer "+token}),code,"second OAuth resource process")
        on_sibling(basic,200)
        matching = {"business_id":"reports","token_profile":"reports-web","scopes":["decisions.check","userinfo.profile"]}
        api("PUT",path+"/grants",200,{"request_id":uid(),"expected_version":2,"bindings":[matching]})
        on_sibling(basic,401)
        decision(basic,401)
        basic = basic_token()
        on_sibling(basic,200)
    record("direct_and_oauth_dual_mode")

    def assertion_key(kid):
        key_path = directory / (kid + ".key")
        command(["genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072","-out",key_path])
        modulus = bytes.fromhex(command(["rsa","-in",key_path,"-noout","-modulus"]).partition("=")[2])
        return key_path,json.dumps({"kty":"RSA","n":b64(modulus),"e":"AQAB","kid":kid,"alg":"RS256"})
    assertion_pk, jwk = assertion_key("assertion-primary")
    def add_material(method, public, **extra):
        return api("POST",path+"/materials",201,{"request_id":uid(),"method":method,
            "public_material":public,"expires_at":int(time.time())+3600,**extra})
    key = add_material("private_key_jwt",jwk)
    jwt_version = mode("oauth_only","private_key_jwt",basic_version)
    decision(basic,401)
    decision(direct,401)
    def assertion(audience, signing_key=assertion_pk, kid="assertion-primary"):
        now = int(time.time())
        header = b64(json.dumps({"alg":"RS256","kid":kid,"typ":"client-authentication+jwt"}).encode())
        claims = b64(json.dumps({"iss":service,"sub":service,"aud":audience,"iat":now,"exp":now+90,"jti":uid()}).encode())
        payload = (header+"."+claims).encode()
        signature = command(["dgst","-sha256","-sign",signing_key],data=payload,binary=True)
        return payload.decode()+"."+b64(signature)
    def jwt_token(value, status):
        return expected(http(host.origin,"POST",token_path,{"grant_type":"client_credentials","client_assertion":value,
            "client_assertion_type":"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},form=True),status,"private key JWT")
    jwt_token(assertion(issuer+"/token"),401)
    value = assertion(issuer)
    jwt = jwt_token(value,200)["access_token"]
    jwt_token(value,401)
    decision(jwt,200)
    signing_key,new_jwk = assertion_key("assertion-next")
    add_material("private_key_jwt",new_jwk,replacing=key["material_id"],overlap_seconds=90)
    jwt_next = jwt_token(assertion(issuer,signing_key,"assertion-next"),200)["access_token"]
    decision(jwt,200)
    decision(jwt_next,200)
    api("POST",path+"/materials/"+key["material_id"]+"/revoke",200,{"request_id":uid()})
    decision(jwt,401)
    decision(jwt_next,200)
    record("private_key_jwt_exact_issuer_replay_rotation_and_withdrawal")

    def register_cert(certificate, **extra):
        return add_material("tls_client_auth",hashlib.sha256(certificate.read_bytes()).hexdigest()+" product.fixture.test",**extra)
    old_cert = register_cert(first_der)
    mode("oauth_only","tls_client_auth",jwt_version)
    def tls_token(context):
        return expected(http(tls_origin,"POST",token_path,{"grant_type":"client_credentials","client_id":service},form=True,tls=context),
                        200,"mTLS token endpoint")["access_token"]
    try:
        http(tls_origin,"POST",token_path,{"grant_type":"client_credentials","client_id":service},form=True,tls=no_cert)
    except (ssl.SSLError, OSError):
        pass
    else:
        raise RuntimeError("mTLS accepted a connection without a validated client certificate")
    mtls = tls_token(first_context)
    decision(mtls,200,first_context)
    decision(mtls,401)
    decision(mtls,401,next_context)
    register_cert(next_der,replacing=old_cert["material_id"],overlap_seconds=90)
    newer = tls_token(next_context)
    decision(mtls,200,first_context)
    decision(newer,200,next_context)
    api("POST",path+"/materials/"+old_cert["material_id"]+"/revoke",200,{"request_id":uid()})
    decision(mtls,401,first_context)
    decision(newer,200,next_context)
    record("mutual_tls_handshake_certificate_binding_rotation_and_withdrawal")

def read_only_check(host, admin, path, credential):
    """A second explicitly restricted management deployment uses the same trusted issuer and database."""
    original = json.loads((host.directory / "config.json").read_text())
    readonly_dir = host.directory / "readonly"
    readonly_dir.mkdir()
    origin = "http://127.0.0.1:" + str(port())
    cfg = json.loads(json.dumps(original))
    cfg["runtime"]["bind_addr"] = urlsplit(origin).netloc
    cfg["runtime"]["http"]["browser_origin"] = origin
    cfg["runtime"]["signing_key_file"] = str(host.directory / "key.der")
    actor = expected(
        http(
            host.origin, "GET", "/api/admin/auth/session", headers={"Authorization": "Bearer " + admin}
        ),
        200,
        "management session",
    )
    cfg["runtime"]["integration_decisions"]["admin_action_limits"] = {actor["account_id"]: "read_only"}
    (readonly_dir / "config.json").write_text(json.dumps(cfg))
    readonly = ReferenceHost(readonly_dir, origin, host.env)
    try:
        readonly.start()
        headers = {"Authorization": "Bearer " + admin, "x-embedded-idp-tenant-id": "tenant-a"}
        expected(http(origin, "GET", path, headers=headers), 200, "read-only metadata lookup")
        expected(
            http(
                origin,
                "POST",
                path + "/credentials/" + credential + "/rotate",
                {"request_id": uid()},
                headers,
            ),
            403,
            "read-only mutation",
        )
    finally:
        readonly.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg-container", default="pg", help="existing running PostgreSQL 18 container (default: pg)")
    parser.add_argument("--node-image", default="node:22-bookworm-slim", help="installed Node 22 image")
    parser.add_argument("--previous-host", type=Path,
                        help="previous tenant_v7 reference-host binary for the old-writer rehearsal")
    parser.add_argument(
        "--output", required=True, type=Path, help="new directory for redacted evidence"
    )
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False)
    result = {
        "suite": "upstream-http-integration-decisions",
        "sha": run(["git", "rev-parse", "HEAD"]),
        "workingTreeDirty": bool(run(["git", "status", "--porcelain"])),
        "schemaCapability": "integration_decisions_v3",
        "cases": [],
        "status": "failed",
        "cleanup": "pending",
    }

    def interrupted(_signum, _frame):
        raise KeyboardInterrupt()

    old = signal.signal(signal.SIGTERM, interrupted)
    try:
        result["images"] = {
            image: run(["docker", "image", "inspect", "--format", "{{.Id}}", image])
            for image in [args.node_image]
        }
        result["binarySha256"] = hashlib.sha256(APP.read_bytes()).hexdigest()
        example = ROOT / "examples/http-report-product"
        result["productFilesSha256"] = {
            f.name: hashlib.sha256(f.read_bytes()).hexdigest()
            for f in (example / "client.mjs", example / "server.mjs", example / "reports.json")
        }
        with tempfile.TemporaryDirectory(prefix="idp-report-decisions-") as private:
            directory = Path(private)
            env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("EMBEDDED_IDP_", "REPORT_", "IDP_UI_"))
            }
            password = "Ux9!" + secrets.token_hex(24)
            with ExitStack() as stack:
                db = stack.enter_context(database(args.pg_container, restore_copy=True))
                result["postgresVersion"] = db.version
                result["postgresImageId"] = run(["docker", "inspect", "--format", "{{.Image}}", db.container])
                env["DECISIONS_PG_URI"] = db.uri
                host = ReferenceHost(directory, "http://127.0.0.1:" + str(port()), env)
                stack.callback(host.stop)
                prepare_host(directory, host, db, password, result, args.previous_host)
                products = Products(args.node_image, directory, host)
                stack.callback(products.close)
                try:
                    cases(host, products, directory, password, db, result)
                    require(
                        [c["id"] for c in result["cases"]] == [f"E{i:02}" for i in range(1, 12)],
                        "missing cases",
                    )
                    require(len(result.get("applicationCases",[])) == 4,"missing application credential cases")
                    result["status"] = "passed"
                except (RuntimeError, KeyError, OSError, ValueError) as e:
                    result["failure"] = str(e) if isinstance(e, RuntimeError) else type(e).__name__
        result["cleanup"] = "passed"
    except (
        RuntimeError,
        KeyError,
        OSError,
        ValueError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
    ) as e:
        result["status"] = "failed"
        result["failure"] = str(e) if isinstance(e, RuntimeError) else type(e).__name__
    finally:
        signal.signal(signal.SIGTERM, old)
        (args.output / "execution.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result), flush=True)
    return 0 if result["status"] == "passed" and result["cleanup"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
