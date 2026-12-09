"""Start the V4 reference host and local inbox on loopback using the existing pg container."""
import argparse
import base64
import hashlib
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from urllib.parse import urlsplit

from run_integration_decisions_e2e import APP, ROOT, ReferenceHost, expected, http, port, run, stop
from shared_postgres_fixture import database

TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
BOOTSTRAP = TARGET / "debug/examples/bootstrap_local_postgres"

REQUIRED_CHECKS = {
    "accounts": {
        "verified_personal_account_without_membership", "create_tenant_as_unique_owner",
        "owner_leave_protected", "tenant_management_login", "configure_registration",
        "join_with_verified_email_and_required_alias", "leave_and_rejoin_without_old_privileges",
        "hosted_spa", "hosted_bff", "bff_same_session_report_403_200_403", "hosted_cancel",
        "two_hosted_browser_tabs_complete_independently", "freeze_and_unfreeze_preserve_revocation",
        "personal_recovery_after_leaving_last_tenant", "platform_approval_and_immediate_callback_revocation",
        "stale_tenant_edit_conflicts", "delegated_callback_narrowing_disable_and_restore",
        "mobile_web_login_with_tenant_username", "owner_joins_another_tenant_as_ordinary_member",
        "fixed_entry_registration", "product_member_portal_opt_in", "transfer_and_archive_as_new_owner",
        "platform_restores_archived_owner_and_preserves_audit",
    },
    "branding": {
        "tenant_application_credentials_lifecycle_and_one_time_secret", "application_credentials_tenant_switch_clears_details",
        "private_brand_draft_logo_preview", "tenant_brand_publication_and_authorization",
        "platform_branding_conflict_republish_and_rollback_revokes_old_assets",
    },
}


def make_config(origin, smtp_port, chooser=False):
    return {
        "version": 2,
        "runtime": {
            "tenancy_mode": "enabled", "bind_addr": urlsplit(origin).netloc,
            "issuer": origin, "http": {"browser_origin": origin},
            "postgres": {"connection": {"uri_ref": {"env": "V4_EXPERIENCE_PG"},
                                       "schema_name": "experience", "tls_mode": "disable"}},
            "signing_key_file": "signing.der", "signing_algorithm": "RS256",
            "email": {"mode": "smtp", "smtp": {"host": "127.0.0.1", "port": smtp_port, "tls_mode": "plain"},
                      "from_email": "identity@example.test", "subject": "账号验证"},
            "account_security": {"authority": "v4-local-experience", "subject_key_file": "subject.key",
                                 "current": {"key_id": "local", "key_file": "security.keys"}, "recovery_email": True},
            **({} if chooser else {"personal_account": {"origin": origin, "cookie_name": "idp_v4_personal"}}),
        },
        "management": {"login_entry": "tenant-management" if chooser else "platform-management",
                       "client_id": "management", "mount_prefix": "/api",
                       "tenant_policy": {"kind": "choose"} if chooser else {"kind": "fixed", "tenant_id": "0"},
                       "browser": {"cookie_name": "idp_tenant_console" if chooser else "idp_platform_console"},
                       "ui": {"base_path": "/console"}},
        "business_entries": [],
    }


def configure_product(host, origin, password, secret, legacy_owner=None):
    owner = "reports-owner@example.test"
    admin = expected(http(host.origin, "POST", "/api/admin/auth/login",
                          {"email":"admin@example.test","password":password}), 200, "platform login")["tokens"]["access_token"]
    def api(method, path, body=None, tenant=None):
        headers = {"Authorization": "Bearer " + admin}
        if tenant is not None:
            headers["X-Embedded-Idp-Tenant-Id"] = tenant
        return expected(http(host.origin, method, "/api/admin" + path, body, headers),
                        (200, 201), method + " " + path)
    api("POST", "/tenants", {"tenant_id":"reports","name":"示例报告团队","allow_registration":False,
        "administrator":{"kind":"new","email":owner,"password":password}})
    if legacy_owner:
        api("POST", "/tenants", {"tenant_id":"legacy-member-only","name":"仅普通成员示例团队",
            "allow_registration":False,
            "administrator":{"kind":"new","email":"member-tenant-owner@example.test","password":password}})
        rows = api("GET", "/accounts", tenant="legacy-claim")["items"]
        account_id = next(row["account_id"] for row in rows if row["email"] == legacy_owner)
        for tenant in ("reports", "legacy-member-only"):
            api("POST", "/members/" + account_id + "/bind", {}, tenant)
        api("POST", "/access/security-admins/" + account_id, tenant="reports")
    entries = []
    for mode in ("spa", "bff"):
        client = "report-" + mode
        redirects = [origin + "/" + mode + "/callback"]
        if mode == "spa":
            redirects.append(origin + "/callback-alt")
        origins = [origin] if mode == "spa" else []
        api("POST", "/clients/upsert", {"client_id":client,"client_name":"示例报告 " + mode.upper(),
            "client_type":"profile_public" if mode == "spa" else "profile_confidential","pkce_required":True,
            "redirect_uris":redirects, **({"client_secret":secret} if mode == "bff" else {})})
        api("PUT", "/clients/" + client + "/login-profile", {"expected_version":0,"tenant_id":"reports",
            "issuer":host.origin,"login_entry":client,"channel":"web_" + mode,"enabled":True,"redirect_uris":redirects,
            "approved_redirect_uris":redirects,"browser_origins":origins,"approved_browser_origins":origins})
        entries.append({"login_entry":client,"client_id":client,"tenant_policy":{"kind":"fixed","tenant_id":"reports"},
                        "mount_prefix":"/" + client,"oidc":{"enabled":True},"registration_enabled": mode == "spa",
                        **({"signup_return_url": origin + "/spa"} if mode == "spa" else {})})
    path = host.directory / "config.json"
    settings = json.loads(path.read_text())
    settings["business_entries"] = entries
    settings["runtime"]["integration_decisions"] = {
        "admin_enabled": True, "decisions_enabled": True, "token_profiles": ["report-bff"],
        "binding_options": [{"tenant_id":"reports","business_id":"reports","token_profile":"report-bff"}]}
    path.write_text(json.dumps(settings))
    run([APP,"integration-decisions-init","--config",path], env=host.env)
    run([APP,"v4-schema","register-fixed-signup","--config",path,"--entry","report-spa"], env=host.env)
    host.start()
    scope = {"Authorization":"Bearer " + admin,"x-embedded-idp-tenant-id":"reports"}
    def report_api(method, path, body, business=True):
        return expected(http(host.origin,method,"/api/admin" + path,body,
            {**scope, **({"x-embedded-idp-business-id":"reports"} if business else {})}), (200,201), path)
    report_api("POST","/access/permissions",{"resource_type":"report","action":"read","description":"读取报告"})
    role = report_api("POST","/access/roles",{"key":"report_reader","name":"报告读者"})["role"]
    report_api("PUT","/access/roles/" + role["role_id"] + "/permissions", {
        "expected_version":role["version"],"permissions":[{"resource_type":"report","action":"read"}]})
    issued = report_api("POST","/integration/services",{"request_id":str(uuid.uuid4()),"name":"示例报告产品",
        "bindings":[{"business_id":"reports","token_profile":"report-bff"}]},False)
    return owner, issued["credential_secret"]


def enable_tenant_credential_admin(path, product_issuer):
    settings = json.loads(path.read_text())
    # Tenant-issued credentials must bind to the same trusted token profile as the product.
    settings["runtime"]["issuer"] = product_issuer
    settings["runtime"]["integration_decisions"] = {"admin_enabled": True, "decisions_enabled": False,
        "token_profiles": ["report-bff"],
        "binding_options": [{"tenant_id":"reports","business_id":"reports","token_profile":"report-bff"}]}
    settings["business_entries"] = [{"login_entry": "report-bff", "client_id": "report-bff",
        "mount_prefix": "/report-bff", "tenant_policy": {"kind": "fixed", "tenant_id": "reports"}}]
    path.write_text(json.dumps(settings))


def start_product(directory, host, password, stack, legacy_owner=None):
    portal = directory / "product"
    portal.mkdir()
    origin = f"https://127.0.0.1:{port()}"
    secret = secrets.token_urlsafe(36)
    owner, credential = configure_product(host, origin, password, secret, legacy_owner)
    key, cert = portal / "product.key", portal / "product.crt"
    run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-days","2","-keyout",key,"-out",cert,
         "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1"])
    pem = run(["openssl","x509","-in",cert,"-pubkey","-noout"])
    der = run(["openssl","pkey","-pubin","-outform","DER"], data=pem.encode(), binary=True)
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    for file in ("server.mjs","spa.js","style.css"):
        shutil.copyfile(ROOT / "examples/hosted-login-product" / file,portal / file)
    tar = json.loads(subprocess.check_output(["npm","pack",ROOT / "web/redirect","--offline","--json"],cwd=portal,text=True))[0]["filename"]
    (portal / "package.json").write_text(json.dumps({"private":True,"type":"module","dependencies":{"@embedded-idp/redirect":"file:" + tar}}))
    for command in (["install","--package-lock-only"],["ci"]):
        subprocess.run(["npm",*command,"--offline","--ignore-scripts","--no-audit"],cwd=portal,check=True,
                       stdout=subprocess.DEVNULL,timeout=60)
    report_dir = directory / "reports"
    report_dir.mkdir()
    for name in ("server.mjs","client.mjs"):
        shutil.copyfile(ROOT / "examples/http-report-product" / name, report_dir / name)
    (report_dir / "reports.json").write_text(json.dumps([{"tenant_id":"reports","report_id":i,"title":title}
        for i,title in [("sample-report","示例报告"),("other-report","另一份报告")]],ensure_ascii=False))
    credential_file = report_dir / "credential"
    credential_file.write_text(credential)
    report_port = port()
    report = subprocess.Popen(["node",report_dir / "server.mjs"],cwd=report_dir,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
        env={"PATH":os.environ["PATH"],"REPORT_CREDENTIAL_FILE":str(credential_file),
        "REPORT_DECISIONS_URL":host.origin + "/integration/v1/decisions","REPORT_TENANT":"reports",
        "REPORT_BUSINESS":"reports","REPORT_TOKEN_PROFILE":"report-bff","REPORT_PORT":str(report_port)})
    stack.callback(stop,report)
    for _ in range(60):
        if report.poll() is not None:
            raise RuntimeError("Independent report server exited before readiness")
        try:
            if http(f"http://127.0.0.1:{report_port}", "GET", "/api/reports")[0] == 401:
                break
        except OSError:
            pass
        time.sleep(0.1)
    else:
        raise RuntimeError("Independent report server did not become ready")
    product_settings = {"origin":origin,"issuer":host.origin,"tenant":"reports","spaClient":"report-spa","bffClient":"report-bff",
                        "reportOrigin":f"http://127.0.0.1:{report_port}", "signupUrl":host.origin + "/report-spa/auth/signup/",
                        "algorithm":"RS256","bffSecret":secret,"tlsKey":str(key),"tlsCert":str(cert)}
    config_path = portal / "server.json"
    config_path.write_text(json.dumps(product_settings))
    child = subprocess.Popen(["node",portal / "server.mjs",config_path], cwd=portal, stdin=subprocess.DEVNULL)
    stack.callback(stop,child)
    return {"product":origin,"product_owner":owner,"product_certificate":str(cert),"product_key_pin":pin}


def start(args, stack, suite="accounts"):
    db = stack.enter_context(database(args.pg_container))
    directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="idp-v4-experience-"))).resolve()
    mail = run(["docker", "run", "--rm", "-d", "--pull=never", "--log-driver=none",
                "-p", "127.0.0.1::8025", "-p", "127.0.0.1::1025", args.mailpit_image])
    stack.callback(run, ["docker", "stop", mail])
    def mail_port(container_port):
        return int(run(["docker", "port", mail, str(container_port) + "/tcp"]).rsplit(":", 1)[1])
    inbox = f"http://127.0.0.1:{mail_port(8025)}"
    smtp = mail_port(1025)
    env = {k: v for k, v in os.environ.items() if not k.startswith("EMBEDDED_IDP_")}
    env["V4_EXPERIENCE_PG"] = db.uri
    password = secrets.token_urlsafe(24) + "1a"
    (directory / "platform-password").write_text(password)
    signing = directory / "signing.der"
    run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", str(directory / "signing.pem")])
    run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(directory / "signing.pem"), "-outform", "DER", "-out", str(signing)])
    (directory / "subject.key").write_bytes(secrets.token_bytes(32))
    (directory / "security.keys").write_bytes(secrets.token_bytes(128))
    hosts = []
    platform_host = None
    tenant_host = None
    for chooser in (False, True):
        origin = f"http://127.0.0.1:{port()}"
        subdir = directory / ("tenant" if chooser else "platform")
        subdir.mkdir()
        for key in ("signing.der", "subject.key", "security.keys"):
            (subdir / key).write_bytes((directory / key).read_bytes())
        path = subdir / "config.json"
        settings = make_config(origin, smtp, chooser)
        if args.legacy_example and not chooser:
            # Personal accounts require V4 schema, while tenant_v7 is needed
            # briefly to create a genuine legacy tenant through the admin API.
            settings["runtime"].pop("personal_account")
        path.write_text(json.dumps(settings))
        if not chooser:
            if args.legacy_example:
                if not BOOTSTRAP.is_file():
                    raise RuntimeError(
                        f"{BOOTSTRAP} is missing; build it with cargo build --locked -p "
                        "embedded-idp-storage-postgres --example bootstrap_local_postgres"
                    )
                legacy_env = {**env, "EMBEDDED_IDP_APP_PG_URI": db.uri,
                    "EMBEDDED_IDP_APP_PG_SCHEMA": "experience", "EMBEDDED_IDP_APP_PG_TLS_MODE": "disable",
                    "EMBEDDED_IDP_APP_TENANCY_MODE": "enabled",
                    "EMBEDDED_IDP_APP_DEVICE_PROOF_ALGORITHM": "ML-DSA-44"}
                run([BOOTSTRAP, "--access-schema"], env=legacy_env)
            else:
                run([APP, "v4-schema", "init", "--config", path], env=env)
            run([APP, "bootstrap-admin", "--email", "admin@example.test", "--password-stdin"],
                data=password + "\n", env={**env, "EMBEDDED_IDP_APP_PG_URI": db.uri,
                    "EMBEDDED_IDP_APP_PG_SCHEMA": "experience", "EMBEDDED_IDP_APP_PG_TLS_MODE": "disable",
                    "EMBEDDED_IDP_APP_TENANCY_MODE": "enabled"})
            run(db.psql(), data="""insert into experience.oidc_clients
                (client_id,client_name,redirect_uris_json,client_type,pkce_required,created_at_epoch)
                values ('management','V4 management','["http://127.0.0.1/management-callback"]','public_desktop',true,1)""")
            for extension in ("foundation", "runtime"):
                common = ["--config", path, "--extension", extension]
                plan = json.loads(run([APP, "security-plan", *common], env=env))
                run([APP, "security-apply", *common, "--fingerprint", plan["fingerprint"]], env=env)
                run([APP, "security-check", *common], env=env)
        host = ReferenceHost(subdir, origin, env)
        stack.callback(host.stop)
        if not chooser and args.legacy_example:
            host.start()
            admin = expected(http(host.origin, "POST", "/api/admin/auth/login",
                                  {"email":"admin@example.test","password":password}),
                             200, "tenant_v7 platform login")["tokens"]["access_token"]
            expected(http(host.origin, "POST", "/api/admin/tenants", {
                "tenant_id":"legacy-claim", "name":"待指定所有者示例团队", "allow_registration":False,
                "administrator":{"kind":"new","email":"legacy-owner@example.test","password":password},
            }, {"Authorization":"Bearer " + admin}), (200, 201), "tenant_v7 legacy tenant creation")
            source = run(db.psql(), data="select module_version from experience.access_state where singleton")
            if source != "tenant_v7":
                raise RuntimeError("legacy sample must be created on tenant_v7 before V4 upgrade")
            bindings = run(db.psql(), data="""select count(*) from experience.access_memberships m
                join experience.access_role_bindings b on b.tenant_id=m.tenant_id and b.account_id=m.account_id
                join experience.access_roles r on r.tenant_id=b.tenant_id and r.business_id=b.business_id and r.id=b.role_id
                join experience.accounts a on a.id=m.account_id
                where m.tenant_id='legacy-claim' and a.email='legacy-owner@example.test'
                  and m.status='active' and r.kind='tenant_security_admin'""")
            if bindings != "1":
                raise RuntimeError("tenant_v7 sample administrator was not initialized")
            host.stop()
            run([APP, "v4-schema", "preflight", "--config", path], env=env)
            run([APP, "v4-schema", "upgrade", "--config", path], env=env)
            run([APP, "v4-schema", "check", "--config", path], env=env)
            migrated = run(db.psql(), data="""select count(*) from experience.tenant_governance
                where tenant_id='legacy-claim' and state='legacy_unclaimed' and owner_account_id is null""")
            if migrated != "1":
                raise RuntimeError("tenant_v7 sample did not migrate as unclaimed")
            settings["runtime"]["personal_account"] = {
                "origin": origin, "cookie_name": "idp_v4_personal"}
            path.write_text(json.dumps(settings))
        host.start()
        hosts.append(host.origin)
        if chooser:
            tenant_host = host
        else:
            platform_host = host
    info = {"personal": hosts[0] + "/personal/", "platform": hosts[0] + "/console/",
            "management": hosts[1] + "/console/", "inbox": inbox, "account": "admin@example.test",
            "password_file": str(directory / "platform-password"), "pid": os.getpid()}
    if args.legacy_example:
        info.update({"legacy_tenant_id":"legacy-claim", "legacy_owner":"legacy-owner@example.test"})
    legacy_owner = info.get("legacy_owner") if suite == "accounts" else None
    info.update(start_product(directory, platform_host, password, stack, legacy_owner))
    enable_tenant_credential_admin(tenant_host.directory / "config.json", platform_host.origin)
    tenant_host.start()
    if args.browser_check:
        result = subprocess.run(["node", "scripts/check_v4_personal_browser.mjs", args.browser_check.resolve(), suite],
                                cwd=ROOT, input=json.dumps(info), text=True, stdout=subprocess.PIPE, timeout=300)
        if result.returncode:
            states = run(db.psql(), data="select state, attempts, last_outcome, count(*) from experience.personal_email_outbox group by 1,2,3")
            raise RuntimeError("V4 browser check failed. Personal mail delivery states: " + states)
        outcome = json.loads(result.stdout)
        required = set(REQUIRED_CHECKS[suite])
        if args.legacy_example and suite == "accounts":
            required.update(("legacy_owner_reverification_and_claim", "personal_and_management_tenant_scopes"))
        if outcome.get("status") != "passed" or not required.issubset(outcome.get("checks", [])):
            raise RuntimeError("Missing V4 browser acceptance results for " + suite)
        return outcome["checks"]
    else:
        print(json.dumps(info, ensure_ascii=False), flush=True)
        stopped = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stopped.set())
        signal.signal(signal.SIGINT, lambda *_: stopped.set())
        stopped.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg-container", default="pg")
    parser.add_argument("--mailpit-image", default="axllent/mailpit:v1.27.8")
    parser.add_argument("--browser-check", type=Path, metavar="PLAYWRIGHT_MODULE")
    parser.add_argument("--legacy-example", action="store_true",
                        help="create a real tenant_v7 admin sample, upgrade it to tenant_v8, and keep it available for claiming")
    parser.add_argument("--result", type=Path, help="Write completed browser scenario names as JSON")
    os.umask(0o077)
    args = parser.parse_args()
    if args.browser_check:
        checks = []
        # Archiving the report tenant ends its login flows. Branding exercises
        # the active tenant and its published pages in an independent fixture.
        for suite in ("accounts", "branding"):
            with ExitStack() as resources:
                checks.extend(start(args, resources, suite))
        outcome = {"status": "passed", "binarySha256": hashlib.sha256(APP.read_bytes()).hexdigest(),
                   "checks": checks}
        print(json.dumps(outcome), flush=True)
        if args.result:
            args.result.write_text(json.dumps(outcome, indent=2) + "\n")
    else:
        with ExitStack() as resources:
            start(args, resources)
