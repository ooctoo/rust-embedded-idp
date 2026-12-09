"""Run acceptance tests in an owned database on an existing PostgreSQL container."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import json
import secrets
import subprocess


def run(cmd, *, data=None):
    result = subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=75)
    if result.returncode:
        raise RuntimeError("shared PostgreSQL fixture command failed: " + str(cmd[0]))
    return result.stdout.strip()


@dataclass(frozen=True)
class TestDatabase:
    container: str
    uri: str
    address: str
    version: str
    name: str
    restore: str
    admin: str

    def psql(self, database=None):
        return ["docker", "exec", "-i", self.container, "psql", "-XqAt",
                "-v", "ON_ERROR_STOP=1", "-U", self.admin, "-d", database or self.name]


@contextmanager
def database(container, *, restore_copy=False, test_role_management=False):
    # Inspect only networking facts. Shared-container passwords never enter the report.
    network = json.loads(run(["docker", "inspect", "--format", "{{json .NetworkSettings}}", container]))
    ports = network["Ports"].get("5432/tcp") or []
    local_port = next((p["HostPort"] for p in ports if p["HostIp"] in ("127.0.0.1", "0.0.0.0")), None)
    if not local_port:
        raise RuntimeError("existing PostgreSQL container must publish its database port locally")
    addresses = [n["IPAddress"] for n in network["Networks"].values() if n.get("IPAddress")]
    if not addresses:
        raise RuntimeError("existing PostgreSQL container has no reachable test address")
    admin = run(["docker", "exec", container, "sh", "-c", 'printf %s "${POSTGRES_USER:-postgres}"'])
    psql = ["docker", "exec", "-i", container, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1",
            "-U", admin, "-d", "postgres"]
    version = run(psql, data="show server_version;")
    if not version.startswith("18."):
        raise RuntimeError("fixture requires PostgreSQL 18")
    # Each run owns two databases and one restricted LOGIN. No existing
    # application schema, cluster role or container lifecycle belongs to it.
    name = "idp_e2e_" + secrets.token_hex(10)
    restore = name + "_restore"
    password = secrets.token_hex(32)
    uri = f"postgresql://{name}:{password}@127.0.0.1:{local_port}/{name}"
    with ExitStack() as owned:
        run(psql, data=f"create role {name} login password '{password}';")
        owned.callback(run, psql, data=f"drop role {name};")
        if test_role_management:
            # The schema-initialization suite provisions its own restricted
            # migrator/runtime roles. PG18 limits role administration to members
            # with ADMIN OPTION, including the roles this fixture creates.
            run(psql,data=f"alter role {name} createrole; alter role {name} set createrole_self_grant = 'inherit,set';")
        for db_name in ([name, restore] if restore_copy else [name]):
            run(psql, data=f"create database {db_name} owner {name};")
            owned.callback(run, psql, data=f"drop database {db_name};")
        yield TestDatabase(container, uri, addresses[0], version, name, restore, admin)

