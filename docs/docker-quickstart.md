# Docker Compose Quick Start

[English](docker-quickstart.md) | [简体中文](docker-quickstart.zh-CN.md)

This setup runs the reference host for **local trial and host integration**; it
is not a public production deployment. It requires Docker Engine or Docker
Desktop and Docker Compose v2 with `up --wait`. By default the script pulls the
prebuilt `ghcr.io/ooctoo/rust-embedded-idp` image from GHCR (pass `--build` or
set `IDP_DOCKER_BUILD=1` to build from the current checkout instead), so no
local Rust, Node.js, pnpm, or PostgreSQL installation is required.

This quickstart uses the standard management console on `tenant_v6`.
For the personal portal, self-service tenant governance and the report
product, use the [V4 walkthrough](v4-local-experience.md) with its own
temporary database. The [compatibility guide](compatibility.md) explains
the difference between the image tag and the database layout.

## First start

From the repository root:

```bash
./scripts/docker_quickstart.sh admin@example.test
```

Enter your chosen administrator password when prompted (no echo; never written
to an env file or passed as a CLI argument). The script starts an isolated
PostgreSQL container, initializes the default `tenant_v6` schema, creates the
initial platform administrator, and waits until the service is ready. Open
[http://127.0.0.1:9200/](http://127.0.0.1:9200/) and sign in with that email
and password. Multi-tenancy is enabled by default, and the initial
administrator belongs to platform management domain `0`; from the platform
console you can create tenants and their first tenant administrator.

To use a different port, set `export IDP_DOCKER_PORT=19200` first and keep the
same value for subsequent commands. Open the exact `127.0.0.1` URL shown — do
not replace it with `localhost`, because browser sessions validate exact
origin.

PostgreSQL is not published to the host; it is reachable only inside the
private Compose network. The web port binds loopback only. Without SMTP
configured, registration verification emails use the reference host's local
log mode — use this only with synthetic test accounts and never expose logs or
handle real users with it. TLS, public domains, email delivery, key rotation,
production database privileges, and backups remain the deployer's
responsibility.

## Daily usage and persistence

```bash
docker compose ps
docker compose logs idp
docker compose down
docker compose up -d --wait
```

A regular `down` keeps named volumes: `postgres-data` holds the database and
`signing-keys` holds the signing key. The initially generated database password
is stored in the git-ignored `.local/docker/db.env` and injected into
containers by Compose; anyone with Docker administrative access can inspect
container configuration. Keep that file alongside the volumes and do not
overwrite or commit it.

Do not use `down -v` for routine stops — it deletes both the database and the
signing key. Do not change the Compose project name and expect to reuse the
same volumes. The app resolves the Compose database address on startup; if you
replace the database container separately, run `docker compose restart idp` to
refresh the connection address.

If startup fails, inspect `docker compose logs db idp` and
`curl --fail http://127.0.0.1:9200/readyz`. If the first initialization is
interrupted, re-run the same command with the **same administrator email**; it
will not overwrite an existing signing key, reset passwords, or auto-migrate an
older schema. If volumes or signing keys are lost, restore from backup rather
than regenerating them over an existing environment.
