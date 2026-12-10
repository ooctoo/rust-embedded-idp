#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
source "${SCRIPT_DIR}/load_dev_env.sh"
load_dev_env "${1:-}"

PG_CONNECTION_URI="${EMBEDDED_IDP_TEST_PG_CONNECTION_URI:-}"

if [[ -z "${PG_CONNECTION_URI}" ]]; then
  echo "missing EMBEDDED_IDP_TEST_PG_CONNECTION_URI"
  exit 1
fi

cd "${MODULE_ROOT}"

LIVE_TEST_THREADS="${EMBEDDED_IDP_LIVE_TEST_THREADS:-2}"
if [[ ! "${LIVE_TEST_THREADS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "invalid EMBEDDED_IDP_LIVE_TEST_THREADS: ${LIVE_TEST_THREADS}" >&2
  exit 2
fi

echo "running live postgres integration tests (test-threads=${LIVE_TEST_THREADS})"

web_start=$SECONDS
pnpm --dir web build
echo "live postgres web build seconds: $((SECONDS - web_start))"

EMBEDDED_IDP_TEST_PG_CONNECTION_URI="${PG_CONNECTION_URI}" \
cargo test -p embedded-idp-storage-postgres --locked --test live_postgres --test live_access --test live_access_admin --test live_access_bootstrap --test live_access_tenants --test live_business_admin --test live_pool --test live_tenant_registration --test live_integration_credentials --test live_platform_account_governance -- --ignored --nocapture --test-threads="${LIVE_TEST_THREADS}"

EMBEDDED_IDP_TEST_PG_CONNECTION_URI="${PG_CONNECTION_URI}" \
cargo test -p embedded-idp-app --locked --test live_bootstrap_admin --test live_reference_host -- --ignored --nocapture --test-threads="${LIVE_TEST_THREADS}"
