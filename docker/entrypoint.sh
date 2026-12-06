#!/bin/sh
set -eu
umask 077

# The first-run helper generates a hex-only password; do not accept a value
# that could change the authority or query parameters in the connection URI.
case "${POSTGRES_PASSWORD:-}" in
    ''|*[!0-9a-f]*) echo "Invalid Docker database configuration; see docs/docker-quickstart.md." >&2; exit 2 ;;
esac
if [ "${#POSTGRES_PASSWORD}" -ne 64 ]; then
    echo "Invalid Docker database configuration; see docs/docker-quickstart.md." >&2
    exit 2
fi
# Resolve Docker's trusted service name before entering the database
# transport, which requires a literal hostaddr to keep connection I/O bounded.
db_addr="$(timeout 5 getent ahostsv4 db | awk 'NR == 1 {print $1}')"
if [ -z "$db_addr" ]; then
    echo "Cannot resolve the Compose PostgreSQL service (db)." >&2
    exit 1
fi
export EMBEDDED_IDP_APP_PG_URI="postgres://idp:${POSTGRES_PASSWORD}@db:5432/idp?hostaddr=${db_addr}"

case "${1:-}" in
    serve)
        [ "$#" -eq 1 ]
        unset POSTGRES_PASSWORD
        exec embedded-idp-app
        ;;
    bootstrap)
        [ "$#" -eq 2 ] || { echo "usage: bootstrap ADMIN_EMAIL (password on stdin)" >&2; exit 2; }
        key="${EMBEDDED_IDP_APP_SIGNING_KEY_FILE:?}"
        if [ ! -e "$key" ]; then
            # The schema name is fixed by the local Compose profile. An
            # initialized database with a missing key needs a restore, not a
            # fresh signing identity.
            present="$(PGHOSTADDR="$db_addr" PGCONNECT_TIMEOUT=5 PGPASSWORD="$POSTGRES_PASSWORD" psql -X -qAt -v ON_ERROR_STOP=1 \
                -h db -U idp -d idp -c "SELECT to_regnamespace('embedded_idp_docker') IS NOT NULL")"
            if [ "$present" != f ]; then
                echo "Existing Docker schema has no signing key. Restore its signing-keys volume." >&2
                exit 1
            fi
            temp="$(mktemp "${key}.tmp.XXXXXX")"
            trap 'rm -f -- "$temp" "${temp}.der"' EXIT
            trap 'exit 1' HUP INT TERM
            openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$temp" 2>/dev/null
            openssl pkcs8 -topk8 -nocrypt -in "$temp" -outform DER -out "${temp}.der"
            chmod 600 "${temp}.der"
            # Publication is atomic and an existing key is never replaced.
            ln "${temp}.der" "$key" || [ -s "$key" ]
            rm -f -- "$temp" "${temp}.der"
            trap - EXIT HUP INT TERM
        fi
        unset POSTGRES_PASSWORD
        bootstrap_local_postgres --access-schema </dev/null
        exec embedded-idp-app bootstrap-admin --email "$2" --password-stdin
        ;;
    *) echo "Unknown Docker entrypoint command." >&2; exit 2 ;;
esac
