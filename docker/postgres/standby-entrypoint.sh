#!/usr/bin/env bash
# =============================================================================
# Standby bootstrap for the HA-drill Postgres replica.
# =============================================================================
#
# On first boot:
#   1. Verify the primary is reachable.
#   2. Run ``pg_basebackup`` from the primary to seed the standby data dir.
#   3. Write a minimal ``postgresql.auto.conf`` with primary_conninfo so the
#      standby starts streaming WAL on first start.
#   4. Drop a ``standby.signal`` file - Postgres 12+ uses that file (instead
#      of recovery.conf) to know "come up as a hot standby."
#
# On subsequent boots the data dir is already seeded; we just exec postgres.
# Both start it with at least the primary's max_connections: a hot standby refuses
# fewer. That is POSTGRES_MAX_CONNECTIONS (as docker-compose.yml gives the primary), or
# the primary's own current limit when it is higher (start_limit below).
#
# Env vars expected (set by docker-compose.ha.yml):
#   PRIMARY_HOST, PRIMARY_PORT
#   REPL_USER, REPL_PASSWORD
#   POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB
#
# This script is INTENTIONALLY simple - it's drill infrastructure, not a
# production-grade Patroni setup. For real prod HA use Patroni / repmgr.

set -euo pipefail

DATA_DIR="${PGDATA:-/var/lib/postgresql/data}"
# There while the first copy runs. Beside the data dir: pg_basebackup wants that empty.
COPYING="${DATA_DIR}.copying"

# The limit to start with: a hot standby with fewer connections than its primary
# stops replaying, and an ALTER SYSTEM made on the primary after this standby was
# seeded never reaches its data dir (postgresql.auto.conf is not replicated). The
# highest of the floor, the primary's limit as of the last parameter change this
# standby replayed (its control file, readable with the primary down) and the
# primary's current limit, asked over a replication connection (SHOW is a replication
# command; pg_hba lets this standby make that connection only). The runtime entrypoint
# still keeps this cluster's own limit when that is higher.
start_limit() {
    local floor="${POSTGRES_MAX_CONNECTIONS:-400}" limit known="" primary="" value
    limit=$floor
    if [ -s "${DATA_DIR}/global/pg_control" ]; then
        known=$(LC_ALL=C pg_controldata -D "${DATA_DIR}" 2>/dev/null \
            | sed -n 's/^max_connections setting: *//p' || true)
    fi
    if [ -n "${PRIMARY_HOST:-}" ] && [ -n "${REPL_USER:-}" ]; then
        primary=$(PGPASSWORD="${REPL_PASSWORD:-}" PGCONNECT_TIMEOUT=5 psql -XAtq \
            "host=${PRIMARY_HOST} port=${PRIMARY_PORT:-5432} user=${REPL_USER} replication=true" \
            -c "SHOW max_connections" 2>/dev/null || true)
    fi
    for value in "$known" "$primary"; do
        if [[ "$value" =~ ^[0-9]+$ ]] && (( 10#$value > 10#$limit )); then
            limit=$value
        fi
    done
    if (( 10#$limit > 10#$floor )); then
        echo "[standby-entrypoint] the primary allows ${limit} connections, more than ${floor}: starting with its limit" >&2
    fi
    printf '%s' "$limit"
}

# A first copy that was cut short (the host restarted, the container was stopped) leaves a
# PG_VERSION, one of the first files, and nothing PostgreSQL can start from: the standby
# restarted for ever. A copy from before the mark lacks the control file, which comes last.
if [ -e "$COPYING" ] || { [ -s "${DATA_DIR}/PG_VERSION" ] && [ ! -s "${DATA_DIR}/global/pg_control" ]; }; then
    echo "[standby-entrypoint] the first copy was cut short - removing it and copying again"
    mkdir -p "${DATA_DIR}"
    find "${DATA_DIR}" -mindepth 1 -delete
fi

# If the data dir already has a PG_VERSION file the standby has been seeded.
if [ -s "${DATA_DIR}/PG_VERSION" ]; then
    echo "[standby-entrypoint] data dir already seeded - starting postgres"
    limit=$(start_limit)
    exec docker-entrypoint.sh postgres -c "max_connections=${limit}"
fi

# First-boot bootstrap. Wait for primary to be reachable before pg_basebackup.
echo "[standby-entrypoint] waiting for primary ${PRIMARY_HOST}:${PRIMARY_PORT}…"
for i in $(seq 1 60); do
    if pg_isready -h "${PRIMARY_HOST}" -p "${PRIMARY_PORT}" -U "${POSTGRES_USER}" >/dev/null 2>&1; then
        echo "[standby-entrypoint] primary reachable"
        break
    fi
    if [ "$i" -eq 60 ]; then
        echo "[standby-entrypoint] primary never came up; refusing to bootstrap"
        exit 1
    fi
    sleep 2
done

# Ensure the data dir exists and is owned by postgres.
mkdir -p "${DATA_DIR}"
chown -R postgres:postgres "${DATA_DIR}"
chmod 700 "${DATA_DIR}"

# pg_basebackup as the replication user. -X stream pulls WAL during the backup
# so we don't need an archive on the primary for the initial sync.
echo "[standby-entrypoint] running pg_basebackup from ${PRIMARY_HOST}:${PRIMARY_PORT}"
touch "$COPYING"
export PGPASSWORD="${REPL_PASSWORD}"
gosu postgres pg_basebackup \
    --host="${PRIMARY_HOST}" \
    --port="${PRIMARY_PORT}" \
    --username="${REPL_USER}" \
    --pgdata="${DATA_DIR}" \
    --wal-method=stream \
    --progress \
    --verbose \
    --write-recovery-conf
unset PGPASSWORD


# pg_basebackup --write-recovery-conf already drops standby.signal +
# primary_conninfo into postgresql.auto.conf since Postgres 12. Double-check.
if [ ! -f "${DATA_DIR}/standby.signal" ]; then
    touch "${DATA_DIR}/standby.signal"
    chown postgres:postgres "${DATA_DIR}/standby.signal"
fi
rm -f "$COPYING"

echo "[standby-entrypoint] bootstrap complete - starting postgres"
limit=$(start_limit)
exec docker-entrypoint.sh postgres -c "max_connections=${limit}"
