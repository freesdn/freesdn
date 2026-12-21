#!/usr/bin/env bash
# Health check of the HA PostgreSQL standby (docker-compose.ha.yml). pg_isready answered
# for a standby that had lost its primary, and for one that had never been in recovery
# (baseline B25). Healthy here means: in recovery, the WAL receiver streaming from the
# primary, a message from the primary within STANDBY_MAX_SILENCE_SECONDS (the receiver
# asks for one when the primary is idle), and replay within STANDBY_MAX_REPLAY_LAG_BYTES
# of what was received. One line gives the role, the receiver state and the lag.
#
# The failover stays manual (High Availability docs): a standby promoted on purpose is a
# primary, checked as one once it is recreated with STANDBY_PROMOTED=true.
set -uo pipefail

max_silence=${STANDBY_MAX_SILENCE_SECONDS:-90}
max_lag=${STANDBY_MAX_REPLAY_LAG_BYTES:-268435456}

query="SELECT pg_is_in_recovery(),
  coalesce((SELECT status FROM pg_stat_wal_receiver), 'none'),
  coalesce((SELECT floor(extract(epoch FROM now() - last_msg_receipt_time))::bigint
            FROM pg_stat_wal_receiver), 0),
  coalesce(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()), 0)::bigint"

if ! row=$(psql -X -qAt -F '|' -U "${POSTGRES_USER:-freesdn}" -d "${POSTGRES_DB:-freesdn}" \
        -c "$query" 2>&1); then
    echo "standby: PostgreSQL does not answer (${row##*$'\n'})"
    exit 1
fi
IFS='|' read -r recovery receiver silence lag <<<"$row"
if ! [[ "$silence" =~ ^-?[0-9]+$ && "$lag" =~ ^-?[0-9]+$ ]]; then
    echo "standby: unexpected answer from PostgreSQL: $row"
    exit 1
fi

if [ "$recovery" != t ]; then
    if [ "${STANDBY_PROMOTED:-false}" = true ]; then
        echo "role primary (promoted on purpose)"
        exit 0
    fi
    echo "role primary: not in recovery, so not following the primary (promoted, or" \
        "started without standby.signal). After a deliberate promotion, recreate it" \
        "with POSTGRES_STANDBY_PROMOTED=true."
    exit 1
fi
if [ "$receiver" != streaming ]; then
    echo "role standby; WAL receiver ${receiver}: not streaming from the primary"
    exit 1
fi
if (( silence > max_silence )); then
    echo "role standby; receiver streaming, but nothing from the primary for ${silence}s" \
        "(limit ${max_silence}s)"
    exit 1
fi
if (( lag > max_lag )); then
    echo "role standby; receiver streaming; replay ${lag} bytes behind what it received" \
        "(limit ${max_lag})"
    exit 1
fi
echo "role standby; receiver streaming; last message ${silence}s ago; replay lag ${lag} bytes"
