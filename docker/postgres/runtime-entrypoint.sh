#!/usr/bin/env bash
# Prevent an accidental physical cross-libc upgrade BEFORE upstream chown/init.
# This is an operator safety guard, not an access-control boundary for root.
#
# It ADOPTS a compatible unmarked cluster rather than refusing it. The marker
# file is a FreeSDN invention, so every cluster initialised by a release that
# predates it -- including every 26.09.0 deployment -- has no marker at all. A
# plain missing-marker refusal therefore blocks the ordinary upgrade path for
# everyone while catching nothing, because an incompatible cluster created by a
# musl image DOES carry a marker and is still caught by the mismatch branch.
#
# Adoption is decided on the marker, NOT on the cluster's collation. An earlier
# draft of this header claimed pg_controldata could distinguish a glibc cluster
# from a musl/builtin C.UTF-8 one; it cannot. PostgreSQL 16 removed LC_COLLATE
# and LC_CTYPE from both the server GUC and pg_controldata's output, so that
# check read an empty string and refused every valid cluster. See the long
# comment on the adoption branch below for what is actually relied on.
set -euo pipefail

# The last max_connections set in a configuration file ($1), as PostgreSQL reads it:
# names are case-insensitive, "=" is optional, a value may be quoted and a comment may
# follow. An include inside the file is not followed. Prints nothing when none is set.
# The value is printed in decimal as PostgreSQL reads it: a leading zero is octal there
# ('0600' is 384), and one with an 8 or 9 after the zero it cannot read prints nothing.
conf_limit() {
    local line value=""
    [[ -r "$1" ]] || return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        line=${line%%#*}
        line=${line,,}
        if [[ "$line" =~ ^[[:space:]]*max_connections[[:space:]]*=?[[:space:]]*\'?([0-9]+)\'?[[:space:]]*$ ]]; then
            value=${BASH_REMATCH[1]}
        fi
    done < "$1"
    if [[ "$value" =~ ^0[0-7]+$ ]]; then
        value=$((8#$value))
    elif [[ "$value" =~ ^0[0-9]+$ ]]; then
        value=""
    fi
    printf '%s' "$value"
}

if [[ "${1:-}" == -* ]]; then set -- postgres "$@"; fi
if [[ "${1:-}" == postgres ]]; then
    # Match upstream's informational commands; these never start a database.
    for arg in "$@"; do
        case "$arg" in -\?|--help|--describe-config|-V|--version)
            exec /usr/local/bin/docker-entrypoint-upstream.sh "$@";;
        esac
    done
    : "${PGDATA:?PGDATA must be set}"
    # Upstream checks old layouts only after preparing/chowning directories.
    # Refuse them first, including the former standby mount at .../data.
    for old in /var/lib/postgresql/PG_VERSION /var/lib/postgresql/data/PG_VERSION /var/lib/postgresql/*/docker/PG_VERSION; do
        if [[ -s "$old" && "$old" != "$PGDATA/PG_VERSION" ]]; then
            echo >&2 'FreeSDN: another database data layout is present. Refusing initialization or ownership changes.'
            exit 78
        fi
    done
    expected=$(cat /usr/local/share/freesdn-database-runtime)
    marker="$PGDATA/FREESDN_RUNTIME"

    if [[ -s "$PGDATA/PG_VERSION" ]]; then
        existing_major=$(tr -dc '0-9' < "$PGDATA/PG_VERSION")
        if [[ "$existing_major" != "$PG_MAJOR" ]]; then
            echo >&2 "FreeSDN: cluster is PostgreSQL ${existing_major}, this image is ${PG_MAJOR}."
            echo >&2 'A major-version change is a separate reviewed operation. Refusing to start.'
            exit 78
        fi

        if [[ -L "$marker" ]]; then
            echo >&2 'FreeSDN: runtime marker is a symlink. Refusing to start.'
            exit 78
        fi

        if [[ -f "$marker" ]]; then
            if [[ "$(cat "$marker")" != "$expected" ]]; then
                echo >&2 'FreeSDN: database runtime mismatch. Refusing to start or change ownership.'
                echo >&2 "  cluster: $(cat "$marker")"
                echo >&2 "  image:   ${expected}"
                echo >&2 'Keep the old image and volume. Use the documented offline logical migration into a NEW volume.'
                echo >&2 'Do not create a marker manually or use pg_upgrade across libc implementations.'
                exit 78
            fi
        else
            # No marker: a cluster initialised by a release older than the
            # marker itself. Adopt it, because the absence is itself the
            # evidence:
            #
            #   * FREESDN_RUNTIME is a FreeSDN invention written by
            #     zz-freesdn-runtime.sh during initdb. Any cluster an Alpine
            #     image initialised therefore HAS a marker, and is caught by the
            #     mismatch branch above.
            #   * Every release that predates the marker shipped
            #     postgres:*-trixie, so an unmarked cluster is a Debian/glibc
            #     cluster. Published 26.09.0 is the obvious case.
            #
            # Collation is deliberately NOT consulted, because it cannot be:
            # PostgreSQL 16 removed LC_COLLATE and LC_CTYPE from BOTH the
            # server-level GUC and pg_controldata's output. On 18 the control
            # file reports no locale, collation or encoding field at all, so any
            # attempt to read one back yields an empty string -- which is how an
            # earlier version of this guard managed to refuse every real
            # 26.09.0 cluster while believing it was being careful. Per-database
            # collation now lives in pg_database.datcollate, which needs a
            # running server and so cannot gate startup.
            #
            # Operators who know their unmarked cluster is NOT glibc can set
            # FREESDN_REFUSE_UNMARKED=1 to restore a hard refusal.
            if [[ "${FREESDN_REFUSE_UNMARKED:-0}" == "1" ]]; then
                echo >&2 'FreeSDN: unmarked cluster and FREESDN_REFUSE_UNMARKED=1. Refusing to start.'
                echo >&2 'Use the documented offline logical migration into a NEW volume.'
                exit 78
            fi
            echo >&2 "FreeSDN: adopting an unmarked PostgreSQL ${existing_major} cluster."
            echo >&2 'FreeSDN: no marker means it predates the marker, so it is a Debian/glibc cluster.'
            echo >&2 "FreeSDN: recording runtime marker ${expected}. No data is read, rewritten or converted."
            printf '%s\n' "$expected" > "$marker"
        fi
    fi

    # Compose passes the connection limit the stack's pools need
    # ("-c max_connections=N", POSTGRES_MAX_CONNECTIONS). It is a floor: a cluster
    # whose own configuration allows more (custom.conf, ALTER SYSTEM) keeps its
    # limit, so an upgrade never lowers one an operator raised. The HA standby
    # starts through here too, with the same files (a hot standby refuses fewer
    # connections than its primary).
    if [[ -s "$PGDATA/PG_VERSION" ]]; then
        as_owner=()
        if [[ "$(id -u)" == 0 ]]; then as_owner=(gosu postgres); fi
        args=()
        for arg in "$@"; do
            if [[ "$arg" =~ ^max_connections=([0-9]+)$ ]]; then
                floor=${BASH_REMATCH[1]}
                configured=$("${as_owner[@]}" postgres -C max_connections -D "$PGDATA" 2>/dev/null || true)
                if [[ "$configured" =~ ^[0-9]+$ ]] && (( 10#$configured > 10#$floor )); then
                    echo >&2 "FreeSDN: the cluster allows ${configured} connections, more than ${floor}: keeping its limit."
                    arg="max_connections=${configured}"
                elif [[ ! "$configured" =~ ^[0-9]+$ ]]; then
                    # Said, not silent (gate 03 round 16): a limit an operator raised
                    # is not kept on this start.
                    echo >&2 "FreeSDN: could not read the cluster's own connection limit; starting with ${floor}. A higher limit set in custom.conf or by ALTER SYSTEM is not kept on this start."
                fi
            fi
            args+=("$arg")
        done
        set -- "${args[@]}"
    else
        # A new cluster has no configuration to ask yet, and the floor on the command
        # line beats a larger limit custom.conf sets: its first start, the only one
        # before the cluster's own files include custom.conf, took the floor.
        wanted=$(conf_limit /etc/postgresql/conf.d/custom.conf)
        if [[ -n "$wanted" ]]; then
            args=()
            for arg in "$@"; do
                if [[ "$arg" =~ ^max_connections=([0-9]+)$ ]]; then
                    floor=${BASH_REMATCH[1]}
                    if (( 10#$wanted > 10#$floor )); then
                        echo >&2 "FreeSDN: custom.conf allows ${wanted} connections, more than ${floor}: the new cluster starts with its limit."
                        arg="max_connections=${wanted}"
                    fi
                fi
                args+=("$arg")
            done
            set -- "${args[@]}"
        fi
    fi
fi
exec /usr/local/bin/docker-entrypoint-upstream.sh "$@"
