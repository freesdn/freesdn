#!/usr/bin/env bash
# Wait for a started stack: the edge answering, then the API answering ready through it.
# The edge's /healthz is Caddy's own fixed reply: it passed with no API behind it, and
# the installer said the stack was healthy (baseline B25). Each answer is reported on
# its own line; on a timeout the diagnosis names the one that did not answer.
#
# Usage: wait-for-stack.sh EDGE_URL READY_URL [curl options...]
#   EDGE_URL   edge liveness (Caddy's /healthz; in a dev install, the API itself)
#   READY_URL  the API's readiness through that edge (/api/v1/health/ready)
#   Any curl options (such as --resolve) are given to every probe.
# Environment: WAIT_SECONDS (default 240), WAIT_INTERVAL (default 3).
# Exit status: 0 when both answer 200; 4 on a timeout (install.sh's code for it);
# 2 on a usage error.
set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "usage: $0 EDGE_URL READY_URL [curl options...]" >&2
    exit 2
fi
edge_url=$1
ready_url=$2
shift 2
wait_seconds=${WAIT_SECONDS:-240}
interval=${WAIT_INTERVAL:-3}

# A real 200 only: `curl -sf` passes a 308, and Caddy 308s plain HTTP to HTTPS for a
# hostname site.
status_of() {
    local url=$1 code
    shift
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$@" "$url" 2>/dev/null) || true
    printf '%s' "${code:-000}"
}

deadline=$(( $(date +%s) + wait_seconds ))
edge=000
ready=000
while :; do
    edge=$(status_of "$edge_url" "$@")
    if [ "$edge" = 200 ]; then
        ready=$(status_of "$ready_url" "$@")
        if [ "$ready" = 200 ]; then
            printf '\n'
            echo "edge: answers at $edge_url"
            echo "api: ready through the edge at $ready_url"
            exit 0
        fi
    fi
    if (( $(date +%s) >= deadline )); then
        printf '\n'
        if [ "$edge" != 200 ]; then
            echo "Timed out after ${wait_seconds}s: the edge did not answer at $edge_url (last status $edge)" >&2
        else
            echo "Timed out after ${wait_seconds}s: the edge answers at $edge_url, but the API behind it is not ready at $ready_url (last status $ready)" >&2
        fi
        exit 4
    fi
    printf '.'
    sleep "$interval"
done
