#!/bin/sh
# FreeSDN Backend - Production Entrypoint
# Runs database migrations, configures Gunicorn for the host machine,
# then starts the application server.
set -e

echo "[entrypoint] Running database migrations..."
python scripts/migrate.py

echo "[entrypoint] Running LogDB (TimescaleDB) migration..."
python scripts/migrate_logdb.py

# ── VPN overlay daemons (OPT-IN; default OFF — the `vpn` SIDECAR owns them) ───
# In the shipped topology a dedicated privileged `vpn` container runs tailscaled
# + the NetBird daemon + the OpenVPN supervisor, and api/worker share its network
# namespace (docker-compose `network_mode: "service:vpn"`) — so these hardened,
# non-root, read-only app containers do NOT run VPN daemons themselves. This block
# only fires if FREESDN_VPN_AUTOSTART=true (an all-in-one single-container deploy
# that has the binaries + NET_ADMIN + /dev/net/tun). Backgrounded + `|| true` so a
# daemon that can't start degrades the VPN feature to "not connected", never a
# crash-loop.
if [ "${FREESDN_VPN_AUTOSTART:-false}" = "true" ]; then
    echo "[entrypoint] Starting supervised tailscaled (userspace-networking)..."
    python -m app.tailscaled_supervisor --detach || true
    if command -v netbird >/dev/null 2>&1; then
        echo "[entrypoint] Starting netbird daemon..."
        ( netbird service run >/var/lib/netbird/netbird.log 2>&1 || true ) &
    fi
elif [ "${TAILSCALE_RUNTIME:-}" = "container" ]; then
    # ── Tailscale runs in its own container (docker-compose `tailscale`) ─────
    # The runtime container owns tailscaled and its node state, starts it once
    # Tailscale is in use, and Docker restarts it. Nothing to start here: this
    # container only has the socket volume, and drives tailscaled through it.
    :
else
    # ── Capless Tailscale in this container (outside the shipped compose) ────
    # Once Tailscale has been started in this deployment its node state lives
    # in the tailscale_state volume, so bring the daemon back on every api
    # start instead of leaving the node offline until someone clicks Connect
    # again. A no-op when never enrolled, in VPN sidecar mode (the vpn
    # container owns tailscaled), or when the binary or volumes are absent.
    # The supervisor detaches, restarts tailscaled if it exits, logs to
    # /var/lib/tailscale/tailscaled.log, and is shared safely with a second
    # api replica (one daemon per state volume, flock).
    python -m app.tailscaled_supervisor --detach --if-enrolled || true
fi

# ── Gunicorn elastic configuration ──────────────────────────────────────────
# All tunables default to conservative values suitable for a small controller.
# Override via environment variables in docker-compose / .env for larger hardware.
export WEB_CONCURRENCY="${WEB_CONCURRENCY:-2}"
export GUNICORN_MAX_REQUESTS_JITTER="${GUNICORN_MAX_REQUESTS_JITTER:-50}"
# 62 s: requests in flight get 30 s (app/server_worker.py), then the application's
# teardown, whose automation stop is bounded to fit what is left.
export GUNICORN_GRACEFUL_TIMEOUT="${GUNICORN_GRACEFUL_TIMEOUT:-62}"
export GUNICORN_TIMEOUT="${GUNICORN_TIMEOUT:-120}"
export GUNICORN_KEEP_ALIVE="${GUNICORN_KEEP_ALIVE:-5}"

# SECURITY: Gunicorn only trusts X-Forwarded-* headers from these IPs.
# Anything not in this list cannot spoof X-Forwarded-For to defeat the
# per-IP rate limiter in app/api/v1/endpoints/auth.py. Default is
# loopback-only; docker-compose sets the compose network CIDR so the
# nginx sidecar is trusted. NEVER set to "*" in production.
export FORWARDED_ALLOW_IPS="${FORWARDED_ALLOW_IPS:-127.0.0.1}"

if [ "$FORWARDED_ALLOW_IPS" = "*" ]; then
    echo "[entrypoint] FATAL: FORWARDED_ALLOW_IPS=* is forbidden - it allows"
    echo "[entrypoint]        X-Forwarded-For spoofing and defeats the rate limiter."
    echo "[entrypoint]        Set it to the reverse-proxy IP or CIDR block."
    exit 1
fi

# Each server process needs up to 550 MB in use. Over the container's limit the kernel
# kills one in the middle of a request, a device write included, and nothing on a page
# says so. An env file keeps its old API_MEM_LIMIT over an update, so it is said here.
warn_if_memory_is_short() {
    limit=$(cat "$1" 2>/dev/null) || return 0
    case "$limit$WEB_CONCURRENCY" in *[!0-9]*|"") return 0 ;; esac
    need=$((WEB_CONCURRENCY * 550 + 150))
    have=$((limit / 1048576))
    [ "$have" -lt "$need" ] || return 0
    echo "[entrypoint] WARNING: this container may use $have MB, and $WEB_CONCURRENCY server" \
        "process(es) need up to $need MB. When the limit is reached, one is killed in the" \
        "middle of a request. Set API_MEM_LIMIT to ${need}M or more in your env file, or" \
        "lower WEB_CONCURRENCY." >&2
}
warn_if_memory_is_short /sys/fs/cgroup/memory.max

# A server process is replaced after so many requests, in case its memory grows. While the
# only one is replaced nobody answers, for about 15 seconds. So a single process whose memory
# limit fits goes on, and is replaced when it comes near that limit (app/server_worker.py).
requests_per_process() {
    limit=$(cat "$1" 2>/dev/null) || limit=max
    case "$limit" in *[!0-9]*|"") limit=0 ;; esac
    if [ "$WEB_CONCURRENCY" = 1 ] && [ $((limit / 1048576)) -ge 700 ]; then
        echo 0
    else
        echo 1000
    fi
}
export GUNICORN_MAX_REQUESTS="${GUNICORN_MAX_REQUESTS:-$(requests_per_process /sys/fs/cgroup/memory.max)}"

echo "[entrypoint] Gunicorn: workers=$WEB_CONCURRENCY, max-requests=$GUNICORN_MAX_REQUESTS, timeout=$GUNICORN_TIMEOUT"
echo "[entrypoint] Trusting X-Forwarded-* from: $FORWARDED_ALLOW_IPS"
echo "[entrypoint] Starting application..."
exec gunicorn app.main:app \
    -k app.server_worker.UvicornWorker \
    -b 0.0.0.0:8000 \
    --workers "$WEB_CONCURRENCY" \
    --max-requests "$GUNICORN_MAX_REQUESTS" \
    --max-requests-jitter "$GUNICORN_MAX_REQUESTS_JITTER" \
    --graceful-timeout "$GUNICORN_GRACEFUL_TIMEOUT" \
    --timeout "$GUNICORN_TIMEOUT" \
    --keep-alive "$GUNICORN_KEEP_ALIVE" \
    --forwarded-allow-ips="$FORWARDED_ALLOW_IPS" \
    --no-control-socket \
    --access-logfile -
