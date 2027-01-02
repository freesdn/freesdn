#!/usr/bin/env bash
# ============================================================================
# FreeSDN - Non-Interactive Installer (tier-aware)
# ============================================================================
# One command from a freshly cloned repo to a running stack. Picks a deployment
# tier, generates the tier env file with random secrets, and brings the stack
# up. TLS is handled automatically by the Caddy edge (no cert scripts needed).
#
# Usage:
#   ./install.sh                                  # lite tier (homelab), HTTPS on :443 (local CA)
#   ./install.sh --tier pro --domain example.com  # SMB, auto-HTTPS via Let's Encrypt
#   ./install.sh --tier max --domain example.com --email you@ex.com --ha
#   ./install.sh --dev                            # local dev (Vite HMR + reload)
#
# Flags:
#   --tier lite|pro|max  Deployment tier (default: lite). See https://docs.freesdn.org/deploy/deployment-tiers/
#   --dev                Developer mode (dev overlay: source mounts + hot reload)
#   --domain DOMAIN      Public hostname → Caddy auto-HTTPS (Let's Encrypt).
#                        Omit for HTTPS with Caddy's internal CA (browser warns
#                        until you trust it).
#   --email EMAIL        ACME contact email for Let's Encrypt expiry notices.
#   --ha                 (max only) also start the HA overlay (replica + Sentinel + LB).
#   --overlay FILE       Also use this Compose file (docker-compose.vpn.yml). Give it
#                        at every run; can be repeated.
#   --no-start           Stop after building images (don't run up).
#   --skip-prereqs       Skip the docker / python checks.
#   -h, --help           Show this message.
#
# Exit codes:
#   0  success - the edge answers /healthz and the API answers ready through it
#   1  generic failure
#   2  prerequisite missing (docker, python3)
#   3  configuration invalid (bad --tier, --ha without --tier max), or this run
#      would replace the running FreeSDN by another one (nothing was changed),
#      or the Prometheus file uses a search that is not built in any more
#   4  health check did not pass within the timeout
# ============================================================================

set -euo pipefail

# Generated files may contain database passwords and credential-vault keys.
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ── Defaults ────────────────────────────────────────────────────────────────
TIER="lite"         # lite | pro | max
TIER_GIVEN=false
DEV=false
DOMAIN=""
EMAIL=""
HA=false
OVERLAYS=()
START=true
SKIP_PREREQS=false

# ── Colors ──────────────────────────────────────────────────────────────────
RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'
CYAN=$'\033[0;36m'; BOLD=$'\033[1m'; RESET=$'\033[0m'
ok()   { printf "${GREEN}[OK]${RESET}    %s\n" "$*"; }
warn() { printf "${YELLOW}[WARN]${RESET}  %s\n" "$*"; }
err()  { printf "${RED}[ERR]${RESET}   %s\n" "$*" >&2; }
info() { printf "${CYAN}[INFO]${RESET}  %s\n" "$*"; }
hdr()  { printf "\n${BOLD}=== %s ===${RESET}\n" "$*"; }
usage() { sed -n '2,/^# ===/p' "$0" | sed 's/^# \?//'; exit "${1:-0}"; }

# ── Parse args ──────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --tier)         [[ $# -ge 2 && "$2" != -* && -n "$2" ]] || { err "--tier requires a value"; exit 3; }; TIER="$2"; TIER_GIVEN=true; shift 2 ;;
        --dev)          DEV=true; shift ;;
        --domain)       [[ $# -ge 2 && "$2" != -* && -n "$2" ]] || { err "--domain requires a value"; exit 3; }; DOMAIN="$2"; shift 2 ;;
        --email)        [[ $# -ge 2 && "$2" != -* && -n "$2" ]] || { err "--email requires a value"; exit 3; }; EMAIL="$2"; shift 2 ;;
        --ha)           HA=true; shift ;;
        --overlay)      [[ $# -ge 2 && "$2" != -* && -n "$2" ]] || { err "--overlay requires a value"; exit 3; }; OVERLAYS+=(--overlay "$2"); shift 2 ;;
        --no-start)     START=false; shift ;;
        --skip-prereqs) SKIP_PREREQS=true; shift ;;
        -h|--help)      usage ;;
        *) err "unknown flag"; usage 3 ;;
    esac
done

# ── Validate ────────────────────────────────────────────────────────────────
if $DEV; then
    ENV_NAME=".env.dev"
else
    case "$TIER" in
        lite|pro|max) ENV_NAME=".env.$TIER" ;;
        *) err "--tier must be one of: lite, pro, max"; exit 3 ;;
    esac
fi
if $HA && [[ "$TIER" != "max" || "$DEV" == true ]]; then
    err "--ha is only valid with --tier max"
    exit 3
fi
EXAMPLE="${ENV_NAME}.example"
# Without --tier this is Lite, with volumes of its own: on a Pro or Max host it made a
# second, empty FreeSDN beside the real one, or failed on its ports.
if ! $DEV && ! $TIER_GIVEN; then
    THERE=()
    for other in lite pro max; do
        if [[ -e ".env.$other" ]]; then THERE+=("$other"); fi
    done
    if [[ ${#THERE[@]} -gt 1 ]]; then
        # As scripts/selfheal.py: which one is meant is not guessed.
        err "There is more than one installation here (${THERE[*]}): run this again with --tier."
        exit 3
    elif [[ ${#THERE[@]} -eq 1 && "${THERE[0]}" != lite ]]; then
        err "This is a ${THERE[0]} installation (.env.${THERE[0]}): run this again with --tier ${THERE[0]}."
        err "For a second, separate FreeSDN of the lite tier, give --tier lite."
        exit 3
    fi
fi

# ── Prereqs ─────────────────────────────────────────────────────────────────
hdr "Prerequisites"
if ! $SKIP_PREREQS; then
    for tool in docker python3; do
        command -v "$tool" >/dev/null 2>&1 || { err "$tool not found in PATH"; exit 2; }
        ok "$tool found"
    done
    docker compose version >/dev/null 2>&1 || { err "'docker compose' v2 not available"; exit 2; }
    ok "docker compose v2 available"
fi

# ── Generate/update private configuration without rotating existing secrets ──
hdr "Configuration ($ENV_NAME)"
CONFIG_ARGS=(--tier "$TIER")
if $DEV; then CONFIG_ARGS+=(--dev); fi
if [[ -n "$DOMAIN" ]]; then CONFIG_ARGS+=(--domain "$DOMAIN"); fi
if [[ -n "$EMAIL" ]]; then CONFIG_ARGS+=(--email "$EMAIL"); fi
FILE_ARGS=("${CONFIG_ARGS[@]}" ${OVERLAYS[@]+"${OVERLAYS[@]}"})
if $HA; then FILE_ARGS+=(--ha); fi
# First, as it may stop here: a Compose file FreeSDN was started with that this run lacks.
python3 "$SCRIPT_DIR/scripts/install_config.py" "${FILE_ARGS[@]}" --check-running
python3 "$SCRIPT_DIR/scripts/install_config.py" "${CONFIG_ARGS[@]}"
# Only $ENV_NAME is read below. What a plain .env beside it sets has no effect, and a
# monitor-only switch there left the devices writable without a word. Said again at the
# end, as the build's output is long.
PLAIN_ENV_NOTES="$(python3 "$SCRIPT_DIR/scripts/install_config.py" "${CONFIG_ARGS[@]}" --plain-env-notes)"
warn_each_line() {
    local note
    while IFS= read -r note; do
        if [[ -n "$note" ]]; then warn "$note"; fi
    done <<< "$1"
}
warn_each_line "$PLAIN_ENV_NOTES"
# Settings the containers did not get before 27.01, so that nobody finds out from an open
# registration page that a line forgotten in $ENV_NAME works now.
NEW_SETTINGS="$(python3 "$SCRIPT_DIR/scripts/install_config.py" "${CONFIG_ARGS[@]}" --newly-used-settings)"
warn_each_line "$NEW_SETTINGS"

# ── Compose file selection ───────────────────────────────────────────────────
# Listed by scripts/install_config.py, for scripts/selfheal.py too. Docker Compose reads
# docker-compose.override.yml by itself only where no -f is given, so the one the
# documentation has operators write was ignored here, at an install and at an upgrade.
COMPOSE_FILE_LIST="$(python3 "$SCRIPT_DIR/scripts/install_config.py" "${FILE_ARGS[@]}" --compose-files)"
COMPOSE_ARGS=(--env-file "$ENV_NAME")
while IFS= read -r file; do
    COMPOSE_ARGS+=(-f "$file")
    if [[ "$file" == docker-compose.override.yml ]]; then
        warn "$file is used: it changes this deployment. Move it away if that is not wanted."
    fi
done <<< "$COMPOSE_FILE_LIST"

# Before the build: the images copy these files with the rights they have here.
python3 "$SCRIPT_DIR/scripts/install_config.py" --open-release-files

# A search for targets that our Prometheus no longer has: it would not start after the update.
GONE_SEARCHES="$({ docker compose "${COMPOSE_ARGS[@]}" config --format json 2>/dev/null || true; } \
    | python3 "$SCRIPT_DIR/scripts/install_config.py" --removed-target-searches)"
if [[ -n "$GONE_SEARCHES" ]]; then
    while IFS= read -r note; do err "$note"; done <<< "$GONE_SEARCHES"
    err "Nothing was built or restarted."
    exit 3
fi

# ── Build + run ──────────────────────────────────────────────────────────────
hdr "Building images"
# A plain build reuses each image's cached OS-upgrade layer, so Debian and
# Alpine fixes published since the last build never reached an upgraded
# install. Every Dockerfile declares FREESDN_OS_REFRESH right before its
# upgrade step: a new FreeSDN version re-runs that step (and what follows it in
# that image) while a rerun on the same version stays cached. --pull fetches
# the current base images for the pinned tags.
OS_REFRESH="unversioned"
if [[ -f backend/pyproject.toml ]]; then
    OS_REFRESH="$(awk -F'"' '/^version = "/ { print $2; exit }' backend/pyproject.toml)"
    OS_REFRESH="${OS_REFRESH:-unversioned}"
fi
info "Refreshing OS packages for FreeSDN $OS_REFRESH (first build of a version takes longer)"
# Each image once: Compose writes the name of the service into what it builds, so the last of
# several services with one image changed it, and a run with nothing new restarted them all.
# Without a list (an old Compose) it builds all.
BUILD_SERVICES=()
while IFS= read -r service; do
    [[ -n "$service" ]] && BUILD_SERVICES+=("$service")
done < <(docker compose "${COMPOSE_ARGS[@]}" config --format json 2>/dev/null \
    | python3 "$SCRIPT_DIR/scripts/install_config.py" --services-to-build)
# Compose builds all images at once, five of them Go programs. An update on Pro with 8 GB of
# memory ran out of it that way, and the running FreeSDN was killed (E1782).
SHORT_OF="$({ docker info --format '{{.DockerRootDir}}' 2>/dev/null || true; } \
    | python3 "$SCRIPT_DIR/scripts/install_config.py" "${CONFIG_ARGS[@]}" --room-to-build)"
warn_each_line "$SHORT_OF"
BUILD=(docker compose "${COMPOSE_ARGS[@]}" build --pull --build-arg "FREESDN_OS_REFRESH=$OS_REFRESH")
if [[ "$SHORT_OF" == *"one compiler at a time"* ]]; then BUILD+=(--build-arg "GOFLAGS=-p=1"); fi
# A power cut during a build leaves layers whose files are empty, and Docker keeps them in
# its cache as finished: each later build took them from there, and the API ended at once
# without a word (E1827). The note says in which run of this machine the build began.
BUILDING="$SCRIPT_DIR/$ENV_NAME.building"
BOOT="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
# A note of any tier counts: they build the same images from one cache. Below its first line
# stand the env files whose images were all built from the start since then (E1832).
broken_off() {
    [[ -s "$1" && "$(head -n 1 "$1")" != "$BOOT" ]] && ! grep -qxF -- "$ENV_NAME" "$1"
}
BROKEN=()
for note in "$SCRIPT_DIR"/.env.*.building; do
    if broken_off "$note"; then BROKEN+=("$note"); fi
done
if [[ ${#BROKEN[@]} -gt 0 ]]; then
    warn "This machine was restarted before the last build of the images had ended. What Docker"
    warn "kept of that build may be damaged, so all images are built from the start: this takes longer"
    BUILD+=(--no-cache)
fi
if [[ -n "$BOOT" ]] && ! broken_off "$BUILDING"; then
    printf '%s\n' "$BOOT" > "$BUILDING" && sync "$BUILDING" 2>/dev/null || true
fi
if [[ "$SHORT_OF" == *"one image after another"* ]]; then
    for service in ${BUILD_SERVICES[@]+"${BUILD_SERVICES[@]}"}; do
        info "Building the image of $service"
        "${BUILD[@]}" "$service"
    done
    # Without a list: an old Compose, which keeps to this limit when it builds.
    if [[ ${#BUILD_SERVICES[@]} -eq 0 ]]; then COMPOSE_PARALLEL_LIMIT=1 "${BUILD[@]}"; fi
else
    "${BUILD[@]}" ${BUILD_SERVICES[@]+"${BUILD_SERVICES[@]}"}
fi
# The images are on the disk before the note goes and the stack starts. A network drive that
# does not answer must not hold this up: then the note stays.
if [[ -e "$BUILDING" ]]; then
    # Nothing ends a sync that hangs on such a drive, no signal either: it is left behind.
    sync > /dev/null 2>&1 &
    SYNC=$!
    for _ in {1..1500}; do  # 5 minutes
        kill -0 "$SYNC" 2>/dev/null || break
        sleep 0.2
    done
    if ! kill -0 "$SYNC" 2>/dev/null && wait "$SYNC"; then
        rm -f "$BUILDING"
        for note in ${BROKEN[@]+"${BROKEN[@]}"}; do  # of another tier: its own images stay to do
            if [[ -e "$note" ]]; then printf '%s\n' "$ENV_NAME" >> "$note" || true; fi
        done
    fi
fi
ok "Images built"

if ! $START; then
    info "--no-start specified; exiting before container start"
    exit 0
fi

# What a start that failed looks like: the containers, and the end of the API's log (its
# database migrations run there first) without the secrets of $ENV_NAME.
show_state() {
    docker compose "${COMPOSE_ARGS[@]}" ps --all || true
    echo "  The end of the api log:"
    docker compose "${COMPOSE_ARGS[@]}" logs --no-color --no-log-prefix --tail 40 api 2>&1 \
        | python3 "$SCRIPT_DIR/scripts/install_config.py" "${CONFIG_ARGS[@]}" --hide-secrets \
        | sed 's/^/    /' || true
}
hdr "Starting stack ($([[ $DEV == true ]] && echo dev || echo "$TIER" tier))"
info "An upgrade changes the databases first; with much data that takes a while"
python3 "$SCRIPT_DIR/scripts/install_config.py" "${FILE_ARGS[@]}" --remember
# A start that was broken off while it replaced containers leaves the new one of a service, never
# started, under a temporary name ("<12 characters>_freesdn-pro-api-1"). The next start ended on
# it, or left that service down without a word (E1851). Without it Compose makes a new one.
for id in $(docker compose "${COMPOSE_ARGS[@]}" ps --all --quiet --status created 2>/dev/null || true); do
    if [[ "$(docker inspect -f '{{.Name}}' "$id" 2>/dev/null || true)" =~ ^/[0-9a-f]{12}_ ]]; then
        info "An earlier start was broken off: the container it did not finish is made again"
        docker rm "$id" > /dev/null || true
    fi
done
if ! docker compose "${COMPOSE_ARGS[@]}" up -d; then
    show_state
    err "The stack did not start. Docker's message is above the list of containers."
    err "If the api is not healthy, the end of its log says why. If a port is already in"
    err "use, another service holds it: set EDGE_HTTP_PORT and EDGE_HTTPS_PORT in $ENV_NAME"
    err "to free ports. Then run this again (and open https://<host>:<EDGE_HTTPS_PORT>)."
    exit 1
fi
ok "Stack started"

# ── Health wait ──────────────────────────────────────────────────────────────
# Read the edge host port from the env file (dev → check the api on 8000).
# An ABSENT key is a NORMAL outcome here, and callers are expected to supply a
# ${VAR:-default} fallback. (An earlier version of this comment claimed EVERY
# caller already did; two did not -- they used `get_env X || echo D`, whose
# branch this `|| true` makes unreachable. Both were converted to value
# fallbacks. If you add a caller, use ${VAR:-default}, never `||`.)
# But a reader that fails (grep exited 1 when it matched nothing; the reader below
# exits 3 for a value it cannot read) makes `set -e` kill the script AT THE
# ASSIGNMENT, before any
# fallback can run. That is not theoretical: .env.dev.example has no
# CADDY_SITE_ADDRESS, so `./install.sh --dev` exited 1 after starting the
# containers -- no health check, no completion instructions. Trailing `|| true`
# makes "not found" mean empty, for every caller, which is what they all assume.
# Each value is read as Docker Compose reads it, through the installer's reader (the
# shell's first, then the file's: a quoted value across lines, an inline comment,
# references); a line-by-line grep took a line inside a multiline quoted value for an
# assignment.
get_env() { python3 "$SCRIPT_DIR/scripts/env_value.py" "$ENV_NAME" "$1" || true ; }
SITE_ADDR="$(get_env CADDY_SITE_ADDRESS)"
CURL_RESOLVE=()
# Which URL actually serves the app depends on CADDY_SITE_ADDRESS, and probing
# the wrong one is worse than not probing: Caddy 308s plain HTTP to HTTPS
# whenever the site address is a HOSTNAME, and `curl -sf` returns 0 on a 308
# (--fail only trips on >= 400). So the old fixed http://127.0.0.1:$EDGE_HTTP_PORT
# probe reported "Healthy" on pro and max without ever reaching /healthz -- and a
# bare 308 responder serving nothing at all passes it too. Verified both ways on
# 2026-08-30.
if $DEV; then
    HEALTH_PORT="$(get_env API_HOST_PORT)"; HEALTH_PORT="${HEALTH_PORT:-8000}"
    URL_HEALTH="http://127.0.0.1:${HEALTH_PORT}/api/v1/health"
    URL_READY="http://127.0.0.1:${HEALTH_PORT}/api/v1/health/ready"
    APP_URL="http://localhost:${HEALTH_PORT}"
elif [[ -z "$SITE_ADDR" || "$SITE_ADDR" == :* ]]; then
    # ":80" style -> plain HTTP on the mapped edge port (the lite default)
    HEALTH_PORT="$(get_env EDGE_HTTP_PORT)"; HEALTH_PORT="${HEALTH_PORT:-8080}"
    URL_HEALTH="http://127.0.0.1:${HEALTH_PORT}/healthz"
    URL_READY="http://127.0.0.1:${HEALTH_PORT}/api/v1/health/ready"
    APP_URL="http://localhost:${HEALTH_PORT}"
else
    # a hostname -> Caddy serves HTTPS there and redirects plain HTTP to it.
    # --resolve so this works before public DNS exists; -k because the cert is
    # either Caddy's internal CA (localhost) or not issued yet (a real domain).
    # 8443, not 443: this fallback has to mirror what COMPOSE publishes, and
    # docker-compose.yml:755 maps "${EDGE_HTTPS_PORT:-8443}:443". With the key
    # absent, compose listens on 8443 while probing 443 finds nothing, so a
    # perfectly healthy edge times the installer out after four minutes (exit 4).
    # The shipped pro/max templates set it to 443 explicitly, so they are
    # unaffected either way; this is the omitted-key path.
    HEALTH_PORT="$(get_env EDGE_HTTPS_PORT)"; HEALTH_PORT="${HEALTH_PORT:-8443}"
    URL_HEALTH="https://${SITE_ADDR}:${HEALTH_PORT}/healthz"
    URL_READY="https://${SITE_ADDR}:${HEALTH_PORT}/api/v1/health/ready"
    CURL_RESOLVE=(--resolve "${SITE_ADDR}:${HEALTH_PORT}:127.0.0.1")
    if [[ "$HEALTH_PORT" == "443" ]]; then
        APP_URL="https://${SITE_ADDR}"
    else
        APP_URL="https://${SITE_ADDR}:${HEALTH_PORT}"
    fi
fi

# The edge's /healthz is Caddy's own reply, not the API's: it passed with the API
# behind it gone. So the edge, then the API's readiness through the edge, each
# reported apart (scripts/wait-for-stack.sh; a real 200 only, see the note above).
hdr "Waiting for the edge and the API behind it ($URL_HEALTH, $URL_READY)"
if bash "$SCRIPT_DIR/scripts/wait-for-stack.sh" "$URL_HEALTH" "$URL_READY" \
        ${CURL_RESOLVE[@]+"${CURL_RESOLVE[@]}"}; then
    ok "The edge and the API behind it are ready"
else
    err "The stack did not become ready within 4 minutes (see the line above)."
    show_state
    exit 4
fi

# Replication is reported on its own line: the API serves from the primary whether
# the standby follows it or not, and a standby that answers need not be following.
if $HA; then
    hdr "Checking the PostgreSQL standby"
    STANDBY_DEADLINE=$(( $(date +%s) + 180 ))
    while true; do
        if STANDBY_STATE="$(docker compose "${COMPOSE_ARGS[@]}" exec -T postgres-standby \
                bash /standby-health.sh 2>&1)"; then
            ok "Standby: ${STANDBY_STATE##*$'\n'}"
            break
        fi
        if (( $(date +%s) > STANDBY_DEADLINE )); then
            echo
            warn "The standby is not following the primary: ${STANDBY_STATE##*$'\n'}"
            echo "  The stack serves from the primary meanwhile. See High Availability in the docs."
            break
        fi
        printf "."; sleep 5
    done
fi
echo

# ── Final report ─────────────────────────────────────────────────────────────
hdr "FreeSDN is up"
if $DEV; then
    # Value fallbacks, NOT `get_env ... || echo`: get_env now ends in `|| true`
    # (so an absent key cannot kill the script under set -e), which means it
    # always exits 0 and the `||` branch is dead. These two printed
    # "http://localhost:" with no port when .env.dev omitted the keys. Reading
    # into a variable also covers an explicitly EMPTY value, which `||` never did.
    DEV_FE_PORT="$(get_env FRONTEND_HOST_PORT)"; DEV_FE_PORT="${DEV_FE_PORT:-5173}"
    DEV_API_PORT="$(get_env API_HOST_PORT)"; DEV_API_PORT="${DEV_API_PORT:-8000}"
    echo "  Frontend (Vite): http://localhost:${DEV_FE_PORT}"
    echo "  API:             http://localhost:${DEV_API_PORT}"
else
    # Print the URL that actually works. This used to print
    # http://localhost:$HEALTH_PORT unconditionally, which on pro and max is a
    # 308 to HTTPS -- and then advised setting CADDY_SITE_ADDRESS=localhost,
    # which those tiers' env files already set.
    echo "  URL:  $APP_URL"
    if [[ -z "$SITE_ADDR" || "$SITE_ADDR" == :* ]]; then
        warn "Plain HTTP: login passwords can be read on the network."
        echo "  For HTTPS set CADDY_SITE_ADDRESS=localhost (or your domain), EDGE_HTTP_PORT=80"
        echo "  and EDGE_HTTPS_PORT=443 in $ENV_NAME, then run this installer again."
        echo "  With a proxy of your own in front, set PUBLIC_BASE_URL there to the address"
        echo "  people open: agents and single sign-on use it."
    elif [[ "$SITE_ADDR" == "localhost" ]]; then
        echo "  (HTTPS via Caddy's internal CA, so your browser will warn until you"
        echo "   trust it. A localhost site answers only on this machine: to use"
        echo "   FreeSDN from others, run this installer again with"
        echo "   --domain <this host's DNS name or IP address>, which also moves it"
        echo "   to ports 80/443.)"
    elif [[ "$SITE_ADDR" =~ ^[0-9.]+$ || "$SITE_ADDR" == *:* ]]; then
        echo "  (HTTPS for this IP address via Caddy's internal CA, so your browser"
        echo "   will warn until you trust it. No DNS or internet access is needed.)"
    else
        echo "  (Caddy is obtaining the certificate now. This needs port 80 and 443"
        echo "   reachable from the internet and DNS pointing here.)"
    fi
fi
echo
# First-run setup needs the one-time code (backend/app/setup/setup_code.py).
SHOW_CODE="docker compose --env-file $ENV_NAME exec api python -m app.setup.setup_code"
SETUP_CODE="$(docker compose "${COMPOSE_ARGS[@]}" exec -T api python -m app.setup.setup_code 2>/dev/null | tail -1 || true)"
if [[ "$SETUP_CODE" == "Setup is complete"* ]]; then
    echo "  Setup is already complete: log in at the URL above."
elif [[ -n "$SETUP_CODE" ]]; then
    echo "  First-run wizard: open the URL above to create the admin user."
    echo "  Setup code:       $SETUP_CODE"
    echo "  (show it again with: $SHOW_CODE)"
else
    echo "  First-run wizard: open the URL above to create the admin user."
    echo "  Show the setup code it asks for with: $SHOW_CODE"
fi
echo
warn_each_line "$PLAIN_ENV_NOTES"
warn_each_line "$NEW_SETTINGS"
# pg-backup refuses plaintext, so without a key a fresh install has NO database
# backups. Say so at the end, where it is read. (-s is also true for the directory
# Docker makes of a missing path; install_config.py already warned about that.)
KEY_PATH="$(get_env BACKUP_GPG_PUBLIC_KEY_PATH)"
if ! $DEV && [[ -n "$KEY_PATH" && ! -s "$KEY_PATH" ]]; then
    warn "Database backups are OFF: there is no GPG public key in $KEY_PATH yet."
    echo "  Create the key pair now. The private key is handed to you once; keep it OFF this host:"
    echo "    ./scripts/backup-keygen.sh --env-file $ENV_NAME > /path/off/this/host/freesdn-backup-private.asc"
    echo "  pg-backup picks the public key up within a minute, no restart needed."
    echo
fi
# Without hidepid on /proc every host user can read every process's command line,
# those in FreeSDN's containers included. The installer leaves the host's mounts
# alone and says how to hide them (docs: security/hardening-checklist).
if ! $DEV; then
    PROC_NOTE="$("$SCRIPT_DIR/scripts/check-proc-hidepid.sh" 2>/dev/null || true)"
    if [[ -n "$PROC_NOTE" ]]; then
        warn "${PROC_NOTE%%$'\n'*}"
        printf '%s\n\n' "${PROC_NOTE#*$'\n'}"
    fi
fi
echo "  Useful commands:"
echo "    docker compose ${COMPOSE_ARGS[*]} logs -f      # tail logs"
echo "    docker compose ${COMPOSE_ARGS[*]} ps           # container status"
echo "    docker compose ${COMPOSE_ARGS[*]} down         # stop stack"
echo
echo "  See https://docs.freesdn.org/deploy/deployment-tiers/ for tiers, profiles, and TLS options."
echo
