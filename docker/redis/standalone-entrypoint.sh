#!/bin/sh
# Valkey (standalone and the HA tiers' primary until its own entrypoint takes over):
# hand Valkey its credential in a private configuration file, not on its command
# line, where the host's process list and the container's command showed it. Runs
# through sh from Compose, then the upstream entrypoint drops to UID 999, as
# ha-entrypoint.sh does. Every argument is passed on to valkey-server.
set -eu
umask 077
fail() { echo "Valkey startup refused: $*" >&2; exit 1; }
: "${REDIS_PASSWORD:?REDIS_PASSWORD is required}"
case "$REDIS_PASSWORD" in
  *'
'*|*"$(printf '\r')"*) fail 'password must not contain CR or LF' ;;
esac
auth=/tmp/freesdn-valkey-auth.conf
[ ! -L "$auth" ] || fail 'credential file is a symlink'
pw=$(printf '%s' "$REDIS_PASSWORD" | sed 's/\\/\\\\/g; s/"/\\"/g')
printf 'requirepass "%s"\nmasterauth "%s"\n' "$pw" "$pw" > "$auth"
chown valkey:valkey "$auth"
unset REDIS_PASSWORD pw
exec /usr/local/bin/docker-entrypoint.sh valkey-server "$@" --include "$auth"
