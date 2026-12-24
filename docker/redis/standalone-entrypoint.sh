#!/bin/sh
# Valkey (standalone and the HA tiers' primary until its own entrypoint takes over):
# hand Valkey its credential in a private configuration file, not on its command
# line, where the host's process list and the container's command showed it. Runs
# through sh from Compose, then the upstream entrypoint drops to UID 999, as
# ha-entrypoint.sh does. Every argument is passed on to valkey-server.
set -eu
umask 077
fail() { echo "Valkey startup refused: $*" >&2; exit 1; }
# Valkey's own "everysec" keeps confirmed writes in its memory while a disk sync runs. On
# a slow disk under load that was several hundred megabytes outside maxmemory: the
# container was killed for lack of memory, and the last second or two of confirmed jobs
# were gone. With "no" Valkey hands every write to the system before it confirms it, so
# a kill loses nothing, and this loop has the system put it on the disk every second,
# for a power cut. An appendfsync of your own in the mounted configuration stays.
own_appendfsync() {
  tr '[:upper:]' '[:lower:]' < "$1" \
    | sed -n "s/^[[:space:]]*appendfsync[[:space:]][[:space:]]*[\"']\{0,1\}\([a-z]*\).*/\1/p" | tail -n 1
}
sync_log_every_second() {
  # As the owner of the files, and not as a child of Valkey, which waits for its own.
  ( setpriv --reuid=valkey --regid=valkey --clear-groups -- sh -c '
    while sleep 1; do
      for log in /data/*/*.incr.aof; do
        if [ -f "$log" ]; then sync -d "$log" || :; fi
      done
    done' & )
}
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
case " $* " in
  *" --appendfsync "*) ;; # an argument of your own
  *)
    appendfsync=$(own_appendfsync "${1:?expected the configuration file}")
    appendfsync=${appendfsync:-no}
    set -- "$@" --appendfsync "$appendfsync"
    if [ "$appendfsync" = no ]; then sync_log_every_second; fi
    ;;
esac
exec /usr/local/bin/docker-entrypoint.sh valkey-server "$@" --include "$auth"
