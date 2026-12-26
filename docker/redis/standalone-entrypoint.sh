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
  # Valkey does not see an error of a sync from outside, and went on confirming writes the
  # disk did not keep. So after one Valkey syncs by itself ("everysec") and refuses writes
  # when that fails. It then has nothing new to sync and goes on refusing: once ten syncs
  # in a row worked, a rewrite of the log ends that, and closes a gap the error left in it.
  ( REDISCLI_AUTH=$REDIS_PASSWORD
    export REDISCLI_AUTH
    unset REDIS_PASSWORD
    setpriv --reuid=valkey --regid=valkey --clear-groups -- sh -c '
    is=no should=no worked=0
    while sleep 1; do
      failed=
      for log in /data/*/*.incr.aof; do
        # A log that is gone by now was replaced by a new one.
        if [ -f "$log" ] && ! sync -d "$log" && [ -f "$log" ]; then failed=yes; fi
      done
      if [ -n "$failed" ]; then
        should=everysec worked=0
      elif [ "$is" = everysec ]; then
        worked=$((worked + 1))
        if [ $((worked % 10)) -eq 0 ]; then
          if valkey-cli info persistence 2>&1 | grep -q "^aof_last_write_status:ok"; then
            should=no
          else
            valkey-cli bgrewriteaof >/dev/null 2>&1 || :
          fi
        fi
      fi
      if [ "$is" != "$should" ] \
        && [ "$(valkey-cli config set appendfsync "$should" 2>&1)" = OK ]; then
        is=$should
        case "$is" in
          no) echo "The log is written to the disk again." >&2 ;;
          *) echo "The log could not be written to the disk: Valkey refuses writes until it can." >&2 ;;
        esac
      fi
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
unset pw
case " $* " in
  *" --appendfsync "*) ;; # an argument of your own
  *)
    appendfsync=$(own_appendfsync "${1:?expected the configuration file}")
    appendfsync=${appendfsync:-no}
    set -- "$@" --appendfsync "$appendfsync"
    if [ "$appendfsync" = no ]; then sync_log_every_second; fi
    ;;
esac
unset REDIS_PASSWORD
exec /usr/local/bin/docker-entrypoint.sh valkey-server "$@" --include "$auth"
