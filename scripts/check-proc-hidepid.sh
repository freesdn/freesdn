#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
#
# Say whether shell users on this host can read other users' process command
# lines. With /proc mounted without hidepid, any user can read the command line
# of every process (/proc/<pid>/cmdline), including the processes in FreeSDN's
# containers. hidepid=noaccess (1), invisible (2) or ptraceable (4) hides them
# from users who are not root.
#
# Usage: scripts/check-proc-hidepid.sh [mount table, default /proc/self/mounts]
# Exit 0: hidden. 1: visible, and a note on how to hide them is printed.
# 2: could not tell (nothing printed).
set -euo pipefail

MOUNTS="${1:-/proc/self/mounts}"
[[ -r "$MOUNTS" ]] || exit 2
# The last proc mount on /proc is the one in effect.
OPTIONS="$(awk '$2 == "/proc" && $3 == "proc" { options = $4 } END { print options }' "$MOUNTS")"
[[ -n "$OPTIONS" ]] || exit 2

case ",$OPTIONS," in
    *,hidepid=1,* | *,hidepid=2,* | *,hidepid=4,* | \
        *,hidepid=noaccess,* | *,hidepid=invisible,* | *,hidepid=ptraceable,*)
        exit 0
        ;;
esac

echo "Every user on this host can read every process's command line (/proc has no hidepid)."
echo "  To hide other users' processes from users who are not root:"
echo "    sudo mount -o remount,hidepid=invisible /proc"
echo "    echo 'proc /proc proc defaults,hidepid=invisible 0 0' | sudo tee -a /etc/fstab"
echo "  (Linux older than 5.8: hidepid=2. A host tool that must see every process: add gid=<group>.)"
echo "  See https://docs.freesdn.org/security/hardening-checklist/"
exit 1
