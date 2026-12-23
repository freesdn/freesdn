#!/bin/sh
# ============================================================================
# FreeSDN VPN sidecar — the single PRIVILEGED overlay node.
#
# Runs the VPN daemons so the (unprivileged, read-only, non-root) api/worker
# containers don't have to: they join THIS container's network namespace
# (docker-compose `network_mode: "service:vpn"`) to route to remote sites
# through these tunnels, and reach the daemon control sockets over shared
# volumes. This keeps the app containers fully hardened.
#
#   * tailscaled       — kernel TUN (so routes land in the shared netns)
#   * netbird daemon   — WireGuard-based mesh
#   * openvpn supervisor — reconciles per-connection desired-state markers the
#                          api writes, and publishes status back for the api to
#                          read (the api is in a different pid namespace, so it
#                          cannot signal these processes directly).
#
# Requires: cap_add NET_ADMIN, devices /dev/net/tun, ip_forward=1 and
# src_valid_mark=1 (compose).
# ============================================================================
set -e

TS_SOCK="${TS_SOCKET:-/var/run/tailscale/tailscaled.sock}"
TS_STATE="${TS_STATE_FILE:-/var/lib/tailscale/tailscaled.state}"
OVPN_CFG_DIR="${OPENVPN_CONFIG_DIR:-/etc/openvpn}/client"
OVPN_RUN_DIR="${OPENVPN_RUN_DIR:-/run/openvpn-client}"
OVPN_LOG_DIR="${OPENVPN_LOG_DIR:-/var/log/openvpn}"
OVPN_DESIRED_DIR="$OVPN_RUN_DIR/desired"
WG_CFG_DIR="${WIREGUARD_CONFIG_DIR:-/etc/wireguard}"
WG_RUN_DIR="${WIREGUARD_RUN_DIR:-/run/wireguard}"
WG_DESIRED_DIR="$WG_RUN_DIR/desired"
# This sidecar's own copy of each config, the one it checks and runs. The app's uid can
# write the shared directories at any moment, so a file that was checked there could be
# another one by the time openvpn or wg-quick opened it, and openvpn opens its file again
# at every SIGHUP (with "remap-usr1 SIGHUP" at every reconnect). Only root gets in here. A
# copy is deleted with its tunnel; one that a restart of this container left goes now. In
# docker-compose.yml this is a tmpfs, so no key stays on the disk of a stopped container;
# without one it is a directory like any other. A mount cannot be deleted itself, and
# everybody can write to it unless its mode says otherwise.
OWN_DIR=/run/freesdn-vpn
OVPN_OWN_DIR="$OWN_DIR/openvpn"
WG_OWN_DIR="$OWN_DIR/wireguard"
mkdir -p "$OWN_DIR"
chmod 700 "$OWN_DIR"
rm -rf "$OVPN_OWN_DIR" "$WG_OWN_DIR"
( umask 077; mkdir "$OVPN_OWN_DIR" "$WG_OWN_DIR" )
# The daemons' logs, not on the tailscale volume, which belongs to the app's uid.
TS_LOG=/var/log/tailscaled.log
NB_LOG=/var/log/netbird.log
# "0" when a new interface of this container gets IPv6. Older Docker versions switch it off
# here when no network of the container has IPv6, and a host without IPv6 has no such file.
IPV6_OFF=/proc/sys/net/ipv6/conf/default/disable_ipv6

mkdir -p /var/run/tailscale /var/lib/tailscale \
         "$OVPN_CFG_DIR" "$OVPN_RUN_DIR" "$OVPN_LOG_DIR" \
         "$WG_CFG_DIR" "$WG_RUN_DIR" \
         /etc/netbird /var/lib/netbird

# The api/worker run as the non-root appuser (uid 1001) and must be able to WRITE
# openvpn/wireguard configs + desired-state markers, and read the status this
# sidecar publishes. THIS container runs as root and would otherwise own those
# shared-volume dirs root-only, so the api's connect() fails with EACCES
# ("Permission denied"). Hand the app uid the config directories and "desired";
# root (this supervisor) can still read them. Not -R: chown follows a link in there.
APP_UID="${FREESDN_APP_UID:-1001}"
APP_GID="${FREESDN_APP_GID:-1001}"
chown -h "$APP_UID:$APP_GID" "$OVPN_CFG_DIR" "$WG_CFG_DIR" 2>/dev/null || true

# Run directory $1 is root's, and the app's uid gets only $1/desired. This sidecar writes
# the states there as root, and who can write a directory can put a link in the place of a
# file: the state then went into the link's target, any file of this container. In older
# versions the whole directory was the app's, so what lies in it is removed first (the
# states are written again within seconds), one name at a time: rm and rmdir never follow a
# link. A directory that cannot be taken stops the script.
_not_taken() {
    echo "[vpn] stopped: root cannot take over $1. The storage of that volume does not let root own files, as NFS with root_squash. Put the volumes vpn_run and wireguard_run on a local disk of this host and start again." >&2
    exit 1
}
_take_run_dir() {
    if ! chown 0:0 "$1" || ! chmod 755 "$1"; then _not_taken "$1"; fi
    for old in "$1"/* "$1"/.[!.]*; do
        [ "$old" != "$1/desired" ] || continue
        rm -f "$old" 2>/dev/null || rmdir "$old" 2>/dev/null \
            || echo "[vpn] not removed, a directory with files: $old" >&2
    done
    if [ -L "$1/desired" ] || [ ! -d "$1/desired" ]; then
        rm -f "$1/desired"
        mkdir "$1/desired"
    fi
    chown "$APP_UID:$APP_GID" "$1/desired" || _not_taken "$1/desired"
}
_take_run_dir "$OVPN_RUN_DIR"
_take_run_dir "$WG_RUN_DIR"
chown 0:0 "$OVPN_LOG_DIR"

# The container's own networks (eth*) come before every tunnel. The api shares this network
# namespace, and a tunnel that names the network of PostgreSQL and Valkey, or two halves of
# it, got that traffic. So a copy of each connected route stands in the table "local", which
# the kernel asks first (rule 0): before "main" (OpenVPN, wg-quick) and before the rules of
# wg-quick, Tailscale and NetBird. A config cannot name that table (see TABLE below).
#
# Not a rule of its own for each network: wg-quick adds its two rules without a preference,
# and the kernel puts such a rule right before the second one of the list. If that one is
# ours, wg-quick's come before it. With preference 0 for ours they come after it, but turned
# around, and a tunnel for everything then takes the networks of the other tunnels.
#
# The IPv4 rule says what the kernel does anyway, and is needed: until a first rule is added
# IPv4 looks into "local" and "main" as one table, and half a network in "main" wins.
_keep_own_networks() {
    [ -n "$(ip -4 rule show pref 32765 2>/dev/null)" ] \
        || ip -4 rule add pref 32765 lookup main 2>/dev/null || _own_network_failed "IPv4"
    for fam in -4 -6; do
        while read -r net _ dev _; do
            case "$net $dev" in fe80:*) continue ;; *" eth"*) ;; *) continue ;; esac
            [ -z "$(ip "$fam" route show table local exact "$net" dev "$dev" 2>/dev/null)" ] || continue
            if ip "$fam" route add "$net" dev "$dev" table local 2>/dev/null; then
                echo "[vpn] no tunnel can take this container's own network: $net ($dev)"
            else
                _own_network_failed "$net ($dev)"
            fi
        done <<EOF
$(ip "$fam" route show table main proto kernel 2>/dev/null)
EOF
    done
}
# Says it once for each network: the supervisor tries again every few seconds.
_own_network_failed() {
    case "$_said" in *"|$1|"*) return 0 ;; esac
    _said="$_said|$1|"
    echo "[vpn] a tunnel could take this container's own network, not protected: $1" >&2
}
_said=""
_keep_own_networks

# TAILSCALE_NO_LOGS_NO_SUPPORT=true (x-backend-env, default true) stops
# tailscaled uploading its logs to Tailscale Inc., the same as in the capless
# tailscale runtime container. Unquoted on purpose: empty adds no argument.
TS_EXTRA=""
case "$(printf '%s' "${TAILSCALE_NO_LOGS_NO_SUPPORT:-}" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes|on) TS_EXTRA="--no-logs-no-support" ;;
esac

echo "[vpn] starting tailscaled (kernel TUN)…"
# shellcheck disable=SC2086
tailscaled --state="$TS_STATE" --socket="$TS_SOCK" $TS_EXTRA \
    >"$TS_LOG" 2>&1 &
TS_PID=$!

# Let the non-root appuser (the api/worker, uid 1001) drive `tailscale up/down/
# set` over the shared socket. tailscaled restricts write ops (login etc.) to
# root or the configured operator, so without this the api's Tailscale "Connect"
# fails with "Access denied: checkprefs access denied". appuser exists in this
# image (uid 1001, same as the api) so the operator uid check passes.
TS_OPERATOR="${FREESDN_APP_USER:-appuser}"
( for _ in $(seq 1 20); do [ -S "$TS_SOCK" ] && break; sleep 0.5; done
  tailscale --socket="$TS_SOCK" set --operator="$TS_OPERATOR" 2>/dev/null || true ) &

NB_PID=""
NB_ADDR="${NETBIRD_DAEMON_ADDR:-unix:///var/run/netbird.sock}"
if command -v netbird >/dev/null 2>&1; then
    # Listen on NETBIRD_DAEMON_ADDR so the api/worker `netbird` CLI (sharing this
    # netns but not the fs) can reach the daemon. A tcp address is carried by the
    # shared netns; the default unix socket would be invisible to those containers.
    echo "[vpn] starting netbird daemon (daemon-addr=$NB_ADDR)…"
    netbird service run --daemon-addr "$NB_ADDR" \
        >"$NB_LOG" 2>&1 &
    NB_PID=$!
fi

# ── OpenVPN supervisor ──────────────────────────────────────────────────────
# Desired-state protocol with the api (over the shared /run/openvpn-client vol):
#   api connect(name)    -> touch  $OVPN_DESIRED_DIR/<name>
#   api disconnect(name) -> rm     $OVPN_DESIRED_DIR/<name>
#   api status(name)     -> read   $OVPN_RUN_DIR/<name>.status  (written here)
# The pid file is in this sidecar's own directory: what it names gets killed.
_ovpn_pid()   { cat "$OVPN_OWN_DIR/$1.pid" 2>/dev/null; }
_ovpn_alive() { p="$(_ovpn_pid "$1")"; [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
_ovpn_state() {
    if _ovpn_alive "$1"; then
        # bound the grep to the log TAIL so a stale "Initialization Sequence
        # Completed" from an earlier session can't report a reconnecting tunnel
        # as connected.
        if tail -c 4000 "$OVPN_LOG_DIR/$1.log" 2>/dev/null | grep -q "Initialization Sequence Completed"; then
            echo connected
        else
            echo connecting
        fi
    else
        echo down
    fi
}
# Why a tunnel is not up, for the api, which cannot read openvpn's log (root's,
# 0600): the last log line that is one of these OpenVPN messages, without its
# timestamp, at most 240 characters. Only these messages pass, never other log
# text. Must equal OPENVPN_REASON_RE in app/services/vpn_integration.py (a test
# compares them). openvpn --log starts a fresh log at every start.
OVPN_REASON_RE='RESOLVE: Cannot resolve|TLS Error|TLS key negotiation failed|VERIFY ERROR|AUTH_FAILED|Options error|Exiting due to fatal error|Cannot open TUN|Connection refused|Network is unreachable|No route to host'
_ovpn_reason() {
    tail -c 8000 "$OVPN_LOG_DIR/$1.log" 2>/dev/null | tr -d '\r' | grep -E "$OVPN_REASON_RE" \
        | tail -n 1 | sed -E 's/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} //' | cut -c1-240
}

# Stop $1's openvpn (wait for its exit before removing the pidfile, else a rapid
# reconnect double-spawns openvpn).
_ovpn_stop() {
    p="$(_ovpn_pid "$1")"
    kill "$p" 2>/dev/null || true
    i=0; while kill -0 "$p" 2>/dev/null && [ "$i" -lt 10 ]; do sleep 0.3; i=$((i + 1)); done
    if kill -0 "$p" 2>/dev/null; then kill -9 "$p" 2>/dev/null || true; fi
    rm -f "$OVPN_OWN_DIR/$1.pid" "$OVPN_RUN_DIR/$1.loaded" "$OVPN_OWN_DIR/$1.conf"
}

# Whether config $1 differs from the one its running tunnel was started with, whose
# checksum is in $2 (written before the start, so a change during it counts). Without
# this a corrected config was written, and the old one stayed loaded until a Disconnect.
# The content decides, not the file's time: every Connect writes the file again.
_cfg_changed() { [ -s "$2" ] && [ "$(cksum < "$1")" != "$(cat "$2")" ]; }

# Copy config $1 to $2.new, in this sidecar's own directory, and check the copy with $3:
# what was checked is what runs. No copy is left of a file that is refused. Leaves the
# reason for the api in $_wg_why; after a yes, the one for a rename that fails.
_checked_copy() {
    _wg_why="$WG_NOT_COPIED"
    if cp "$1" "$2.new"; then
        _wg_why="$WG_NOT_ALLOWED"
        if "$3" "$2.new"; then _wg_why="$WG_NOT_COPIED"; return 0; fi
    fi
    rm -f "$2.new"
    return 1
}

# ── WireGuard reconciler ─────────────────────────────────────────────────────
# Same desired-state protocol over the shared /etc/wireguard + /run/wireguard
# vols. `wg-quick up <iface>` reads $WG_CFG_DIR/<iface>.conf and needs NET_ADMIN
# (this container has it; the api does not). Status = the interface is present in
# `wg show interfaces` AND a peer has had a handshake that is not out of date.
#
# The kernel keeps a peer's last handshake for good, so a peer that went away still has
# one. WireGuard makes a new one only when it has something to send: with a persistent
# keepalive ($8, in seconds) that is at the latest 180 s + one keepalive after the last
# (30 s more here for the handshake itself), so an older one is a peer that no longer
# answers. Without a keepalive ("off") an idle tunnel has no new handshake, and an old
# one says nothing: the tunnel stays connected.
_wg_active() { wg show "$1" >/dev/null 2>&1; }
# Whether interface $1 is FreeSDN's: this sidecar started it (its copy is there), or it has
# the name every FreeSDN version gave a connection: "wg" and 12 hex digits
# (wireguard_interface_name in app/services/vpn_integration.py). Others have interfaces
# here too: NetBird's is wt0, and it was deleted within seconds, so NetBird never stayed up.
_wg_ours() {
    [ -e "$WG_OWN_DIR/$1.conf" ] || printf '%s\n' "$1" | grep -qxE 'wg[0-9a-f]{12}'
}
_wg_state() {
    if _wg_active "$1"; then
        if wg show "$1" dump 2>/dev/null | awk -F'\t' -v now="$(date +%s)" '
            NF == 8 && $5 != 0 && ($8 == "off" || now - $5 <= 210 + $8) { ok = 1 }
            END { exit ok ? 0 : 1 }'; then
            echo connected
        else
            echo connecting
        fi
    else
        echo down
    fi
}
# wg-quick down needs the .conf; without one, delete the link directly. It gets the copy the
# tunnel was started with, which was checked then: "down" runs a file's PreDown and PostDown
# as root, and with SaveConfig = true it writes the running tunnel's settings over the file
# it was given, so a corrected config in the shared directory was lost before `up` read it.
_wg_down() {
    wg-quick down "$WG_OWN_DIR/$1.conf" 2>/dev/null || ip link del "$1" 2>/dev/null || true
    rm -f "$WG_OWN_DIR/$1.conf" "$WG_RUN_DIR/$1.loaded"
}
# Each peer's endpoint, allowed IPs, latest handshake (unix seconds, 0 = never) and
# rx / tx bytes, tab-separated, for the api, which cannot run `wg show` (NET_ADMIN):
# without them every FreeSDN WireGuard connection showed no handshake and 0 bytes.
# Peer lines only (8 fields): the interface line holds the private key, and neither
# it nor a peer's public and preshared keys (fields 1 and 2) are published.
_wg_peers() {
    wg show "$1" dump 2>/dev/null \
        | awk -F'\t' 'NF == 8 { print $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 }'
}
# Why `wg-quick up` failed, as one fixed sentence for the api (output on stdin). wg
# quotes the text it could not read ("Key is not the correct length or format:
# `<text>'"), which can be key material, so its own words stay in this container's
# log. Must give the same answer as wireguard_up_reason() in
# app/services/vpn_integration.py (a test runs both over the same outputs); the api
# accepts only these sentences. First match wins: wg ends every parse failure with
# "Configuration parsing error", so the specific causes come first.
WG_REFUSED='The configuration runs commands (PreUp, PostUp, PreDown or PostDown), which FreeSDN refuses'
WG_NOT_ALLOWED='The configuration has a line that FreeSDN does not allow. Press Connect to see which line'
WG_NOT_COPIED='The VPN container could not copy the configuration: its directory /run/freesdn-vpn is full or cannot be written'
WG_BAD_TABLE='Table in the configuration must be off, auto, main, default or a number other than 255'
_wg_up_reason() {
    _out="$(tr -d '\r')"
    case "$_out" in
        *"Key is not the correct length or format"*)
            echo "A key in the configuration is not a valid WireGuard key" ;;
        *"Name does not resolve"*|*"Name or service not known"*|*"Temporary failure in name"*)
            echo "The peer's endpoint host name does not resolve" ;;
        *"Unable to find port of endpoint"*)
            echo "The peer's endpoint has no port" ;;
        *"Line unrecognized"*|*"Unable to parse"*|*"Configuration parsing error"*)
            echo "The configuration could not be parsed" ;;
        *"Address in use"*|*"Address already in use"*)
            echo "The listen port is already in use on this host" ;;
        *"key 'net.ipv4.conf.all.src_valid_mark'"*|*'key "net.ipv4.conf.all.src_valid_mark"'*)
            echo "This file sends all traffic through the tunnel, and the VPN container may not set src_valid_mark. Update docker-compose.yml" ;;
        *"File exists"*)
            echo "An address or route of this tunnel already exists on this host" ;;
        *"resolvconf: "*)
            echo "The DNS setting could not be applied on this host" ;;
        *"Operation not supported"*|*"Protocol not supported"*|*"Operation not permitted"*)
            echo "This host could not create the WireGuard interface" ;;
        *)
            echo "wg-quick could not bring the tunnel up" ;;
    esac
}
# Whether to run `wg-quick up` again for $1 (config $2): after a failure (its time in
# $1.upat) once a minute, or at once when the config changed since. Every 5 s only
# filled this log with wg's own words (27 times in 10 min on the lab).
_wg_retry_due() {
    _at="$(cat "$WG_RUN_DIR/$1.upat" 2>/dev/null || true)"
    case "$_at" in ''|*[!0-9]*) return 0 ;; esac
    [ ! "$2" -nt "$WG_RUN_DIR/$1.upat" ] || return 0
    [ "$(( $(date +%s) - _at ))" -ge 60 ]
}

# ── Defense-in-depth config validation (exec chokepoint) ─────────────────────
# This sidecar runs openvpn/wg-quick as ROOT off configs on volumes the (non-root)
# api can write. The app-layer schema + materialize validators already refuse
# anything outside the OpenVPN client allowlist, but a COMPROMISED api could write
# a config file directly, bypassing the API. So re-check here, immediately before
# exec, with the SAME allowlist (since 26.12.0; it was a blocklist, which could be
# routed around via `setenv opt <directive>`, a quoted directive name, or lines
# inside a <connection> block). Mirrors _assert_openvpn_config_safe in
# app/schemas/vpn.py; tests/services/test_vpn_sidecar_scanner.py runs this exact
# program against the same cases and fails if the ALLOWED / FILEREF / MATERIAL
# lists below differ from the Python ones.
#
# Every line has to be one that openvpn reads as this check does, or it finds directives
# where this sees key material or a comment. openvpn ends <ca> at any line that starts with
# </ca>, whatever follows; inside a block it reads at most LINEMAX bytes as one line, and the
# rest is a line of its own (in <connection> a directive, also after a "#"), so in a key or
# certificate the closing tag stands nowhere but on a line of its own; and it stops at a NUL
# byte. LC_ALL=C: awk counts bytes. It takes "80 auto" for one word and "a""b" for two: where
# a file name could hide, only a plain word passes (function word).
_ovpn_cfg_safe() {
    _no_nul "$1" || return 1
    LC_ALL=C awk '
        function word(a) {
            if (a ~ /^"[^"]*"$/) a = substr(a, 2, length(a) - 2)
            return (a ~ /["\\]/ || index(a, SQ)) ? "\\" : tolower(a)
        }
        function check(k,   d, a) {
            d = $k
            if (d !~ /^(--)?[a-z0-9][a-z0-9-]*$/) { bad = 1; return }
            sub(/^--/, "", d)
            if (!(d in allowed)) { bad = 1; return }
            if (d == "setenv") {
                if (NF < k + 1 || $(k + 1) !~ /^[A-Za-z0-9_]+$/) { bad = 1; return }
                if ($(k + 1) ~ /^(LD_|OPENSSL_|PYTHON|PERL)/) { bad = 1; return }
                if ($(k + 1) ~ /^(PATH|ENV|BASH_ENV|IFS|GCONV_PATH|LOCPATH)$/) { bad = 1; return }
                if (tolower($(k + 1)) == "opt") {
                    if (NF < k + 2 || depth >= 2) { bad = 1; return }
                    depth++
                    check(k + 2)
                    depth--
                }
                return
            }
            if ((d in fileref) && NF > k) {
                a = word($(k + 1))
                if (a != "none" && a != "[inline]") bad = 1
            }
            if (d == "http-proxy" || d == "socks-proxy") {
                if (NF > k && word($(k + 1)) == "\\") bad = 1
                if (NF > k + 1 && word($(k + 2)) == "\\") bad = 1
                if (NF > k + 2) {
                    a = word($(k + 3))
                    if (d == "socks-proxy" || (a != "auto" && a != "auto-nct")) bad = 1
                }
            }
        }
        BEGIN {
            SQ = sprintf("%c", 39)
            ALLOWED = "client tls-client pull dev dev-type topology proto proto-force remote"
            ALLOWED = ALLOWED " remote-random remote-random-hostname resolv-retry port lport rport"
            ALLOWED = ALLOWED " local bind nobind float connect-retry connect-retry-max connect-timeout"
            ALLOWED = ALLOWED " server-poll-timeout explicit-exit-notify persist-key persist-tun"
            ALLOWED = ALLOWED " persist-local-ip persist-remote-ip inactive session-timeout ping"
            ALLOWED = ALLOWED " ping-exit ping-restart ping-timer-rem keepalive hand-window tran-window"
            ALLOWED = ALLOWED " single-session tls-exit tun-mtu tun-mtu-extra tun-mtu-max link-mtu"
            ALLOWED = ALLOWED " mtu-disc mssfix fragment sndbuf rcvbuf txqueuelen fast-io socket-flags"
            ALLOWED = ALLOWED " tcp-nodelay passtos disable-dco route route-ipv6 route-gateway"
            ALLOWED = ALLOWED " route-metric route-delay route-nopull route-noexec ifconfig"
            ALLOWED = ALLOWED " ifconfig-ipv6 ifconfig-noexec redirect-gateway redirect-private"
            ALLOWED = ALLOWED " block-outside-dns block-ipv6 dhcp-option tun-ipv6 pull-filter"
            ALLOWED = ALLOWED " allow-pull-fqdn max-routes cipher data-ciphers data-ciphers-fallback"
            ALLOWED = ALLOWED " ncp-ciphers ncp-disable auth tls-version-min tls-version-max tls-cipher"
            ALLOWED = ALLOWED " tls-ciphersuites tls-groups tls-cert-profile ecdh-curve key-direction"
            ALLOWED = ALLOWED " key-method tls-timeout reneg-sec reneg-bytes reneg-pkts replay-window"
            ALLOWED = ALLOWED " mute-replay-warnings no-replay remote-cert-tls remote-cert-ku"
            ALLOWED = ALLOWED " remote-cert-eku ns-cert-type verify-x509-name verify-hash"
            ALLOWED = ALLOWED " peer-fingerprint opt-verify ca cert key dh secret tls-auth tls-crypt"
            ALLOWED = ALLOWED " tls-crypt-v2 pkcs12 extra-certs crl-verify auth-user-pass auth-nocache"
            ALLOWED = ALLOWED " auth-retry static-challenge push-peer-info comp-lzo compress"
            ALLOWED = ALLOWED " allow-compression comp-noadapt http-proxy http-proxy-option"
            ALLOWED = ALLOWED " http-proxy-retry socks-proxy socks-proxy-retry verb mute"
            ALLOWED = ALLOWED " suppress-timestamps mlock nice user group remap-usr1"
            ALLOWED = ALLOWED " ignore-unknown-option setenv"
            FILEREF = "auth-user-pass ca capath cert key dh secret tls-auth tls-crypt tls-crypt-v2"
            FILEREF = FILEREF " pkcs12 crl-verify askpass extra-certs pkcs11-id pkcs11-providers"
            MATERIAL = "ca cert key dh secret tls-auth tls-crypt tls-crypt-v2 pkcs12 extra-certs"
            MATERIAL = MATERIAL " crl-verify auth-user-pass http-proxy-user-pass peer-fingerprint"
            LOGIN = "auth-user-pass http-proxy-user-pass"
            LINEMAX = 254
            n = split(ALLOWED, w, " "); for (i = 1; i <= n; i++) allowed[w[i]] = 1
            n = split(FILEREF, w, " "); for (i = 1; i <= n; i++) fileref[w[i]] = 1
            n = split(MATERIAL, w, " "); for (i = 1; i <= n; i++) material[w[i]] = 1
            n = split(LOGIN, w, " "); for (i = 1; i <= n; i++) login[w[i]] = 1
        }
        { endtag = "</" block ">" }
        length($0) > LINEMAX && (block == "" || (block in login) || index($0, endtag)) {
            bad = 1; exit
        }
        { sub(/\r+$/, ""); t = $0; gsub(/\t/, "", t); if (t ~ /[[:cntrl:]]/) { bad = 1; exit } }
        { line = $0; gsub(/^[ \t]+|[ \t]+$/, "", line) }
        block != "" {
            if (line == endtag) { block = ""; next }
            # a password may hold the tag: the lines of a login are short, and openvpn takes
            # each as it is, unless it starts with the tag
            if ((block in login) ? index(line, endtag) == 1 : index(line, endtag)) bad = 1
            next
        }
        line == "" || line ~ /^[#;]/ { next }
        line ~ /^</ {
            if (line !~ /^<\/?[a-z0-9-]+>$/) { bad = 1; next }
            closing = (line ~ /^<\//)
            name = line; gsub(/[<>\/]/, "", name)
            if (name == "connection") {
                if (closing == inconn) inconn = !closing
                else bad = 1
                next
            }
            if (closing || inconn || !(name in material)) { bad = 1; next }
            block = name
            next
        }
        { check(1) }
        END { if (block != "" || inconn) bad = 1; exit bad ? 1 : 0 }
    ' "$1"
}
# Whether file $1 is free of NUL bytes: openvpn ends a line at one, wg-quick (bash) drops it,
# and awk may end a line there.
_no_nul() { [ "$(tr -d '\000' < "$1" | wc -c)" -eq "$(wc -c < "$1")" ]; }
# The same for a WireGuard config: only sections, comments and the settings that wg-quick
# and wg know, less the four that wg-quick runs as commands. wg-quick is bash, which drops a
# NUL byte: "Post\0Up = x" ran x as root, and a search for the four names did not find it. So
# a NUL is refused first (awk may end a line there), and any other control character with
# it. Mirrors _assert_wireguard_config_safe in app/schemas/vpn.py;
# tests/services/test_vpn_wireguard_config_check.py runs both over the same files. Leaves
# the reason for the api in $_wg_why.
_wg_cfg_safe() {
    _wg_why="$WG_NOT_ALLOWED"
    _no_nul "$1" || return 1
    _wg_rc=0
    LC_ALL=C awk '
        BEGIN {
            ALLOWED = "address allowedips dns endpoint fwmark listenport mtu persistentkeepalive"
            ALLOWED = ALLOWED " presharedkey privatekey publickey saveconfig table"
            VALUE = "^[][A-Za-z0-9+/=.:,_% -]*$"
            TABLE = "^(off|auto|main|default|0|[1-9][0-9]*|0x[0-9A-Fa-f]+)?$"
            LOCAL = "^(255|0x0*[Ff][Ff])$"
            n = split(ALLOWED, w, " "); for (i = 1; i <= n; i++) allowed[w[i]] = 1
        }
        { sub(/\r$/, ""); line = $0; gsub(/\t/, " ", line) }
        line ~ /[[:cntrl:]]/ { bad = 1; next }
        { sub(/#.*/, "", line); gsub(/^ +| +$/, "", line) }
        line == "" || tolower(line) ~ /^\[(interface|peer)\]$/ { next }
        {
            at = index(line, "=")
            key = tolower(substr(line, 1, at - 1)); sub(/ +$/, "", key)
            value = substr(line, at + 1); sub(/^ +/, "", value)
            if (at && key ~ /^(pre|post)(up|down)$/) runs = 1
            else if (!at || !(key in allowed) || value !~ VALUE) bad = 1
            # wg-quick and ip know these in lower case only. Not the table "local" (255):
            # the kernel asks it before all others (_keep_own_networks).
            else if (key == "table" && (value !~ TABLE || value ~ LOCAL)) table = 1
        }
        END { if (runs) exit 3; if (bad) exit 1; exit table ? 4 : 0 }
    ' "$1" || _wg_rc=$?
    [ "$_wg_rc" -ne 3 ] || _wg_why="$WG_REFUSED"
    [ "$_wg_rc" -ne 4 ] || _wg_why="$WG_BAD_TABLE"
    return "$_wg_rc"
}

# For _checked_copy: whether WireGuard config $1 may run, and the copy as wg-quick can use
# it here. On a container without IPv6 wg-quick stops at the first IPv6 address or route,
# and the IPv4 half of "0.0.0.0/0, ::/0", which most providers write, went with it. So these
# are left out of the copy, and the result is checked like any other. A file that has no
# IPv4 address or no IPv4 route stays as it is: nothing useful would be left.
# $_wg_sum is the checksum of the file as it was read, for _cfg_changed.
_wg_ready() {
    _wg_sum="$(cksum < "$1")"
    _wg_cfg_safe "$1" || return 1
    [ "$(cat "$IPV6_OFF" 2>/dev/null)" != 0 ] || return 0
    _wg_ipv4="$(LC_ALL=C awk '
        {
            line = $0; sub(/#.*/, "", line); at = index(line, "=")
            key = tolower(substr(line, 1, at - 1)); gsub(/[ \t]/, "", key)
        }
        key != "address" && key != "allowedips" { print; next }
        {
            n = split(substr(line, at + 1), item, /[ \t\r,]+/); keep = ""
            for (i = 1; i <= n; i++) {
                if (index(item[i], ":")) gone = 1
                else if (item[i] != "") keep = keep (keep == "" ? "" : ", ") item[i]
            }
            if (keep != "") { print key " = " keep; left[key] = 1 }
        }
        END { exit !(gone && left["address"] && left["allowedips"]) }
    ' "$1")" || return 0
    echo "[vpn] this container has no IPv6, left out of the tunnel: the IPv6 addresses of $1" >&2
    if ! printf '%s\n' "$_wg_ipv4" > "$1"; then _wg_why="$WG_NOT_COPIED"; return 1; fi
    _wg_cfg_safe "$1"
}

# atomic status publish (temp + mv) so the api never reads a transient empty file. Both
# names are in a directory that only root writes (_take_run_dir), and still no link is
# followed: the old temporary file is deleted, and mv puts the new file in a link's place
# (-T: also not into a directory of that name). When that fails, as on a full disk, a state
# that is no longer true goes: a dead tunnel stayed "connected". One that still is true
# stays, or the api would report a working tunnel as down. One line in the log, until a
# whole cycle could write again (_unwritten).
_publish() {
    { rm -f "$1.tmp" && printf '%s\n' "$2" > "$1.tmp" && mv -fT "$1.tmp" "$1"; } 2>/dev/null \
        && return 0
    [ "$(cat "$1" 2>/dev/null)" = "$2" ] || rm -f "$1" 2>/dev/null
    rm -f "$1.tmp" 2>/dev/null
    [ -n "$_unwritten$_unwritten_now" ] \
        || echo "[vpn] cannot write the states of the tunnels, is the disk full? $1" >&2
    _unwritten_now=1
}
# The api deletes a connection's config but not its states, which are root's: $1 is the run
# directory, $2 the name.
_forget() {
    rm -f "$1/$2.status" "$1/$2.reason" "$1/$2.peers" "$1/$2.uperr" "$1/$2.upat" \
        "$1/$2.loaded" 2>/dev/null || true
}

echo "[vpn] openvpn + wireguard supervisor running…"
# From here on a command that fails ends nothing: this is PID 1, and one write to a full
# disk took every tunnel down. What depends on a command says so with "if" or "&&".
set +e
while true; do
    # ── Mesh-daemon liveness (restart on crash) ──
    # tailscaled/netbird are started once; if one crashes its control socket file
    # lingers, so a socket-existence healthcheck would still report "healthy" while
    # the overlay is silently dead. Restart a dead daemon within one cycle.
    if ! kill -0 "$TS_PID" 2>/dev/null; then
        echo "[vpn] tailscaled exited — restarting" >&2
        # shellcheck disable=SC2086
        tailscaled --state="$TS_STATE" --socket="$TS_SOCK" $TS_EXTRA \
            >>"$TS_LOG" 2>&1 &
        TS_PID=$!
    fi
    if [ -n "$NB_PID" ] && ! kill -0 "$NB_PID" 2>/dev/null; then
        echo "[vpn] netbird daemon exited — restarting" >&2
        netbird service run --daemon-addr "$NB_ADDR" \
            >>"$NB_LOG" 2>&1 &
        NB_PID=$!
    fi

    # ── Tailscale operator (re-assert) ──
    # `tailscale up --reset` (used by the app's login flow) WIPES the operator
    # grant, which would re-lock the non-root api out of tailscale write ops
    # ("Access denied: checkprefs access denied"). Re-assert it every cycle so the
    # grant is restored within one loop after any login. Idempotent + quiet.
    tailscale --socket="$TS_SOCK" set --operator="$TS_OPERATOR" >/dev/null 2>&1 || true

    # ── OpenVPN ──
    # a network this container was connected to since the start, before a tunnel comes up
    _keep_own_networks
    # bring up everything desired that has a SAFE config and isn't already running
    for marker in "$OVPN_DESIRED_DIR"/*; do
        [ -e "$marker" ] || continue
        name="$(basename "$marker")"
        cfg="$OVPN_CFG_DIR/$name.conf"
        own="$OVPN_OWN_DIR/$name.conf"
        if [ -f "$cfg" ] && _ovpn_alive "$name" && _cfg_changed "$cfg" "$OVPN_RUN_DIR/$name.loaded" \
            && _checked_copy "$cfg" "$own" _ovpn_cfg_safe; then
            echo "[vpn] openvpn config changed, restarting: $name"
            _ovpn_stop "$name"
        fi
        if [ -f "$cfg" ] && ! _ovpn_alive "$name"; then
            if _checked_copy "$cfg" "$own" _ovpn_cfg_safe && mv -f "$own.new" "$own"; then
                echo "[vpn] openvpn up: $name"
                rm -f "$OVPN_RUN_DIR/$name.uperr"
                _publish "$OVPN_RUN_DIR/$name.loaded" "$(cksum < "$own")"
                # --explicit-exit-notify before --config (the config's own value wins):
                # on UDP the server ends the session when we disconnect instead of
                # waiting out its keepalive; OpenVPN ignores it for TCP. Same as the
                # api's OPENVPN_EXIT_NOTIFY_ARGS (compared by a test).
                openvpn --explicit-exit-notify 1 --config "$own" --cd "$OVPN_OWN_DIR" \
                    --daemon "ovpn-$name" \
                    --writepid "$OVPN_OWN_DIR/$name.pid" \
                    --log "$OVPN_LOG_DIR/$name.log" || true
            else
                echo "[vpn] REFUSED openvpn $name: $_wg_why" >&2
                _publish "$OVPN_RUN_DIR/$name.uperr" "$_wg_why"
            fi
        fi
    done
    # tear down anything running that is no longer desired
    for pidf in "$OVPN_OWN_DIR"/*.pid; do
        [ -e "$pidf" ] || continue
        name="$(basename "$pidf" .pid)"
        if [ ! -e "$OVPN_DESIRED_DIR/$name" ] && _ovpn_alive "$name"; then
            echo "[vpn] openvpn down: $name"
            _ovpn_stop "$name"
        fi
    done
    # what is left of a tunnel that ended by itself, once nobody wants it
    for own in "$OVPN_OWN_DIR"/*; do
        name="$(basename "$own")"
        name="${name%.*}"
        [ -e "$OVPN_DESIRED_DIR/$name" ] || _ovpn_alive "$name" || rm -f "$own"
    done
    # publish status (and, while not connected, why) for every known config so the
    # api can read it (atomic); an unwanted one forgets that it was refused
    for cfg in "$OVPN_CFG_DIR"/*.conf; do
        [ -e "$cfg" ] || continue
        name="$(basename "$cfg" .conf)"
        state="$(_ovpn_state "$name")"
        _publish "$OVPN_RUN_DIR/$name.status" "$state"
        [ -e "$OVPN_DESIRED_DIR/$name" ] || rm -f "$OVPN_RUN_DIR/$name.uperr"
        reason=""
        [ "$state" = connected ] \
            || reason="$(cat "$OVPN_RUN_DIR/$name.uperr" 2>/dev/null || _ovpn_reason "$name")"
        _publish "$OVPN_RUN_DIR/$name.reason" "$reason"
    done
    for old in "$OVPN_RUN_DIR"/*.status; do
        name="$(basename "$old" .status)"
        [ -e "$OVPN_CFG_DIR/$name.conf" ] || _ovpn_alive "$name" || _forget "$OVPN_RUN_DIR" "$name"
    done

    # ── WireGuard ──
    # bring up desired interfaces that have a SAFE config and aren't already up
    for marker in "$WG_DESIRED_DIR"/*; do
        [ -e "$marker" ] || continue
        iface="$(basename "$marker")"
        cfg="$WG_CFG_DIR/$iface.conf"
        own="$WG_OWN_DIR/$iface.conf"
        if [ -f "$cfg" ] && _wg_active "$iface" && _cfg_changed "$cfg" "$WG_RUN_DIR/$iface.loaded" \
            && _checked_copy "$cfg" "$own" _wg_cfg_safe; then
            echo "[vpn] wg config changed, restarting: $iface"
            _wg_down "$iface"
        fi
        if [ -f "$cfg" ] && ! _wg_active "$iface" && _wg_retry_due "$iface" "$cfg"; then
            if _checked_copy "$cfg" "$own" _wg_ready && mv -f "$own.new" "$own"; then
                echo "[vpn] wg-quick up: $iface"
                _publish "$WG_RUN_DIR/$iface.loaded" "$_wg_sum"
                # wg-quick's own output goes to this log only; the api gets a fixed sentence
                # (.uperr, published as .reason while the tunnel is down). The interface
                # gets the file's name.
                if _wg_out="$(wg-quick up "$own" 2>&1)"; then
                    rm -f "$WG_RUN_DIR/$iface.uperr" "$WG_RUN_DIR/$iface.upat"
                else
                    _publish "$WG_RUN_DIR/$iface.uperr" "$(printf '%s\n' "$_wg_out" | _wg_up_reason)"
                    _publish "$WG_RUN_DIR/$iface.upat" "$(date +%s)"
                fi
                [ -z "$_wg_out" ] || printf '%s\n' "$_wg_out" >&2
            else
                echo "[vpn] REFUSED wireguard $iface: $_wg_why" >&2
                _publish "$WG_RUN_DIR/$iface.uperr" "$_wg_why"
                _publish "$WG_RUN_DIR/$iface.upat" "$(date +%s)"
            fi
        fi
    done
    # tear down any ACTIVE wg interface of ours no longer desired. Sweep `wg show
    # interfaces` (NOT just *.conf) so a deleted connection whose .conf was already
    # removed by the api's cleanup() still gets torn down — otherwise the interface
    # is orphaned in the kernel (routes intact) until a container restart.
    for iface in $(wg show interfaces 2>/dev/null); do
        if [ ! -e "$WG_DESIRED_DIR/$iface" ] && _wg_ours "$iface"; then
            echo "[vpn] wg down: $iface"
            _wg_down "$iface"
        fi
    done
    # the copy of a tunnel that did not come up, once nobody wants it
    for own in "$WG_OWN_DIR"/*; do
        iface="$(basename "$own")"
        iface="${iface%.*}"
        [ -e "$WG_DESIRED_DIR/$iface" ] || _wg_active "$iface" || rm -f "$own"
    done
    # sweep dangling desired-markers (no conf, not up) left by a partial cleanup
    for marker in "$WG_DESIRED_DIR"/*; do
        [ -e "$marker" ] || continue
        iface="$(basename "$marker")"
        if [ ! -f "$WG_CFG_DIR/$iface.conf" ] && ! _wg_active "$iface"; then
            rm -f "$marker" 2>/dev/null || true
        fi
    done
    # publish status (and, while a wanted tunnel is not connected, why) for every
    # configured interface; an unwanted one forgets its last failure
    for cfg in "$WG_CFG_DIR"/*.conf; do
        [ -e "$cfg" ] || continue
        iface="$(basename "$cfg" .conf)"
        state="$(_wg_state "$iface")"
        _publish "$WG_RUN_DIR/$iface.status" "$state"
        if [ "$state" = down ]; then
            rm -f "$WG_RUN_DIR/$iface.peers"
        else
            _publish "$WG_RUN_DIR/$iface.peers" "$(_wg_peers "$iface")"
        fi
        reason=""
        if [ ! -e "$WG_DESIRED_DIR/$iface" ]; then
            rm -f "$WG_RUN_DIR/$iface.uperr" "$WG_RUN_DIR/$iface.upat"
        elif [ "$state" != connected ]; then
            reason="$(cat "$WG_RUN_DIR/$iface.uperr" 2>/dev/null || true)"
        fi
        _publish "$WG_RUN_DIR/$iface.reason" "$reason"
    done
    for old in "$WG_RUN_DIR"/*.status; do
        iface="$(basename "$old" .status)"
        [ -e "$WG_CFG_DIR/$iface.conf" ] || _wg_active "$iface" || _forget "$WG_RUN_DIR" "$iface"
    done
    _unwritten="$_unwritten_now"
    _unwritten_now=""

    sleep 5
done
