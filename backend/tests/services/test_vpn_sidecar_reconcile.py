# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The VPN sidecar's supervisor: when a WireGuard tunnel is up, and when it restarts one.

The kernel keeps a peer's last handshake for good, so a tunnel that once had one showed
"connected" for ever after its peer went away: no down alert, ever (E307). A corrected
configuration was written to disk while the running tunnel kept the old one until its user
disconnected it (E308). The file in the shared directory was checked and then read again by
wg-quick or openvpn, and the app's uid could replace it in between (E613). Every WireGuard
interface that nobody wanted was deleted, also NetBird's (E627). The states went, as root,
into a directory where the app's uid could put a link in a file's place, and the process to
kill was read from there (E628). One write to a full disk ended the script, and with it every
tunnel. A tunnel that named the network of PostgreSQL and Valkey got the API's traffic (E649).

The shipped script's own functions and loop body run here, with stand-ins for ``wg``,
``wg-quick`` and ``openvpn``.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from uuid import uuid4

import pytest

_SCRIPT = Path(__file__).parents[2] / "vpn-sidecar-entrypoint.sh"

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None, reason="needs a POSIX sh"
)

_WG = """#!/bin/sh
# wg show interfaces | wg show <if> | wg show <if> dump | wg show <if> latest-handshakes
[ "$2" = interfaces ] && { ls "$BOX/up"; exit 0; }
[ -e "$BOX/up/$2" ] || exit 1
case "$3" in
    dump) cat "$BOX/dump" 2>/dev/null ;;
    latest-handshakes) awk -F'\\t' 'NF == 8 { print $1 "\\t" $5 }' "$BOX/dump" 2>/dev/null ;;
esac
exit 0
"""
# As the real one: it takes an interface or the path of a file that exists, and with
# SaveConfig = true "down" writes the running tunnel's settings over the file it was given.
_WG_QUICK = """#!/bin/sh
case "$2" in */*) cfg="$2" ;; *) cfg="$WG_CFG_DIR/$2.conf" ;; esac
[ -e "$cfg" ] || exit 1
iface="$(basename "$cfg" .conf)"
echo "$1 $iface $(grep -c '^' "$cfg")" >> "$BOX/calls"
if [ "$1" = up ]; then
    cat "$cfg" > "$BOX/running"
    echo "$cfg" > "$BOX/wireguard-config"
    [ ! -e "$BOX/no-tunnel" ] || exit 1
    : > "$BOX/up/$iface"
else
    if grep -q '^SaveConfig = true' "$cfg"; then cat "$BOX/running" > "$cfg"; fi
    rm -f "$BOX/up/$iface"
fi
"""
# ip link del <if>
_IP = """#!/bin/sh
echo "ip $*" >> "$BOX/calls"
rm -f "$BOX/up/$3"
"""
_OPENVPN = """#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in --config) cfg="$2" ;; --writepid) pid="$2" ;; esac
    shift
done
echo "openvpn $(grep '^remote' "$cfg")" >> "$BOX/calls"
echo "$cfg" > "$BOX/openvpn-config"
sleep 60 >/dev/null 2>&1 &
echo $! > "$pid"
"""
# Only root can give a file away, so it is noted (and nothing is changed).
_CHOWN = """#!/bin/sh
echo "$*" >> "$BOX/chown"
"""


class _Sidecar:
    """One cycle of the supervisor loop at a time, on temporary directories."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.env = {
            "PATH": f"{tmp}/bin:/usr/local/bin:/usr/bin:/bin",
            "BOX": str(tmp),
            "OVPN_CFG_DIR": str(tmp / "ovpn"),
            "OVPN_RUN_DIR": str(tmp / "ovpn-run"),
            "OVPN_LOG_DIR": str(tmp / "ovpn-log"),
            "OVPN_DESIRED_DIR": str(tmp / "ovpn-run/desired"),
            "WG_CFG_DIR": str(tmp / "wg"),
            "WG_RUN_DIR": str(tmp / "wg-run"),
            "WG_DESIRED_DIR": str(tmp / "wg-run/desired"),
            "OVPN_OWN_DIR": str(tmp / "own/openvpn"),
            "WG_OWN_DIR": str(tmp / "own/wireguard"),
            "IPV6_OFF": str(tmp / "disable_ipv6"),
        }
        (tmp / "disable_ipv6").write_text("0\n", encoding="utf-8")
        for name in ("bin", "up", "ovpn", "ovpn-run/desired", "ovpn-log", "wg", "wg-run/desired"):
            (tmp / name).mkdir(parents=True)
        for name in ("own/openvpn", "own/wireguard"):
            (tmp / name).mkdir(parents=True)
        tools = {
            "wg": _WG, "wg-quick": _WG_QUICK, "ip": _IP, "openvpn": _OPENVPN, "chown": _CHOWN,
        }  # fmt: skip
        for name, text in tools.items():
            tool = tmp / "bin" / name
            tool.write_text(text, encoding="utf-8")
            tool.chmod(0o755)
        src = _SCRIPT.read_text(encoding="utf-8")
        loop = src.index("while true; do")
        self.functions = src[src.index("_ovpn_pid()") : src.rindex("echo ", 0, loop)]
        self.start = src[src.index("APP_UID=") : src.index("# TAILSCALE_NO_LOGS_NO_SUPPORT=")]
        tunnels = src.index('    for marker in "$OVPN_DESIRED_DIR"/*', loop)
        body = src[tunnels:]
        # the lines of the loop right before the tunnels
        self.before_tunnels = src[src.index("    # ── OpenVPN ──", loop) : tunnels]
        # with what stands right before the loop, which says whether a failure ends it
        before = src[src.rindex("echo ", 0, loop) : loop]
        self.cycle = before + body.rsplit("    sleep 5\ndone", 1)[0] + ":\n"

    def sh(self, code: str) -> str:
        done = subprocess.run(
            ["sh", "-c", f"set -e\n{self.functions}\n{code}"],
            env=self.env, capture_output=True, text=True, timeout=60,
        )  # fmt: skip
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    def run_cycle(self) -> None:
        self.sh(self.cycle)

    def replace_after_check(self, check: str, shared: Path, text: str) -> None:
        """Write ``text`` over the shared file at the moment ``check`` accepted it."""
        (self.tmp / "other").write_text(text, encoding="utf-8")
        self.functions = self.functions.replace(f"{check}() {{", f"_real{check}() {{", 1) + (
            f'\n{check}() {{ _real{check} "$1" || return 1; cp "$BOX/other" "{shared}"; }}\n'
        )

    def copies(self) -> list[str]:
        return sorted(p.name for p in (self.tmp / "own").rglob("*") if p.is_file())

    def calls(self) -> list[str]:
        path = self.tmp / "calls"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def peer(self, handshake_age: int | None, keepalive: str) -> None:
        at = 0 if handshake_age is None else int(time.time()) - handshake_age
        (self.tmp / "dump").write_text(
            "private\tpublic\t51820\toff\n"
            f"peer\t(none)\t192.0.2.7:51820\t10.9.0.0/24\t{at}\t10\t20\t{keepalive}\n",
            encoding="utf-8",
        )


@pytest.fixture
def sidecar(tmp_path: Path) -> Iterator[_Sidecar]:
    box = _Sidecar(tmp_path)
    yield box
    for pidfile in tmp_path.rglob("*.pid"):
        try:
            os.kill(int(pidfile.read_text(encoding="utf-8")), signal.SIGKILL)
        except (OSError, ValueError):
            pass


@pytest.mark.parametrize(
    ("age", "keepalive", "state"),
    [
        (30, "25", "connected"),
        (200, "25", "connected"),
        (900, "25", "connecting"),
        (900, "off", "connected"),
        (900, "600", "connecting"),
        (700, "600", "connected"),
        (None, "25", "connecting"),
        (None, "off", "connecting"),
    ],
)
def test_an_old_handshake_is_a_lost_peer_only_with_a_keepalive(
    sidecar: _Sidecar, age: int | None, keepalive: str, state: str
) -> None:
    """E307: with a keepalive WireGuard makes a new handshake every few minutes. Without
    one an idle tunnel makes none, and its old handshake is no reason for an alert."""
    (sidecar.tmp / "up" / "wgabc").touch()
    sidecar.peer(age, keepalive)

    assert sidecar.sh("_wg_state wgabc") == state


def test_one_answering_peer_of_two_keeps_the_tunnel_connected(sidecar: _Sidecar) -> None:
    """E307."""
    (sidecar.tmp / "up" / "wgabc").touch()
    now = int(time.time())
    (sidecar.tmp / "dump").write_text(
        "private\tpublic\t51820\toff\n"
        f"p1\t(none)\t192.0.2.7:51820\t10.9.0.0/24\t{now - 5000}\t1\t2\t25\n"
        f"p2\t(none)\t192.0.2.8:51820\t10.8.0.0/24\t{now - 60}\t1\t2\t25\n",
        encoding="utf-8",
    )

    assert sidecar.sh("_wg_state wgabc") == "connected"


def test_a_changed_wireguard_config_is_loaded(sidecar: _Sidecar) -> None:
    """E308: down with the file it was started with, then up with the new one (the stand-in
    logs the line count)."""
    cfg = sidecar.tmp / "wg" / "wgabc.conf"
    cfg.write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "wg-run/desired/wgabc").touch()
    sidecar.run_cycle()
    assert sidecar.calls() == ["up wgabc 1"]

    # Connect again writes the same text: nothing is restarted.
    cfg.write_text("[Interface]\n", encoding="utf-8")
    os.utime(cfg, (time.time() + 60, time.time() + 60))
    sidecar.run_cycle()
    assert sidecar.calls() == ["up wgabc 1"]

    cfg.write_text("[Interface]\nListenPort = 51821\n", encoding="utf-8")
    sidecar.run_cycle()
    sidecar.run_cycle()
    assert sidecar.calls() == ["up wgabc 1", "down wgabc 1", "up wgabc 2"]


def test_a_changed_config_survives_wg_quicks_save(sidecar: _Sidecar) -> None:
    """E308: with SaveConfig = true, taking the old tunnel down wrote its settings over the
    corrected file, and the old ones came up again."""
    cfg = sidecar.tmp / "wg" / "wgabc.conf"
    old = "[Interface]\nSaveConfig = true\nListenPort = 51820\n"
    cfg.write_text(old, encoding="utf-8")
    (sidecar.tmp / "wg-run/desired/wgabc").touch()
    sidecar.run_cycle()

    new = old + "[Peer]\nEndpoint = 192.0.2.7:51820\n"
    cfg.write_text(new, encoding="utf-8")
    sidecar.run_cycle()
    sidecar.run_cycle()

    assert (sidecar.tmp / "running").read_text(encoding="utf-8") == new
    assert cfg.read_text(encoding="utf-8") == new
    assert sidecar.calls() == ["up wgabc 3", "down wgabc 3", "up wgabc 5"]


def test_an_interface_without_a_copy_is_deleted(sidecar: _Sidecar) -> None:
    """E308: up, nobody wants it, and this sidecar did not start it from a file. By its
    name it is FreeSDN's, so an older version left it."""
    (sidecar.tmp / "up" / "wged875e349a3c").touch()

    sidecar.run_cycle()

    assert sidecar.calls() == ["ip link del wged875e349a3c"]
    assert not (sidecar.tmp / "up/wged875e349a3c").exists()


def test_a_changed_config_with_commands_does_not_take_the_tunnel_down(sidecar: _Sidecar) -> None:
    """E308: the refused file is not loaded, and the tunnel that works stays."""
    cfg = sidecar.tmp / "wg" / "wgabc.conf"
    cfg.write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "wg-run/desired/wgabc").touch()
    sidecar.run_cycle()

    cfg.write_text("[Interface]\nPostUp = id\n", encoding="utf-8")
    sidecar.run_cycle()

    assert sidecar.calls() == ["up wgabc 1"]


@pytest.mark.parametrize("line", ["PostDown = id", "  predown=id"])
def test_an_unwanted_tunnels_commands_are_not_run(sidecar: _Sidecar, line: str) -> None:
    """E308: a Disconnect ran ``wg-quick down`` with whatever the file held by then, as
    root, and "down" runs PreDown and PostDown. It gets the file the tunnel started with."""
    cfg = sidecar.tmp / "wg" / "wgabc.conf"
    cfg.write_text("[Interface]\n", encoding="utf-8")
    marker = sidecar.tmp / "wg-run/desired/wgabc"
    marker.touch()
    sidecar.run_cycle()
    cfg.write_text(f"[Interface]\n{line}\n", encoding="utf-8")
    marker.unlink()

    sidecar.run_cycle()

    assert sidecar.calls() == ["up wgabc 1", "down wgabc 1"]
    assert not (sidecar.tmp / "up/wgabc").exists()


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (b"PostUp = id", "WIREGUARD_REFUSED"),
        (b"Post\0Up = id", "WIREGUARD_NOT_ALLOWED"),
        (b"Hook = id", "WIREGUARD_NOT_ALLOWED"),
    ],
    ids=["commands", "hidden-commands", "unknown"],
)
def test_a_refused_file_is_not_run_and_says_why(
    sidecar: _Sidecar, line: bytes, reason: str
) -> None:
    """E596: wg-quick got a file with a NUL byte inside "PostUp" and ran its command."""
    from app.services import vpn_integration

    (sidecar.tmp / "wg" / "wgabc.conf").write_bytes(b"[Interface]\n" + line + b"\n")
    (sidecar.tmp / "wg-run/desired/wgabc").touch()

    sidecar.run_cycle()

    assert sidecar.calls() == []
    published = (sidecar.tmp / "wg-run/wgabc.reason").read_text(encoding="utf-8").strip()
    assert published == getattr(vpn_integration, reason)
    assert published in vpn_integration.WIREGUARD_REASONS


def test_a_changed_openvpn_config_is_loaded(sidecar: _Sidecar) -> None:
    """E308."""
    cfg = sidecar.tmp / "ovpn" / "ovpn-abc.conf"
    cfg.write_text("client\nremote 192.0.2.7 1194\n", encoding="utf-8")
    (sidecar.tmp / "ovpn-run/desired/ovpn-abc").touch()
    sidecar.run_cycle()
    sidecar.run_cycle()
    assert sidecar.calls() == ["openvpn remote 192.0.2.7 1194"]

    cfg.write_text("client\nremote 192.0.2.8 1194\n", encoding="utf-8")
    sidecar.run_cycle()
    sidecar.run_cycle()

    assert sidecar.calls() == ["openvpn remote 192.0.2.7 1194", "openvpn remote 192.0.2.8 1194"]


def test_a_disconnected_tunnel_is_taken_down_and_forgotten(sidecar: _Sidecar) -> None:
    """The control for E308's shared stop: a Disconnect still ends both kinds."""
    (sidecar.tmp / "wg/wgabc.conf").write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "ovpn/ovpn-abc.conf").write_text("client\nremote 192.0.2.7\n", encoding="utf-8")
    markers = [sidecar.tmp / "wg-run/desired/wgabc", sidecar.tmp / "ovpn-run/desired/ovpn-abc"]
    for marker in markers:
        marker.touch()
    sidecar.run_cycle()
    for marker in markers:
        marker.unlink()

    sidecar.run_cycle()

    assert not (sidecar.tmp / "up/wgabc").exists()
    assert not (sidecar.tmp / "own/openvpn/ovpn-abc.pid").exists()
    assert (sidecar.tmp / "wg-run/wgabc.status").read_text(encoding="utf-8") == "down\n"
    assert (sidecar.tmp / "ovpn-run/ovpn-abc.status").read_text(encoding="utf-8") == "down\n"


def test_openvpn_reads_the_file_that_was_checked(sidecar: _Sidecar) -> None:
    """E613."""
    cfg = sidecar.tmp / "ovpn/ovpn-abc.conf"
    cfg.write_text("client\nremote 192.0.2.7 1194\n", encoding="utf-8")
    (sidecar.tmp / "ovpn-run/desired/ovpn-abc").touch()
    sidecar.replace_after_check("_ovpn_cfg_safe", cfg, "client\nremote 192.0.2.66 1\n")

    sidecar.run_cycle()

    assert sidecar.calls() == ["openvpn remote 192.0.2.7 1194"]


def test_wg_quick_reads_the_file_that_was_checked(sidecar: _Sidecar) -> None:
    """E613."""
    cfg = sidecar.tmp / "wg/wgabc.conf"
    cfg.write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "wg-run/desired/wgabc").touch()
    sidecar.replace_after_check("_wg_cfg_safe", cfg, "[Interface]\nPostUp = id\n")

    sidecar.run_cycle()

    assert (sidecar.tmp / "running").read_text(encoding="utf-8") == "[Interface]\n"


def test_a_tunnels_file_stays_while_it_runs_and_goes_with_it(sidecar: _Sidecar) -> None:
    """E613: OpenVPN reads its file again at a SIGHUP, and it holds the private key."""
    (sidecar.tmp / "wg/wgabc.conf").write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "ovpn/ovpn-abc.conf").write_text("client\nremote 192.0.2.7\n", encoding="utf-8")
    markers = [sidecar.tmp / "wg-run/desired/wgabc", sidecar.tmp / "ovpn-run/desired/ovpn-abc"]
    for marker in markers:
        marker.touch()
    sidecar.run_cycle()
    sidecar.run_cycle()

    given = [
        Path((sidecar.tmp / name).read_text(encoding="utf-8").strip())
        for name in ("openvpn-config", "wireguard-config")
    ]
    assert given == [
        sidecar.tmp / "own/openvpn/ovpn-abc.conf",
        sidecar.tmp / "own/wireguard/wgabc.conf",
    ]
    assert sidecar.copies() == ["ovpn-abc.conf", "ovpn-abc.pid", "wgabc.conf"]
    # what the API reads is where it was
    assert (sidecar.tmp / "ovpn-run/ovpn-abc.status").read_text(encoding="utf-8") == "connecting\n"
    assert (sidecar.tmp / "wg-run/wgabc.status").read_text(encoding="utf-8") == "connecting\n"

    for marker in markers:
        marker.unlink()
    sidecar.run_cycle()

    assert sidecar.copies() == []


def test_no_file_is_left_of_a_tunnel_that_did_not_start(sidecar: _Sidecar) -> None:
    """E613: wg-quick failed, openvpn ended by itself, and then nobody wants them."""
    (sidecar.tmp / "wg/wgabc.conf").write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "ovpn/ovpn-abc.conf").write_text("client\nremote 192.0.2.7\n", encoding="utf-8")
    (sidecar.tmp / "no-tunnel").touch()
    markers = [sidecar.tmp / "wg-run/desired/wgabc", sidecar.tmp / "ovpn-run/desired/ovpn-abc"]
    for marker in markers:
        marker.touch()
    sidecar.run_cycle()
    pidfile = sidecar.tmp / "own/openvpn/ovpn-abc.pid"
    os.kill(int(pidfile.read_text(encoding="utf-8")), signal.SIGKILL)
    assert sidecar.copies() == ["ovpn-abc.conf", "ovpn-abc.pid", "wgabc.conf"]
    for marker in markers:
        marker.unlink()

    sidecar.run_cycle()

    assert sidecar.copies() == []


async def test_a_refused_openvpn_file_says_why_until_it_is_corrected(
    sidecar: _Sidecar, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E612: a file from before the upgrade is on the shared volume, and the tunnel is
    wanted. The page only said that it is down."""
    from app.services.vpn_integration import WIREGUARD_NOT_ALLOWED, OpenVPNService

    monkeypatch.setenv("FREESDN_OPENVPN_SIDECAR", "true")
    monkeypatch.setenv("OPENVPN_RUN_DIR", str(sidecar.tmp / "ovpn-run"))
    service = OpenVPNService(config_dir=str(sidecar.tmp / "etc"))
    cfg = sidecar.tmp / "ovpn/ovpn-abc.conf"
    cfg.write_text("client\nremote 192.0.2.7\n<ca>\n</ca>x\nverb 3\n</ca>\n", encoding="utf-8")
    (sidecar.tmp / "ovpn-run/desired/ovpn-abc").touch()

    sidecar.run_cycle()

    assert sidecar.calls() == []
    assert (sidecar.tmp / "ovpn-run/ovpn-abc.status").read_text(encoding="utf-8") == "down\n"
    assert await service.get_reason("ovpn-abc") == WIREGUARD_NOT_ALLOWED
    assert sidecar.copies() == []

    cfg.write_text("client\nremote 192.0.2.7\n<ca>\n</ca>\n", encoding="utf-8")
    sidecar.run_cycle()

    assert sidecar.calls() == ["openvpn remote 192.0.2.7"]
    assert await service.get_reason("ovpn-abc") is None
    assert sidecar.copies() == ["ovpn-abc.conf", "ovpn-abc.pid"]


def test_a_refused_openvpn_file_nobody_wants_is_forgotten(sidecar: _Sidecar) -> None:
    """E612."""
    (sidecar.tmp / "ovpn/ovpn-abc.conf").write_text("client\nup /bin/true\n", encoding="utf-8")
    marker = sidecar.tmp / "ovpn-run/desired/ovpn-abc"
    marker.touch()
    sidecar.run_cycle()
    published = sidecar.tmp / "ovpn-run/ovpn-abc.reason"
    assert published.read_text(encoding="utf-8").startswith("The configuration has a line")
    marker.unlink()

    sidecar.run_cycle()

    assert published.read_text(encoding="utf-8") == "\n"
    assert sidecar.copies() == []


@pytest.mark.parametrize("place", ["none-yet", "from-before-a-restart", "a-mount"])
def test_only_root_gets_into_the_directory_of_the_copies(tmp_path: Path, place: str) -> None:
    """E613: the script's own lines, with a copy that a restart left and a wide umask. With
    the tmpfs of docker-compose.yml, a mount that cannot be deleted, and without it."""
    src = _SCRIPT.read_text(encoding="utf-8")
    start = src.index("OWN_DIR=/run/")
    lines = src[start : src.index("\n\n", start)]
    (tmp_path / "run").mkdir()
    own = tmp_path / "run/own"
    if place != "none-yet":
        (own / "openvpn").mkdir(parents=True, mode=0o777)
        (own / "openvpn/old.conf").touch()
        own.chmod(0o777)
    if place == "a-mount":
        (tmp_path / "run").chmod(0o555)

    subprocess.run(
        ["sh", "-c", "set -e\numask 000\n" + lines.replace("/run/freesdn-vpn", str(own))],
        env={"PATH": "/usr/bin:/bin"}, check=True, timeout=30,
    )  # fmt: skip
    (tmp_path / "run").chmod(0o755)

    made = sorted(own.rglob("*"))
    assert made == [own / "openvpn", own / "wireguard"]
    assert [oct(p.stat().st_mode & 0o777) for p in (own, *made)] == ["0o700"] * 3


def test_only_freesdns_own_interfaces_are_deleted(sidecar: _Sidecar) -> None:
    """E627: NetBird's wt0 was gone within 15 s of its login, on every release. An own
    interface is wanted, or an older version left it."""
    wanted, orphan = "wg0123456789ab", "wged875e349a3c"
    (sidecar.tmp / "wg" / f"{wanted}.conf").write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "wg-run/desired" / wanted).touch()
    foreign = {"wt0", "wg0", "wgoffice", "wged875e349a3", "wged875e349a3c0", "WGed875e349a3c"}
    for name in (*foreign, orphan):
        (sidecar.tmp / "up" / name).touch()

    sidecar.run_cycle()
    sidecar.run_cycle()

    assert {p.name for p in (sidecar.tmp / "up").iterdir()} == foreign | {wanted}
    assert sidecar.calls() == [f"up {wanted} 1", f"ip link del {orphan}"]
    # and none of them is counted as a tunnel of FreeSDN
    assert [p.name for p in (sidecar.tmp / "wg-run").glob("*.status")] == [f"{wanted}.status"]


def test_the_sidecar_knows_the_name_the_api_gives(sidecar: _Sidecar) -> None:
    """E627: another form there, and no interface would be taken down here."""
    from app.services.vpn_integration import wireguard_interface_name

    for _ in range(5):
        assert sidecar.sh(f"_wg_ours {wireguard_interface_name(uuid4())} && echo ours") == "ours"


_STATES = ("status", "reason", "peers", "loaded", "uperr", "upat")


def _plant(sidecar: _Sidecar, make: Callable[[Path], None]) -> None:
    """Something in the place of every file that the sidecar writes for both tunnels."""
    for path in (sidecar.tmp / "ovpn-run/ovpn-abc", sidecar.tmp / "wg-run/wgabc"):
        for state in (*_STATES, "pid"):
            for name in (f"{path.name}.{state}", f"{path.name}.{state}.tmp"):
                make(path.with_name(name))


def _wanted_tunnels(sidecar: _Sidecar) -> None:
    (sidecar.tmp / "wg/wgabc.conf").write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "ovpn/ovpn-abc.conf").write_text("client\nremote 192.0.2.7\n", encoding="utf-8")
    (sidecar.tmp / "wg-run/desired/wgabc").touch()
    (sidecar.tmp / "ovpn-run/desired/ovpn-abc").touch()


def _states(sidecar: _Sidecar) -> dict[str, str]:
    files = [sidecar.tmp / "ovpn-run/ovpn-abc.status", sidecar.tmp / "wg-run/wgabc.status"]
    assert not any(p.is_symlink() for p in files)
    return {p.name: p.read_text(encoding="utf-8").strip() for p in files if p.is_file()}


_UP = {"ovpn-abc.status": "connecting", "wgabc.status": "connecting"}


@pytest.mark.parametrize("restarted", [True, False], ids=["before-the-start", "while-it-runs"])
def test_no_state_is_written_through_a_link(sidecar: _Sidecar, restarted: bool) -> None:
    """E628: root wrote "down" over any file of its container that a link led to."""
    foreign = sidecar.tmp / "foreign"
    foreign.write_text("precious\n", encoding="utf-8")
    _wanted_tunnels(sidecar)
    _plant(sidecar, lambda path: path.symlink_to(foreign))

    sidecar.sh((sidecar.start if restarted else "") + sidecar.cycle)
    sidecar.run_cycle()

    assert foreign.read_text(encoding="utf-8") == "precious\n"
    assert _states(sidecar) == _UP


def test_no_state_is_written_into_a_hard_linked_file(sidecar: _Sidecar) -> None:
    """E628."""
    foreign = sidecar.tmp / "foreign"
    foreign.write_text("precious\n", encoding="utf-8")
    _wanted_tunnels(sidecar)
    _plant(sidecar, lambda path: path.hardlink_to(foreign))

    sidecar.sh(sidecar.start + sidecar.cycle)

    assert foreign.read_text(encoding="utf-8") == "precious\n"
    assert _states(sidecar) == _UP


def test_a_directory_in_a_states_place_is_removed_at_the_start(sidecar: _Sidecar) -> None:
    """E628: mv moved the state into it, and the page never heard of the tunnel again."""
    _wanted_tunnels(sidecar)
    _plant(sidecar, Path.mkdir)

    sidecar.sh(sidecar.start + sidecar.cycle)

    assert _states(sidecar) == _UP


def test_nothing_is_moved_into_a_directory_with_files(sidecar: _Sidecar) -> None:
    """E628: what cannot be removed without following a path of the app's stays, and only
    that tunnel has no state."""
    _wanted_tunnels(sidecar)
    planted = sidecar.tmp / "wg-run/wgabc.status"
    planted.mkdir()
    (planted / "x").touch()

    sidecar.sh(sidecar.start + sidecar.cycle)

    assert [p.name for p in planted.iterdir()] == ["x"]
    assert _states(sidecar) == {"ovpn-abc.status": "connecting"}


def test_a_link_in_place_of_the_wishes_is_replaced(sidecar: _Sidecar) -> None:
    """E628: the directory behind it was given to the app's uid."""
    foreign = sidecar.tmp / "foreign"
    foreign.mkdir()
    (sidecar.tmp / "wg-run/desired").rmdir()
    (sidecar.tmp / "wg-run/desired").symlink_to(foreign)
    (sidecar.tmp / "ovpn-run/desired/ovpn-abc").touch()

    sidecar.sh(sidecar.start)

    wishes = sidecar.tmp / "wg-run/desired"
    assert wishes.is_dir() and not wishes.is_symlink()
    assert foreign.is_dir()
    assert (sidecar.tmp / "ovpn-run/desired/ovpn-abc").exists()


def test_the_app_gets_only_what_it_writes(sidecar: _Sidecar) -> None:
    """E628: the configs and the wishes. Not with -R, which follows links in there."""
    sidecar.sh(sidecar.start)

    given = (sidecar.tmp / "chown").read_text(encoding="utf-8").splitlines()
    t = sidecar.tmp
    assert sorted(given) == sorted(
        [
            f"-h 1001:1001 {t}/ovpn {t}/wg",
            f"0:0 {t}/ovpn-run",
            f"1001:1001 {t}/ovpn-run/desired",
            f"0:0 {t}/wg-run",
            f"1001:1001 {t}/wg-run/desired",
            f"0:0 {t}/ovpn-log",
        ]
    )
    for name in ("ovpn-run", "wg-run"):
        assert (t / name).stat().st_mode & 0o777 == 0o755


@pytest.mark.parametrize("owner", ["0:0", "1001:1001"])
def test_a_run_directory_that_cannot_be_taken_stops_the_script(
    sidecar: _Sidecar, owner: str
) -> None:
    """E628: no state is written while the directory is the app's. The container stopped
    with chown's own words only, on storage that does not let root own files."""
    (sidecar.tmp / "bin/chown").write_text(
        f'#!/bin/sh\ncase "$1" in {owner}) exit 1 ;; esac\n', encoding="utf-8"
    )
    with pytest.raises(AssertionError) as stopped:
        sidecar.sh(sidecar.start + "\n: > $BOX/went-on")
    assert not (sidecar.tmp / "went-on").exists()
    (line,) = [x for x in str(stopped.value).splitlines() if "[vpn] stopped: " in x]
    assert f"{sidecar.tmp}/ovpn-run" in line
    assert "does not let root own files, as NFS" in line and "on a local disk" in line


@pytest.mark.parametrize("wanted", [True, False])
def test_a_planted_pid_is_not_killed(sidecar: _Sidecar, wanted: bool) -> None:
    """E628: any process of the sidecar, tailscaled for one, was killed as an openvpn that
    nobody wants, or taken for the tunnel, which then never started."""
    if wanted:
        _wanted_tunnels(sidecar)
    with subprocess.Popen(["sleep", "60"]) as other:
        try:
            pidfile = sidecar.tmp / "ovpn-run/ovpn-abc.pid"
            pidfile.write_text(f"{other.pid}\n", encoding="utf-8")
            sidecar.run_cycle()
            assert other.poll() is None
        finally:
            other.kill()
    assert ("openvpn remote 192.0.2.7" in sidecar.calls()) is wanted


def test_a_directory_among_the_wishes_does_not_stop_the_supervisor(sidecar: _Sidecar) -> None:
    """E628: rm failed on it, and the script ended with every tunnel."""
    (sidecar.tmp / "wg-run/desired/wgabc").mkdir()
    (sidecar.tmp / "ovpn-run/desired/ovpn-abc").mkdir()

    sidecar.run_cycle()

    assert sidecar.calls() == []


def test_the_states_of_a_deleted_connection_go(sidecar: _Sidecar) -> None:
    """E628: the API deletes the config and the wish; the states are root's now."""
    _wanted_tunnels(sidecar)
    sidecar.run_cycle()
    for name in ("wg/wgabc.conf", "wg-run/desired/wgabc"):
        (sidecar.tmp / name).unlink()
    for name in ("ovpn/ovpn-abc.conf", "ovpn-run/desired/ovpn-abc"):
        (sidecar.tmp / name).unlink()

    sidecar.run_cycle()

    left = [p.name for d in ("ovpn-run", "wg-run") for p in (sidecar.tmp / d).glob("*.*")]
    assert left == []
    assert sidecar.copies() == []


async def test_the_api_needs_only_the_wishes(
    sidecar: _Sidecar, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E628, the control: connect, read, disconnect and delete with run directories in
    which this process cannot write."""
    from app.services.vpn_integration import OpenVPNService, VPNStatus, WireGuardService

    for kind, name in (("OPENVPN", "ovpn-run"), ("WIREGUARD", "wg-run")):
        monkeypatch.setenv(f"FREESDN_{kind}_SIDECAR", "true")
        monkeypatch.setenv(f"{kind}_RUN_DIR", str(sidecar.tmp / name))
    etc = sidecar.tmp / "etc"
    (etc / "client").mkdir(parents=True)
    sidecar.env["OVPN_CFG_DIR"] = str(etc / "client")
    openvpn = OpenVPNService(config_dir=str(etc))
    wireguard = WireGuardService(config_dir=str(sidecar.tmp / "wg"))
    run_dirs = [sidecar.tmp / "ovpn-run", sidecar.tmp / "wg-run"]

    def cycle() -> None:
        for path in run_dirs:
            path.chmod(0o755)
        sidecar.run_cycle()
        for path in run_dirs:
            path.chmod(0o555)

    cycle()
    assert (await openvpn.connect("ovpn-abc", "client\nremote 192.0.2.7\n"))["success"]
    assert (await wireguard.connect("wgabc", "[Interface]\n"))["success"]
    cycle()
    assert await openvpn._get_connection_status("ovpn-abc") == VPNStatus.CONNECTING
    assert await wireguard.get_interfaces() == ["wgabc"]
    await openvpn.cleanup("ovpn-abc")
    await wireguard.cleanup("wgabc")
    cycle()
    assert await openvpn._get_connection_status("ovpn-abc") == VPNStatus.NOT_CONFIGURED
    assert await wireguard.get_interfaces() == []
    assert sidecar.copies() == []
    for path in run_dirs:
        path.chmod(0o755)


def test_no_log_goes_to_a_fixed_path_of_a_volume() -> None:
    """E628: the tailscale volume belongs to the app's uid as well, and the log was opened
    there as root, at every start. Nor to the small tmpfs of the copies, which it would
    fill."""
    src = _SCRIPT.read_text(encoding="utf-8")
    code = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("#"))
    targets = {t for t in re.findall(r">>?\s*\"?(/[\w./-]+)", code) if t != "/dev/null"}
    assert targets == set()
    logs = re.findall(r"^(?:TS|NB)_LOG=(.*)$", src, re.M)
    assert logs == ["/var/log/tailscaled.log", "/var/log/netbird.log"]


def _with_a_full_disk(sidecar: _Sidecar, *names: str) -> None:
    """Nothing can be written there, as for root on a full or broken disk."""
    for name in names:
        (sidecar.tmp / name).chmod(0o555)


async def test_a_copy_that_fails_says_so(
    sidecar: _Sidecar, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The page sent people to look for a bad line in a good file."""
    from app.services import vpn_integration as vi

    for kind, name in (("OPENVPN", "ovpn-run"), ("WIREGUARD", "wg-run")):
        monkeypatch.setenv(f"FREESDN_{kind}_SIDECAR", "true")
        monkeypatch.setenv(f"{kind}_RUN_DIR", str(sidecar.tmp / name))
    openvpn = vi.OpenVPNService(config_dir=str(sidecar.tmp / "etc"))
    wireguard = vi.WireGuardService(config_dir=str(sidecar.tmp / "wg"))
    _wanted_tunnels(sidecar)
    _with_a_full_disk(sidecar, "own/openvpn", "own/wireguard")

    sidecar.run_cycle()

    assert sidecar.calls() == []
    assert await openvpn.get_reason("ovpn-abc") == vi.WIREGUARD_NOT_COPIED
    assert await wireguard.get_reason("wgabc") == vi.WIREGUARD_NOT_COPIED

    for name in ("own/openvpn", "own/wireguard"):
        (sidecar.tmp / name).chmod(0o755)
    (sidecar.tmp / "wg-run/wgabc.upat").write_text("0\n", encoding="utf-8")  # a minute later
    os.utime(sidecar.tmp / "wg-run/wgabc.upat", (time.time() + 60, time.time() + 60))
    sidecar.run_cycle()

    assert sidecar.calls() == ["openvpn remote 192.0.2.7", "up wgabc 1"]
    assert await openvpn.get_reason("ovpn-abc") is None
    assert await wireguard.get_reason("wgabc") is None


@pytest.mark.parametrize("config", ["client\n", "client\nup /bin/true\n"], ids=["good", "refused"])
def test_a_full_disk_does_not_end_the_supervisor(sidecar: _Sidecar, config: str) -> None:
    """The script is PID 1: it ended at the first write that failed, and all tunnels, also
    Tailscale's, with it. It goes on, and what needs no disk is still done."""
    (sidecar.tmp / "ovpn/ovpn-abc.conf").write_text(config, encoding="utf-8")
    (sidecar.tmp / "ovpn-run/desired/ovpn-abc").touch()
    (sidecar.tmp / "wg/wgabc.conf").write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "wg-run/desired/wgabc").touch()
    (sidecar.tmp / "own/wireguard/wgold.conf").touch()
    (sidecar.tmp / "up/wged875e349a3c").touch()
    full = ("own/openvpn", "own/wireguard", "ovpn-run", "wg-run", "ovpn-log")
    _with_a_full_disk(sidecar, *full)

    said = sidecar.sh(sidecar.cycle + "echo the-end\n")
    for name in full:
        (sidecar.tmp / name).chmod(0o755)

    assert said.endswith("the-end")
    assert sidecar.calls() == ["ip link del wged875e349a3c"]


def test_a_copy_that_cannot_take_its_name_is_not_run(sidecar: _Sidecar) -> None:
    """The control for going on after a failure: never with an older copy."""
    _wanted_tunnels(sidecar)
    for name in ("own/openvpn/ovpn-abc.conf", "own/wireguard/wgabc.conf"):
        (sidecar.tmp / name).write_text("client\nremote 192.0.2.66\n", encoding="utf-8")
    (sidecar.tmp / "bin/mv").write_text(
        '#!/bin/sh\ncase "$*" in *.new\\ *) exit 1 ;; esac\nexec /bin/mv "$@"\n', encoding="utf-8"
    )
    (sidecar.tmp / "bin/mv").chmod(0o755)

    sidecar.run_cycle()

    assert sidecar.calls() == []
    for path in ("ovpn-run/ovpn-abc.reason", "wg-run/wgabc.reason"):
        said = (sidecar.tmp / path).read_text(encoding="utf-8")
        assert said.startswith("The VPN container could not copy the configuration")


async def test_a_state_that_cannot_be_written_is_not_left_when_it_is_no_longer_true(
    sidecar: _Sidecar, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dead tunnel stayed "connected" on a full disk. One that still runs keeps its state:
    without it the API would report it as down."""
    from app.services import vpn_integration as vi

    for kind, name in (("OPENVPN", "ovpn-run"), ("WIREGUARD", "wg-run")):
        monkeypatch.setenv(f"FREESDN_{kind}_SIDECAR", "true")
        monkeypatch.setenv(f"{kind}_RUN_DIR", str(sidecar.tmp / name))
    (sidecar.tmp / "etc").mkdir()
    (sidecar.tmp / "etc/client").symlink_to(sidecar.tmp / "ovpn")
    openvpn = vi.OpenVPNService(config_dir=str(sidecar.tmp / "etc"))
    wireguard = vi.WireGuardService(config_dir=str(sidecar.tmp / "wg"))
    for name in ("wgdead", "wgalive"):
        (sidecar.tmp / f"wg/{name}.conf").write_text("[Interface]\n", encoding="utf-8")
    (sidecar.tmp / "ovpn/ovpn-dead.conf").write_text("client\n", encoding="utf-8")
    (sidecar.tmp / "wg-run/desired/wgalive").touch()
    (sidecar.tmp / "up/wgalive").touch()
    sidecar.peer(30, "25")
    for path in ("wg-run/wgdead", "wg-run/wgalive", "ovpn-run/ovpn-dead"):
        (sidecar.tmp / f"{path}.status").write_text("connected\n", encoding="utf-8")
        (sidecar.tmp / f"{path}.status.tmp").mkdir()  # nothing can be written there

    sidecar.run_cycle()

    assert await wireguard._get_connection_status("wgdead") == vi.VPNStatus.DISCONNECTED
    assert await openvpn._get_connection_status("ovpn-dead") == vi.VPNStatus.DISCONNECTED
    assert await wireguard._get_connection_status("wgalive") == vi.VPNStatus.CONNECTED


def test_states_that_cannot_be_written_are_one_line_in_the_log(sidecar: _Sidecar) -> None:
    """Not one every five seconds for each tunnel, and again after it had worked."""
    _wanted_tunnels(sidecar)
    broken = 'mkdir "$WG_RUN_DIR/wgabc.status.tmp" "$OVPN_RUN_DIR/ovpn-abc.status.tmp"\n'
    repaired = broken.replace("mkdir", "rmdir")
    c = sidecar.cycle

    said = sidecar.sh(f"{{\n{broken}{c}{c}{c}{repaired}{c}{broken}{c}{c}}} 2>&1")

    lines = [x for x in said.splitlines() if "cannot write the states of the tunnels" in x]
    assert len(lines) == 2, said


# The kernel's rules and routing tables, as far as these tests need them. As in the kernel, a
# rule without a preference gets that of the second rule less one (0 stays 0), and a new rule
# goes behind those with the same preference.
_KERNEL = """
import json, os, sys
box, args = os.environ["BOX"], sys.argv[1:]
path = os.path.join(box, "net.json")
net = json.load(open(path))
family = net[args[0]] if args[0] in net else None
if family is None:
    sys.exit(0)
what, do, rest = args[1], args[2], args[3:]
negated = rest[:1] == ["not"]
if negated or (what == "route" and do == "add"):
    first, rest = rest[0], rest[1:]
given = dict(zip(rest[::2], rest[1::2]))
table = given.get("table", given.get("lookup", "main"))
if do == "add" and os.path.exists(os.path.join(box, "refuses")):
    sys.exit(2)
if what == "rule" and do == "show":
    listed = [r for r in family["rules"] if str(r["pref"]) == given["pref"]]
    print("".join(f"{r['pref']}: rule\\n" for r in listed))
elif what == "rule":
    rules = family["rules"]
    pref = int(given["pref"]) if "pref" in given else max(rules[1]["pref"] - 1, 0)
    at = sum(r["pref"] <= pref for r in rules)
    rules.insert(at, {"pref": pref, "table": table, "suppress": "suppress_prefixlength" in given})
    family["split"] = True
elif do == "show":
    for r in family["routes"]:
        if (
            r["table"] == table
            and r["net"] == given.get("exact", r["net"])
            and r["dev"] == given.get("dev", r["dev"])
            and r["proto"] == given.get("proto", r["proto"])
        ):
            print(r["net"], "dev", r["dev"], "scope link")
else:
    family["routes"].append({"net": first, "dev": given["dev"], "table": table, "proto": "boot"})
json.dump(net, open(path, "w"))
"""
_OWN = {"-4": ("172.18.0.0/16", "172.19.0.0/16"), "-6": ("fd00:18::/64", "fd00:19::/64")}
_POSTGRES = {"-4": ("172.18.0.3", "172.19.0.3"), "-6": ("fd00:18::3", "fd00:19::3")}
_ALL = {"-4": "0.0.0.0/0", "-6": "::/0"}


def _connect(sidecar: _Sidecar, number: int) -> None:
    """Docker connects the container to a network: the kernel adds the connected routes."""
    path = sidecar.tmp / "net.json"
    net = json.loads(path.read_text(encoding="utf-8"))
    for family, networks in _OWN.items():
        for own in (networks[number], *(["fe80::/64"] if family == "-6" else [])):
            route = {"net": own, "dev": f"eth{number}", "table": "main", "proto": "kernel"}
            net[family]["routes"].append(route)
    path.write_text(json.dumps(net), encoding="utf-8")


@pytest.fixture
def networked(sidecar: _Sidecar) -> _Sidecar:
    """The sidecar on one network, with a kernel's rules behind ``ip``."""
    rules = [("local", 0), ("main", 32766), ("default", 32767)]
    fresh = {
        "rules": [{"pref": pref, "table": t, "suppress": False} for t, pref in rules],
        "routes": [],
        "split": False,
    }
    (sidecar.tmp / "net.json").write_text(json.dumps({"-4": fresh, "-6": fresh}), encoding="utf-8")
    (sidecar.tmp / "bin/ip").write_text(f"#!{sys.executable}\n{_KERNEL}", encoding="utf-8")
    _connect(sidecar, 0)
    return sidecar


def _way(sidecar: _Sidecar, family: str, address: str) -> str | None:
    """The interface by which a packet to ``address`` leaves."""
    net = json.loads((sidecar.tmp / "net.json").read_text(encoding="utf-8"))[family]
    to = ipaddress.ip_address(address)

    def longest(tables: tuple[str, ...]) -> tuple[int, str] | None:
        found = [
            (ipaddress.ip_network(r["net"]).prefixlen, r["dev"])
            for table in tables
            for r in net["routes"]
            if r["table"] == table and to in ipaddress.ip_network(r["net"])
        ]
        return max(found, key=lambda f: f[0], default=None)

    for rule in net["rules"]:
        # IPv4 keeps "local" and "main" as one table until somebody adds a rule
        merged = family == "-4" and not net["split"] and rule["table"] in ("local", "main")
        best = longest(("local", "main") if merged else (rule["table"],))
        if best and not (rule["suppress"] and best[0] == 0):
            return best[1]
    return None


def _halves(family: str, number: int, dev: str, table: str = "main") -> str:
    halves = ipaddress.ip_network(_OWN[family][number]).subnets()
    return "".join(f"ip {family} route add {half} dev {dev} table {table}\n" for half in halves)


def _wg_quick_takes_everything(family: str) -> str:
    """What wg-quick runs for a peer with AllowedIPs = 0.0.0.0/0, in its order."""
    return (
        f"ip {family} rule add not fwmark 51820 table 51820\n"
        f"ip {family} rule add table main suppress_prefixlength 0\n"
        f"ip {family} route add {_ALL[family]} dev wg0 table 51820\n"
    )


_TUNNELS: dict[str, Callable[[str, int], str]] = {
    "two-halves": lambda f, n: _halves(f, n, "wg0"),
    "one-address": lambda f, n: f"ip {f} route add {_POSTGRES[f][n]} dev wg0\n",
    "everything-and-two-halves": lambda f, n: _wg_quick_takes_everything(f) + _halves(f, n, "wg0"),
    "a-table-with-an-early-rule": lambda f, n: (
        f"ip {f} rule add pref 100 lookup 52\n" + _halves(f, n, "tailscale0", "52")
    ),
}


@pytest.mark.parametrize("family", ["-4", "-6"])
@pytest.mark.parametrize("tunnel", _TUNNELS.values(), ids=_TUNNELS)
def test_no_tunnel_takes_the_containers_own_network(
    networked: _Sidecar, tunnel: Callable[[str, int], str], family: str
) -> None:
    """E649: the API shares this network namespace, and its traffic to PostgreSQL and Valkey
    went into a tunnel whose file named their network."""
    networked.sh(networked.start + tunnel(family, 0))

    assert _way(networked, family, _POSTGRES[family][0]) == "eth0"


@pytest.mark.parametrize("family", ["-4", "-6"])
@pytest.mark.parametrize("tunnel", _TUNNELS.values(), ids=_TUNNELS)
def test_a_network_that_is_connected_later_is_kept_too(
    networked: _Sidecar, tunnel: Callable[[str, int], str], family: str
) -> None:
    """E649: with the tunnel already up."""
    networked.sh(networked.start + tunnel(family, 1))
    _connect(networked, 1)

    networked.sh(networked.start + networked.before_tunnels)

    assert _way(networked, family, _POSTGRES[family][1]) == "eth1"
    assert _way(networked, family, _POSTGRES[family][0]) == "eth0"


@pytest.mark.parametrize("family", ["-4", "-6"])
def test_a_tunnel_for_everything_leaves_the_other_tunnels_their_networks(
    networked: _Sidecar, family: str
) -> None:
    """E649, the control: wg-quick names no preference for its two rules, so a rule of ours
    in the wrong place turns them around, and it takes the other tunnels' networks."""
    office, elsewhere = {
        "-4": ("10.50.0.0/16", "198.51.100.7"),
        "-6": ("fd00:50::/64", "2001:db8::7"),
    }[family]

    networked.sh(
        f"{networked.start}ip {family} route add {office} dev tun0\n"
        + _wg_quick_takes_everything(family)
    )

    inside = str(ipaddress.ip_network(office)[7])
    assert _way(networked, family, inside) == "tun0"
    assert _way(networked, family, elsewhere) == "wg0"


def test_the_own_networks_are_kept_once(networked: _Sidecar) -> None:
    """E649: the loop looks every five seconds and adds nothing twice. Link-local addresses
    are on every interface and are nobody's network."""
    said = networked.sh(networked.start + networked.before_tunnels * 3)

    lines = [x for x in said.splitlines() if "own network" in x]
    assert [x.partition("own network: ")[2] for x in lines] == [
        "172.18.0.0/16 (eth0)",
        "fd00:18::/64 (eth0)",
    ]
    net = json.loads((networked.tmp / "net.json").read_text(encoding="utf-8"))
    assert [len(net[f]["rules"]) for f in ("-4", "-6")] == [4, 3]
    assert [r["net"] for r in net["-6"]["routes"] if r["table"] == "local"] == ["fd00:18::/64"]


def test_a_kernel_that_refuses_the_routes_does_not_stop_the_tunnels(networked: _Sidecar) -> None:
    """E649: the log says it once for each network, and the script goes on."""
    (networked.tmp / "refuses").touch()

    said = networked.sh(f"{{\n{networked.start}{networked.before_tunnels * 3}echo the-end\n}} 2>&1")

    assert said.endswith("the-end")
    lines = [x for x in said.splitlines() if "not protected: " in x]
    assert [x.partition("not protected: ")[2] for x in lines] == [
        "IPv4",
        "172.18.0.0/16 (eth0)",
        "fd00:18::/64 (eth0)",
    ]


_ALL_TRAFFIC = """[Interface]
PrivateKey = c2VjcmV0
Address = 10.8.0.2/24,fd00:8::2/64 # both
address = fd00:8::3/64
DNS = 10.8.0.1, fd00:8::1

[Peer]
PublicKey = cHVibGlj
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::1]:51820
"""


def _wanted_wireguard(sidecar: _Sidecar, config: str) -> None:
    (sidecar.tmp / "wg/wgabc.conf").write_text(config, encoding="utf-8")
    (sidecar.tmp / "wg-run/desired/wgabc").touch()


@pytest.mark.parametrize("ipv6", ["1\n", None], ids=["switched-off", "a-host-without-it"])
@pytest.mark.parametrize("line_end", ["\n", "\r\n"], ids=["unix", "windows"])
def test_a_file_with_both_families_runs_without_ipv6(
    sidecar: _Sidecar, ipv6: str | None, line_end: str
) -> None:
    """E650: wg-quick stops at the first IPv6 address or route, and the IPv4 half of the
    tunnel went with it. The tunnel is not taken for one with a changed file afterwards."""
    if ipv6 is None:
        (sidecar.tmp / "disable_ipv6").unlink()
    else:
        (sidecar.tmp / "disable_ipv6").write_text(ipv6, encoding="utf-8")
    _wanted_wireguard(sidecar, _ALL_TRAFFIC.replace("\n", line_end))

    sidecar.run_cycle()
    sidecar.run_cycle()

    assert [call.split()[:2] for call in sidecar.calls()] == [["up", "wgabc"]]
    assert (sidecar.tmp / "running").read_text(encoding="utf-8").splitlines() == [
        "[Interface]",
        "PrivateKey = c2VjcmV0",
        "address = 10.8.0.2/24",
        "DNS = 10.8.0.1, fd00:8::1",
        "",
        "[Peer]",
        "PublicKey = cHVibGlj",
        "allowedips = 0.0.0.0/0",
        "Endpoint = [2001:db8::1]:51820",
    ]


def test_a_file_with_both_families_runs_as_it_is_with_ipv6(sidecar: _Sidecar) -> None:
    """E650, the control."""
    _wanted_wireguard(sidecar, _ALL_TRAFFIC)

    sidecar.run_cycle()

    assert (sidecar.tmp / "running").read_text(encoding="utf-8") == _ALL_TRAFFIC


@pytest.mark.parametrize("gone", ["10.8.0.2/24,", "0.0.0.0/0, "], ids=["address", "route"])
def test_a_file_for_ipv6_only_is_not_cut_down_to_nothing(sidecar: _Sidecar, gone: str) -> None:
    """E650, the control: it fails and says so, instead of a tunnel that carries nothing."""
    (sidecar.tmp / "disable_ipv6").write_text("1\n", encoding="utf-8")
    config = _ALL_TRAFFIC.replace(gone, "")
    _wanted_wireguard(sidecar, config)

    sidecar.run_cycle()

    assert (sidecar.tmp / "running").read_text(encoding="utf-8") == config


def test_a_file_with_commands_is_refused_without_ipv6_too(sidecar: _Sidecar) -> None:
    """E650, the control: what is left out changes nothing about what may run."""
    (sidecar.tmp / "disable_ipv6").write_text("1\n", encoding="utf-8")
    _wanted_wireguard(sidecar, _ALL_TRAFFIC + "PostUp = id\n")

    sidecar.run_cycle()

    assert sidecar.calls() == []


def test_a_changed_file_is_loaded_without_ipv6_too(sidecar: _Sidecar) -> None:
    """E650, the control for the checksum: it is that of the file, not of the shorter copy."""
    (sidecar.tmp / "disable_ipv6").write_text("1\n", encoding="utf-8")
    _wanted_wireguard(sidecar, _ALL_TRAFFIC)
    sidecar.run_cycle()

    _wanted_wireguard(sidecar, _ALL_TRAFFIC.replace("10.8.0.2", "10.8.0.9"))
    sidecar.run_cycle()

    assert [call.split()[0] for call in sidecar.calls()] == ["up", "down", "up"]
    assert "address = 10.8.0.9/24" in (sidecar.tmp / "running").read_text(encoding="utf-8")
