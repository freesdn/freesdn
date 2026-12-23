# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The VPN page says why a WireGuard tunnel is not coming up, in a fixed sentence.

OpenVPN's reason is a line of its log (1d69bff2e). WireGuard's cannot be: wg quotes the
text it could not read ("Key is not the correct length or format: `<text>'", "Line
unrecognized: `<line>'"), and that text can be key material. So the sidecar turns a
failed ``wg-quick up`` into one of a few fixed sentences, the api accepts nothing else
from the file, and the api's own ``wg-quick up`` (no sidecar) answers the same way.
The tests run the sidecar's function out of the script.
"""

from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from app.services import vpn_integration
from app.services.vpn_integration import (
    WIREGUARD_REASONS,
    WIREGUARD_REFUSED,
    WIREGUARD_UP_FAILED,
    WireGuardService,
    wireguard_up_reason,
)

_SCRIPT = Path(__file__).parents[2] / "vpn-sidecar-entrypoint.sh"
_HAS_SH = shutil.which("sh") is not None
KEY_TEXT = "c2VjcmV0LWtleS10ZXh0LXRoYXQtbXVzdC1uZXZlci1sZWF2ZQ"

ALL_TRAFFIC = (
    "This file sends all traffic through the tunnel, and the VPN container may not set "
    "src_valid_mark. Update docker-compose.yml"
)
# What wg-quick prints (alpine, musl), and the sentence each one becomes.
CASES = [
    (
        "[#] ip link add wgabc type wireguard\n[#] wg setconf wgabc /dev/fd/63\n"
        f"Key is not the correct length or format: `{KEY_TEXT}'\n"
        "Configuration parsing error\n[#] ip link delete dev wgabc\n",
        "A key in the configuration is not a valid WireGuard key",
    ),
    (
        f"Line unrecognized: `PrivatKey={KEY_TEXT}'\r\nConfiguration parsing error\r\n",
        "The configuration could not be parsed",
    ),
    (
        "Name does not resolve: `peer.invalid:51820'\nConfiguration parsing error\n",
        "The peer's endpoint host name does not resolve",
    ),
    (
        "Name or service not known: `peer.invalid:51820'\nConfiguration parsing error\n",
        "The peer's endpoint host name does not resolve",
    ),
    (
        "Unable to find port of endpoint: `10.250.0.11'\nConfiguration parsing error\n",
        "The peer's endpoint has no port",
    ),
    (
        "Unable to modify interface: Address in use\n",
        "The listen port is already in use on this host",
    ),
    (
        "[#] resolvconf -a wgabc -m 0 -x\n[#] ip -4 route add 10.9.0.0/24 dev wgabc\n"
        "RTNETLINK answers: File exists\n",
        "An address or route of this tunnel already exists on this host",
    ),
    (
        "[#] resolvconf -a wgabc -m 0 -x\nresolvconf: signature mismatch: /etc/resolv.conf\n",
        "The DNS setting could not be applied on this host",
    ),
    (
        "[#] ip link add wgabc type wireguard\nRTNETLINK answers: Operation not permitted\n"
        "Unable to access interface: Protocol not supported\n",
        "This host could not create the WireGuard interface",
    ),
    # E650: a file for all traffic, in a container that may not write /proc/sys. The
    # resolvconf line is a warning here, not what stopped wg-quick.
    (
        "[#] ip -4 route add 0.0.0.0/0 dev wgabc table 51820\n"
        "resolvconf: a warning\n"
        "[#] sysctl -q net.ipv4.conf.all.src_valid_mark=1\n"
        "sysctl: error setting key 'net.ipv4.conf.all.src_valid_mark': Read-only file system\n"
        "[#] ip link delete dev wgabc\n",
        ALL_TRAFFIC,
    ),
    (
        "[#] sysctl -q net.ipv4.conf.all.src_valid_mark=1\n"
        'sysctl: permission denied on key "net.ipv4.conf.all.src_valid_mark"\n',
        ALL_TRAFFIC,
    ),
    # and the command alone, which wg-quick prints before it runs it, is no failure
    (
        "[#] sysctl -q net.ipv4.conf.all.src_valid_mark=1\n"
        "[#] iptables-restore -n\niptables-restore: line 1 failed\n",
        WIREGUARD_UP_FAILED,
    ),
    (f"something new: `{KEY_TEXT}'\n", WIREGUARD_UP_FAILED),
    ("", WIREGUARD_UP_FAILED),
]


def _script() -> str:
    return _SCRIPT.read_text(encoding="utf-8")


def _sidecar_reason(output: str) -> str:
    src = _script()
    start = src.index("_wg_up_reason() {")
    func = src[start : src.index("\n}\n", start) + 3]
    out = subprocess.run(
        ["sh", "-c", f'{func}\nprintf "%s" "$1" | _wg_up_reason', "sh", output],
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


@pytest.mark.parametrize(("output", "sentence"), CASES)
def test_the_api_gives_a_fixed_sentence(output: str, sentence: str) -> None:
    assert wireguard_up_reason(output) == sentence
    assert sentence in WIREGUARD_REASONS
    assert KEY_TEXT not in sentence


@pytest.mark.skipif(not _HAS_SH, reason="sh not available")
@pytest.mark.parametrize(("output", "sentence"), CASES)
def test_the_sidecar_gives_the_same_sentence(output: str, sentence: str) -> None:
    assert _sidecar_reason(output) == sentence


def test_the_sidecar_and_the_api_know_the_same_sentences() -> None:
    src = _script()
    start = src.index("_wg_up_reason() {")
    func = src[start : src.index("\n}\n", start)]
    in_script = set(re.findall(r'echo "([^"]+)"', func))
    refused = dict(re.findall(r"^(WG_\w+)='([^']*)'$", src, re.M))
    assert refused == {
        "WG_REFUSED": WIREGUARD_REFUSED,
        "WG_NOT_ALLOWED": vpn_integration.WIREGUARD_NOT_ALLOWED,
        "WG_NOT_COPIED": vpn_integration.WIREGUARD_NOT_COPIED,
        "WG_BAD_TABLE": vpn_integration.WIREGUARD_BAD_TABLE,
    }
    assert in_script | set(refused.values()) == set(WIREGUARD_REASONS)


async def test_the_api_reads_only_a_known_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FREESDN_WIREGUARD_SIDECAR", "true")
    monkeypatch.setenv("WIREGUARD_RUN_DIR", str(tmp_path))
    svc = WireGuardService(config_dir=str(tmp_path / "etc"))
    reason = tmp_path / "wgabc.reason"
    reason.write_text(CASES[0][1] + "\n", encoding="utf-8")
    assert await svc.get_reason("wgabc") == CASES[0][1]
    reason.write_text(f"Key is not the correct length or format: `{KEY_TEXT}'\n", "utf-8")
    assert await svc.get_reason("wgabc") is None
    reason.write_text("\n", encoding="utf-8")
    assert await svc.get_reason("wgabc") is None
    assert await svc.get_reason("../etc/passwd") is None
    assert await svc.get_reason("wgnone") is None

    monkeypatch.delenv("FREESDN_WIREGUARD_SIDECAR")
    reason.write_text(CASES[0][1] + "\n", encoding="utf-8")
    assert await WireGuardService(config_dir=str(tmp_path / "etc")).get_reason("wgabc") is None


async def test_the_api_s_own_wg_quick_up_never_returns_wg_s_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the sidecar the api runs wg-quick itself and returned its stderr."""
    monkeypatch.delenv("FREESDN_WIREGUARD_SIDECAR", raising=False)
    calls: list[tuple[Any, ...]] = []

    class _Proc:
        returncode = 1

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", CASES[0][0].encode()

    async def _exec(*args: Any, **_kw: Any) -> _Proc:
        calls.append(args)
        return _Proc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _exec)
    svc = WireGuardService(config_dir=str(tmp_path / "etc"))
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "wgabc.conf").write_text("[Interface]\n", encoding="utf-8")

    result = await svc.connect("wgabc")

    assert calls == [("wg-quick", "up", "wgabc")]
    assert result == {"success": False, "message": CASES[0][1]}
    assert KEY_TEXT not in str(result)


async def test_deleting_the_connection_removes_what_the_sidecar_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, etc = tmp_path / "run", tmp_path / "etc"
    (run / "desired").mkdir(parents=True)
    etc.mkdir()
    monkeypatch.setenv("FREESDN_WIREGUARD_SIDECAR", "true")
    monkeypatch.setenv("WIREGUARD_RUN_DIR", str(run))
    svc = WireGuardService(config_dir=str(etc))
    (etc / "wgabc.conf").write_text("[Interface]\n", encoding="utf-8")
    (run / "desired" / "wgabc").write_text("", encoding="utf-8")
    for ext in ("status", "reason", "uperr", "upat"):
        (run / f"wgabc.{ext}").write_text("x\n", encoding="utf-8")

    await svc.cleanup("wgabc")

    assert sorted(p.name for p in run.iterdir()) == ["desired"]
    assert list((run / "desired").iterdir()) == []
    assert list(etc.iterdir()) == []


def test_the_reason_sentences_are_short_and_plain() -> None:
    for sentence in WIREGUARD_REASONS:
        assert len(sentence) <= 240
        assert "`" not in sentence and "\n" not in sentence
    assert vpn_integration.WIREGUARD_UP_FAILED in WIREGUARD_REASONS


def _retry_due(run: Path, cfg: Path) -> bool:
    src = _script()
    start = src.index("_wg_retry_due() {")
    func = src[start : src.index("\n}\n", start) + 3]
    done = subprocess.run(
        ["sh", "-c", f'{func}\n_wg_retry_due wgabc "$1"', "sh", str(cfg)],
        env={"PATH": "/usr/bin:/bin", "WG_RUN_DIR": str(run)},
        capture_output=True,
        text=True,
    )
    assert done.stderr == ""
    return done.returncode == 0


@pytest.mark.skipif(not _HAS_SH, reason="sh not available")
def test_a_failed_config_is_tried_again_once_a_minute_or_when_it_changes(tmp_path: Path) -> None:
    """The lab run: a bad key was sent to wg-quick every 5 s, 27 times in 10 minutes."""
    import os
    import time

    cfg, upat = tmp_path / "wgabc.conf", tmp_path / "wgabc.upat"
    cfg.write_text("[Interface]\n", encoding="utf-8")
    now = int(time.time())
    os.utime(cfg, (now - 300, now - 300))
    assert _retry_due(tmp_path, cfg)  # never failed

    upat.write_text(f"{now}\n", encoding="utf-8")
    os.utime(upat, (now, now))
    assert not _retry_due(tmp_path, cfg)  # failed just now

    upat.write_text(f"{now - 61}\n", encoding="utf-8")
    os.utime(upat, (now - 61, now - 61))
    assert _retry_due(tmp_path, cfg)  # a minute has passed

    upat.write_text(f"{now}\n", encoding="utf-8")
    os.utime(upat, (now - 10, now - 10))
    os.utime(cfg, (now, now))
    assert _retry_due(tmp_path, cfg)  # the config changed since

    os.utime(cfg, (now - 300, now - 300))
    upat.write_text("garbage\n", encoding="utf-8")
    assert _retry_due(tmp_path, cfg)  # unreadable time: try
