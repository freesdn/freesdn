# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every openvpn FreeSDN starts tells a UDP server when it disconnects.

Found on the lab run (2026-12-06): after FreeSDN's disconnect the OPNsense server still
listed the UDP session 30 s later, waiting out its keepalive, because the exported config
has no ``explicit-exit-notify``. Both launch paths (the VPN sidecar's and the api's own)
now pass ``--explicit-exit-notify 1`` before ``--config``, so a config's own value still
wins; OpenVPN ignores it for TCP with a notice, not an error.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from app.services.vpn_integration import OPENVPN_EXIT_NOTIFY_ARGS, OpenVPNService

_SCRIPT = Path(__file__).parents[2] / "vpn-sidecar-entrypoint.sh"
_OPENVPN = shutil.which("openvpn")


def _svc(tmp_path: Path) -> OpenVPNService:
    s = OpenVPNService(config_dir=str(tmp_path / "etc-openvpn"))
    s.run_dir = str(tmp_path / "run")
    s.log_dir = str(tmp_path / "log")
    for d in (os.path.join(s.config_dir, "client"), s.run_dir, s.log_dir):
        os.makedirs(d, exist_ok=True)
    return s


def test_the_value_is_one_notification() -> None:
    assert OPENVPN_EXIT_NOTIFY_ARGS == ("--explicit-exit-notify", "1")


async def test_the_api_passes_it_before_the_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    s = _svc(tmp_path)
    cfg, _pid, _log = s._paths("site1")
    Path(cfg).write_text("client\nproto udp\n", encoding="utf-8")
    seen: list[tuple[Any, ...]] = []

    class _Proc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", b""

    async def _exec(*args: Any, **_kw: Any) -> _Proc:
        seen.append(args)
        return _Proc()

    async def _no_wait(_s: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _exec)
    monkeypatch.setattr(asyncio, "sleep", _no_wait)
    await s.connect("site1")

    [args] = seen
    assert args[0] == "openvpn"
    at = args.index("--explicit-exit-notify")
    assert args[at + 1] == "1"
    assert at < args.index("--config")


def test_the_sidecar_passes_the_same_before_the_config() -> None:
    script = _SCRIPT.read_text(encoding="utf-8")
    # The one line that starts openvpn (continuations joined).
    joined = re.sub(r"\\\n\s*", " ", script)
    launches = [ln.strip() for ln in joined.splitlines() if ln.strip().startswith("openvpn ")]
    assert len(launches) == 1, launches
    words = launches[0].split()
    at = words.index(OPENVPN_EXIT_NOTIFY_ARGS[0])
    assert words[at + 1] == OPENVPN_EXIT_NOTIFY_ARGS[1]
    assert at < words.index("--config")


def _parse(tmp_path: Path, proto: str) -> str:
    """openvpn's own option check on a client config (it stops before any network)."""
    assert _OPENVPN is not None
    (tmp_path / "ca.pem").write_text("", encoding="utf-8")
    conf = tmp_path / f"{proto}.conf"
    conf.write_text(
        f"client\ndev null\nproto {proto}\nremote 192.0.2.1 1194\nca {tmp_path / 'ca.pem'}\n",
        encoding="utf-8",
    )
    out = subprocess.run(
        [_OPENVPN, *OPENVPN_EXIT_NOTIFY_ARGS, "--config", str(conf), "--verb", "4"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return out.stdout + out.stderr


@pytest.mark.skipif(_OPENVPN is None, reason="openvpn is not installed here")
@pytest.mark.parametrize("proto", ["udp", "tcp-client"])
def test_openvpn_accepts_it_for_udp_and_tcp(tmp_path: Path, proto: str) -> None:
    text = _parse(tmp_path, proto)
    # No credentials in the test config: openvpn stops at that check, after its
    # connection options were taken (an option it refused would stop it first).
    [error] = [ln for ln in text.splitlines() if ln.startswith("Options error")]
    assert "authentication" in error, error
    assert "explicit-exit-notify" not in error
    ignored = "--explicit-exit-notify ignored for --proto tcp" in text
    assert ignored == (proto == "tcp-client")
