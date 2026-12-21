# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The VPN page says why an OpenVPN tunnel is not coming up.

Found on the lab (2026-12-06): a config whose ``remote`` line had no port showed
"connecting" for good, while openvpn logged "RESOLVE: Cannot resolve host address:
10.250.0.11:udp" every few seconds into a log only the root sidecar can read. The
sidecar now publishes the last line of that log that is one of a fixed set of OpenVPN
failure messages (nothing else of the log passes), the status sync puts it on the
connection as ``extra_data.tunnel_reason``, and the page shows it while the tunnel is
not up. The sidecar's shell and the api's Python use one pattern; the tests below run
the sidecar's own function out of the script.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app.services.vpn_integration import OPENVPN_REASON_RE, OpenVPNService, openvpn_reason

_SCRIPT = Path(__file__).parents[2] / "vpn-sidecar-entrypoint.sh"
_HAS_SH = shutil.which("sh") is not None

# Lines from the lab run, plus the kinds of log text that must never pass.
LAB_LOG = (
    "2026-12-06 16:27:04 DEPRECATED OPTION: --persist-key option ignored.\n"
    "2026-12-06 16:27:04 PUSH: Received control message: 'auth-token SESSION-SECRET'\n"
    "2026-12-06 16:27:10 SIGUSR1[soft,Could not determine IPv4/IPv6 protocol] received\n"
    "2026-12-06 16:29:16 RESOLVE: Cannot resolve host address: 10.250.0.11:udp "
    "(Unrecognized service)\r\n"
    "2026-12-06 16:29:16 Could not determine IPv4/IPv6 protocol\n"
)
WANT = "RESOLVE: Cannot resolve host address: 10.250.0.11:udp (Unrecognized service)"


def _script() -> str:
    return _SCRIPT.read_text(encoding="utf-8")


def _sidecar_reason(log: str, tmp_path: Path) -> str:
    src = _script()
    pattern = re.search(r"^OVPN_REASON_RE=.*$", src, re.M)
    start = src.index("_ovpn_reason() {")
    func = src[start : src.index("\n}\n", start) + 3]
    assert pattern
    (tmp_path / "case.log").write_bytes(log.encode("utf-8"))
    out = subprocess.run(
        ["sh", "-c", f"{pattern.group(0)}\n{func}\n_ovpn_reason case"],
        env={"OVPN_LOG_DIR": str(tmp_path), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


def test_the_sidecar_and_the_api_use_one_pattern() -> None:
    found = re.search(r"^OVPN_REASON_RE='([^']*)'$", _script(), re.M)
    assert found, "OVPN_REASON_RE not found in the sidecar script"
    assert found.group(1) == OPENVPN_REASON_RE


def test_the_api_finds_the_last_reason_and_nothing_else() -> None:
    assert openvpn_reason(LAB_LOG) == WANT
    assert openvpn_reason("2026-12-06 16:27:12 Initialization Sequence Completed\n") is None
    long = "2026-12-06 16:27:12 TLS Error: " + "x" * 400
    assert openvpn_reason(long) == ("TLS Error: " + "x" * 400)[:240]


@pytest.mark.skipif(not _HAS_SH, reason="sh not available")
def test_the_sidecar_publishes_the_same_line(tmp_path: Path) -> None:
    assert _sidecar_reason(LAB_LOG, tmp_path) == WANT
    assert _sidecar_reason("2026-12-06 16:27:04 PUSH: Received control message\n", tmp_path) == ""
    long = "2026-12-06 16:27:12 TLS Error: " + "x" * 400 + "\n"
    assert _sidecar_reason(long, tmp_path) == ("TLS Error: " + "x" * 400)[:240]


async def test_the_api_reads_what_the_sidecar_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FREESDN_OPENVPN_SIDECAR", "true")
    monkeypatch.setenv("OPENVPN_RUN_DIR", str(tmp_path))
    svc = OpenVPNService(config_dir=str(tmp_path / "etc"))
    (tmp_path / "ovpn-abc.reason").write_text(WANT + "\n", encoding="utf-8")
    assert await svc.get_reason("ovpn-abc") == WANT
    (tmp_path / "ovpn-abc.reason").write_text("\n", encoding="utf-8")
    assert await svc.get_reason("ovpn-abc") is None
    assert await svc.get_reason("../etc/passwd") is None
    assert await svc.get_reason("ovpn-none") is None


async def test_without_the_sidecar_the_api_reads_its_own_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("FREESDN_OPENVPN_SIDECAR", raising=False)
    monkeypatch.setenv("OPENVPN_LOG_DIR", str(tmp_path))
    svc = OpenVPNService(config_dir=str(tmp_path / "etc"))
    (tmp_path / "ovpn-abc.log").write_text(LAB_LOG, encoding="utf-8")
    assert await svc.get_reason("ovpn-abc") == WANT


async def test_deleting_the_connection_removes_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = tmp_path / "run"
    run.mkdir()
    monkeypatch.setenv("FREESDN_OPENVPN_SIDECAR", "true")
    monkeypatch.setenv("OPENVPN_RUN_DIR", str(run))
    svc = OpenVPNService(config_dir=str(tmp_path / "etc"))
    for name in ("ovpn-abc.status", "ovpn-abc.reason"):
        (run / name).write_text("x\n", encoding="utf-8")
    await svc.cleanup("ovpn-abc")
    assert sorted(p.name for p in run.iterdir()) == []
