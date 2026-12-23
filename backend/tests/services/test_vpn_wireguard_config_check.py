# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which WireGuard configs may run: the API's check and the VPN sidecar's, on the same files.

``wg-quick`` runs PreUp, PostUp, PreDown and PostDown as root. Both checks looked for those
four names, and wg-quick is bash, which drops a NUL byte: ``Post\0Up = x`` was on no list
and ran x (E596). Now only what is known passes. The sidecar's own shell function runs here.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app.schemas import vpn as schemas
from app.schemas.vpn import VPNConnectionCreate
from app.services import vpn_integration

_SCRIPT = Path(__file__).parents[2] / "vpn-sidecar-entrypoint.sh"
_needs_sh = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")

_KEY = b"c2VjcmV0LWtleS10ZXh0LXRoYXQtbXVzdC1uZXZlci0="
_FULL = (
    b"# Office, B\xc3\xbcro 2\n"
    b"[Interface]\n"
    b"PrivateKey = " + _KEY + b"\n"
    b"Address = 10.9.0.2/32, fd00:9::2/128\n"
    b"ListenPort = 51820\nFwMark = 0xca6c\nMTU = 1420\nDNS = 10.9.0.1, corp.example\n"
    b"Table = off\nSaveConfig = false\n\n"
    b"[Peer] # the branch's router; it's on LTE\n"
    b"PublicKey = " + _KEY + b"\nPresharedKey=" + _KEY + b"\n"
    b"AllowedIPs = 10.9.0.0/24,fd00:9::/64\nEndpoint = [2001:db8::1]:51820\n"
    b"PersistentKeepalive = 25\n"
)
_AGENTS = vpn_integration.WireGuardService.generate_agent_config(
    agent_private_key="A" * 43 + "=",
    agent_address="10.9.0.2/32",
    server_public_key="B" * 43 + "=",
    server_endpoint="vpn.example.net:51820",
    dns="10.9.0.1",
).encode()

# The form of real files, with made-up keys.
_WG_EASY = (
    b"\n[Interface]\nPrivateKey = " + _KEY + b"\nAddress = 10.8.0.2/24\nDNS = 1.1.1.1\n\n\n"
    b"[Peer]\nPublicKey = " + _KEY + b"\nPresharedKey = " + _KEY + b"\n"
    b"AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 0\nEndpoint = vpn.example.net:51820"
)
_OPNSENSE = (
    b"[Interface]\nPrivateKey = " + _KEY + b"\nAddress = 10.9.0.3/32,fd00:9::3/128\n"
    b"DNS = 10.9.0.1\n\n[Peer]\nPublicKey = " + _KEY + b"\nPresharedKey = " + _KEY + b"\n"
    b"Endpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0,::/0\nPersistentKeepalive = 25\n"
)
_PROVIDER = (
    b"[Interface]\n# Key for laptop <1>\n# Bouncing = 1\n# NAT-PMP (Port Forwarding) = off\n"
    b"# VPN Accelerator = on\nPrivateKey = " + _KEY + b"\nAddress = 10.2.0.2/32\n"
    b"DNS = 10.2.0.1\n\n[Peer]\n# NL-FREE#1\nPublicKey = " + _KEY + b"\n"
    b"AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.10:51820\n"
)
_ALLOWED = {
    "wg-easy": _WG_EASY,
    "opnsense": _OPNSENSE,
    "a-commercial-provider": _PROVIDER.replace(b"\n", b"\r\n"),
    "all-settings": _FULL,
    "what-freesdn-writes": _AGENTS,
    "windows-line-ends": _FULL.replace(b"\n", b"\r\n"),
    "tabs-and-case": b"\t[INTERFACE]\n\taddress\t=\t10.9.0.2/32\t\nlistenPort=1\n",
    "no-last-line-end": b"[Interface]\nMTU = 1420",
    "a-commented-command": b"[Interface]\n#PostUp = id\nMTU = 1420 # PostUp = id\n",
    "table-auto": b"[Interface]\nTable = auto\n",
    "table-number": b"[Interface]\nTable = 51820\n",
    "table-hex": b"[Interface]\nTable = 0xca6c\n",
    "table-off": b"[Interface]\nTable = off\n",
    "table-name": b"[Interface]\nTable = main\n",
    "table-default": b"[Interface]\nTable = default\n",
    "table-empty": b"[Interface]\nTable =\n",
    "scoped-endpoint": b"[Peer]\nEndpoint = [fe80::1%eth0]:51820\n",
}
_COMMANDS = {
    "up": b"PostUp = id",
    "down": b"PreDown=id",
    "case-and-space": b" \tpOSTdOWN \t= id",
    "with-a-comment": b"PreUp = id # harmless",
    "in-a-peer": b"[Peer]\nPostUp = id",
    "with-another-bad-line": b"Hook = 1\nPostUp = id",
}
_BAD_LINES = {
    "nul-in-the-name": b"Post\0Up = id",
    "nul-before-it": b"\0PostUp = id",
    "nul-ends-a-comment": b"# x\0\nMTU = 1420",
    "bell": b"MTU = 1420\x07",
    "vertical-tab": b"\x0bPostUp = id",
    "delete": b"Post\x7fUp = id",
    "return-inside": b"MTU = 1420\rPostUp = id",
    "wide-space": "\u2003PostUp = id".encode(),
    "long-s": "Po\u017ftUp = id".encode(),
    "space-inside": b"Post Up = id",
    "unknown": b"Hook = id",
    "after-a-section": b"[Interface] PostUp = id",
    "other-section": b"[Hooks]",
    "no-setting": _KEY[:-1],
    "no-name": b"= id",
    "semicolon": b"; a comment",
    "dns-command": b"DNS = 10.9.0.1 $(id)",
    "address-backquote": b"Address = `id`",
    "endpoint-quote": b"Endpoint = 'x'",
}
# The last four are the kernel's table "local", which it asks before all others.
_BAD_TABLES = {
    "two-words": b"Table = main 7",
    "path": b"Table = ../main",
    "off-in-capitals": b"Table = Off",
    "auto-in-capitals": b"Table = AUTO",
    "main-in-capitals": b"Table = Main",
    "a-name-of-another-host": b"Table = office_2.a-b",
    "octal": b"Table = 0377",
    "local": b"Table = local",
    "local-as-a-number": b"Table = 255",
    "local-in-hex": b"table=0xFf",
    "local-in-long-hex": b"Table = 0x00ff # x",
}
_REFUSED = {
    **{k: (b"[Interface]\n" + v + b"\n", "WIREGUARD_REFUSED") for k, v in _COMMANDS.items()},
    **{k: (b"[Interface]\n" + v + b"\n", "WIREGUARD_NOT_ALLOWED") for k, v in _BAD_LINES.items()},
    **{
        f"table-{k}": (b"[Interface]\n" + v + b"\n", "WIREGUARD_BAD_TABLE")
        for k, v in _BAD_TABLES.items()
    },
}


def _functions() -> str:
    src = _SCRIPT.read_text(encoding="utf-8")
    return src[src.index("_ovpn_pid()") : src.rindex("echo ", 0, src.index("while true; do"))]


def _sidecar_says(config: bytes, tmp_path: Path) -> str:
    """ "" when the sidecar would run the file, or the reason it gives."""
    (tmp_path / "wgabc.conf").write_bytes(config)
    code = 'if _wg_cfg_safe "$1"; then echo; else echo "refused: ${_wg_why:-}"; fi'
    done = subprocess.run(
        ["sh", "-c", f"set -e\n{_functions()}\n{code}", "sh", str(tmp_path / "wgabc.conf")],
        env={"PATH": "/usr/local/bin:/usr/bin:/bin"}, capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert (done.returncode, done.stderr) == (0, "")
    return done.stdout.strip()


@_needs_sh
@pytest.mark.parametrize("config", _ALLOWED.values(), ids=_ALLOWED)
def test_a_config_wg_quick_can_use_passes_both(config: bytes, tmp_path: Path) -> None:
    """E596, the control."""
    text = config.decode()
    assert schemas._assert_wireguard_config_safe(text) == text
    assert _sidecar_says(config, tmp_path) == ""


@pytest.mark.parametrize(("config", "_reason"), _REFUSED.values(), ids=_REFUSED)
def test_the_api_refuses_the_import_and_quotes_nothing(config: bytes, _reason: str) -> None:
    """E596."""
    with pytest.raises(ValueError, match="WireGuard") as refused:
        VPNConnectionCreate(
            name="branch", vpn_type="wireguard", wireguard_config_content=config.decode()
        )
    (error,) = refused.value.errors()  # type: ignore[attr-defined]
    assert _KEY[:-1].decode() not in error["msg"] and "id" not in error["msg"].split()


def test_the_api_does_not_repeat_an_unknown_name() -> None:
    """The end of a key that was cut in two looks like a setting without a value."""
    with pytest.raises(ValueError, match="line 2 is not an allowed setting") as refused:
        schemas._assert_wireguard_config_safe("[Interface]\nQkXzWvTrPmLkJhGf=\n")
    assert "QkXz" not in str(refused.value)


@pytest.mark.parametrize("line", _BAD_TABLES.values(), ids=_BAD_TABLES)
def test_the_refusal_of_a_table_says_which_are_accepted(line: bytes) -> None:
    """A "Table = Off" went to "ip route" as it is, and the tunnel never came up."""
    with pytest.raises(ValueError) as refused:
        schemas._assert_wireguard_config_safe("[Interface]\n" + line.decode())
    assert str(refused.value) == (
        "WireGuard config line 2: Table must be off, auto, main, default or a number other than 255"
    )


@_needs_sh
@pytest.mark.parametrize(("config", "reason"), _REFUSED.values(), ids=_REFUSED)
def test_the_sidecar_does_not_run_it_and_says_why(
    config: bytes, reason: str, tmp_path: Path
) -> None:
    """E596."""
    said = _sidecar_says(config, tmp_path)
    assert said == f"refused: {getattr(vpn_integration, reason)}"


@_needs_sh
def test_a_file_that_cannot_be_read_is_not_run(tmp_path: Path) -> None:
    """E596: no answer is not a yes."""
    code = 'if _wg_cfg_safe "$1" 2>/dev/null; then echo runs; else echo refused; fi'
    done = subprocess.run(
        ["sh", "-c", f"set -e\n{_functions()}\n{code}", "sh", str(tmp_path / "none.conf")],
        env={"PATH": "/usr/local/bin:/usr/bin:/bin"}, capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert done.stdout.strip() == "refused"


def test_both_know_the_same_settings() -> None:
    """E596."""
    src = _SCRIPT.read_text(encoding="utf-8")
    check = src[src.index("_wg_cfg_safe() {") :].partition("\n}\n")[0]
    in_script = " ".join(re.findall(r'ALLOWED = (?:ALLOWED )?"([^"]*)"', check)).split()
    assert sorted(in_script) == sorted(schemas._WIREGUARD_KEYS)
