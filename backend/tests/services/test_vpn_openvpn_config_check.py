# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which lines of an OpenVPN file are directives: the API's check, the VPN sidecar's and
OpenVPN itself, on the same files.

Both checks skipped what stands in ``<ca>`` and in comments. OpenVPN ends ``<ca>`` at any
line that starts with ``</ca>``, reads a long line inside a block in pieces and stops at a
NUL byte, so it found directives where the checks saw key material or a comment, and
OpenVPN runs as root (E612). The option it finds here is one it does not know: it names the
line and stops before it does anything.

The first form of that check refused keys that people have: openssl writes "Key Attributes:
<No Attributes>" before the key of a .p12 file, and long lines before a certificate. The
files under _SAMPLES have the form of the real ones, with made-up keys.
"""

from __future__ import annotations

import base64
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.schemas.vpn import VPNConnectionCreate
from app.services.vpn_integration import OpenVPNService

_SCRIPT = Path(__file__).parents[2] / "vpn-sidecar-entrypoint.sh"
_needs_sh = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")
_needs_openvpn = pytest.mark.skipif(
    shutil.which("openvpn") is None, reason="openvpn is not installed here"
)

_HEAD = b"client\ndev null\nremote 192.0.2.1 1194\n"
_OPTION = b"not-a-real-option 1\n"


def _ca(content: bytes) -> bytes:
    return _HEAD + b"<ca>\n" + content + b"</ca>\n"


def _connection(content: bytes) -> bytes:
    return _HEAD + b"<connection>\nremote 192.0.2.2 1194\n" + content + b"</connection>\n"


# file, and the line that has to be refused
_HIDDEN = {
    "text-after-the-tag": (_ca(b"MIIB\n</ca>x\n" + _OPTION), 6),
    "a-space-and-text-after-the-tag": (_ca(b"MIIB\n</ca> #\n" + _OPTION), 6),
    "text-after-an-indented-tag": (_ca(b"MIIB\n \t</ca>x\r\n" + _OPTION), 6),
    "the-tag-after-255-bytes": (_ca(b"A" * 255 + b"</ca>\n" + _OPTION), 5),
    "the-tag-after-510-bytes": (_ca(b"A" * 510 + b"</ca>\n" + _OPTION), 5),
    "the-tag-after-255-bytes-of-utf-8": (
        _ca("\u00fc".encode() * 127 + b"A</ca>\n" + _OPTION),
        5,
    ),
    # the other way round: a closing tag that OpenVPN reads in two pieces ends nothing
    "a-closing-tag-in-two-pieces": (
        _HEAD + b"<ca>\nMIIB\n" + b" " * 252 + b"</ca>\n<cert>\n</ca>\n" + _OPTION + b"</cert>\n",
        6,
    ),
    "text-after-a-logins-tag": (
        _HEAD + b"<auth-user-pass>\nuser\n</auth-user-pass>9\n" + _OPTION + b"</auth-user-pass>\n",
        6,
    ),
    "text-after-a-proxy-logins-tag": (
        _HEAD
        + b"<http-proxy-user-pass>\nuser\n</http-proxy-user-pass>9\n"
        + _OPTION
        + b"</http-proxy-user-pass>\n",
        6,
    ),
    "the-end-of-a-comment-in-a-connection": (_connection(b"#" + b"a" * 254 + _OPTION), 6),
    "a-nul-in-a-comment": (_HEAD + b"#\0" + b"#" * 254 + _OPTION, 4),
    "a-nul-before-a-block": (_HEAD + b"\0<ca>\n" + _OPTION + b"</ca>\n", 4),
    "a-nul-in-a-comment-in-a-connection": (_connection(b"#\0" + b"#" * 507 + _OPTION), 6),
}
# What OpenVPN reads as we do, or does not start with, and no key, login or client needs.
_REFUSED = {
    "a-tag-in-a-line": _ca(b"MIIB</ca>\n"),
    "a-tag-inside-a-long-line": _ca(b"A" * 300 + b"</ca>" + b"A" * 300 + b"\n"),
    "a-dashed-closing-tag": _ca(b"--</ca>\n"),
    "a-tag-cut-in-two": _HEAD + b"<ca>\n" + b" " * 252 + b"</ca>\n",
    "a-tag-after-a-line-of-spaces": _HEAD + b"<ca>\n" + b" " * 255 + b"</ca>\n",
    "a-long-line-in-a-login": (
        _HEAD + b"<auth-user-pass>\nuser\n" + b"a" * 255 + b"\n</auth-user-pass>\n"
    ),
    "a-nul-in-a-block": _ca(b"MIIB\0\n"),
    "a-nul-before-the-tag": _ca(b"\0</ca>\n"),
    "a-bell-in-a-block": _ca(b"MI\x07IB\n"),
    "a-delete-in-a-block": _ca(b"MI\x7fIB\n"),
    "a-return-in-a-block": _ca(b"MIIB\r</ca>\r" + _OPTION),
    "a-return-in-a-comment": _HEAD + b"# a\r" + _OPTION,
    "a-form-feed-before-the-tag": _HEAD + b"<ca>\nMIIB\n\f</ca>\n",
    "a-vertical-tab-before-the-tag": _HEAD + b"<ca>\nMIIB\n\v</ca>\n",
    "a-form-feed-before-a-block": _HEAD + b"\f<ca>\nMIIB\n</ca>\n",
    "a-long-directive": _HEAD + b"setenv QQ " + b"a" * 245 + b"\n",
    "a-long-directive-of-utf-8": _HEAD + b"setenv QQ a" + "\u00fc".encode() * 122 + b"\n",
    "a-long-comment": _HEAD + b"#" + b"a" * 254 + b"\n",
}
# The same, and refused before as well.
_REFUSED_BEFORE = {
    "a-block-in-upper-case": _HEAD + b"<CA>\n" + _OPTION + b"</CA>\n",
    "a-dashed-block": _HEAD + b"--<ca>\nMIIB\n</ca>\n",
    "a-block-and-a-comment": _HEAD + b"<ca> # x\nMIIB\n</ca>\n",
    "a-byte-order-mark": b"\xef\xbb\xbf" + _HEAD,
    "a-byte-order-mark-before-a-block": b"\xef\xbb\xbf<ca>\nMIIB\n</ca>\n" + _HEAD,
    "a-wide-space-before-the-tag": _HEAD + b"<ca>\nMIIB\n" + "\u2003</ca>\n".encode() + _OPTION,
    "a-return-for-a-line-end": b"client\r" + _OPTION,
    "a-block-in-a-connection": _connection(b"<ca>\n" + _OPTION + b"</ca>\n"),
    "text-after-a-connections-tag": _connection(b"</connection>x\n" + _OPTION),
    "a-block-left-open": _HEAD + b"<ca>\nMIIB\n",
    "an-option-without-a-line-end": _HEAD + _OPTION[:-1],
}

_CERTIFICATE = (
    "Certificate:\n"
    "    Data:\n"
    "        Version: 3 (0x2)\n"
    "        Serial Number:\n"
    "            4b:1f:00:9c:5e:21:7a:d4\n"
    '        Issuer: C=DE, L=K\u00f6ln, O=B\u00fcro & S\u00f6hne "S\u00fcd", CN=Ca\'s root\n'
    "        Subject: CN=\\xC3\\xBC > router; #2\n"
    "\n"
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBfake+/base64==\n"
    "-----END CERTIFICATE-----\n"
).encode()
_FULL = (
    _HEAD
    + b"# Office, B\xc3\xbcro 2 </ca>\n"
    + b"<ca>\n" + _CERTIFICATE + b"</ca>\n"
    + b"<tls-auth>\n#\n# 2048 bit OpenVPN static key\n#\n"
    + b"-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n"
    + b"-----END OpenVPN Static key V1-----\n</tls-auth>\n"
    + b"<connection>\nremote 192.0.2.2 1194 udp\n# second\n</connection>\n"
)  # fmt: skip


def _pem(kind: str, line: int = 64) -> str:
    """The form of a PEM block, with nothing behind it."""
    text = base64.b64encode(f"made up {kind} ".encode() * 20).decode()
    rows = [text[i : i + line] for i in range(0, len(text), line)]
    return "\n".join([f"-----BEGIN {kind}-----", *rows, f"-----END {kind}-----", ""])


_STATIC_KEY = (
    "#\n# 2048 bit OpenVPN static key (Server Agent)\n#\n"
    "-----BEGIN OpenVPN Static key V1-----\n"
    + "00112233445566778899aabbccddeeff\n" * 16
    + "-----END OpenVPN Static key V1-----\n"
)
_ACCESS_SERVER = f"""\
# Automatically generated OpenVPN client config file
# Generated on Tue Dec  1 10:00:00 2026 by vpn.example.net
# Note: this config file contains inline private keys
#       and therefore should be kept confidential!
# Note: this configuration is user-locked to the username below
# OVPN_ACCESS_SERVER_USERNAME=user
# OVPN_ACCESS_SERVER_PROFILE=user@vpn.example.net
# OVPN_ACCESS_SERVER_CLI_PREF_ALLOW_WEB_IMPORT=True
# OVPN_ACCESS_SERVER_WSHOST=vpn.example.net:443
# OVPN_ACCESS_SERVER_WEB_CA_BUNDLE_START
{"".join(f"# {line}\n" for line in _pem("CERTIFICATE").splitlines())}\
# OVPN_ACCESS_SERVER_WEB_CA_BUNDLE_STOP
# OVPN_ACCESS_SERVER_IS_OPENVPN_WEB_CA=1
setenv FORWARD_COMPATIBLE 1
client
server-poll-timeout 4
nobind
remote vpn.example.net 1194 udp
remote vpn.example.net 443 tcp
dev tun
dev-type tun
remote-cert-tls server
tls-version-min 1.2
reneg-sec 604800
sndbuf 0
rcvbuf 0
auth-user-pass
# NOTE: LZO commands are pushed by the Access Server at connect time.
comp-lzo no
verb 3
setenv PUSH_PEER_INFO

<ca>
{_pem("CERTIFICATE")}</ca>

<cert>
{_pem("CERTIFICATE")}</cert>

<key>
{_pem("PRIVATE KEY")}</key>

key-direction 1
<tls-auth>
{_STATIC_KEY}</tls-auth>

## -----BEGIN RSA SIGNATURE-----
## DIGEST:sha256
## {"bWFkZSB1cA" * 6}
## -----END RSA SIGNATURE-----
"""
# "easyrsa" puts the text of "openssl x509 -text" before a certificate; a server with many
# names has them all in one line, and so has a long list of revocation points.
_NAMES = ", ".join(f"DNS:host{i}.branch.example.net" for i in range(40))
_EASY_RSA = f"""\
client
dev tun
proto udp
remote vpn.example.net 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
cipher AES-256-GCM
verb 3
# Easy-RSA Type: inline
# Name: client1
<ca>
{_pem("CERTIFICATE")}</ca>
<cert>
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            4b:1f:00:9c:5e:21:7a:d4:1d:52:10:3c:de:97:aa:01
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: CN=Easy-RSA CA
        Validity
            Not Before: Dec  1 10:00:00 2026 GMT
            Not After : Mar  5 10:00:00 2029 GMT
        Subject: CN=client1
        X509v3 extensions:
            X509v3 Subject Alternative Name:
                {_NAMES}
            X509v3 CRL Distribution Points:
                Full Name:
                  URI:http://crl.example.net/{"a" * 300}.crl
{_pem("CERTIFICATE")}</cert>
<key>
{_pem("PRIVATE KEY")}</key>
<tls-crypt>
{_STATIC_KEY}</tls-crypt>
"""
_PFSENSE = f"""\
dev tun
persist-tun
persist-key
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC
data-ciphers-fallback AES-256-CBC
auth SHA256
tls-client
client
resolv-retry infinite
remote 192.0.2.7 1194 udp4
nobind
verify-x509-name "C=NL, ST=Zuid-Holland, L=Middelharnis, O=Example, CN=vpn server" subject
auth-user-pass
remote-cert-tls server
explicit-exit-notify

<ca>
{_pem("CERTIFICATE")}</ca>
<cert>
{_pem("CERTIFICATE")}</cert>
<key>
{_pem("PRIVATE KEY")}</key>
key-direction 1
<tls-auth>
{_STATIC_KEY}</tls-auth>
"""
# "openssl pkcs12 -nodes -in client.p12", its parts pasted into a client file.
_BAG = "Bag Attributes\n    friendlyName: B\u00fcro <2>\n    localKeyID: 0A 1B 2C 3D 4E 5F\n"
_P12 = f"""\
client
dev tun
remote vpn.example.net 1194 udp
<ca>
Bag Attributes: <Empty Attributes>
subject=CN = Example CA
issuer=CN = Example CA
{_pem("CERTIFICATE")}</ca>
<cert>
{_BAG}subject=CN = client
issuer=CN = Example CA
{_pem("CERTIFICATE")}</cert>
<key>
{_BAG}Key Attributes: <No Attributes>
{_pem("PRIVATE KEY")}</key>
"""
_SAMPLES = {
    "openvpn-access-server": _ACCESS_SERVER.encode(),
    "easy-rsa": _EASY_RSA.encode(),
    "pfsense-and-opnsense": _PFSENSE.replace("\n", "\r\n").encode(),
    "a-p12-file": _P12.encode(),
}
_ALLOWED = {
    **_SAMPLES,
    "a-whole-client": _FULL,
    "windows-line-ends": _FULL.replace(b"\n", b"\r\n"),
    "a-tag-with-spaces": _HEAD + b"  <ca>\t\nMIIB\n\t </ca>  \n",
    "a-block-twice": _ca(b"MIIB\n") + b"<ca>\nMIIC\n</ca>\n",
    "a-password-with-tags": (
        _HEAD
        + b"<auth-user-pass>\nus<er\n</ca><auth-user-pass> </auth-user-pass>\n</auth-user-pass>\n"
    ),
    "a-proxy-password-with-tags": (
        _HEAD + b"<http-proxy-user-pass>\nuser\n#;<\"'\\</ca>\n</http-proxy-user-pass>\n"
    ),
    "other-tags-in-a-block": _ca(b"</cert>\n<cert>\n</CA>\n<ca>\n</ca >\n< /ca>\n"),
    **{
        f"{n}-bytes-in-a-block": _ca(b"\t" + b"A" * (n - 1) + b"\nMIIB\n")
        for n in (253, 254, 255, 256, 509, 510, 511, 9000)
    },
    "utf-8-cut-in-a-block": _ca("\u00a0\u2003".encode() * 200 + b"\n"),
    "a-line-of-spaces-in-a-block": _ca(b" " * 600 + b"\n"),
    "a-directive-of-254-bytes": _HEAD + b"setenv QQ " + b"a" * 244 + b"\n",
    "a-comment-of-254-bytes": _HEAD + b"#" + b"a" * 253 + b"\n",
    "no-last-line-end": _ca(b"MIIB\n")[:-1],
}


def _sidecar_runs(path: Path) -> bool:
    src = _SCRIPT.read_text(encoding="utf-8")
    functions = src[src.index("_ovpn_pid()") : src.rindex("echo ", 0, src.index("while true; do"))]
    code = 'if _ovpn_cfg_safe "$1"; then echo runs; else echo refused; fi'
    done = subprocess.run(
        ["sh", "-c", f"set -e\n{functions}\n{code}", "sh", str(path)],
        env={"PATH": "/usr/local/bin:/usr/bin:/bin"}, capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    return done.stdout.strip() == "runs"


def _openvpn_says(config: bytes, tmp_path: Path) -> str:
    (tmp_path / "t.conf").write_bytes(config)
    done = subprocess.run(
        ["openvpn", "--config", str(tmp_path / "t.conf")], capture_output=True, timeout=30
    )
    assert done.returncode != 0
    return (done.stdout + done.stderr).decode("utf-8", "replace")


def _import(config: bytes) -> VPNConnectionCreate:
    return VPNConnectionCreate(
        name="branch", vpn_type="openvpn", openvpn_config_content=config.decode()
    )


@_needs_openvpn
@pytest.mark.parametrize(("config", "_line"), _HIDDEN.values(), ids=_HIDDEN)
def test_openvpn_finds_an_option_there(config: bytes, _line: int, tmp_path: Path) -> None:
    """E612, why these files are refused: for OpenVPN the option is a directive."""
    assert re.search(r":\d+: not-a-real-option \(", _openvpn_says(config, tmp_path))


@pytest.mark.parametrize(("config", "line"), _HIDDEN.values(), ids=_HIDDEN)
def test_the_api_refuses_a_hidden_directive_and_names_the_line(config: bytes, line: int) -> None:
    """E612."""
    with pytest.raises(ValueError, match=rf"OpenVPN config line {line}\b") as refused:
        _import(config)
    (error,) = refused.value.errors()  # type: ignore[attr-defined]
    assert "MIIB" not in error["msg"] and "not-a-real" not in error["msg"]


@_needs_sh
@pytest.mark.parametrize(("config", "_line"), _HIDDEN.values(), ids=_HIDDEN)
def test_the_sidecar_does_not_run_a_hidden_directive(
    config: bytes, _line: int, tmp_path: Path
) -> None:
    """E612."""
    (tmp_path / "t.conf").write_bytes(config)
    assert not _sidecar_runs(tmp_path / "t.conf")


@pytest.mark.parametrize("config", _REFUSED.values(), ids=_REFUSED)
def test_the_api_refuses_what_no_client_config_has(config: bytes) -> None:
    """E612."""
    with pytest.raises(ValueError, match=r"OpenVPN config line \d+"):
        _import(config)


@_needs_sh
@pytest.mark.parametrize("config", _REFUSED.values(), ids=_REFUSED)
def test_the_sidecar_refuses_what_no_client_config_has(config: bytes, tmp_path: Path) -> None:
    """E612."""
    (tmp_path / "t.conf").write_bytes(config)
    assert not _sidecar_runs(tmp_path / "t.conf")


@_needs_sh
@pytest.mark.parametrize("config", _REFUSED_BEFORE.values(), ids=_REFUSED_BEFORE)
def test_other_ways_to_open_or_end_a_block_stay_refused(config: bytes, tmp_path: Path) -> None:
    """E612, the control: what else OpenVPN's reader knows about blocks and lines."""
    (tmp_path / "t.conf").write_bytes(config)
    assert not _sidecar_runs(tmp_path / "t.conf")
    with pytest.raises(ValueError, match="OpenVPN"):
        _import(config)


@_needs_sh
@pytest.mark.parametrize("config", _ALLOWED.values(), ids=_ALLOWED)
def test_a_real_client_config_passes_both(config: bytes, tmp_path: Path) -> None:
    """E612, the control."""
    (tmp_path / "t.conf").write_bytes(config)
    assert _sidecar_runs(tmp_path / "t.conf")
    assert _import(config).openvpn_config_content == config.decode()


@_needs_openvpn
@pytest.mark.parametrize("config", _ALLOWED.values(), ids=_ALLOWED)
def test_openvpn_reads_an_allowed_config_to_its_end(config: bytes, tmp_path: Path) -> None:
    """E612, the control: an option added after it is the first thing OpenVPN stops at. It
    counts each piece of 255 bytes of a long line as a line."""
    config = config.rstrip(b"\n") + b"\n" + _OPTION
    pieces = sum(-(-len(line) // 255) for line in re.findall(rb"[^\n]*\n", config))
    said = _openvpn_says(config, tmp_path)
    assert f"t.conf:{pieces}: not-a-real-option (" in said


@_needs_openvpn
@pytest.mark.parametrize(
    "name", ["a-long-directive", "a-long-directive-of-utf-8", "a-long-comment"]
)
def test_openvpn_does_not_start_with_a_long_line(name: str, tmp_path: Path) -> None:
    """E612: 254 bytes are the limit, not a round number of ours."""
    assert "Maximum option line length" in _openvpn_says(_REFUSED[name], tmp_path)


@_needs_sh
def test_a_file_that_cannot_be_read_is_not_run(tmp_path: Path) -> None:
    """E612: no answer is not a yes."""
    assert not _sidecar_runs(tmp_path / "none.conf")


async def test_connect_refuses_a_stored_config_and_says_which_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E612: a config that was saved before the upgrade is checked again at Connect."""
    monkeypatch.setenv("FREESDN_OPENVPN_SIDECAR", "true")
    monkeypatch.setenv("OPENVPN_RUN_DIR", str(tmp_path / "run"))
    service = OpenVPNService(config_dir=str(tmp_path / "etc"))
    config, _line = _HIDDEN["text-after-the-tag"]

    answer = await service.connect("ovpn-abc", config_content=config.decode())

    assert answer["success"] is False
    assert answer["message"] == (
        "Rejected OpenVPN config: OpenVPN config line 6: </ca> must stand on a line of its own"
    )
    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


# OpenVPN reads the last word of each line as the name of a file, and sends what is in it.
_FILE = "/nonexistent/login"
_FILES_AFTER_QUOTES = {
    "a-quoted-space": f'http-proxy 127.0.0.1 "80 auto" {_FILE}',
    "a-single-quoted-space": f"http-proxy 127.0.0.1 '80 auto' {_FILE}",
    "an-escaped-space": f"http-proxy 127.0.0.1 80\\ auto {_FILE}",
    "a-quoted-host-and-port": f'http-proxy "127.0.0.1 80" auto {_FILE}',
    "words-without-a-space": f'http-proxy "127.0.0.1""80""{_FILE}"',
    "a-socks-proxy": f'socks-proxy "127.0.0.1""1080""{_FILE}"',
    "a-single-quoted-socks-proxy": f"socks-proxy '127.0.0.1''1080''{_FILE}'",
    "a-proxy-in-a-connection": f'http-proxy "127.0.0.1""80""{_FILE}"',
}


def _with(name: str, line: str) -> bytes:
    text = line.encode() + b"\n"
    head = (
        b"client\ndev null\nproto tcp-client\nremote 127.0.0.1 1\nconnect-retry-max 1\n"
        b"<auth-user-pass>\nuser\nword\n</auth-user-pass>\n<ca>\nMIIB\n</ca>\n"
    )
    if name.endswith("-in-a-connection"):
        return head + b"<connection>\nremote 127.0.0.1 1\n" + text + b"</connection>\n"
    return head + text


@_needs_openvpn
@pytest.mark.parametrize("name", _FILES_AFTER_QUOTES)
def test_openvpn_opens_a_file_after_a_quoted_word(name: str, tmp_path: Path) -> None:
    """Why these are refused: it looks for the file. That of a SOCKS proxy it opens once the
    proxy asks for a login, so there the port shows how it read the words."""
    said = _openvpn_says(_with(name, _FILES_AFTER_QUOTES[name]) + b"verb 4\n", tmp_path)
    assert (" socks_proxy_port = '1080'" if "socks" in name else f"'{_FILE}'") in said


@_needs_sh
@pytest.mark.parametrize(
    ("name", "line"),
    [
        *_FILES_AFTER_QUOTES.items(),
        ("a-file-name-with-a-space", 'auth-user-pass "none x"'),
        ("an-empty-word", 'ca ""none'),
        ("a-file-after-an-inline-word", 'ca "[inline]""x"'),
    ],
)
def test_a_file_name_cannot_hide_behind_quotes(name: str, line: str, tmp_path: Path) -> None:
    """Both checks split a line at each space, also inside quotes, and OpenVPN as root sent
    the first two lines of any file to the proxy as a login."""
    config = _with(name, line)
    (tmp_path / "t.conf").write_bytes(config)
    assert not _sidecar_runs(tmp_path / "t.conf")
    with pytest.raises(ValueError, match=r"OpenVPN config line \d+: OpenVPN '[a-z-]+' ") as refused:
        _import(config)
    assert _FILE not in str(refused.value.errors()[0]["msg"])  # type: ignore[attr-defined]


@_needs_sh
@pytest.mark.parametrize(
    "line",
    [
        "http-proxy 192.0.2.3 8080",
        'http-proxy "192.0.2.3" "8080" "auto" basic',
        "http-proxy 192.0.2.3 8080 AUTO-NCT",
        'socks-proxy "192.0.2.3" 1080',
        'auth-user-pass "none"',
        'setenv UV_NAME "a b"',
    ],
)
def test_plain_and_quoted_words_stay_allowed(line: str, tmp_path: Path) -> None:
    """The control."""
    config = _with("", line)
    (tmp_path / "t.conf").write_bytes(config)
    assert _sidecar_runs(tmp_path / "t.conf")
    assert _import(config).openvpn_config_content == config.decode()


_STEERING = (
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PATH", "ENV", "BASH_ENV", "IFS",
    "GCONV_PATH", "LOCPATH", "OPENSSL_CONF", "OPENSSL_MODULES", "PYTHONPATH", "PERL5LIB",
)  # fmt: skip
_HARMLESS = (
    "FORWARD_COMPATIBLE", "PUSH_PEER_INFO", "UV_ID", "IV_GUI_VER", "CLIENT_CERT",
    "PATHS", "MY_PATH", "ENVIRONMENT", "GUILD_X", "OPENSSL", "GENERIC_CONFIG",
)  # fmt: skip


@_needs_sh
@pytest.mark.parametrize("opt", ["", "opt setenv "], ids=["plain", "nested"])
@pytest.mark.parametrize("name", [*_STEERING, *_HARMLESS])
def test_setenv_does_not_steer_programs(name: str, opt: str, tmp_path: Path) -> None:
    """OpenVPN runs as root and hands its variables to every program it starts."""
    config = _HEAD + f"setenv {opt}{name} /x\n".encode()
    (tmp_path / "t.conf").write_bytes(config)
    allowed = name in _HARMLESS
    assert _sidecar_runs(tmp_path / "t.conf") is allowed
    if allowed:
        assert _import(config).openvpn_config_content == config.decode()
    else:
        with pytest.raises(ValueError, match="line 4: OpenVPN 'setenv' must not set"):
            _import(config)


_KEY_TEXT = "mfkwewyhkozizj0cagyikoz"


@pytest.mark.parametrize(
    "line",
    [
        _KEY_TEXT, f"--{_KEY_TEXT}", _KEY_TEXT.upper(), f"{_KEY_TEXT}/+=", f"<{_KEY_TEXT}>",
        f"</{_KEY_TEXT}>", f"<{_KEY_TEXT}", f"setenv opt {_KEY_TEXT}", f"ca {_KEY_TEXT}",
        f'http-proxy "{_KEY_TEXT}', f"setenv {_KEY_TEXT}=",
    ],
)  # fmt: skip
def test_a_refusal_names_the_line_and_quotes_nothing(line: str) -> None:
    """A key whose first line was lost is read as directives, and up to 40 characters of it
    went into the answer and the log."""
    with pytest.raises(ValueError, match=r"OpenVPN config line 4: ") as refused:
        _import(_HEAD + line.encode() + b"\n")
    said = refused.value.errors()[0]["msg"]  # type: ignore[attr-defined]
    assert _KEY_TEXT not in said.lower()


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("up x", "line 4: Dangerous OpenVPN directive not allowed: up"),
        ("<ca>\nMIIB", "line 4: <ca> is not closed"),
        ("<connection>\nremote x 1", "line 4: <connection> is not closed"),
        ("</ca>", "line 4: </ca> cannot stand here"),
        ("<connection>\n<ca>", "line 5: <ca> cannot stand here"),
    ],
)
def test_a_refusal_says_what_is_wrong(text: str, said: str) -> None:
    """The page sends people to Connect to learn which line it is."""
    with pytest.raises(ValueError, match=re.escape(said)):
        _import(_HEAD + text.encode())


def _key_pair() -> tuple[bytes, bytes]:
    """A certificate and its key, made now."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "client")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(5)
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    pem = serialization.Encoding.PEM
    return cert.public_bytes(pem), key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _on_one_line(pem: bytes) -> bytes:
    first, *middle, last = pem.splitlines()
    return b"\n".join([first, b"".join(middle), last, b""])


_BEFORE_A_KEY = {
    "nothing": lambda pem: pem,
    "a-bag": lambda pem: _BAG.encode() + b"Key Attributes: <No Attributes>\n" + pem,
    "many-names": lambda pem: f"    {_NAMES}\n".encode() + pem,
    "all-on-one-line": _on_one_line,
}


@_needs_sh
@_needs_openvpn
@pytest.mark.parametrize("form", _BEFORE_A_KEY)
def test_openvpn_loads_a_key_in_the_forms_that_pass(form: str, tmp_path: Path) -> None:
    """Both checks refused all but the first form. Nothing listens on that port, so OpenVPN
    comes as far as the connection, which it tries once."""
    cert, key = (_BEFORE_A_KEY[form](pem) for pem in _key_pair())
    config = (
        b"client\ndev null\nproto tcp-client\nnobind\nremote 127.0.0.1 1\n"
        b"connect-retry-max 1\nconnect-timeout 1\n"
        b"<ca>\n" + cert + b"</ca>\n<cert>\n" + cert + b"</cert>\n<key>\n" + key + b"</key>\n"
    )
    (tmp_path / "t.conf").write_bytes(config)
    assert _sidecar_runs(tmp_path / "t.conf")
    assert _import(config).openvpn_config_content == config.decode()
    assert "times unsuccessful, exiting" in _openvpn_says(config, tmp_path)
