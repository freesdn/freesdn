# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Each adapter's own client meets a real self-signed certificate (SORT E88).

The certificate check is on and the server is real, so this is what an operator sees who
turned it on for a device that made its own certificate: the reason, not a hidden text and
not only the name of an error class. (Grandstream phones have no such check to turn on.)
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import ssl
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.hikvision.adapter import HikvisionAdapter
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.unifi.adapter import UniFiAdapter
from app.core.url_secrets import reply_text

_NAMED = "The TLS certificate was not accepted (it is self-signed)."


@pytest.fixture
async def port(tmp_path: Path) -> AsyncIterator[int]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fsdn-test")])
    here = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([here]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path / "device.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)

    async def _close(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await asyncio.start_server(_close, "127.0.0.1", 0, ssl=context)
    yield server.sockets[0].getsockname()[1]
    server.close()


@pytest.fixture(autouse=True)
def _loopback_is_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The guard against private targets refuses 127.0.0.1, where this server is."""
    for name, module in list(sys.modules.items()):
        if name.startswith("app.") and hasattr(module, "is_ssrf_blocked_ip"):
            monkeypatch.setattr(module, "is_ssrf_blocked_ip", lambda _ip: False)
        if name.startswith("app.adapters.unifi") and hasattr(module, "validate_controller_host"):
            monkeypatch.setattr(module, "validate_controller_host", lambda host, **_kw: host)
    monkeypatch.setattr("app.core.security_utils.resolve_and_pin_host", lambda host, **_kw: host)
    monkeypatch.setattr(
        "app.adapters.hikvision.adapter._validate_host_not_ssrf", lambda host, **_kw: host
    )


def _adapter(vendor: str, port: int) -> Any:
    who = ("127.0.0.1", "admin", "not-used")
    match vendor:
        case "omada":
            return OmadaAdapter(*who, port=port, verify_ssl=True)
        case "opnsense":
            return OPNsenseAdapter(*who, port=port, verify_ssl=True)
        case "pfsense":
            return PfSenseAdapter(*who, port=port, verify_ssl=True)
        case "mikrotik":
            return MikroTikAdapter(*who, port=port, use_ssl=True, verify_ssl=True)
        case "proxmox":
            return ProxmoxAdapter(*who, port=port, verify_ssl=True)
        case "hikvision":
            return HikvisionAdapter(f"https://127.0.0.1:{port}", *who[1:], verify_ssl=True)
        case "unifi":
            return UniFiAdapter(*who, port=port, verify_ssl=True)
        case "openwrt":
            return OpenWRTAdapter(*who, port=port, verify_ssl=True)
        case "truenas":
            return TrueNASAdapter(*who, port=port, verify_ssl=True)
        case "freepbx":
            return FreePBXAdapter(*who, web_port=port, verify_ssl=True)
    raise AssertionError(vendor)


@pytest.mark.parametrize(
    "vendor",
    [
        "omada",
        "opnsense",
        "pfsense",
        "mikrotik",
        "proxmox",
        "hikvision",
        "unifi",
        "openwrt",
        "truenas",
        "freepbx",
    ],
)
async def test_the_connection_test_says_why(vendor: str, port: int) -> None:
    result = await _adapter(vendor, port).test_connection()

    assert not result.success
    assert _NAMED in reply_text(result.error), f"{vendor}: {result.error!r} {result.data!r}"
