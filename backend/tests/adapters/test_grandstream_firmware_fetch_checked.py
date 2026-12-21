# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The Grandstream firmware download goes only to a checked address (N5, 27.01).

``firmware_upgrade`` downloads the blob to verify its checksum before the phone
is told to fetch it. With the userspace overlay the download went through the
overlay SOCKS proxy with no address check: the proxy was handed the URL's host
as it was, so a firmware URL at a cloud metadata address, or at a name that
resolves to loopback, was fetched. It now goes through ``build_async_client``:
the host is resolved and checked here, and the proxy is asked for the checked
address. A stand-in SOCKS5 proxy on loopback records what it is asked for.
"""

from __future__ import annotations

import asyncio
import ipaddress
import struct

import pytest

from app.adapters.grandstream import adapter as gs_adapter
from app.adapters.grandstream.adapter import GrandstreamAdapter
from app.core import http_client

MAC = "00:0b:82:aa:bb:cc"
SHA = "0" * 64


class _Socks5:
    """Answers the SOCKS5 greeting, records the CONNECT destination, refuses it."""

    def __init__(self) -> None:
        self.connections = 0
        self.asked: list[str] = []
        self.port = 0
        self._server: asyncio.Server | None = None

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            greeting = await reader.readexactly(2)
            await reader.readexactly(greeting[1])
            writer.write(b"\x05\x00")
            await writer.drain()
            _version, _command, _reserved, kind = await reader.readexactly(4)
            if kind == 1:
                host = str(ipaddress.IPv4Address(await reader.readexactly(4)))
            elif kind == 4:
                host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
            else:
                size = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(size)).decode()
            (port,) = struct.unpack("!H", await reader.readexactly(2))
            self.asked.append(f"{host}:{port}")
            writer.write(b"\x05\x05\x00\x01" + bytes(6))  # connection refused
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def start(self) -> _Socks5:
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()


@pytest.fixture
async def overlay(monkeypatch):
    proxy = await _Socks5().start()
    url = f"socks5://127.0.0.1:{proxy.port}"
    monkeypatch.setattr(http_client, "overlay_socks_proxy", lambda: url)
    # Before the fix the adapter read the overlay switch through its own import.
    monkeypatch.setattr(gs_adapter, "overlay_socks_proxy", lambda: url, raising=False)
    try:
        yield proxy
    finally:
        await proxy.stop()


def _adapter() -> GrandstreamAdapter:
    return GrandstreamAdapter(host="192.168.0.2", username="admin", password="x", read_only=False)


@pytest.mark.parametrize(
    "url",
    [
        "https://169.254.169.254/latest/fw.bin",
        "https://localhost/fw.bin",
        "https://[::ffff:127.0.0.1]/fw.bin",
    ],
)
async def test_the_overlay_proxy_is_never_asked_for_a_refused_address(overlay, url) -> None:
    result = await _adapter().firmware_upgrade(MAC, url, SHA)
    assert not result.success
    assert "Firmware download failed" in (result.error or "")
    assert overlay.connections == 0 and overlay.asked == []


async def test_the_overlay_proxy_is_asked_for_the_checked_address(overlay, monkeypatch) -> None:
    async def checked_addresses(host, port, *, allow_loopback=False, public_only=False):
        assert host == "fw.example.test" and port == 443
        return ["10.0.0.7"]

    monkeypatch.setattr(http_client, "checked_addresses", checked_addresses)
    result = await _adapter().firmware_upgrade(MAC, "https://fw.example.test/fw.bin", SHA)
    assert not result.success
    assert overlay.asked == ["10.0.0.7:443"]
