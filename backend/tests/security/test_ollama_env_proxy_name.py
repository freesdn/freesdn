"""A client that reaches public addresses only sends no host name through an environment proxy.

E35 (security review F3): with ``AI_OLLAMA_ALLOW_PRIVATE_HOSTS`` off the Ollama client is
built ``public_only``. Its address check ran here, then an HTTP(S)_PROXY from the
environment was asked for the NAME and resolved it on its own network, so a name that
resolves differently there (or rebinds) reached a private address after all. httpcore's
CONNECT tunnel checks TLS against the host it asks the proxy for, so a name cannot be
pinned through it: such a request is refused before the proxy is asked. An address
still goes through the proxy, checked; device clients keep sending names to it.

A local fake proxy records each request line it is sent.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from app.core import http_client
from app.core.config import settings
from app.modules.ai.providers.ollama import OllamaProvider

_PROXY_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


class _FakeProxy:
    """Answers a forwarded request with an empty model list and refuses a tunnel."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            writer.close()
            return
        line = head.split(b"\r\n", 1)[0].decode("latin-1")
        self.lines.append(line)
        if line.startswith("CONNECT "):
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        else:
            body = b'{"models": []}'
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Content-Length: %d\r\nConnection: close\r\n\r\n%b" % (len(body), body)
            )
        await writer.drain()
        writer.close()


@pytest.fixture
async def proxy(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_FakeProxy]:
    fake = _FakeProxy()
    server = await asyncio.start_server(fake.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    for name in _PROXY_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{port}")

    loop = asyncio.get_running_loop()
    real = loop.getaddrinfo

    async def resolve(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        if host == "ollama.example":  # a public address on this side
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port or 0))]
        return await real(host, port, *args, **kwargs)

    monkeypatch.setattr(loop, "getaddrinfo", resolve)
    try:
        yield fake
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize(
    "url", ["http://ollama.example:11434/api/tags", "https://ollama.example/api/tags"]
)
async def test_a_public_only_client_sends_no_name_to_the_proxy(proxy: _FakeProxy, url: str) -> None:
    client = http_client.build_async_client(public_only=True, timeout=5.0)
    try:
        with pytest.raises(httpx.ConnectError, match="not sent through the environment proxy"):
            await client.get(url)
    finally:
        await client.aclose()
    assert proxy.lines == []  # the proxy was never asked for the name


async def test_a_public_only_client_still_sends_an_address_through_the_proxy(
    proxy: _FakeProxy,
) -> None:
    client = http_client.build_async_client(public_only=True, timeout=5.0)
    try:
        response = await client.get("http://8.8.8.8:11434/api/tags")
        assert response.status_code == 200
        with pytest.raises(httpx.ConnectError, match="refused"):
            await client.get("http://10.20.30.40:11434/api/tags")
    finally:
        await client.aclose()
    assert proxy.lines == ["GET http://8.8.8.8:11434/api/tags HTTP/1.1"]


async def test_a_host_in_no_proxy_goes_direct_to_the_checked_address(
    proxy: _FakeProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NO_PROXY", "ollama.example")
    client = http_client.build_async_client(public_only=True, timeout=5.0)
    try:
        transport = client._transport_for_url(httpx.URL("http://ollama.example:11434/"))
        assert isinstance(transport, http_client._CheckedHostTransport)
        assert transport._public_only is True
    finally:
        await client.aclose()


async def test_a_device_client_still_sends_the_name_to_the_proxy(proxy: _FakeProxy) -> None:
    client = http_client.build_async_client(timeout=5.0)
    try:
        response = await client.get("http://ollama.example:11434/api/tags")
    finally:
        await client.aclose()
    assert response.status_code == 200
    assert proxy.lines == ["GET http://ollama.example:11434/api/tags HTTP/1.1"]


async def test_ollama_with_private_hosts_off_refuses_a_name_behind_a_proxy(
    proxy: _FakeProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "AI_OLLAMA_ALLOW_PRIVATE_HOSTS", False)
    async with OllamaProvider(base_url="http://ollama.example:11434") as provider:
        with pytest.raises(httpx.ConnectError, match="not sent through the environment proxy"):
            await provider._client.get("/api/tags")
        assert await provider.test_connection() is False
    assert proxy.lines == []


async def test_ollama_with_private_hosts_allowed_lets_the_proxy_resolve(
    proxy: _FakeProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "AI_OLLAMA_ALLOW_PRIVATE_HOSTS", True)
    async with OllamaProvider(base_url="http://ollama.example:11434") as provider:
        assert await provider.test_connection() is True
    assert proxy.lines == ["GET http://ollama.example:11434/api/tags HTTP/1.1"]
