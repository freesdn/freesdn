"""Ollama's private-host rule holds on every connection, not only when the address is saved.

Security review 2026-12-12: ``AI_OLLAMA_ALLOW_PRIVATE_HOSTS`` was checked when an
Ollama address was saved; the client itself then connected under the device policy,
which lets private addresses and loopback through. A name that resolved to a public
address when saved and to an internal service later reached it.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import httpx
import pytest

from app.core import http_client
from app.core.config import settings
from app.modules.ai.providers.ollama import OllamaProvider


@pytest.mark.parametrize(
    "ip,allow_loopback,public_only,refused",
    [
        ("10.20.30.40", False, False, False),  # device policy: RFC 1918 is on-prem gear
        ("10.20.30.40", False, True, True),
        ("192.168.1.5", False, True, True),
        ("127.0.0.1", True, False, False),
        ("127.0.0.1", True, True, True),  # public_only wins over allow_loopback
        ("::1", False, True, True),
        ("169.254.169.254", True, False, True),  # metadata: always
        ("8.8.8.8", False, True, False),
    ],
)
def test_public_only_refuses_private_loopback_and_reserved(
    ip: str, allow_loopback: bool, public_only: bool, refused: bool
) -> None:
    assert (
        http_client._refused(ip, allow_loopback=allow_loopback, public_only=public_only) is refused
    )


@pytest.fixture
def resolves_to(monkeypatch: pytest.MonkeyPatch) -> Any:
    def _set(address: str) -> None:
        async def _getaddrinfo(self: Any, host: str, port: Any, **_kw: Any) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 0))]

        monkeypatch.setattr(
            type(asyncio.get_running_loop()), "getaddrinfo", _getaddrinfo, raising=True
        )

    return _set


async def test_a_name_is_checked_when_it_is_used(resolves_to: Any) -> None:
    resolves_to("10.20.30.40")
    assert await http_client.checked_addresses("ollama.example", 11434) == ["10.20.30.40"]
    with pytest.raises(OSError, match="does not connect to"):
        await http_client.checked_addresses("ollama.example", 11434, public_only=True)


async def test_ollama_refuses_a_name_now_resolving_to_a_private_address(
    monkeypatch: pytest.MonkeyPatch, resolves_to: Any
) -> None:
    monkeypatch.setattr(settings, "AI_OLLAMA_ALLOW_PRIVATE_HOSTS", False)
    resolves_to("10.20.30.40")  # public when saved, an internal service now
    async with OllamaProvider(base_url="http://ollama.example:11434") as provider:
        with pytest.raises(httpx.ConnectError, match="does not connect to"):
            await provider._client.get("/api/tags")


def test_ollama_with_private_hosts_allowed_keeps_the_device_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "AI_OLLAMA_ALLOW_PRIVATE_HOSTS", True)
    transport = OllamaProvider(base_url="http://10.20.30.40:11434")._client._transport
    assert (transport._allow_loopback, transport._public_only) == (True, False)
    monkeypatch.setattr(settings, "AI_OLLAMA_ALLOW_PRIVATE_HOSTS", False)
    transport = OllamaProvider(base_url="http://ollama.example")._client._transport
    assert (transport._allow_loopback, transport._public_only) == (False, True)
