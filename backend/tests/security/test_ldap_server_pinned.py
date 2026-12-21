"""LDAP connects to the address it checked, and a bare host is checked too.

Security review 2026-12-12: the LDAP host was checked with one DNS answer and ldap3
connected with another (a name can resolve to an internal address by then), and a bare
host (``ldap.example``, no ``ldap://``) skipped the check, since ``urlparse`` finds no
host in it, while ldap3 connected to it anyway.
"""

from __future__ import annotations

import asyncio
import socket
from types import SimpleNamespace
from typing import Any

import ldap3
import pytest
from ldap3.core.exceptions import LDAPSocketOpenError

from app.services.sso import SSOService


@pytest.fixture
def resolves_to(monkeypatch: pytest.MonkeyPatch) -> Any:
    def _set(address: str) -> None:
        def _answer(port: Any) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 0))]

        async def _getaddrinfo(self: Any, host: str, port: Any, **_kw: Any) -> list[Any]:
            return _answer(port)

        def _sync_getaddrinfo(_host: str, port: Any, *_a: Any, **_k: Any) -> list[Any]:
            return _answer(port)

        monkeypatch.setattr(type(asyncio.get_running_loop()), "getaddrinfo", _getaddrinfo)
        # The host check resolves too (synchronously).
        monkeypatch.setattr(socket, "getaddrinfo", _sync_getaddrinfo)

    return _set


@pytest.fixture
def ldap_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The servers ldap3 is given; the connection itself is refused at once."""
    servers: list[dict[str, Any]] = []
    real_server = ldap3.Server

    def _server(host: str, *args: Any, **kwargs: Any) -> Any:
        servers.append({"host": host, **kwargs})
        return real_server(host, *args, **kwargs)

    def _connection(*_a: Any, **_k: Any) -> Any:
        raise LDAPSocketOpenError("not in a test")

    monkeypatch.setattr(ldap3, "Server", _server)
    monkeypatch.setattr(ldap3, "Connection", _connection)
    return servers


def _provider(url: str, *, tls: bool = False) -> Any:
    return SimpleNamespace(
        ldap_url=url, ldap_use_tls=tls, ldap_tls_ca_cert=None, ldap_bind_dn="cn=reader"
    )


@pytest.mark.parametrize("url", ["dir.example", "dir.example:389", "ldap://dir.example"])
async def test_a_host_resolving_to_loopback_is_refused_bare_or_not(
    resolves_to: Any, ldap_calls: list[dict[str, Any]], url: str
) -> None:
    resolves_to("127.0.0.1")
    result = await SSOService(None)._test_ldap(_provider(url))  # type: ignore[arg-type]
    assert result.success is False
    assert "LDAP host blocked" in result.message
    assert ldap_calls == []


async def test_ldap_connects_to_the_address_it_checked(
    resolves_to: Any, ldap_calls: list[dict[str, Any]]
) -> None:
    resolves_to("10.1.2.3")
    result = await SSOService(None)._test_ldap(  # type: ignore[arg-type]
        _provider("ldaps://dir.example:6360", tls=True)
    )
    assert result.success is False  # the fake connection refuses
    assert len(ldap_calls) == 1
    call = ldap_calls[0]
    assert (call["host"], call["port"], call["use_ssl"]) == ("10.1.2.3", 6360, True)
    # The certificate is still checked against the name, which is also the SNI.
    assert call["tls"].valid_names == ["dir.example"]
    assert call["tls"].sni == "dir.example"


async def test_a_bare_host_gets_the_default_port(
    resolves_to: Any, ldap_calls: list[dict[str, Any]]
) -> None:
    resolves_to("10.1.2.3")
    await SSOService(None)._test_ldap(_provider("dir.example"))  # type: ignore[arg-type]
    assert (ldap_calls[0]["host"], ldap_calls[0]["port"]) == ("10.1.2.3", 389)
