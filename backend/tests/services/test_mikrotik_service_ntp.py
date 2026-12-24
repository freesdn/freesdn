# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik service toggles and the NTP dialog reach the router, and FreeSDN's own API
service is never switched off.

Before 27.01, three things (lab CHR 7.25.2):

- A service toggle addressed by name (``www-ssl``, as the feature is documented) was sent
  as ``POST /ip/service/www-ssl/set``; RouterOS answers "no such command prefix". It sets a
  service only by its ``.id``, so a name is read first now.
- The System tab's NTP dialog sends ``primary-ntp`` / ``secondary-ntp``. A RouterOS with a
  ``servers`` list refused them ("unknown parameter primary-ntp"): the dialog never saved.
  The pair becomes the list there.
- Nothing refused switching off ``www-ssl`` (or ``www``), the service FreeSDN reaches the
  REST API through, or moving it to another port: only the console could undo that.

Recorded on the lab CHR in ``tests/adapters/test_mikrotik_system_write_cassette.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.exceptions import AdapterTimeoutError
from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService


def _client(*bodies: Any) -> tuple[MikroTikClient, AsyncMock]:
    """A client whose requests answer ``bodies`` in turn (200 each)."""
    c = MikroTikClient(host="192.0.2.1", username="u", password="p", port=80, use_ssl=False)
    responses = []
    for body in bodies:
        resp = MagicMock(status_code=200, text="x")
        resp.json.return_value = body
        responses.append(resp)
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(side_effect=responses)
    c._client = http
    return c, http.request


def _sent(request: AsyncMock) -> list[tuple[str, str, Any]]:
    return [
        (call.args[0], call.args[1].rsplit("/rest", 1)[-1], call.kwargs.get("json"))
        for call in request.await_args_list
    ]


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_a_service_named_is_set_by_its_id() -> None:
    c, request = _client({".id": "*0", "name": "telnet"}, [])
    await c.update_service("telnet", {"disabled": "true"}, force=True)
    assert _sent(request) == [
        ("GET", "/ip/service/telnet", None),
        ("POST", "/ip/service/set", {".id": "*0", "disabled": "true"}),
    ]


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_a_service_given_by_id_is_set_directly() -> None:
    c, request = _client([])
    await c.update_service("*0", {"disabled": "false"}, force=True)
    assert _sent(request) == [("POST", "/ip/service/set", {".id": "*0", "disabled": "false"})]


SERVERS_STYLE = {"enabled": "false", "mode": "unicast", "servers": ""}
PAIR_STYLE = {"enabled": "false", "primary-ntp": "0.0.0.0", "secondary-ntp": "0.0.0.0"}


@pytest.mark.parametrize(
    ("payload", "sent"),
    [
        ({"primary-ntp": "192.0.2.1", "secondary-ntp": ""}, {"servers": "192.0.2.1"}),
        (
            {"primary-ntp": "192.0.2.1", "secondary-ntp": "192.0.2.2"},
            {"servers": "192.0.2.1,192.0.2.2"},
        ),
        ({"primary-ntp": "", "secondary-ntp": ""}, {"servers": ""}),
        ({"primary-ntp": "192.0.2.1", "servers": "192.0.2.9"}, {"servers": "192.0.2.9"}),
    ],
    ids=["one", "two", "cleared", "servers-wins"],
)
@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_the_dialog_pair_becomes_the_server_list(
    payload: dict[str, Any], sent: dict[str, Any]
) -> None:
    c, request = _client(SERVERS_STYLE, [])
    await c.set_ntp_client(payload, force=True)
    assert _sent(request) == [
        ("GET", "/system/ntp/client", None),
        ("POST", "/system/ntp/client/set", sent),
    ]


@pytest.mark.parametrize(
    ("held", "payload", "servers"),
    [
        ("192.0.2.1,192.0.2.2", {"primary-ntp": "192.0.2.9"}, "192.0.2.9,192.0.2.2"),
        ("192.0.2.1,192.0.2.2", {"secondary-ntp": "192.0.2.9"}, "192.0.2.1,192.0.2.9"),
        ("192.0.2.1,192.0.2.2", {"secondary-ntp": ""}, "192.0.2.1"),
        ("192.0.2.1,b.example,c.example", {"primary-ntp": ""}, "b.example,c.example"),
        ("192.0.2.1", {"secondary-ntp": "192.0.2.9"}, "192.0.2.1,192.0.2.9"),
        ("", {"primary-ntp": "192.0.2.9"}, "192.0.2.9"),
    ],
)
@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_one_server_of_the_pair_leaves_the_others(
    held: str, payload: dict[str, Any], servers: str
) -> None:
    """E1074: a change with only the first server wrote a list of one, and the router lost
    its second."""
    c, request = _client({**SERVERS_STYLE, "servers": held}, [])
    await c.set_ntp_client(payload, force=True)
    assert _sent(request)[-1] == ("POST", "/system/ntp/client/set", {"servers": servers})


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_a_router_with_the_pair_gets_it_as_given() -> None:
    c, request = _client(PAIR_STYLE, [])
    payload = {"primary-ntp": "192.0.2.1", "secondary-ntp": ""}
    await c.set_ntp_client(payload, force=True)
    assert _sent(request)[-1] == ("POST", "/system/ntp/client/set", payload)


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_servers_alone_is_sent_without_a_read() -> None:
    c, request = _client([])
    await c.set_ntp_client({"servers": "192.0.2.1", "enabled": "true"}, force=True)
    assert _sent(request) == [
        ("POST", "/system/ntp/client/set", {"servers": "192.0.2.1", "enabled": "true"})
    ]


SERVICES = {
    "www-ssl": {
        ".id": "*6",
        "name": "www-ssl",
        "port": "443",
        "available-from": "",
        "vrf": "main",
        "certificate": "freesdn",
        "tls-version": "any",
    },
    "*6": {".id": "*6", "name": "www-ssl", "port": "443", "available-from": "", "vrf": "main"},
    "www": {".id": "*2", "name": "www", "port": "80", "available-from": "", "vrf": "main"},
    "telnet": {".id": "*0", "name": "telnet", "port": "23", "available-from": "", "vrf": "main"},
}


#: The fields the lab CHR lists. Its recordings mask what ``private-key`` says, which every
#: row has; the flags beside it (``authority``, ``trusted``) are "true" or "false".
CERTIFICATES: list[dict[str, Any]] = [
    {".id": "*1", "name": "freesdn", "common-name": "router", "private-key": "true"},
    {".id": "*2", "name": "renewed", "common-name": "router", "private-key": "true"},
    {".id": "*3", "name": "imported-ca", "common-name": "Office CA", "private-key": "false"},
]


class Router:
    def __init__(self, use_ssl: bool = True, verify_ssl: bool = True) -> None:
        self.use_ssl, self.verify_ssl = use_ssl, verify_ssl
        self.certificates: Any = CERTIFICATES
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def get_service(self, sid: str) -> dict[str, Any]:
        return SERVICES[sid]

    async def get_certificates(self) -> Any:
        if isinstance(self.certificates, Exception):
            raise self.certificates
        return self.certificates

    async def update_service(self, sid: str, data: dict[str, Any], *, force: bool = False) -> None:
        self.calls.append((sid, data))


async def _toggle(router: Router, target: str, payload: dict[str, Any]) -> None:
    svc = GatewayMikrotikSystemService.__new__(GatewayMikrotikSystemService)
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=router)  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.system.service_toggle",
        operation="update",
        payload=payload,
        target_id=target,
    )
    await svc.build_applier(change)(change)


@pytest.mark.parametrize(
    ("use_ssl", "target", "payload"),
    [
        (True, "www-ssl", {"disabled": "true"}),
        (True, "www-ssl", {"disabled": "yes"}),
        (True, "*6", {"disabled": True}),
        (True, "www-ssl", {"port": "8443"}),
        (True, "www-ssl", {"available-from": "192.0.2.0/24"}),
        (True, "www-ssl", {"vrf": "other"}),
        (True, "www-ssl", {"certificate": "renewed"}),
        (True, "www-ssl", {"tls-version": "only-1.2"}),
        (False, "www", {"disabled": "true"}),
    ],
    ids=[
        "off",
        "off-yes",
        "off-by-id",
        "port",
        "fenced-in",
        "vrf",
        "certificate",
        "tls",
        "http-www",
    ],
)
async def test_freesdns_own_api_service_is_never_cut(
    use_ssl: bool, target: str, payload: dict[str, Any]
) -> None:
    router = Router(use_ssl)
    with pytest.raises(HTTPException) as refused:
        await _toggle(router, target, payload)
    assert refused.value.status_code == 409
    assert "would cut FreeSDN off" in refused.value.detail
    assert router.calls == []


async def test_a_certificate_freesdn_does_not_check_can_be_changed() -> None:
    """Review of the www-ssl row: a renewal was refused too where any certificate will do.
    Without one there is no HTTPS at all."""
    router = Router(verify_ssl=False)
    await _toggle(router, "www-ssl", {"certificate": "renewed"})
    assert router.calls == [("www-ssl", {"certificate": "renewed"})]

    for change in ({"certificate": "none"}, {"certificate": "renewed", "tls-version": "only-1.2"}):
        with pytest.raises(HTTPException) as refused:
            await _toggle(router, "www-ssl", change)
        assert refused.value.status_code == 409
    assert len(router.calls) == 1


@pytest.mark.parametrize(
    ("wanted", "listed", "why"),
    [
        ("imported-ca", CERTIFICATES, "imported-ca, which has no private key"),
        ("*3", CERTIFICATES, "which has no private key"),
        ("gone", CERTIFICATES, "gone, which the router does not have"),
        ("renewed", [], "which the router does not have"),
    ],
    ids=["ca", "ca-by-id", "not-there", "none-there"],
)
async def test_a_certificate_https_cannot_use_is_refused(
    wanted: str, listed: Any, why: str
) -> None:
    """Review of dc4d29284: a certificate without its private key (an imported CA) was taken
    for ``www-ssl``. HTTPS fails with it, and FreeSDN is cut off."""
    router = Router(verify_ssl=False)
    router.certificates = listed
    with pytest.raises(HTTPException) as refused:
        await _toggle(router, "www-ssl", {"certificate": wanted})
    assert refused.value.status_code == 409
    assert why in refused.value.detail and "Nothing was changed" in refused.value.detail
    assert router.calls == []

    # Only for the service FreeSDN comes in by.
    http = Router(use_ssl=False)
    http.certificates = listed
    await _toggle(http, "www-ssl", {"certificate": wanted})
    assert http.calls == [("www-ssl", {"certificate": wanted})]


@pytest.mark.parametrize(
    "listed",
    [
        [{".id": "*2", "name": "renewed"}],
        [{".id": "*2", "name": "renewed", "private-key": "smart-card"}],
        MikroTikAPIError("HTTP 500", 500),
        AdapterTimeoutError("no answer"),
    ],
    ids=["no-field", "unknown-value", "error", "no-answer"],
)
async def test_a_certificate_the_router_does_not_tell_about_is_not_refused(listed: Any) -> None:
    """Not known to cut FreeSDN off is no refusal: it is asked about before the applier runs
    (``test_mikrotik_reach``), and the applier sends what was confirmed."""
    router = Router(verify_ssl=False)
    router.certificates = listed
    await _toggle(router, "www-ssl", {"certificate": "renewed"})
    assert router.calls == [("www-ssl", {"certificate": "renewed"})]

    # What surely cuts FreeSDN off in the same change is refused still.
    with pytest.raises(HTTPException) as refused:
        await _toggle(router, "www-ssl", {"certificate": "renewed", "tls-version": "only-1.2"})
    assert refused.value.status_code == 409 and len(router.calls) == 1


async def test_the_service_on_freesdns_own_port_is_never_cut() -> None:
    """E604: told by its port when its name is not one FreeSDN knows."""
    router = Router(use_ssl=True)
    router.port = 23
    with pytest.raises(HTTPException) as refused:
        await _toggle(router, "telnet", {"disabled": "true"})
    assert refused.value.status_code == 409 and router.calls == []


async def test_other_services_and_unchanged_values_are_left_alone() -> None:
    router = Router(use_ssl=True)
    await _toggle(router, "telnet", {"disabled": "true"})
    await _toggle(router, "www", {"disabled": "true"})  # FreeSDN talks HTTPS here
    same = {"port": "443", "certificate": "freesdn", "tls-version": "any"}
    await _toggle(router, "www-ssl", {"disabled": "false", **same})
    assert [sid for sid, _ in router.calls] == ["telnet", "www", "www-ssl"]
