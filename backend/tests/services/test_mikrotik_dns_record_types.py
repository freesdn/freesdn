# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik static DNS record is created with the field its type carries.

The DNS tab offers A, AAAA, CNAME and TXT records. Until 27.01 the applier refused every
create without an ``address`` and the client always sent one, so a CNAME or a TXT record
from the tab was refused every time. Recorded on the lab CHR in
``tests/adapters/test_mikrotik_l3_write_cassette.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.mikrotik.client import MikroTikClient
from app.services.adapter_mikrotik_dns import GatewayMikrotikDNSService


def _service(client: Any) -> GatewayMikrotikDNSService:
    svc = GatewayMikrotikDNSService.__new__(GatewayMikrotikDNSService)
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]
    return svc


async def _create(client: Any, payload: dict[str, Any]) -> Any:
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.dns.static",
        operation="create",
        payload=payload,
        target_id=None,
    )
    return await _service(client).build_applier(change)(change)


def _body(put: AsyncMock) -> dict[str, Any]:
    path, body = put.await_args.args
    assert path == "/ip/dns/static"
    assert put.await_args.kwargs == {"force": True}
    return dict(body)


@pytest.fixture
def client() -> MikroTikClient:
    c = MikroTikClient.__new__(MikroTikClient)
    c.put = AsyncMock(return_value={"ret": "*1"})  # type: ignore[method-assign]
    return c


@pytest.mark.parametrize(
    ("payload", "sent"),
    [
        (
            {"name": "c.example", "type": "CNAME", "cname": "a.example", "comment": "x"},
            {"name": "c.example", "type": "CNAME", "cname": "a.example", "comment": "x"},
        ),
        (
            {"name": "t.example", "type": "TXT", "text": "hello"},
            {"name": "t.example", "type": "TXT", "text": "hello"},
        ),
        (
            {"name": "a.example", "type": "A", "address": "192.0.2.5", "ttl": "1h"},
            {"name": "a.example", "type": "A", "address": "192.0.2.5", "ttl": "1h"},
        ),
        (
            {"name": "v6.example", "type": "AAAA", "address": "2001:db8::5"},
            {"name": "v6.example", "type": "AAAA", "address": "2001:db8::5"},
        ),
        # No type is an A record, as on RouterOS.
        (
            {"name": "a.example", "address": "192.0.2.5"},
            {"name": "a.example", "address": "192.0.2.5"},
        ),
        # Types the tab does not offer are left to RouterOS to check.
        (
            {"name": "f.example", "type": "FWD", "forward-to": "192.0.2.53"},
            {"name": "f.example", "type": "FWD", "forward-to": "192.0.2.53"},
        ),
    ],
    ids=["cname", "txt", "a", "aaaa", "no-type", "fwd"],
)
async def test_each_record_type_reaches_the_router_with_its_own_field(
    client: MikroTikClient, payload: dict[str, Any], sent: dict[str, Any]
) -> None:
    await _create(client, payload)
    assert _body(client.put) == sent  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("payload", "missing"),
    [
        ({"name": "c.example", "type": "CNAME", "address": "192.0.2.5"}, "cname"),
        ({"name": "t.example", "type": "TXT"}, "text"),
        ({"name": "a.example", "type": "A", "cname": "x.example"}, "address"),
        ({"name": "a.example"}, "address"),
        ({"name": "v6.example", "type": "aaaa"}, "address"),
        ({"type": "CNAME", "cname": "a.example"}, "cname"),
    ],
    ids=[
        "cname-without-target",
        "txt-without-text",
        "a-without-address",
        "bare",
        "aaaa",
        "no-name",
    ],
)
async def test_a_record_without_its_value_is_refused_before_the_router(
    client: MikroTikClient, payload: dict[str, Any], missing: str
) -> None:
    with pytest.raises(HTTPException) as refused:
        await _create(client, payload)
    assert refused.value.status_code == 400
    assert missing in refused.value.detail
    client.put.assert_not_awaited()  # type: ignore[attr-defined]


async def test_the_client_sends_an_address_only_when_there_is_one(
    client: MikroTikClient,
) -> None:
    await client.add_dns_static_entry("c.example", None, force=True, type="CNAME", cname="a")
    assert _body(client.put) == {"name": "c.example", "type": "CNAME", "cname": "a"}  # type: ignore[arg-type]
    await client.add_dns_static_entry("a.example", "192.0.2.5", force=True)
    assert _body(client.put) == {"name": "a.example", "address": "192.0.2.5"}  # type: ignore[arg-type]
