# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A pfSense object named in a way that names none is the caller's mistake (E1711).

A VLAN change with the tag 5000 was answered 502, as if the firewall had failed. Nothing is
sent for such a name, so the answer is a 422 with the reason.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from app.adapters.exceptions import AdapterError
from app.adapters.pfsense.client import PfSenseClient
from app.api.v1.endpoints import adapter_pfsense_interfaces as routes
from app.main import app
from app.models.staging import AdapterPendingChange
from tests.api.test_direct_writes_are_staged import mode, world  # noqa: F401


async def _answer(error: AdapterError) -> tuple[int, Any]:
    """What the application answers for ``error``."""
    request = SimpleNamespace(state=SimpleNamespace(request_id="r-1"))
    response = await app.exception_handlers[AdapterError](request, error)
    return response.status_code, json.loads(response.body)["error"]["message"]


@pytest.mark.parametrize("operation", ["update", "delete"])
async def test_a_vlan_change_with_a_bad_tag_is_a_wrong_input(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    """The change is refused when it is staged, and is not left pending."""
    world.ctrl.controller_type = "pfsense"
    await db_session.commit()
    client = PfSenseClient(host="192.0.2.1", api_key="k", api_secret="s", port=443)
    service = routes.GatewayPfsenseInterfacesService
    monkeypatch.setattr(service, "_get_client", AsyncMock(return_value=client))

    with pytest.raises(AdapterError) as refused:
        await routes.stage_pfsense_interfaces_change(
            world.ctrl.id,
            "pfsense.interfaces.vlan",
            operation,
            routes.PendingChangeRequest(target_id="5000", payload={"descr": "x"}),
            user=world.user,
            session=db_session,
        )

    status, message = await _answer(refused.value)
    assert status == 422
    assert "addressed by its tag (1-4094)" in message
    assert (await db_session.execute(select(AdapterPendingChange))).scalars().all() == []


@pytest.mark.parametrize(
    ("method", "args"),
    [
        ("update_vlan", ("igb0.5000", {})),
        ("delete_vlan", (0,)),
        ("delete_dhcp_static_mapping", ("not-a-mac",)),
        ("delete_dns_host_override", ("www",)),
        ("delete_firewall_rule", (-1,)),
    ],
)
async def test_every_reference_that_names_nothing_is_a_wrong_input(
    monkeypatch: pytest.MonkeyPatch, method: str, args: tuple[Any, ...]
) -> None:
    client = PfSenseClient(host="192.0.2.1", api_key="k", api_secret="s", port=443)
    send = AsyncMock(side_effect=AssertionError("nothing may be sent"))
    monkeypatch.setattr(client, "_request", send)

    with pytest.raises(AdapterError) as refused:
        await getattr(client, method)(*args, force=True)

    assert (await _answer(refused.value))[0] == 422
    send.assert_not_awaited()
