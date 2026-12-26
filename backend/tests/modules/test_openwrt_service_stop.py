# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Stopping a service of an OpenWrt does not lock FreeSDN out or open the router (E1484).

A stop of uhttpd, of rpcd or of the network ended FreeSDN's own way to the router, with no
way to start it again from here; a stop of the firewall left the router without rules.
All were sent as asked, where OPNsense's lockout asks first.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.exceptions import AdapterConfirmationRequiredError
from app.adapters.openwrt.adapter import OpenWRTAdapter
from tests.modules.test_gateway_writes_staged import _actions, gw, mode  # noqa: F401


def _openwrt() -> tuple[OpenWRTAdapter, MagicMock]:
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    api = MagicMock()
    api.stop_service = AsyncMock(return_value={})
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize("service", ["uhttpd", "rpcd", "network"])
async def test_a_service_freesdn_comes_in_by_is_not_stopped(service: str) -> None:
    adapter, api = _openwrt()

    result = await adapter.stop_service(service)

    assert not result.success and result.error_code == "SERVICE_NOT_ALLOWED"
    assert "FreeSDN's own connection" in result.error and "Nothing was sent" in result.error
    api.stop_service.assert_not_awaited()


@pytest.mark.parametrize("service", ["dnsmasq", "sqm", "firewall", "dropbear"])
async def test_the_others_are_stopped(service: str) -> None:
    adapter, api = _openwrt()

    assert (await adapter.stop_service(service)).success
    api.stop_service.assert_awaited_once_with(service)


@pytest.mark.parametrize(
    ("service", "why"), [("firewall", "no rules"), ("dropbear", "over SSH")]
)
async def test_a_stop_that_opens_or_closes_the_router_is_asked(
    db_session: Any,
    gw: Any,  # noqa: F811
    mode: Any,  # noqa: F811
    service: str,
    why: str,
) -> None:
    gw.row.vendor = "openwrt"
    await db_session.commit()
    about = (gw.row.id, gw.org.id, service, "stop")

    with pytest.raises(AdapterConfirmationRequiredError, match=why) as asked:
        await gw.svc.control_live_service(*about)

    assert asked.value.confirm_with == "confirm_cut_off"
    assert gw.box.calls == [] and await _actions(db_session) == []

    await gw.svc.control_live_service(*about, confirm_cut_off=True)

    assert [name for name, _args, _kw in gw.box.calls] == ["stop_service"]
    (record,) = await _actions(db_session)
    assert record.new_state["parameters"] == {"service": service, "confirm_cut_off": True}


@pytest.mark.parametrize(
    ("vendor", "service", "verb"),
    [
        ("openwrt", "firewall", "restart"),
        ("openwrt", "dnsmasq", "stop"),
        ("pfsense", "firewall", "stop"),
    ],
)
async def test_nothing_else_is_asked(
    db_session: Any,
    gw: Any,  # noqa: F811
    mode: Any,  # noqa: F811
    vendor: str,
    service: str,
    verb: str,
) -> None:
    gw.row.vendor = vendor
    await db_session.commit()

    await gw.svc.control_live_service(gw.row.id, gw.org.id, service, verb)

    assert [name for name, _args, _kw in gw.box.calls] == [f"{verb}_service"]
