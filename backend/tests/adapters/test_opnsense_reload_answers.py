# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OPNsense service reload is done only when OPNsense says ok:
its answer was not read, and a change saved and not loaded
said done."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError

RELOADS = [
    "apply_dns_changes",
    "apply_ipsec_changes",
    "apply_route_changes",
    "apply_cron_changes",
    "apply_vlan_changes",
    "apply_kea_changes",
    "reconfigure_dnsmasq",
]


def _box() -> OPNsenseAdapter:
    return OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")


@pytest.mark.parametrize("reload", RELOADS)
@pytest.mark.parametrize("answer", [{"status": "failed"}, {}, {"status": "pending"}])
async def test_a_reload_opnsense_did_not_confirm_is_not_done(reload, answer) -> None:
    box = _box()
    box._api.post = AsyncMock(return_value=answer)  # type: ignore[method-assign]

    with pytest.raises(OPNsenseAPIError):
        await getattr(box._api, reload)(force=True)


@pytest.mark.parametrize("reload", RELOADS)
@pytest.mark.parametrize("answer", [{"status": "ok"}, {"result": "ok"}, {"status": "OK\n\n"}])
async def test_a_reload_opnsense_confirmed_is_done(reload, answer) -> None:
    box = _box()
    box._api.post = AsyncMock(return_value=answer)  # type: ignore[method-assign]

    assert await getattr(box._api, reload)(force=True) == answer


async def test_a_dhcp_reload_reads_each_server_it_loads() -> None:
    box = _box()
    box._api._dhcp_state_26 = AsyncMock(return_value={"dnsmasq_on": True, "kea_on": True})  # type: ignore[method-assign]
    box._api.post = AsyncMock(side_effect=[{"status": "ok"}, {"status": "failed"}])  # type: ignore[method-assign]

    with pytest.raises(OPNsenseAPIError, match="Kea"):
        await box._api.apply_dhcp_changes(force=True)


async def test_two_dhcp_refusals_each_name_their_server() -> None:
    box = _box()
    box._api._dhcp_state_26 = AsyncMock(return_value={"dnsmasq_on": True, "kea_on": True})  # type: ignore[method-assign]
    box._api.post = AsyncMock(return_value={"status": "failed"})  # type: ignore[method-assign]

    with pytest.raises(OPNsenseAPIError, match=r"^dnsmasq: .*; kea: "):
        await box._api.apply_dhcp_changes(force=True)


async def test_a_dhcp_server_is_loaded_whatever_the_other_answered() -> None:
    """a refused Dnsmasq reload left Kea unloaded."""
    box = _box()
    box._api._dhcp_state_26 = AsyncMock(return_value={"dnsmasq_on": True, "kea_on": True})  # type: ignore[method-assign]
    box._api.post = AsyncMock(side_effect=[{"status": "failed"}, {"status": "ok"}])  # type: ignore[method-assign]

    with pytest.raises(OPNsenseAPIError, match="Dnsmasq"):
        await box._api.apply_dhcp_changes(force=True)

    assert [c.args[0] for c in box._api.post.await_args_list] == [
        "/api/dnsmasq/service/reconfigure",
        "/api/kea/service/reconfigure",
    ]


@pytest.mark.parametrize(
    ("write", "saves", "args"),
    [
        ("create_dns_override", "add_dns_override", ({"hostname": "h", "domain": "lab"},)),
        ("create_static_route", "add_static_route", ({"network": "10.9.0.0/24"},)),
        (
            "create_dns_domain_override",
            "add_dns_domain_override",
            ({"domain": "lab", "server": "10.0.0.1"},),
        ),
    ],
)
async def test_a_change_saved_and_not_loaded_is_an_unknown_outcome(write, saves, args) -> None:
    box = _box()
    setattr(box._api, saves, AsyncMock(return_value={"result": "saved", "uuid": "u1"}))
    box._api.post = AsyncMock(return_value={"status": "failed"})  # type: ignore[method-assign]

    result = await getattr(box, write)(*args)

    assert result.success is False
    assert result.error_code == OUTCOME_UNKNOWN
    assert "did not confirm loading" in (result.error or "")
