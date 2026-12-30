# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OpenWrt write whose reload the router refused says "saved, not loaded" (G10-10).

The client answers a refused ``network reload`` or ``dnsmasq`` restart with a
``reload_skipped`` answer instead of raising: the change is committed by then. The
writes ignored that answer and said the change was made while the router went on
running the old configuration. They stay a success (the
change is saved, and its undo removes it) and now say it is not loaded yet.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.base import AdapterResult
from app.adapters.openwrt.adapter import OpenWRTAdapter, _reports_unloaded

REFUSED = {"reload_skipped": True, "reason": "Access denied"}


def _adapter(*, network: Any = None, dnsmasq: Any = None) -> tuple[OpenWRTAdapter, AsyncMock]:
    adapter = OpenWRTAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.uci_add.return_value = "cfg0a1b2c"
    api.uci_get_all.return_value = {"lan": {".type": "interface"}}
    api.reload_network.return_value = network if network is not None else {}
    api.restart_service.return_value = dnsmasq if dnsmasq is not None else {}
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_a_route_whose_network_reload_was_refused_says_so() -> None:
    adapter, api = _adapter(network=REFUSED)
    result = await adapter.create_static_route({"network": "10.9.0.0/24", "gateway": "10.0.0.1"})
    assert result.success  # committed: its undo removes it
    api.uci_commit.assert_awaited_with("network")
    assert result.message == (
        "Static route created. Saved on the router, but the network was not reloaded "
        "(Access denied): it takes effect at the next reload"
    )
    # The section name the write answered stays as it is (an undo reads it).
    assert result.data == "cfg0a1b2c"


async def test_a_dhcp_mapping_whose_dnsmasq_restart_was_refused_says_so() -> None:
    adapter, _api = _adapter(dnsmasq=REFUSED)
    result = await adapter.create_dhcp_static_mapping(
        {"mac_address": "aa:bb:cc:dd:ee:ff", "ip_address": "10.0.0.50", "hostname": "cam"}
    )
    assert result.success
    assert "dnsmasq was not reloaded (Access denied)" in (result.message or "")


class _Nested(OpenWRTAdapter):
    """Two writes, one calling the other, each reloading: the outer one answers."""

    @_reports_unloaded
    async def inner(self) -> AdapterResult:
        await self._reload("network")
        return AdapterResult.ok(data={"id": "in"}, message="Inner done")

    @_reports_unloaded
    async def outer(self) -> AdapterResult:
        await self.inner()
        await self._reload("dnsmasq")
        return AdapterResult.ok(data={"id": "out"}, message="Outer done")


async def test_the_outermost_write_answers_for_every_refused_reload() -> None:
    adapter = _Nested(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.reload_network.return_value = REFUSED
    api.restart_service.return_value = {"reload_skipped": True, "reason": "timeout"}
    adapter._api = api  # type: ignore[assignment]
    result = await adapter.outer()
    assert result.success
    assert result.data == {
        "id": "out",
        "loaded": False,
        "not_loaded": [
            "the network was not reloaded (Access denied)",
            "dnsmasq was not reloaded (timeout)",
        ],
    }
    assert result.message is not None and result.message.startswith("Outer done. Saved")


@pytest.mark.parametrize("answer", [{}, {"ok": True}, None])
async def test_a_reload_the_router_took_adds_nothing(answer: Any) -> None:
    adapter, _api = _adapter(network=answer if answer is not None else {})
    result = await adapter.create_static_route({"network": "10.9.0.0/24", "gateway": "10.0.0.1"})
    assert result.success and result.message == "Static route created"
    assert "loaded" not in (result.data if isinstance(result.data, dict) else {})


async def test_a_write_that_failed_is_left_as_it_is() -> None:
    adapter, api = _adapter(network=REFUSED)
    api.uci_commit.side_effect = RuntimeError("commit failed")
    result = await adapter.create_static_route({"network": "10.9.0.0/24", "gateway": "10.0.0.1"})
    assert not result.success and "Saved on the router" not in (result.message or "")


async def test_a_write_after_a_refused_one_starts_clean() -> None:
    adapter, api = _adapter(network=REFUSED)
    await adapter.create_static_route({"network": "10.9.0.0/24", "gateway": "10.0.0.1"})
    api.reload_network.return_value = {}
    result = await adapter.create_static_route({"network": "10.8.0.0/24", "gateway": "10.0.0.1"})
    assert result.message == "Static route created"


@pytest.mark.parametrize(
    ("write", "args"),
    [
        ("update_dhcp_static_mapping", ({"ip_address": "10.0.0.51"},)),
        ("delete_dhcp_static_mapping", ()),
        ("update_dns_override", ({"hostname": "cam", "domain": "lab", "server": "10.0.0.51"},)),
        ("delete_dns_override", ()),
    ],
)
async def test_a_dhcp_or_dns_update_or_delete_whose_restart_was_refused_says_so(
    write: str, args: tuple[Any, ...]
) -> None:
    """The generic update and delete helpers restarted dnsmasq and dropped its answer:
    a deleted DNS override went on answering while FreeSDN said it was deleted.
    """
    adapter, api = _adapter(dnsmasq=REFUSED)
    # The row, until it is deleted: a delete looks whether it is gone (E1596).
    held = {"cfg01": {".type": "host" if "static" in write else "domain"}}
    api.uci_get_all.side_effect = lambda _config: {n: dict(s) for n, s in held.items()}
    api.uci_delete.side_effect = lambda _config, name: held.pop(name) and None
    result = await getattr(adapter, write)("id-1", *args, uci_name="cfg01")
    assert result.success, result.error
    api.restart_service.assert_awaited_with("dnsmasq")
    assert result.message is not None
    assert result.message.endswith(
        "Saved on the router, but dnsmasq was not reloaded (Access denied): it takes "
        "effect at the next reload"
    )
    assert result.data == {
        "uci_name": "cfg01",
        "loaded": False,
        "not_loaded": ["dnsmasq was not reloaded (Access denied)"],
    }


async def test_an_sqm_queue_whose_restart_was_refused_says_so() -> None:
    adapter, api = _adapter(dnsmasq=REFUSED)
    adapter._capabilities_checked = True
    adapter._capabilities = {"sqm": True}
    result = await adapter.create_shaper_pipe({"interface": "wan", "bandwidth": 10000})
    assert result.success, result.error
    api.restart_service.assert_awaited_with("sqm")
    assert "sqm was not reloaded (Access denied)" in (result.message or "")


async def test_a_write_that_fails_after_a_refused_reload_names_both() -> None:
    """A DHCP scope saved with dnsmasq refused, then its firewall restart refused too: the
    failure (and its code) stands, and the dnsmasq refusal is not lost with it.
    """
    adapter, api = _adapter(dnsmasq=REFUSED)
    api.uci_get_all.return_value = {}
    adapter._stage_dhcp_rule = AsyncMock(return_value=True)  # type: ignore[method-assign]
    adapter._restart_firewall = AsyncMock(  # type: ignore[method-assign]
        return_value=AdapterResult.fail(
            "The change is saved on the router, but its firewall (fw4) was not restarted",
            error_code="FIREWALL_NOT_LOADED",
        )
    )
    result = await adapter.create_dhcp_scope(
        "vlan30", "10.30.0.100", "10.30.0.200", subnet="10.30.0.0/24"
    )
    assert not result.success
    assert result.error_code == "FIREWALL_NOT_LOADED"
    assert result.error == (
        "The change is saved on the router, but its firewall (fw4) was not restarted. "
        "Also saved on the router but not loaded: dnsmasq was not reloaded (Access "
        "denied); that takes effect at the next reload"
    )
