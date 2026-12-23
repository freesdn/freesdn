# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A bulk reboot reaches the firewall gateways.

A gateway's device row (``gateway:<id>``) has no controller, and the bulk executor
built every adapter from the device's controller, so a bulk reboot across the lab
firewalls failed on each with "has no controller; it cannot be reached for a bulk
operation" and rebooted none (fsdn-lab, 2026-12-10). It now reboots through the
gateway's own adapter, as the gateway page does, and a config push on one gets the
records-only refusal rather than "has no controller". And the MikroTik adapter had no
``reboot_device`` at all, so the gateway page's reboot answered NOT_SUPPORTED for a CHR.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.tasks import bulk_operations as bulk

ORG = uuid4()


class _Adapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def reboot_device(self, device_id: str):
        self.calls.append(("reboot_device", device_id))
        return SimpleNamespace(success=True, message="Reboot initiated")


class _DB:
    def __init__(self, gw: Any) -> None:
        self.gw = gw
        self.asked = 0

    async def execute(self, _stmt: Any):
        self.asked += 1
        return SimpleNamespace(scalar_one_or_none=lambda: self.gw)


@pytest.fixture(autouse=True)
def _straight_through(monkeypatch):
    import app.core.runtime_flags as rf
    import app.services.device_writes as device_writes

    async def _action(_db, _device, *, perform, **_kwargs):
        return await perform()

    monkeypatch.setattr(device_writes, "device_action", _action)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)


@pytest.fixture
def built(monkeypatch) -> dict[str, Any]:
    from app.modules.gateway import adapter_helpers

    made: dict[str, Any] = {}

    def build(gw):
        made["gateway"] = gw
        made["adapter"] = _Adapter()
        return made["adapter"]

    monkeypatch.setattr(adapter_helpers, "build_adapter", build)
    return made


def _gateway_row(gw_id, *, controller: Any = None) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        external_id=f"gateway:{gw_id}",
        mac_address=None,
        model=None,
        controller=controller,
        site=SimpleNamespace(organization_id=ORG),
    )


async def test_a_gateways_device_row_reboots_through_the_gateway(built) -> None:
    gw = SimpleNamespace(id=uuid4(), org_id=ORG, name="lab-chr")
    await bulk._reboot_device(_DB(gw), _gateway_row(gw.id))
    assert built["gateway"] is gw
    assert built["adapter"].calls == [("reboot_device", str(gw.id))]


async def test_a_gateway_of_another_organization_is_not_reached(built) -> None:
    gw = SimpleNamespace(id=uuid4(), org_id=uuid4(), name="theirs")
    with pytest.raises(RuntimeError, match="has no controller"):
        await bulk._reboot_device(_DB(gw), _gateway_row(gw.id))
    assert "adapter" not in built


async def test_a_gone_gateway_is_not_reached(built) -> None:
    with pytest.raises(RuntimeError, match="has no controller"):
        await bulk._reboot_device(_DB(None), _gateway_row(uuid4()))
    assert "adapter" not in built


async def test_a_device_with_a_controller_keeps_the_controller(monkeypatch, built) -> None:
    adapter = _Adapter()
    monkeypatch.setattr(bulk, "_adapter_for_device", lambda _d: adapter)
    db = _DB(None)
    device = _gateway_row(uuid4(), controller=SimpleNamespace(id=uuid4()))
    device.mac_address = "AA:BB:CC:00:00:07"
    await bulk._reboot_device(db, device)
    # By the id the controller knows, not the one FreeSDN stamped on it (E626).
    assert adapter.calls == [("reboot_device", "AA:BB:CC:00:00:07")]
    assert (db.asked, "adapter" in built) == (0, False)


async def test_a_gateways_config_push_gets_the_records_only_refusal(monkeypatch) -> None:
    """It said "has no controller" (lab, 2026-12-10): the wrong reason."""
    from app.modules.gateway import adapter_helpers
    from app.services.device_writes import RECORDS_ONLY, FullConfigPushUnsupported

    adapter, api = _mikrotik()
    monkeypatch.setattr(adapter_helpers, "build_adapter", lambda _gw: adapter)
    gw = SimpleNamespace(id=uuid4(), org_id=ORG, name="lab-chr")
    with pytest.raises(FullConfigPushUnsupported) as refused:
        await bulk._push_config_to_device(_DB(gw), _gateway_row(gw.id), {"hostname": "x"})
    assert str(refused.value) == (
        "Bulk config push is not available for this device: FreeSDN's MikroTik adapter "
        f"cannot apply a full configuration. Nothing was sent. {RECORDS_ONLY}"
    )
    assert api.mock_calls == []


@pytest.mark.parametrize(
    ("product", "name"),
    [("OpenWRT", "OpenWrt"), ("PfSense", "pfSense"), ("OPNsense", "OPNsense")],
)
def test_the_refusal_names_the_product_as_it_spells_itself(product: str, name: str) -> None:
    from app.services.device_writes import full_config_push_refusal

    adapter = type(f"{product}Adapter", (), {})()
    refusal = full_config_push_refusal(adapter, "Bulk config push")
    assert refusal is not None and f"FreeSDN's {name} adapter" in refusal


def _mikrotik() -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(
        host="192.0.2.14", username="u", password="p", port=443, use_ssl=True, verify_ssl=False
    )
    api = MagicMock()
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_the_mikrotik_adapter_reboots_the_router() -> None:
    adapter, api = _mikrotik()
    api.reboot = AsyncMock(return_value={})
    result = await adapter.reboot_device("9abcbef1")
    assert result.success and result.message == "Reboot initiated"
    api.reboot.assert_awaited_once_with(force=False)


async def test_a_refused_mikrotik_reboot_says_so() -> None:
    adapter, api = _mikrotik()
    api.reboot = AsyncMock(side_effect=MikroTikAPIError("not allowed (9)"))
    result = await adapter.reboot_device()
    assert not result.success
    assert result.error == "The reboot was refused (MikroTikAPIError: not allowed (9))"
