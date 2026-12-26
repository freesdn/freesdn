# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A UniFi write that runs inside an approved staged apply needs no flag of its own.

UniFi's adapter refuses every write without ``force=True``, the explicit-intent flag of
its direct routes. The members of a change group (a VLAN distributed to controllers, a
limb, the network VLAN and WiFi routes) call the adapter without one, inside the window
the staging chokepoint opens only after its own read-only and force gate, so each UniFi
write they made was refused although the operator had approved it (gate 10 follow-up).
The tests use the real adapter; only the controller's HTTP client is stubbed.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.unifi.adapter import UniFiAdapter, _enforce_read_only
from app.adapters.unifi.exceptions import AdapterReadOnlyError


def _adapter() -> UniFiAdapter:
    adapter = UniFiAdapter(
        host="192.0.2.1", username="admin", password="x", port=8443, verify_ssl=False
    )
    adapter._api.create_network = AsyncMock(  # type: ignore[method-assign]
        return_value={"meta": {"rc": "ok"}, "data": [{"_id": "n1", "vlan": 30}]}
    )
    adapter.connect = AsyncMock(return_value=True)  # type: ignore[method-assign]
    adapter.disconnect = AsyncMock()  # type: ignore[method-assign]
    return adapter


def test_the_gate_takes_force_or_an_approved_apply() -> None:
    with pytest.raises(AdapterReadOnlyError, match="force"):
        _enforce_read_only(force=False, action="create_vlan(vlan_id=30)")
    _enforce_read_only(force=True, action="create_vlan(vlan_id=30)")
    with apply_window():
        _enforce_read_only(force=False, action="create_vlan(vlan_id=30)")
    # The window is the task's own and closes with the apply.
    with pytest.raises(AdapterReadOnlyError):
        _enforce_read_only(force=False, action="create_vlan(vlan_id=30)")


async def test_a_direct_write_without_force_is_still_refused() -> None:
    adapter = _adapter()

    with pytest.raises(AdapterReadOnlyError):
        await adapter.create_vlan(30, "guests")

    adapter._api.create_network.assert_not_awaited()


async def test_a_limb_reaches_the_controller_inside_the_approved_apply(monkeypatch) -> None:
    import app.services.adapter_factory as adapter_factory
    from app.modules.gateway.services import reconciliation_service as rs

    adapter = _adapter()
    controller = SimpleNamespace(id=uuid4(), name="UniFi", deleted_at=None, controller_type="unifi")
    monkeypatch.setattr(adapter_factory, "build_adapter_for_controller", lambda _c: adapter)
    monkeypatch.setattr(rs, "controller_scope", AsyncMock(return_value=(uuid4(), uuid4())))
    service = rs.ReconciliationService(SimpleNamespace(get=AsyncMock(return_value=controller)))
    vlan = SimpleNamespace(vlan_id=30, name="guests", purpose="corporate", site_id=uuid4())

    member = await service._controller_limb_member("limb-1", controller.id, vlan, uuid4())
    assert await member.preflight() is None
    with apply_window():
        result = await member.perform()

    assert result.success, result.error
    adapter._api.create_network.assert_awaited_once()
    sent = adapter._api.create_network.await_args.args[0]
    assert sent["vlan"] == 30 and sent["name"] == "guests"


async def test_a_client_a_disconnect_closed_is_built_again_on_connect(monkeypatch) -> None:
    """12-17 evening logic review (High): a group's preflight connects and disconnects,
    which closes the adapter's client; the write after it reused the adapter, and every
    call on the closed client failed."""
    from app.adapters.unifi.client import UniFiClient

    monkeypatch.setattr(UniFiClient, "login", AsyncMock(return_value=True))
    monkeypatch.setattr(UniFiClient, "logout", AsyncMock())
    adapter = UniFiAdapter(
        host="192.0.2.1", username="admin", password="x", verify_ssl=False, site="branch"
    )
    first = adapter._api
    async with adapter:
        pass
    assert first._client.is_closed

    assert await adapter.connect()

    assert adapter._api is not first and not adapter._api._client.is_closed
    assert adapter._api.site == "branch"
    await adapter._api.aclose()


_BRANCH = SimpleNamespace(
    controller_type="unifi",
    host="192.0.2.1",
    username="admin",
    password="x",
    port=8443,
    use_ssl=True,
    verify_ssl=False,
    connection_mode="local",
    config={"site": "branch", "is_unifi_os": True},
)


def test_an_adapter_built_from_a_controller_writes_to_its_configured_site() -> None:
    """12-17 evening logic review (High): the adapter the change groups build from a
    controller row left out its configured site, so a VLAN for a controller configured
    for ``branch`` was made on ``default``."""
    from app.services.adapter_factory import build_adapter_for_controller

    adapter = build_adapter_for_controller(_BRANCH)

    assert adapter._default_site == "branch" and adapter._api.site == "branch"
    assert adapter._api.is_unifi_os is True


async def test_the_network_routes_build_it_for_the_configured_site_too(monkeypatch) -> None:
    import app.services.device_live_read as device_live_read
    from app.adapters.pool import adapter_pool
    from app.api.v1.endpoints import unifi_deps
    from app.api.v1.endpoints.network import _get_adapter_for_controller

    monkeypatch.setattr(device_live_read, "take_device_turn", AsyncMock())
    # They take the console's shared session (E1535), built when the write's turn begins.
    monkeypatch.setattr(unifi_deps, "_refuse_older_settings", AsyncMock())
    taken = AsyncMock(return_value=SimpleNamespace(_connected=True))
    monkeypatch.setattr(unifi_deps, "_bind_relogin_guard", lambda *_args: None)
    monkeypatch.setattr(adapter_pool, "get_or_create_shared", taken)

    controller = SimpleNamespace(id="ctrl-1", **vars(_BRANCH))
    adapter = await _get_adapter_for_controller(controller)  # type: ignore[arg-type]
    await unifi_deps.shared_unifi_adapter(adapter._controller)

    assert taken.await_args is not None and taken.await_args.kwargs["site"] == "branch"
