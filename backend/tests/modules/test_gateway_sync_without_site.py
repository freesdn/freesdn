# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a gateway sync read is stored, or the sync says that it was not. Real PostgreSQL.

E1482: a gateway may be in no site, and the imported tables took no row without one: all
five sections of its sync failed to store, every time, and the sync said success.
E1483: a RouterOS rule's packet counter is a 64-bit number, the column held 32 bits: one
rule past 2,147,483,647 packets kept every rule of the gateway from being stored again.
"""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select, update

from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.models import GatewaySyncLog
from app.modules.gateway.api import dashboard_api
from app.modules.gateway.models import (
    ImportedDHCPLease,
    ImportedFirewallRule,
    ImportedInterface,
    ImportedNATRule,
    ImportedVPNTunnel,
)
from app.modules.gateway.services import sync_service
from app.modules.gateway.services.sync_service import SyncService
from app.modules.gateway.tasks import sync_tasks
from tests.modules.test_gateway_sync_vendor_values import _Adapter, _gateway, _ok, _rows

LISTS = {
    "firewall_rules": (ImportedFirewallRule, dashboard_api.list_imported_firewall_rules),
    "nat_rules": (ImportedNATRule, dashboard_api.list_imported_nat_rules),
    "vpn_tunnels": (ImportedVPNTunnel, dashboard_api.list_imported_vpn_tunnels),
    "interfaces": (ImportedInterface, dashboard_api.list_imported_interfaces),
    "dhcp_leases": (ImportedDHCPLease, dashboard_api.list_imported_dhcp_leases),
}


class _Box(_Adapter):
    def __init__(self, packets: str = "42") -> None:
        super().__init__(
            interfaces={"interfaces": [{".id": "*1", "name": "ether1", "mtu": "1500"}]},
            rules=[{".id": "*A", "action": "accept", "packets": packets}],
            nat=[{".id": "*N", "chain": "srcnat", "action": "masquerade"}],
            vpn={"wireguard": [{".id": "*W", "name": "wg0", "type": "wireguard"}]},
        )

    async def get_dhcp_leases(self) -> Any:
        return _ok({"leases": [{"ip_address": "192.0.2.50", "mac_address": "aa:bb:cc:00:10:01"}]})


async def _synced(db: Any, gw: Any, box: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: box)
    await SyncService(db).sync_gateway(gw.id)
    await db.refresh(gw)
    logs = select(GatewaySyncLog).where(GatewaySyncLog.gateway_id == gw.id)
    return (await db.scalars(logs.order_by(GatewaySyncLog.started_at.desc()))).first()


async def _by_hand(
    db: Any, gw: Any, monkeypatch: pytest.MonkeyPatch, *, reachable: bool
) -> dict[str, Any]:
    from app.core.device_slot import device_slots

    class Box:
        async def connect(self) -> None:
            if not reachable:
                raise ConnectionError("synthetic")

        async def disconnect(self) -> None: ...

        async def discover_devices(self) -> list[Any]:
            return [SimpleNamespace(name="fw-1", model="CHR", firmware_version="7.20")]

    async def free(*_a: Any, **_k: Any) -> Any:
        return object()

    with monkeypatch.context() as patch:
        patch.setattr(device_slots, "acquire", free)
        patch.setattr(device_slots, "arelease", free)
        patch.setattr(GatewayService, "_build_adapter", lambda _self, _gw: Box())
        return await GatewayService(db).trigger_sync(gw.id, gw.org_id)


async def test_a_gateway_without_a_site_gets_its_rows(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = await _gateway(db_session, "mikrotik")
    gw.site_id = None
    await db_session.flush()

    log = await _synced(db_session, gw, _Box(), monkeypatch)

    assert log.details == dict.fromkeys(LISTS, 1), log.details
    assert (log.status, gw.sync_status, gw.last_sync_error) == ("success", "success", None)
    everywhere = SimpleNamespace(id=uuid4(), organization_id=gw.org_id, is_site_limited=False)
    for model, endpoint in LISTS.values():
        (row,) = await _rows(db_session, model, gw)
        assert row.site_id is None
        reply = await endpoint(everywhere, db_session, limit=10, offset=0)
        assert [(i.device_id, i.site_id) for i in reply.items] == [(gw.id, None)]


@pytest.mark.parametrize("granted", [True, False], ids=["another site", "no site"])
async def test_a_user_limited_to_sites_does_not_see_them(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, granted: bool
) -> None:
    gw = await _gateway(db_session, "mikrotik")
    site_id, gw.site_id = gw.site_id, None
    await db_session.flush()
    await _synced(db_session, gw, _Box(), monkeypatch)
    limited = SimpleNamespace(
        id=uuid4(),
        organization_id=gw.org_id,
        is_site_limited=True,
        accessible_site_ids=[site_id] if granted else [],
    )
    for model, endpoint in LISTS.values():
        assert await _rows(db_session, model, gw)
        reply = await endpoint(limited, db_session, limit=10, offset=0)
        assert (reply.total, reply.items) == (0, [])


async def test_a_busy_rule_s_counter_is_stored(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = await _gateway(db_session, "mikrotik")

    log = await _synced(db_session, gw, _Box(packets="98765432101"), monkeypatch)

    assert log.details["firewall_rules"] == 1 and log.status == "success"
    (rule,) = await _rows(db_session, ImportedFirewallRule, gw)
    assert rule.hit_count == 98765432101


async def test_a_section_that_is_not_stored_is_no_good_sync(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = await _gateway(db_session, "mikrotik")

    async def broken(self: Any, gw: Any, rows: Any) -> int:
        raise ValueError("synthetic")

    with monkeypatch.context() as patched:
        patched.setattr(SyncService, "_upsert_dhcp_leases", broken)
        patched.setattr(SyncService, "_upsert_vpn_tunnels", broken)
        log = await _synced(db_session, gw, _Box(), monkeypatch)

    assert log.status == "partial"
    assert set(log.details["errors"]) == {"dhcp_leases", "vpn_tunnels"}
    assert log.details["not_stored"] == ["dhcp_leases", "vpn_tunnels"]
    assert gw.sync_status == "failed"
    assert gw.last_sync_error.startswith("read, but not stored: dhcp_leases (")
    assert "vpn_tunnels" in gw.last_sync_error
    assert gw.is_online and gw.last_sync_at is not None

    log = await _synced(db_session, gw, _Box(), monkeypatch)
    assert (log.status, gw.sync_status, gw.last_sync_error) == ("success", "success", None)


async def test_a_section_the_gateway_refused_is_named_and_the_log_is_partial(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It answered (no DHCP server on it, say): the gateway itself is fine."""
    gw = await _gateway(db_session, "mikrotik")
    box = _Box()

    async def refused() -> Any:
        return SimpleNamespace(success=False, data=None, error="no such command")

    box.get_dhcp_leases = refused  # type: ignore[method-assign]
    log = await _synced(db_session, gw, box, monkeypatch)

    assert (log.status, gw.sync_status, gw.last_sync_error) == ("partial", "success", None)
    assert log.details["errors"] == {"dhcp_leases": "no such command"}
    assert "not_stored" not in log.details  # not read is another matter (E1626)


@pytest.mark.parametrize("between", ["no connection", "refused", "skipped"])
async def test_rows_that_are_not_stored_stay_named_until_they_are(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, between: str
) -> None:
    """E1584: a sync that did not get to them put its own reason, or none, in the place of the
    note, and with the next good connection the gateway read as synced."""
    note = "read, but not stored: dhcp_leases (DataError), nat_rules (DataError)"
    gw = await _gateway(db_session, "mikrotik")
    gw.last_sync_error, gw.sync_status = note, "failed"
    await db_session.commit()
    box = _Box()

    class Gone(_Box):
        async def __aenter__(self) -> Any:
            raise ConnectionError("synthetic")

    async def refused() -> Any:
        return SimpleNamespace(success=False, data=None, error="no such command")

    if between == "no connection":
        log = await _synced(db_session, gw, Gone(), monkeypatch)
        assert (log.status, log.error) == ("failed", "connect: ConnectionError")
        assert (gw.is_online, gw.last_sync_error) == (False, note)
    elif between == "refused":
        box.get_dhcp_leases = refused  # type: ignore[method-assign]
        await _synced(db_session, gw, box, monkeypatch)
        # The NAT rules are stored by now.
        assert gw.last_sync_error == "read, but not stored: dhcp_leases (DataError)"
    else:
        await sync_tasks._record_skip(db_session, gw.id, "Device busy: a poll")
        await db_session.refresh(gw)
        assert gw.last_sync_error == note
    assert gw.sync_status == "failed"

    await _synced(db_session, gw, _Box(), monkeypatch)
    assert (gw.sync_status, gw.last_sync_error, gw.is_online) == ("success", None, True)
    await sync_tasks._record_skip(db_session, gw.id, "Device busy: a poll")
    await db_session.refresh(gw)
    assert gw.last_sync_error == "Device busy: a poll"


@pytest.mark.parametrize(
    ("note", "status", "after"),
    [
        ("read, but not stored: nat_rules (DataError)", "failed", "failed"),
        ("connect: timed out", "failed", "success"),
        (None, "success", "success"),
    ],
)
async def test_a_manual_sync_keeps_the_note_that_a_section_was_not_stored(
    db_session: Any,
    monkeypatch: pytest.MonkeyPatch,
    note: str | None,
    status: str,
    after: str,
) -> None:
    """E1542: it reads no section, and made a gateway good whose rows were still old."""
    gw = await _gateway(db_session, "mikrotik")
    gw.last_sync_error, gw.sync_status = note, status
    await db_session.flush()

    # A test without a connection first: it hid the note from the one after it (E1584).
    result = await _by_hand(db_session, gw, monkeypatch, reachable=False)
    assert result["status"] == "failed" and result["error"]
    assert (gw.is_online, gw.sync_status) == (False, "failed")
    assert (gw.last_sync_error == note) == (after == "failed")

    result = await _by_hand(db_session, gw, monkeypatch, reachable=True)

    assert result["status"] == "success"
    assert gw.detected_hostname == "fw-1" and gw.last_sync_at is not None
    assert gw.sync_status == after
    assert gw.last_sync_error == (note if after == "failed" else None)


@pytest.mark.parametrize("reachable", [True, False], ids=["answers", "does not answer"])
async def test_a_sync_by_hand_does_not_put_the_full_one_off(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, reachable: bool
) -> None:
    """E1594: it reads the name, the model and the version, and its time counted as that of a
    full sync: whoever pressed Sync got the rules, tunnels and leases later."""
    gw = await _gateway(db_session, "mikrotik")
    gw_id = gw.id

    class Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

    async def is_due() -> bool:
        asked: list[Any] = []

        async def ask(_self: Any, gateway_id: Any) -> dict[str, Any]:
            asked.append(gateway_id)
            return {"status": "success", "synced": {}}

        with monkeypatch.context() as patch:
            patch.setattr(sync_tasks, "AsyncSessionLocal", Session)
            patch.setattr(sync_tasks, "_breaker_gate", lambda _id: (None, []))
            patch.setattr(sync_tasks, "_breaker_record", lambda _id, _result: None)
            patch.setattr(SyncService, "sync_gateway", ask)
            await sync_tasks._sync_all_brain_gateways()
        await db_session.refresh(gw)
        return gw_id in asked

    assert await is_due()  # a new one
    await _by_hand(db_session, gw, monkeypatch, reachable=reachable)
    assert await is_due()

    await _synced(db_session, gw, _Box(), monkeypatch)
    assert not await is_due()
    hour = timedelta(hours=1)
    await db_session.execute(
        update(GatewaySyncLog)
        .where(GatewaySyncLog.gateway_id == gw_id)
        .values(
            started_at=GatewaySyncLog.started_at - hour,
            finished_at=GatewaySyncLog.finished_at - hour,
        )
    )
    gw.last_sync_at = full = gw.last_sync_at - hour
    await db_session.flush()
    await _by_hand(db_session, gw, monkeypatch, reachable=reachable)
    assert gw.last_sync_at > full  # the page shows it as the last one, with how it ended
    assert await is_due()
