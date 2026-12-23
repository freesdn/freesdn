# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which configuration a staged OPNsense load puts back after a lockout.

A staged rule or alias write records the configuration history entry from
just before it; ``opnsense.firewall.apply`` then loads with the entry of the
FIRST write applied since the controller's last successful load, so a lockout
puts back the rules that were running. Real PostgreSQL (the shared
``db_session`` fixture, rolled back after each test); no device.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.core import Controller, Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_opnsense_firewall import (
    RESTORE_POINT_KEY,
    GatewayOpnsenseFirewallService,
)

T0 = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
FIRST = "config-1796474000.1111.xml"
SECOND = "config-1796474100.2222.xml"
AFTER_LOAD = "config-1796474300.3333.xml"
SAME_SECOND = "config-1796474400.4444_12345.xml"


async def _controller(db: AsyncSession) -> tuple[UUID, UUID]:
    org_id, site_id, controller_id = uuid4(), uuid4(), uuid4()
    db.add(Organization(id=org_id, name="Lab", slug="lab-" + org_id.hex))
    await db.flush()
    db.add(Site(id=site_id, organization_id=org_id, name="Lab site", slug="lab-site"))
    await db.flush()
    db.add(
        Controller(
            id=controller_id,
            site_id=site_id,
            name="Lab OPNsense",
            controller_type="opnsense",
            host="192.0.2.11",
            port=443,
        )
    )
    await db.flush()
    return org_id, controller_id


def _change(
    org_id: UUID,
    controller_id: UUID,
    feature: str,
    minutes: int,
    *,
    status: str = "applied",
    restore_point: str | None = None,
) -> AdapterPendingChange:
    response: dict[str, Any] = {"result": "saved"}
    if restore_point is not None:
        response[RESTORE_POINT_KEY] = restore_point
    return AdapterPendingChange(
        id=uuid4(),
        organization_id=org_id,
        controller_id=controller_id,
        site_id=None,
        omada_site_id=None,
        feature=feature,
        operation="create",
        target_id=None,
        payload={},
        status=status,
        notes=None,
        applied_at=T0 + timedelta(minutes=minutes) if status == "applied" else None,
        applied_response=response if status == "applied" else None,
    )


async def _point(db: AsyncSession, controller_id: UUID) -> str | None:
    found = await GatewayOpnsenseFirewallService(db)._restore_point_for_load(controller_id)
    return None if found is None else found.backup_id


RULE = "opnsense.firewall.rule"
ALIAS = "opnsense.firewall.alias"
LOAD = "opnsense.firewall.apply"


async def test_nothing_staged_means_nothing_to_put_back(db_session: AsyncSession) -> None:
    _, controller_id = await _controller(db_session)
    assert await _point(db_session, controller_id) is None


async def test_the_first_write_since_the_last_load_decides(db_session: AsyncSession) -> None:
    org, ctl = await _controller(db_session)
    other_org, other_ctl = await _controller(db_session)
    db_session.add_all(
        [
            _change(org, ctl, RULE, 1, restore_point=FIRST),
            _change(org, ctl, ALIAS, 2, restore_point=SECOND),
            # Not applied, or another controller: never the answer.
            _change(org, ctl, RULE, 0, status="pending"),
            _change(org, ctl, RULE, 0, status="failed"),
            _change(other_org, other_ctl, RULE, 0, restore_point=SAME_SECOND),
        ]
    )
    await db_session.flush()
    # Two writes, no load yet: the rules running are those from before the first.
    assert await _point(db_session, ctl) == FIRST

    db_session.add(_change(org, ctl, LOAD, 3))
    await db_session.flush()
    # Everything so far is loaded: nothing to put back.
    assert await _point(db_session, ctl) is None

    db_session.add(_change(org, ctl, RULE, 4, restore_point=AFTER_LOAD))
    db_session.add(_change(org, ctl, RULE, 5, restore_point=SAME_SECOND))
    # A load that failed (or was put back) did not change what is running.
    db_session.add(_change(org, ctl, LOAD, 6, status="failed"))
    await db_session.flush()
    assert await _point(db_session, ctl) == AFTER_LOAD


async def test_a_first_write_without_a_point_is_not_skipped(db_session: AsyncSession) -> None:
    """A later write's entry already holds the first write: putting it back
    would keep a change that may be the one that locks FreeSDN out."""
    org, ctl = await _controller(db_session)
    db_session.add(_change(org, ctl, RULE, 1))
    db_session.add(_change(org, ctl, RULE, 2, restore_point=SECOND))
    await db_session.flush()
    assert await _point(db_session, ctl) is None


async def test_an_entry_saved_twice_in_one_microsecond_still_restores(
    db_session: AsyncSession,
) -> None:
    org, ctl = await _controller(db_session)
    db_session.add(_change(org, ctl, RULE, 1, restore_point=SAME_SECOND))
    await db_session.flush()
    found = await GatewayOpnsenseFirewallService(db_session)._restore_point_for_load(ctl)
    assert found is not None
    assert found.backup_id == SAME_SECOND
    assert found.revision is None  # 26.1's timer cannot take it; 26.7 can


async def test_a_put_back_marks_only_the_writes_it_undid(db_session: AsyncSession) -> None:
    """After FreeSDN restored the entry from before the first unloaded write
    (OPNsense 26.7), those writes are no longer on the firewall."""
    from sqlalchemy import select

    from app.adapters.opnsense.client import ConfigRestorePoint

    org, ctl = await _controller(db_session)
    other_org, other_ctl = await _controller(db_session)
    loaded = _change(org, ctl, RULE, 1, restore_point=FIRST)
    load = _change(org, ctl, LOAD, 2)
    undone = [
        _change(org, ctl, RULE, 3, restore_point=AFTER_LOAD),
        _change(org, ctl, ALIAS, 4, restore_point=SECOND),
    ]
    elsewhere = _change(other_org, other_ctl, RULE, 3, restore_point=SAME_SECOND)
    db_session.add_all([loaded, load, *undone, elsewhere])
    await db_session.flush()

    service = GatewayOpnsenseFirewallService(db_session)
    point = ConfigRestorePoint.from_backup_id(AFTER_LOAD)
    assert point is not None
    assert await service._mark_undone(ctl, point) == 2

    rows = {
        row.id: row
        for row in (
            await db_session.execute(
                select(AdapterPendingChange).execution_options(populate_existing=True)
            )
        ).scalars()
    }
    for change in undone:
        assert rows[change.id].status == "failed"
        assert AFTER_LOAD in (rows[change.id].failure_reason or "")
        assert "stage it again" in (rows[change.id].failure_reason or "")
    # Loaded before the last load, the load itself, another controller: untouched.
    for change in (loaded, load, elsewhere):
        assert rows[change.id].status == "applied"
    # Nothing is left to put back for the next load.
    assert await _point(db_session, ctl) is None


def _nothing_else_known(client: Any) -> None:
    """A box that says neither which rules run nor when it started, and whose history
    holds nothing else."""
    from unittest.mock import AsyncMock

    client.get_system_time = AsyncMock(return_value={})
    client.running_rule_ids = AsyncMock(return_value=set())
    client.config_history = AsyncMock(return_value=[])


async def test_stage_write_then_a_locking_load_end_to_end(
    db_session: AsyncSession, monkeypatch
) -> None:
    """Through the real apply chokepoint: the staged write records its entry,
    the load hands it to the guard, and the guard's put-back fails the load
    with its own text and marks the write undone, all committed together."""
    from unittest.mock import AsyncMock, MagicMock

    import pytest
    from fastapi import HTTPException
    from sqlalchemy import select

    from app.adapters.opnsense.client import ConfigRestorePoint, FirewallLockoutReverted
    from app.services.adapter_staging import AdapterStagingService

    monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: False))
    org, ctl = await _controller(db_session)
    point = ConfigRestorePoint.from_backup_id(FIRST)
    client = MagicMock()
    client.config_restore_point = AsyncMock(return_value=point)
    client.add_firewall_rule = AsyncMock(return_value={"result": "saved", "uuid": "r-1"})
    client.apply_firewall_changes = AsyncMock(
        side_effect=FirewallLockoutReverted("FreeSDN put it back.", adapter_id="opnsense")
    )
    _nothing_else_known(client)
    service = GatewayOpnsenseFirewallService(db_session)

    async def _resolve(*_a: Any, **_k: Any) -> Any:
        return MagicMock()

    async def _client(*_a: Any, **_k: Any) -> Any:
        return client

    service._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    service._get_client = _client  # type: ignore[method-assign]

    write = _change(org, ctl, RULE, 0, status="pending")
    write.payload = {"action": "block", "description": "proof"}
    load = _change(org, ctl, LOAD, 0, status="pending")
    db_session.add_all([write, load])
    await db_session.flush()
    staging = AdapterStagingService(db_session)

    done = await staging.apply_change(write.id, force=True, applier=service.build_applier(write))
    assert done.status == "applied"
    assert done.applied_response[RESTORE_POINT_KEY] == FIRST

    with pytest.raises(HTTPException) as caught:
        await staging.apply_change(load.id, force=True, applier=service.build_applier(load))
    assert caught.value.status_code == 502
    assert caught.value.detail.startswith("FreeSDN put it back.")
    client.apply_firewall_changes.assert_awaited_once_with(
        force=True, restore_to=point, aliases=True
    )

    rows = {
        row.id: row
        for row in (
            await db_session.execute(
                select(AdapterPendingChange).execution_options(populate_existing=True)
            )
        ).scalars()
    }
    assert rows[load.id].status == "failed"
    assert (rows[load.id].failure_reason or "").startswith("FreeSDN put it back.")
    assert rows[write.id].status == "failed"
    assert FIRST in (rows[write.id].failure_reason or "")


async def test_a_recorded_value_that_is_not_a_history_id_is_ignored(
    db_session: AsyncSession,
) -> None:
    org, ctl = await _controller(db_session)
    db_session.add(_change(org, ctl, RULE, 1, restore_point="../../conf/config.xml"))
    await db_session.flush()
    assert await _point(db_session, ctl) is None


SNAT = "opnsense.nat.source_rule"
FORWARD = "opnsense.nat.port_forward"
FORWARD_LOAD = "opnsense.nat.port_forward_apply"
SNAT_LOAD = "opnsense.nat.source_apply"


async def test_nat_and_rule_writes_share_one_load_history(db_session: AsyncSession) -> None:
    """Every OPNsense load is the same ``filter reload``: a NAT load loads the
    staged rules too, and a rule load the staged NAT changes, so both services
    read one history (lab 26.7, 27.01)."""
    from app.services.adapter_opnsense_nat import GatewayOpnsenseNatService

    org, ctl = await _controller(db_session)
    nat = GatewayOpnsenseNatService(db_session)

    async def nat_point() -> str | None:
        found = await nat._restore_point_for_load(ctl)
        return None if found is None else found.backup_id

    db_session.add(_change(org, ctl, SNAT, 1, restore_point=FIRST))
    db_session.add(_change(org, ctl, FORWARD, 2, restore_point=SECOND))
    await db_session.flush()
    assert await _point(db_session, ctl) == FIRST
    assert await nat_point() == FIRST

    # A port forward load put everything staged so far on the firewall.
    db_session.add(_change(org, ctl, FORWARD_LOAD, 3))
    await db_session.flush()
    assert await _point(db_session, ctl) is None
    assert await nat_point() is None

    db_session.add(_change(org, ctl, RULE, 4, restore_point=AFTER_LOAD))
    db_session.add(_change(org, ctl, FORWARD, 5, restore_point=SAME_SECOND))
    await db_session.flush()
    assert await nat_point() == AFTER_LOAD

    db_session.add(_change(org, ctl, SNAT_LOAD, 6))
    await db_session.flush()
    assert await _point(db_session, ctl) is None


async def test_a_nat_put_back_marks_the_rule_and_nat_writes_it_undid(
    db_session: AsyncSession,
) -> None:
    from app.adapters.opnsense.client import ConfigRestorePoint
    from app.services.adapter_opnsense_nat import GatewayOpnsenseNatService

    org, ctl = await _controller(db_session)
    db_session.add(_change(org, ctl, LOAD, 1))
    db_session.add(_change(org, ctl, RULE, 2, restore_point=AFTER_LOAD))
    db_session.add(_change(org, ctl, FORWARD, 3, restore_point=SECOND))
    await db_session.flush()

    point = ConfigRestorePoint.from_backup_id(AFTER_LOAD)
    assert point is not None
    assert await GatewayOpnsenseNatService(db_session)._mark_undone(ctl, point) == 2
    assert await _point(db_session, ctl) is None


SHAPER_PIPE = "opnsense.shaper.pipe"
SHAPER_RULE = "opnsense.shaper.rule"
SHAPER_LOAD = "opnsense.shaper.apply"


async def test_the_shaper_keeps_its_own_load_history(db_session: AsyncSession) -> None:
    """A shaper load is an ipfw reload and a rule load a filter reload: neither
    puts the other's staged writes into effect, so each keeps its own history."""
    from app.services.adapter_opnsense_shaper import GatewayOpnsenseShaperService

    org, ctl = await _controller(db_session)
    shaper = GatewayOpnsenseShaperService(db_session)

    async def shaper_point() -> str | None:
        found = await shaper._restore_point_for_load(ctl)
        return None if found is None else found.backup_id

    db_session.add(_change(org, ctl, SHAPER_PIPE, 1, restore_point=FIRST))
    db_session.add(_change(org, ctl, RULE, 2, restore_point=SECOND))
    await db_session.flush()
    assert await shaper_point() == FIRST
    assert await _point(db_session, ctl) == SECOND

    # Loading the rules leaves the staged pipe unloaded, and the other way round.
    db_session.add(_change(org, ctl, LOAD, 3))
    await db_session.flush()
    assert await shaper_point() == FIRST
    assert await _point(db_session, ctl) is None

    db_session.add(_change(org, ctl, RULE, 4, restore_point=AFTER_LOAD))
    db_session.add(_change(org, ctl, SHAPER_LOAD, 5))
    await db_session.flush()
    assert await shaper_point() is None
    assert await _point(db_session, ctl) == AFTER_LOAD

    db_session.add(_change(org, ctl, SHAPER_RULE, 6, restore_point=SAME_SECOND))
    await db_session.flush()
    assert await shaper_point() == SAME_SECOND


async def test_a_shaper_put_back_marks_only_the_shaper_writes(db_session: AsyncSession) -> None:
    from sqlalchemy import select

    from app.adapters.opnsense.client import ConfigRestorePoint
    from app.services.adapter_opnsense_shaper import GatewayOpnsenseShaperService

    org, ctl = await _controller(db_session)
    pipe = _change(org, ctl, SHAPER_PIPE, 1, restore_point=FIRST)
    rule = _change(org, ctl, RULE, 2, restore_point=SECOND)
    shaper_rule = _change(org, ctl, SHAPER_RULE, 3, restore_point=AFTER_LOAD)
    db_session.add_all([pipe, rule, shaper_rule])
    await db_session.flush()

    point = ConfigRestorePoint.from_backup_id(FIRST)
    assert point is not None
    assert await GatewayOpnsenseShaperService(db_session)._mark_undone(ctl, point) == 2

    rows = {
        row.id: row
        for row in (
            await db_session.execute(
                select(AdapterPendingChange).execution_options(populate_existing=True)
            )
        ).scalars()
    }
    for change in (pipe, shaper_rule):
        reason = rows[change.id].failure_reason or ""
        assert rows[change.id].status == "failed"
        assert reason.startswith("Undone: loading the traffic shaper would have cut FreeSDN off")
        assert FIRST in reason
    assert rows[rule.id].status == "applied"


async def test_stage_a_pipe_then_a_locking_shaper_load_end_to_end(
    db_session: AsyncSession, monkeypatch
) -> None:
    """The staged shaper load went through the client's lockout guard only from
    the gateway page; staged, it answered 409 (e371dc2e7). Now the staged pipe
    records its entry and the staged load hands it to the guard."""
    from unittest.mock import AsyncMock, MagicMock

    import pytest
    from fastapi import HTTPException
    from sqlalchemy import select

    from app.adapters.opnsense.client import ConfigRestorePoint, FirewallLockoutReverted
    from app.services.adapter_opnsense_shaper import GatewayOpnsenseShaperService
    from app.services.adapter_staging import AdapterStagingService

    monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: False))
    org, ctl = await _controller(db_session)
    point = ConfigRestorePoint.from_backup_id(FIRST)
    client = MagicMock()
    client.config_restore_point = AsyncMock(return_value=point)
    client.add_shaper_pipe = AsyncMock(return_value={"result": "saved", "uuid": "p-1"})
    client.apply_shaper_changes = AsyncMock(
        side_effect=FirewallLockoutReverted("FreeSDN put it back.", adapter_id="opnsense")
    )
    _nothing_else_known(client)
    service = GatewayOpnsenseShaperService(db_session)

    async def _resolve(*_a: Any, **_k: Any) -> Any:
        return MagicMock()

    async def _client(*_a: Any, **_k: Any) -> Any:
        return client

    service._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    service._get_client = _client  # type: ignore[method-assign]

    write = _change(org, ctl, SHAPER_PIPE, 0, status="pending")
    pipe = {"bandwidth": 1, "bandwidthMetric": "Kbit", "description": "proof"}
    write.payload = dict(pipe)
    load = _change(org, ctl, SHAPER_LOAD, 0, status="pending")
    db_session.add_all([write, load])
    await db_session.flush()
    staging = AdapterStagingService(db_session)

    done = await staging.apply_change(write.id, force=True, applier=service.build_applier(write))
    assert done.status == "applied"
    assert done.applied_response[RESTORE_POINT_KEY] == FIRST
    client.add_shaper_pipe.assert_awaited_once_with(pipe, force=True)

    with pytest.raises(HTTPException) as caught:
        await staging.apply_change(load.id, force=True, applier=service.build_applier(load))
    assert caught.value.status_code == 502
    assert caught.value.detail.startswith("FreeSDN put it back.")
    assert "staged traffic shaper changes applied since the last load (1)" in caught.value.detail
    client.apply_shaper_changes.assert_awaited_once_with(force=True, restore_to=point)

    rows = {
        row.id: row
        for row in (
            await db_session.execute(
                select(AdapterPendingChange).execution_options(populate_existing=True)
            )
        ).scalars()
    }
    assert rows[load.id].status == "failed"
    assert rows[write.id].status == "failed"
    assert FIRST in (rows[write.id].failure_reason or "")


async def test_a_staged_shaper_load_with_nothing_to_put_back_does_not_load(
    db_session: AsyncSession,
) -> None:
    """No staged shaper write since the last shaper load: no entry to put back,
    and the client refuses to load without one (502, its own text)."""
    from unittest.mock import AsyncMock, MagicMock

    import pytest
    from fastapi import HTTPException

    from app.adapters.opnsense.client import FirewallSavepointError
    from app.services.adapter_opnsense_shaper import GatewayOpnsenseShaperService

    org, ctl = await _controller(db_session)
    client = MagicMock()
    client.apply_shaper_changes = AsyncMock(
        side_effect=FirewallSavepointError("No entry to put back.")
    )
    _nothing_else_known(client)
    service = GatewayOpnsenseShaperService(db_session)

    async def _resolve(*_a: Any, **_k: Any) -> Any:
        return MagicMock()

    async def _client(*_a: Any, **_k: Any) -> Any:
        return client

    service._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    service._get_client = _client  # type: ignore[method-assign]
    load = _change(org, ctl, SHAPER_LOAD, 0, status="pending")

    with pytest.raises(HTTPException) as caught:
        await service.build_applier(load)(load)
    assert caught.value.status_code == 502
    assert caught.value.detail.startswith("No entry to put back.")
    client.apply_shaper_changes.assert_awaited_once_with(force=True, restore_to=None)


# A put-back on 26.7 restores the whole config.xml: the configuration writes of every
# other kind saved after the restore point are gone from it too (PLAN-27.01, 2026-12-08).
DNS = "opnsense.dns.host_override"
DNS_LOAD = "opnsense.dns.apply"


async def _rows(db: AsyncSession) -> dict[UUID, AdapterPendingChange]:
    from sqlalchemy import select

    found = await db.execute(select(AdapterPendingChange).execution_options(populate_existing=True))
    return {row.id: row for row in found.scalars()}


async def test_a_put_back_also_marks_the_other_writes_saved_since(
    db_session: AsyncSession,
) -> None:
    from app.adapters.opnsense.client import ConfigRestorePoint

    org, ctl = await _controller(db_session)
    other_org, other_ctl = await _controller(db_session)
    before = _change(org, ctl, DNS, 0)
    load = _change(org, ctl, LOAD, 1)
    first = _change(org, ctl, RULE, 2, restore_point=AFTER_LOAD)
    taken_out = [
        _change(org, ctl, SHAPER_PIPE, 3, restore_point=SECOND),
        _change(org, ctl, DNS, 4),
    ]
    kept = [
        # Saved before the restore point, a load, actions on the running box.
        before,
        load,
        _change(org, ctl, DNS_LOAD, 5),
        _change(org, ctl, "opnsense.ids.alert_drop", 6),
        _change(org, ctl, "opnsense.system.backup_create", 7),
        # Another controller, and a change that was never applied.
        _change(other_org, other_ctl, DNS, 4),
    ]
    never_applied = _change(org, ctl, DNS, 8, status="pending")
    db_session.add_all([first, *taken_out, *kept, never_applied])
    await db_session.flush()

    service = GatewayOpnsenseFirewallService(db_session)
    point = ConfigRestorePoint.from_backup_id(AFTER_LOAD)
    assert point is not None
    assert await service._mark_also_undone(ctl, point) == 2
    assert await service._mark_undone(ctl, point) == 1

    rows = await _rows(db_session)
    for change in taken_out:
        reason = rows[change.id].failure_reason or ""
        assert rows[change.id].status == "failed"
        assert reason.startswith("Undone: loading the rules would have cut FreeSDN off")
        assert "whole configuration" in reason and AFTER_LOAD in reason
        assert "runs it until its next reload" in reason
    assert rows[first.id].status == "failed"
    assert "no longer on the firewall" in (rows[first.id].failure_reason or "")
    for change in kept:
        assert rows[change.id].status == "applied"
    assert rows[never_applied.id].status == "pending"


async def test_a_shaper_put_back_also_marks_a_rule_saved_since(db_session: AsyncSession) -> None:
    """The row from the shaper's own history test: a filter rule saved after the
    shaper's restore point is gone from config.xml, loaded or not."""
    from app.adapters.opnsense.client import ConfigRestorePoint
    from app.services.adapter_opnsense_shaper import GatewayOpnsenseShaperService

    org, ctl = await _controller(db_session)
    pipe = _change(org, ctl, SHAPER_PIPE, 1, restore_point=FIRST)
    rule = _change(org, ctl, RULE, 2, restore_point=SECOND)
    rule_load = _change(org, ctl, LOAD, 3)
    shaper_rule = _change(org, ctl, SHAPER_RULE, 4, restore_point=AFTER_LOAD)
    db_session.add_all([pipe, rule, rule_load, shaper_rule])
    await db_session.flush()

    shaper = GatewayOpnsenseShaperService(db_session)
    point = ConfigRestorePoint.from_backup_id(FIRST)
    assert point is not None
    assert await shaper._mark_also_undone(ctl, point) == 1
    assert await shaper._mark_undone(ctl, point) == 2

    rows = await _rows(db_session)
    reason = rows[rule.id].failure_reason or ""
    assert rows[rule.id].status == "failed"
    assert reason.startswith("Undone: loading the traffic shaper would have cut FreeSDN off")
    assert FIRST in reason
    assert rows[rule_load.id].status == "applied"
    # The next rule load has nothing of its own to put back.
    assert await _point(db_session, ctl) is None


async def test_nothing_to_put_back_marks_nothing_else(db_session: AsyncSession) -> None:
    from app.adapters.opnsense.client import ConfigRestorePoint

    org, ctl = await _controller(db_session)
    dns = _change(org, ctl, DNS, 1)
    db_session.add(dns)
    await db_session.flush()
    point = ConfigRestorePoint.from_backup_id(FIRST)
    assert point is not None
    service = GatewayOpnsenseFirewallService(db_session)
    assert await service._mark_also_undone(ctl, point) == 0
    assert (await _rows(db_session))[dns.id].status == "applied"


async def test_a_locking_load_end_to_end_names_the_other_writes(
    db_session: AsyncSession, monkeypatch
) -> None:
    from unittest.mock import AsyncMock, MagicMock

    import pytest
    from fastapi import HTTPException

    from app.adapters.opnsense.client import ConfigRestorePoint, FirewallLockoutReverted
    from app.services.adapter_staging import AdapterStagingService

    monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: False))
    org, ctl = await _controller(db_session)
    point = ConfigRestorePoint.from_backup_id(FIRST)
    client = MagicMock()
    client.config_restore_point = AsyncMock(return_value=point)
    client.add_firewall_rule = AsyncMock(return_value={"result": "saved", "uuid": "r-1"})
    client.apply_firewall_changes = AsyncMock(
        side_effect=FirewallLockoutReverted("FreeSDN put it back.", adapter_id="opnsense")
    )
    _nothing_else_known(client)
    service = GatewayOpnsenseFirewallService(db_session)

    async def _resolve(*_a: Any, **_k: Any) -> Any:
        return MagicMock()

    async def _client(*_a: Any, **_k: Any) -> Any:
        return client

    service._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    service._get_client = _client  # type: ignore[method-assign]

    write = _change(org, ctl, RULE, 0, status="pending")
    write.payload = {"action": "block", "description": "proof"}
    load = _change(org, ctl, LOAD, 0, status="pending")
    db_session.add_all([write, load])
    await db_session.flush()
    staging = AdapterStagingService(db_session)

    done = await staging.apply_change(write.id, force=True, applier=service.build_applier(write))
    assert done.status == "applied" and done.applied_at is not None
    dns = _change(org, ctl, DNS, 0)
    dns.applied_at = done.applied_at + timedelta(seconds=1)
    db_session.add(dns)
    await db_session.flush()

    with pytest.raises(HTTPException) as caught:
        await staging.apply_change(load.id, force=True, applier=service.build_applier(load))
    assert caught.value.status_code == 502
    detail = caught.value.detail
    assert "staged rule, alias and NAT changes applied since the last load (1)" in detail
    assert "It also took out 1 other OPNsense changes saved since then" in detail

    rows = await _rows(db_session)
    assert rows[load.id].status == "failed"
    assert rows[write.id].status == "failed"
    assert rows[dns.id].status == "failed"
    assert FIRST in (rows[dns.id].failure_reason or "")


def _applied_features() -> set[str]:
    """Every staged OPNsense feature the services' appliers know."""
    from app.services import (
        adapter_opnsense_cron,
        adapter_opnsense_dhcp,
        adapter_opnsense_dns,
        adapter_opnsense_firewall,
        adapter_opnsense_ids,
        adapter_opnsense_interfaces,
        adapter_opnsense_nat,
        adapter_opnsense_routing,
        adapter_opnsense_services,
        adapter_opnsense_shaper,
        adapter_opnsense_system,
        adapter_opnsense_vpn,
    )

    modules = (
        adapter_opnsense_cron,
        adapter_opnsense_dhcp,
        adapter_opnsense_dns,
        adapter_opnsense_firewall,
        adapter_opnsense_ids,
        adapter_opnsense_interfaces,
        adapter_opnsense_nat,
        adapter_opnsense_routing,
        adapter_opnsense_services,
        adapter_opnsense_shaper,
        adapter_opnsense_system,
        adapter_opnsense_vpn,
    )
    return {feature for module in modules for feature, _op in module._APPLY}


def test_every_staged_opnsense_feature_is_sorted_for_a_put_back() -> None:
    """A new feature must be sorted here: is it in config.xml (a put-back takes it
    out and marks it failed) or not (a load, an action, a backup file)?"""
    from app.services.adapter_opnsense_firewall import NOT_IN_CONFIG

    features = _applied_features()
    assert features >= NOT_IN_CONFIG
    assert {f for f in features if f.endswith("apply")} <= NOT_IN_CONFIG
    assert features - NOT_IN_CONFIG == {
        "opnsense.cron.job",
        "opnsense.dhcp.static_mapping",
        "opnsense.dhcp.kea_subnet",
        "opnsense.dns.host_override",
        "opnsense.dns.domain_override",
        "opnsense.firewall.rule",
        "opnsense.firewall.alias",
        "opnsense.ids.settings",
        "opnsense.ids.rule_enable",
        "opnsense.ids.rule_disable",
        "opnsense.interfaces.vlan",
        "opnsense.nat.source_rule",
        "opnsense.nat.port_forward",
        "opnsense.routing.static_route",
        "opnsense.shaper.pipe",
        "opnsense.shaper.queue",
        "opnsense.shaper.rule",
        "opnsense.system.backup_restore",
        "opnsense.vpn.wireguard.server",
        "opnsense.vpn.wireguard.peer",
        "opnsense.vpn.openvpn.instance",
    }
