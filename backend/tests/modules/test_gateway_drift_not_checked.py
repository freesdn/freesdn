# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E446: a drift check says what it could not compare. Real PostgreSQL.

A site without a role map or a brain, a gateway whose sync is off, one that FreeSDN waits
for, is busy with, cannot reach or is refused by: each answered 200 with no new events,
which is what a site without drift answers.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi.encoders import jsonable_encoder
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterConnectionError
from app.core import device_breaker
from app.core.crypto import encrypt_dict
from app.core.device_breaker import DeviceBreaker
from app.models.core import Organization, Site
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import drift_api
from app.modules.gateway.models import (
    CanonicalDHCPScope,
    CanonicalDNSRecord,
    CanonicalVLAN,
    DistributionRecord,
    DistributionStatus,
    DriftEvent,
    DriftResolution,
    DriftType,
    NetworkRole,
    SiteRoleAssignment,
    SiteRoleMap,
    SuppressionRule,
)
from app.modules.gateway.services import drift_service
from app.modules.gateway.services.drift_service import DriftService
from tests.core.test_device_breaker import Clock, RedisDouble
from tests.modules.test_gateway_import_wizard import _admin


class _Brain:
    """A brain with everything FreeSDN has, whose reads and connection can fail."""

    refused: dict[str, AdapterResult] = {}
    connect_error: Exception | None = None

    async def __aenter__(self) -> Any:
        if self.connect_error:
            raise self.connect_error
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    def _answer(self, read: str, data: Any) -> AdapterResult:
        return self.refused.get(read) or AdapterResult.ok(data=data)

    async def get_vlan_devices(self) -> AdapterResult:
        return self._answer("vlans", [{"vlan_id": 40, "name": "vlan40"}])

    async def get_dhcp_leases(self) -> AdapterResult:
        return self._answer("leases", [])

    async def get_dhcp_scopes(self) -> AdapterResult:
        scope = {
            "interface": "vlan40",
            "names": ["vlan40"],
            "enabled": True,
            "range_start": "10.40.0.100",
            "range_end": "10.40.0.200",
        }
        return self._answer("scopes", {"scopes": [scope]})

    async def get_dns_overrides(self) -> AdapterResult:
        return self._answer("dns", [{"name": "nas.lab", "address": "10.40.0.5"}])


@pytest_asyncio.fixture
async def world(db_session, monkeypatch):
    org = Organization(name="Not checked", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    gw = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name="Core router",
        vendor="mikrotik",
        host="192.0.2.14",
        credentials=encrypt_dict({"username": "u", "password": "p"}),
        settings={},
        sync_enabled=True,
    )
    common = {"organization_id": org.id, "site_id": site.id}
    vlan = CanonicalVLAN(**common, vlan_id=40, name="v", subnet="10.40.0.0/24", gateway_ip="")
    db_session.add_all([gw, vlan])
    await db_session.flush()
    role_map = SiteRoleMap(**common)
    role_map.assignments = [
        SiteRoleAssignment(gateway_id=gw.id, device_type="gateway", role=NetworkRole.BRAIN)
    ]
    scope = CanonicalDHCPScope(
        **common,
        vlan_id=vlan.id,
        range_start="10.40.0.100",
        range_end="10.40.0.200",
        subnet_mask="255.255.255.0",
        gateway="10.40.0.1",
    )
    record = CanonicalDNSRecord(**common, record_type="A", hostname="nas.lab", value="10.40.0.5")
    db_session.add_all([role_map, scope, record])
    await db_session.commit()

    brain = _Brain()
    brain.refused = {}
    breaker = DeviceBreaker(
        failure_threshold=1, redis_factory=lambda store=RedisDouble(): store, clock=Clock()
    )
    monkeypatch.setattr(device_breaker, "gateway_breaker", breaker)

    @asynccontextmanager
    async def contact(_gw: Any, adapter: Any, _holder: str) -> Any:
        async with adapter as connected:
            yield connected

    monkeypatch.setattr(drift_service, "_contact", contact)
    monkeypatch.setattr(drift_service, "build_adapter", lambda _gw: brain)
    return SimpleNamespace(
        org=org,
        site=site,
        gw=gw,
        role_map=role_map,
        kept=[vlan, scope, record],
        brain=brain,
        breaker=breaker,
        common=common,
    )


async def _check(db: Any, world: Any) -> tuple[int, list[dict[str, Any]]]:
    """The button on the Drift page: the number of new events and what was not compared."""
    reply = jsonable_encoder(
        await drift_api.check_site_drift(
            world.site.id, current_user=_admin(world.org.id), svc=DriftService(db)
        )
    )
    assert reply["site_id"] == str(world.site.id)
    assert len(reply["events"]) == reply["new_events"]
    return reply["new_events"], reply["not_checked"]


KINDS = ["vlan", "dhcp_scope", "dns_record"]


async def test_a_check_that_compared_everything_says_nothing(db_session, world) -> None:
    assert await _check(db_session, world) == (0, [])


async def _sync_off(db: Any, world: Any, _monkeypatch: Any) -> None:
    world.gw.sync_enabled = False


async def _waiting(_db: Any, world: Any, _monkeypatch: Any) -> None:
    world.breaker.record_failure(device_breaker.gateway_key(world.gw.id), "connect: TimeoutError")


async def _busy(_db: Any, _world: Any, monkeypatch: Any) -> None:
    @asynccontextmanager
    async def taken(*_args: Any) -> Any:
        yield None

    monkeypatch.setattr(drift_service, "_contact", taken)


async def _unreachable(_db: Any, world: Any, _monkeypatch: Any) -> None:
    world.brain.connect_error = AdapterConnectionError("no route to 192.0.2.14")


async def _refused(_db: Any, world: Any, _monkeypatch: Any) -> None:
    no = AdapterResult.fail("403: password=hunter2 is wrong")
    world.brain.refused = dict.fromkeys(("vlans", "leases", "dns"), no)


@pytest.mark.parametrize(
    ("trouble", "reason"),
    [
        (_sync_off, "Sync is switched off for this gateway"),
        (_waiting, "The gateway did not answer lately: FreeSDN waits before it tries again"),
        (_busy, "FreeSDN is already talking to this gateway: try again in a minute"),
        (_unreachable, "The gateway did not answer"),
        (_refused, "The gateway refused the read"),
    ],
)
async def test_a_brain_that_was_not_read_is_named_with_the_reason(
    db_session, world, monkeypatch, trouble: Any, reason: str
) -> None:
    await trouble(db_session, world, monkeypatch)
    await db_session.commit()

    new, not_checked = await _check(db_session, world)

    entry = {"device_id": str(world.gw.id), "device": "Core router", "reason": reason}
    assert (new, not_checked) == (0, [{**entry, "kind": kind} for kind in KINDS])


async def test_one_read_that_failed_leaves_the_others_checked(db_session, world) -> None:
    """The DHCP scopes are a second read; and an adapter may not know a read at all."""
    world.brain.refused = {
        "scopes": AdapterResult.fail("ReadTimeout"),
        "dns": AdapterResult.fail("no such read", error_code="NOT_SUPPORTED"),
    }
    _new, not_checked = await _check(db_session, world)
    assert [(entry["kind"], entry["reason"]) for entry in not_checked] == [
        ("dhcp_scope", "The gateway did not answer"),
        ("dns_record", "FreeSDN cannot read this from this type of gateway"),
    ]


async def test_a_suppression_rule_that_was_not_looked_at_is_named(db_session, world) -> None:
    rule = SuppressionRule(
        **world.common,
        device_id=world.gw.id,
        resource_type="dhcp",
        scope="opt1",
        reason="the brain serves DHCP elsewhere",
        suppression_action="disable",
        is_active=True,
    )
    db_session.add(rule)
    await db_session.commit()
    world.brain.refused = {"scopes": AdapterResult.fail("403")}

    _new, not_checked = await _check(db_session, world)
    assert [entry["kind"] for entry in not_checked] == ["dhcp_scope", "dhcp"]


async def test_a_site_without_a_brain_or_a_role_map(db_session, world) -> None:
    nobody = {"device_id": None, "device": None}
    world.role_map.assignments[0].role = NetworkRole.LIMB
    await db_session.commit()
    _new, not_checked = await _check(db_session, world)
    reason = "No gateway of this site has the brain role"
    assert not_checked == [{**nobody, "kind": kind, "reason": reason} for kind in KINDS]

    await db_session.delete(world.role_map)
    await db_session.commit()
    _new, not_checked = await _check(db_session, world)
    reason = "This site has no role map: no gateway has a role in it"
    assert not_checked == [{**nobody, "kind": k, "reason": reason} for k in [*KINDS, "dhcp"]]


async def test_nothing_to_compare_is_not_an_unread_gateway(db_session, world) -> None:
    """A site without VLANs, scopes and records misses nothing by a gateway that is off."""
    for row in reversed(world.kept):
        await db_session.delete(row)
    world.gw.sync_enabled = False
    await db_session.commit()
    assert await _check(db_session, world) == (0, [])


async def test_a_range_on_the_vlan_itself_is_checked(db_session, world) -> None:
    """Found with E446: only a VLAN with a DHCP scope record was compared. One given its
    range after it was made has none, and was neither checked nor named."""
    vlan, scope, _record = world.kept
    await db_session.delete(scope)
    vlan.dhcp_enabled = True
    vlan.dhcp_range_start, vlan.dhcp_range_end = "10.40.0.100", "10.40.0.200"
    await db_session.commit()
    assert await _check(db_session, world) == (0, [])  # it is there

    world.brain.refused = {"scopes": AdapterResult.fail("no", error_code="NOT_SUPPORTED")}
    new, [entry] = await _check(db_session, world)
    assert (new, entry["kind"]) == (0, "dhcp_scope")

    world.brain.refused = {"scopes": AdapterResult.ok(data={"scopes": []})}
    assert await _check(db_session, world) == (1, [])
    [event] = (await db_session.execute(select(DriftEvent))).scalars().all()
    assert (event.resource_type, event.resource_id) == ("dhcp_scope", vlan.id)
    assert "vlan40 (10.40.0.100-10.40.0.200) missing" in event.message
    # The next check does not take it for an event about a scope that was removed.
    assert await _check(db_session, world) == (0, [])
    await db_session.refresh(event)
    assert event.resolution == DriftResolution.PENDING

    vlan.dhcp_enabled = False
    await db_session.commit()
    assert await _check(db_session, world) == (0, [])
    await db_session.refresh(event)
    assert event.resolution == DriftResolution.OBSOLETE


_NO_SCOPES = {"scopes": AdapterResult.ok(data={"scopes": []})}


def _handing_out(start: str, end: str) -> dict[str, AdapterResult]:
    row = {"interface": "vlan40", "names": ["vlan40"], "enabled": True}
    return {
        "scopes": AdapterResult.ok(
            data={"scopes": [{**row, "range_start": start, "range_end": end}]}
        )
    }


async def _open(db: Any) -> list[DriftEvent]:
    return [e for e in await _events(db) if e.resolution == DriftResolution.PENDING]


async def test_openwrts_usual_range_is_compared(db_session, world) -> None:
    """Review of 12-29: a VLAN with DHCP on and no range of its own gets the router's usual
    one on OpenWrt (start 100, limit 150). It was compared with nothing, so a range changed
    by hand, and a scope that was gone, were no drift."""
    vlan, scope, _record = world.kept
    await db_session.delete(scope)
    vlan.dhcp_enabled = True
    world.gw.vendor = "openwrt"
    await db_session.commit()
    # An import before 27.01 stored DHCP as on for a VLAN whose DHCP it had not read: only
    # what a distribution set on this gateway is compared. Each check was a false drift.
    for refused in (_NO_SCOPES, _handing_out("10.40.0.10", "10.40.0.20")):
        world.brain.refused = refused
        assert await _check(db_session, world) == (0, [])
    step = {"action": "create_dhcp_scope", "status": "failed", "device_id": str(world.gw.id)}
    run = DistributionRecord(
        organization_id=world.org.id,
        site_id=world.site.id,
        resource_type="vlan",
        resource_id=vlan.id,
        action="create",
        status=DistributionStatus.COMPLETED,
        plan={},
        step_results=[step],
    )
    db_session.add(run)
    await db_session.commit()
    assert await _check(db_session, world) == (0, [])
    run.step_results = [{**step, "status": "success"}]
    await db_session.commit()

    usual = _handing_out("10.40.0.100", "10.40.0.249")
    world.brain.refused = usual
    assert await _check(db_session, world) == (0, [])

    world.brain.refused = _handing_out("10.40.0.100", "10.40.0.119")
    assert await _check(db_session, world) == (1, [])
    assert await _check(db_session, world) == (0, [])  # the same one, still open
    [event] = await _events(db_session)
    assert (event.drift_type, event.resource_id) == (DriftType.RESOURCE_MODIFIED, vlan.id)
    assert "hands out 10.40.0.100-10.40.0.119 on vlan40" in event.message
    assert "usual range" in event.message and "10.40.0.100-10.40.0.249" in event.message

    world.brain.refused = _NO_SCOPES
    assert await _check(db_session, world) == (1, [])
    [event] = await _open(db_session)
    assert "vlan40 (10.40.0.100-10.40.0.249) missing" in event.message

    world.brain.refused = usual
    assert await _check(db_session, world) == (0, [])
    assert {e.resolution for e in await _events(db_session)} == {DriftResolution.AUTO_FIXED}


async def test_no_other_gateway_has_a_usual_range(db_session, world) -> None:
    """A distribution to any other gateway refuses a VLAN with DHCP on and no range: there is
    none to compare what somebody set there with."""
    vlan, scope, _record = world.kept
    await db_session.delete(scope)
    vlan.dhcp_enabled = True
    await db_session.commit()
    for vendor in ("mikrotik", "opnsense", "pfsense"):
        world.gw.vendor = vendor
        await db_session.commit()
        assert await _check(db_session, world) == (0, [])


def _static_only(vendor: str) -> dict[str, AdapterResult]:
    """VLAN 40's DHCP server set to static hosts only, as the vendor's adapter lists it."""
    from app.adapters.mikrotik import dhcp_scopes as routeros
    from app.adapters.openwrt import dhcp_scopes as openwrt

    if vendor == "mikrotik":
        rows = routeros.scopes(
            [
                {
                    ".id": "*1",
                    "name": "FreeSdn_vlan40",
                    "interface": "iot",
                    "address-pool": "static-only",
                    "disabled": "false",
                }
            ],
            [{".id": "*1", "name": "FreeSdn_vlan40_pool", "ranges": "10.40.0.100-10.40.0.200"}],
            [{".id": "*2", "name": "iot", "vlan-id": "40"}],
        )
    else:
        rows = openwrt.scopes(
            [("dhcp_vlan40", {"interface": "vlan40", "dynamicdhcp": "0"})],
            [("vlan40", {"proto": "static", "ipaddr": "10.40.0.1", "netmask": "255.255.255.0"})],
        )
    return {"scopes": AdapterResult.ok(data={"scopes": rows})}


@pytest.mark.parametrize("vendor", ["mikrotik", "openwrt"])
async def test_a_server_for_static_hosts_only_is_a_drift_that_says_so(
    db_session, world, vendor: str
) -> None:
    """Review of 12-29: a MikroTik server set to "static-only" was "could not be read" on
    every check. It is read, and hands out no range. On OpenWrt the scope was "missing",
    and the reapply this offered was refused by the section that is there."""
    world.gw.vendor = vendor
    await db_session.commit()
    world.brain.refused = _static_only(vendor)
    assert await _check(db_session, world) == (1, [])
    assert await _check(db_session, world) == (0, [])  # said once
    [event] = await _events(db_session)
    assert event.drift_type == DriftType.RESOURCE_MODIFIED
    assert "to its static hosts only" in event.message
    assert "10.40.0.100-10.40.0.200" in event.message
    with pytest.raises(ValueError, match="this is there but was changed"):
        await DriftService(db_session).resolve_event(event.id, "reapply")

    world.brain.refused = {}
    assert await _check(db_session, world) == (0, [])
    [event] = await _events(db_session)
    assert event.resolution == DriftResolution.AUTO_FIXED

    # With DHCP off for the VLAN, a DHCP server that runs there is still one too many.
    world.kept[0].dhcp_enabled = False
    await db_session.commit()
    world.brain.refused = _static_only(vendor)
    assert await _check(db_session, world) == (1, [])
    [event] = await _open(db_session)
    assert event.drift_type == DriftType.RESOURCE_ADDED


async def _events(db: Any) -> list[DriftEvent]:
    rows = await db.execute(
        select(DriftEvent)
        .order_by(DriftEvent.created_at, DriftEvent.drift_type)
        .execution_options(populate_existing=True)
    )
    return list(rows.scalars().all())


async def test_a_vlan_with_dhcp_off_misses_no_scope(db_session, world) -> None:
    """E647: its scope record stays, and each check called the scope missing on the brain. An
    event from before is closed."""
    vlan, _scope, _record = world.kept
    world.brain.refused = _NO_SCOPES
    assert await _check(db_session, world) == (1, [])
    [before] = await _events(db_session)
    assert before.drift_type == DriftType.RESOURCE_MISSING

    vlan.dhcp_enabled = False
    await db_session.commit()

    assert await _check(db_session, world) == (0, [])
    [event] = await _events(db_session)
    assert event.resolution == DriftResolution.OBSOLETE


@pytest.mark.parametrize("own_record", [True, False])
async def test_dhcp_that_is_off_and_still_served_is_a_drift_of_its_own(
    db_session, world, own_record: bool
) -> None:
    """E647: FreeSDN takes no scope away, so the brain went on handing out addresses, and
    nothing said so. With a scope record and with the range on the VLAN alone."""
    vlan, scope, _record = world.kept
    vlan.dhcp_enabled = False
    named = scope.id if own_record else vlan.id
    if not own_record:
        await db_session.delete(scope)
        vlan.dhcp_range_start, vlan.dhcp_range_end = "10.40.0.100", "10.40.0.200"
    await db_session.commit()

    assert await _check(db_session, world) == (1, [])
    assert await _check(db_session, world) == (0, [])  # the same one, still open
    [event] = await _events(db_session)
    assert (event.drift_type, event.resource_id) == (DriftType.RESOURCE_ADDED, named)
    assert "DHCP is off for VLAN 40" in event.message
    assert "still hands out addresses on vlan40" in event.message
    assert event.actual_value["interface"] == "vlan40"
    assert event.resolution == DriftResolution.PENDING

    # A distribution takes no scope away: "reapply" would have marked it fixed.
    with pytest.raises(ValueError, match="cannot put this back.*stays open"):
        await DriftService(db_session).resolve_event(event.id, "reapply")

    vlan.dhcp_enabled = True
    vlan.dhcp_range_start, vlan.dhcp_range_end = "10.40.0.100", "10.40.0.200"
    await db_session.commit()
    assert await _check(db_session, world) == (0, [])
    [event] = await _events(db_session)
    assert event.resolution == DriftResolution.OBSOLETE


async def test_an_ignored_answer_holds_until_dhcp_is_switched(db_session, world) -> None:
    """E647: "ignore" is about this drift. DHCP on again and off again is a new one."""
    vlan, _scope, _record = world.kept
    vlan.dhcp_enabled = False
    await db_session.commit()
    assert await _check(db_session, world) == (1, [])
    [event] = await _events(db_session)
    await DriftService(db_session).resolve_event(event.id, "ignore")
    assert await _check(db_session, world) == (0, [])

    for on, new in ((True, 0), (False, 1)):
        vlan.dhcp_enabled = on
        await db_session.commit()
        assert await _check(db_session, world) == (new, [])


async def test_the_gateways_own_dhcp_on_an_imported_vlan_is_no_drift(db_session, world) -> None:
    """E647: an import leaves DHCP off, for it does not know it. Without a scope record or a
    range FreeSDN never had a say in it."""
    vlan, scope, _record = world.kept
    await db_session.delete(scope)
    vlan.dhcp_enabled = False
    await db_session.commit()
    assert await _check(db_session, world) == (0, [])
