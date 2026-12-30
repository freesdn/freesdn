# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN's DHCP range that is not the one its gateway hands out (E1603).

The drift check looked only at whether a scope is there: a range changed on the gateway by
hand was no drift. And a range edited in FreeSDN never got to a pfSense or an OpenWrt: the
scope of the VLAN's own first distribution was refused as somebody else's.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.adapters.apply_context import apply_window
from app.modules.gateway.models import (
    CanonicalDHCPScope,
    DriftEvent,
    DriftType,
    SiteRoleAssignment,
    SiteRoleMap,
)
from app.modules.gateway.services import distribution_service as ds
from app.modules.gateway.services.drift_service import DriftService
from tests.adapters.test_openwrt_alias_vlan_writes import _SCOPE, _Fw4Box, _vlan40
from tests.modules.test_gateway_distribution_groups import (  # noqa: F401
    _engine_map,
    mode,
    world,
)
from tests.modules.test_gateway_drift_scope_names import (  # noqa: F401
    _DB,
    _Adapter,
    _brain_inputs,
    _role_map,
    device,
)


def _served(start: str, end: str) -> dict[str, Any]:
    return {
        "interface": "opt1",
        "enabled": True,
        "range_start": start,
        "range_end": end,
        "names": ["opt1", "vlan20"],
    }


async def _found(holder: dict[str, Any], *scopes: dict[str, Any], vendor: str = "pfsense") -> Any:
    holder["adapter"] = _Adapter(list(scopes))
    gw, scope, vlan = _brain_inputs(20)
    gw.vendor, vlan.subnet = vendor, "10.0.20.0/24"
    scope.range_start, scope.range_end = "10.0.20.1", "10.0.20.199"
    service = DriftService(_DB([gw], [scope], [vlan]))  # type: ignore[arg-type]
    return await service._check_brain_dhcp(_role_map(gw))


async def test_a_range_changed_on_the_gateway_is_drift(
    device: dict[str, Any],  # noqa: F811
) -> None:
    """E1603: "no drift", while the gateway handed out other addresses."""
    [event] = await _found(device, _served("10.0.20.50", "10.0.20.60"))

    assert event.drift_type == DriftType.RESOURCE_MODIFIED
    assert event.resource_type == "dhcp_scope"
    assert event.expected_value["range_end"] == "10.0.20.199"
    assert event.actual_value == {
        "interface": "opt1",
        "range_start": "10.0.20.50",
        "range_end": "10.0.20.60",
    }
    assert "10.0.20.50-10.0.20.60" in event.message and "10.0.20.1-10.0.20.199" in event.message

    # The VLAN's own range, and one that is not told.
    assert await _found(device, _served("10.0.20.1", "10.0.20.199")) == []
    assert await _found(device, _served("", "")) == []
    # OpenWrt's adapter leaves the network's first address to the router: no change by hand.
    from_two = _served("10.0.20.2", "10.0.20.199")
    assert await _found(device, from_two, vendor="openwrt") == []
    assert len(await _found(device, from_two)) == 1


async def test_a_range_beside_the_vlans_own_is_drift(
    device: dict[str, Any],  # noqa: F811
) -> None:
    """Review of 12-29 (S4): the row with the VLAN's range hid every other one of the same
    interface: a second DHCP section, or a second range of the same server."""
    own, extra = _served("10.0.20.1", "10.0.20.199"), _served("10.0.20.200", "10.0.20.210")
    for rows in (
        (own, extra),
        (extra, own),
        ({**own, "more_ranges": [("10.0.20.200", "10.0.20.210")]},),
    ):
        [event] = await _found(device, *rows)
        assert event.drift_type == DriftType.RESOURCE_MODIFIED
        assert event.actual_value == {
            "interface": "opt1",
            "range_start": "10.0.20.200",
            "range_end": "10.0.20.210",
        }
    # Two others are two events. The same tag on another interface is another segment's.
    third = _served("10.0.20.220", "10.0.20.230")
    assert len(await _found(device, third, own, extra)) == 2
    assert await _found(device, {**extra, "interface": "opt7"}, own) == []


async def test_the_ranges_of_two_scope_records_are_no_drift(
    device: dict[str, Any],  # noqa: F811
) -> None:
    """A VLAN may have two scope records: neither range is a stranger's to the other one."""
    device["adapter"] = _Adapter(
        [_served("10.0.20.1", "10.0.20.99"), _served("10.0.20.150", "10.0.20.199")]
    )
    gw, scope, vlan = _brain_inputs(20)
    scope.range_start, scope.range_end = "10.0.20.1", "10.0.20.99"
    second = SimpleNamespace(**{**vars(scope), "id": uuid4()})
    second.range_start, second.range_end = "10.0.20.150", "10.0.20.199"
    service = DriftService(_DB([gw], [scope, second], [vlan]))  # type: ignore[arg-type]
    assert await service._check_brain_dhcp(_role_map(gw)) == []
    assert service.not_checked == []


async def _with_a_brain(db_session: Any, w: Any) -> None:
    """gw0 as the site's brain, and the scope record of its VLAN."""
    role_map = SiteRoleMap(organization_id=w.org.id, site_id=w.site.id)
    db_session.add(role_map)
    await db_session.flush()
    db_session.add_all(
        [
            SiteRoleAssignment(
                role_map_id=role_map.id,
                device_type="gateway",
                gateway_id=w.gws[0].id,
                role="brain",
                priority=0,
            ),
            CanonicalDHCPScope(
                organization_id=w.org.id,
                site_id=w.site.id,
                vlan_id=w.vlan.id,
                range_start="10.40.0.100",
                range_end="10.40.0.200",
                subnet_mask="255.255.255.0",
                gateway="10.40.0.1",
            ),
        ]
    )
    w.gws[0].sync_enabled = True
    await db_session.commit()


async def _open(
    db_session: Any, w: Any, holder: dict[str, Any], *ranges: tuple[str, str]
) -> tuple[list[str], list[str]]:
    """A drift check of a brain that hands out these ranges on VLAN 40: the DHCP events
    open after it, and why the check did not compare DHCP."""
    rows = [{**_served(*span), "names": ["opt1", "vlan40"]} for span in ranges]
    holder["adapter"] = _Adapter(rows)
    service = DriftService(db_session)
    await service.check_site(w.site.id)
    await db_session.commit()
    messages = await db_session.scalars(
        select(DriftEvent.message)
        .where(DriftEvent.resource_type == "dhcp_scope", DriftEvent.resolved_at.is_(None))
        .order_by(DriftEvent.message)
    )
    unread = [e["reason"] for e in service.not_checked if e["kind"] == "dhcp_scope"]
    return list(messages), unread


async def test_a_range_put_back_ends_its_drift(
    db_session: Any,
    world: Any,  # noqa: F811
    device: dict[str, Any],  # noqa: F811
) -> None:
    """E1603: the event stays while the range does, another range by hand is another event,
    and both end when the gateway hands out the VLAN's again."""
    await _with_a_brain(db_session, world)

    async def check(start: str, end: str) -> list[str]:
        return (await _open(db_session, world, device, (start, end)))[0]

    [first] = await check("10.40.0.100", "10.40.0.120")
    assert "10.40.0.100-10.40.0.120" in first
    assert await check("10.40.0.100", "10.40.0.120") == [first]
    [second] = await check("10.40.0.100", "10.40.0.130")
    assert "10.40.0.100-10.40.0.130" in second
    assert await check("10.40.0.100", "10.40.0.200") == []


async def test_a_range_that_was_not_read_or_is_still_there_ends_no_drift(
    db_session: Any,
    world: Any,  # noqa: F811
    device: dict[str, Any],  # noqa: F811
) -> None:
    """Review of 12-29 (L12, S4): a range that could not be read counted as the VLAN's, and
    so did any range beside it. The event of a range changed by hand was closed as fixed."""
    await _with_a_brain(db_session, world)
    own, other = ("10.40.0.100", "10.40.0.200"), ("10.40.0.10", "10.40.0.20")

    [first], unread = await _open(db_session, world, device, other)
    assert "10.40.0.10-10.40.0.20" in first and unread == []

    for there in ([("", "")], [own, ("", "")], [("", ""), own]):
        events, unread = await _open(db_session, world, device, *there)
        assert events == [first], there
        assert unread == [
            "Not every DHCP range the gateway has for VLAN 40 (iot) could be read, so they were "
            "not all compared"
        ]
    # Beside the VLAN's own it is the same drift still, and no second event.
    assert await _open(db_session, world, device, own, other) == ([first], [])
    events, _ = await _open(db_session, world, device, own, other, ("10.40.0.30", "10.40.0.40"))
    assert len(events) == 2 and first in events
    assert await _open(db_session, world, device, own) == ([], [])


async def test_an_edited_range_goes_over_the_one_freesdn_set(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    """E1603: the second distribution tells the gateway which range the first one set, so
    that its own scope can take the new one; a run that made none tells nothing. The undo of
    the first run, which made the scope, looks for the range it has now."""
    from app.modules.gateway.services.distribution_service import DistributionService

    box, scope = world.box, ("gw0", "create_dhcp_scope")
    world.gws[0].vendor = "pfsense"
    await db_session.commit()
    made = {"interface": "opt1", "real_if": "igb0.40", "vlan_descr": "iot"}
    box.params, box.existed = [], set()
    box.answers = {scope: {**made, "range": "10.40.0.100-10.40.0.200"}}
    service = DistributionService(db_session)

    def sent(method: str) -> dict[str, Any]:
        return [kw for name, at, kw in box.params if (name, at) == ("gw0", method)][-1]

    first = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    assert "own_range" not in sent("create_dhcp_scope")

    world.vlan.dhcp_range_end = "10.40.0.150"
    await db_session.commit()
    box.existed = {("gw0", "create_vlan_interface"), ("gw1", "create_vlan"), scope}
    box.answers = {scope: {**made, "range": "10.40.0.100-10.40.0.150"}}
    await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    assert sent("create_dhcp_scope")["own_range"] == "10.40.0.100-10.40.0.200"
    assert sent("create_dhcp_scope")["range_end"] == "10.40.0.150"

    undo = await service.rollback_distribution(first, triggered_by=None)
    assert undo.error_message is None
    assert sent("delete_dhcp_scope")["range"] == "10.40.0.100-10.40.0.150"


@pytest.mark.parametrize("last", ["10.40.0.150", "10.40.0.200"])
async def test_an_undo_leaves_the_scope_of_a_later_distribution(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
    last: str,
) -> None:
    """Review of 12-29 (L4): the DHCP server of the first run was switched off by hand, and a
    second run set it up again, with the same range or another. Undoing the first run then
    switched off the second one's. It is left, that is said, and the second run's undo takes
    it, with the range it set."""
    from app.modules.gateway.services.distribution_service import DistributionService

    box, scope = world.box, ("gw0", "create_dhcp_scope")
    world.gws[0].vendor = "pfsense"
    await db_session.commit()
    made = {"interface": "opt1", "real_if": "igb0.40", "vlan_descr": "iot"}
    vlans = {("gw0", "create_vlan_interface"), ("gw1", "create_vlan")}
    box.params, box.existed = [], set(vlans)
    box.answers = {scope: {**made, "range": "10.40.0.100-10.40.0.200"}}
    service = DistributionService(db_session)

    def sent(method: str) -> list[dict[str, Any]]:
        return [kw for name, at, kw in box.params if (name, at) == ("gw0", method)]

    first = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    world.vlan.dhcp_range_end = last
    await db_session.commit()
    box.existed = {*vlans, ("gw0", "create_alias")}
    box.answers = {scope: {**made, "range": f"10.40.0.100-{last}"}}
    second = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)

    undo = await service.rollback_distribution(first, triggered_by=None)
    assert undo.error_message is None and sent("delete_dhcp_scope") == []
    assert len(sent("delete_alias")) == 1  # that one is the first run's
    [kept] = [
        s
        for s in undo.step_results
        if s["status"] == "kept" and s["action"] == "create_dhcp_scope"
    ]
    assert "a later distribution made it again" in kept["reason"]
    assert first.status == "rolled_back" and second.status == "completed"

    undo = await service.rollback_distribution(second, triggered_by=None)
    assert undo.error_message is None and second.status == "rolled_back"
    [taken] = sent("delete_dhcp_scope")
    assert taken["range"] == f"10.40.0.100-{last}" and taken["server"] == "opt1"


async def test_a_vlan_whose_dhcp_is_a_later_runs_goes_after_that_ones_undo(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    """L4, as a drift "reapply" leaves it: the first run made the VLAN and its DHCP, the
    second its DHCP again. pfSense keeps a VLAN whose DHCP is on, so the first undo stops
    there; once the second run is undone its retry takes the rest, and all is gone."""
    from app.modules.gateway.services.distribution_service import DistributionService

    box, scope = world.box, ("gw0", "create_dhcp_scope")
    for gw in world.gws:
        gw.vendor = "pfsense"
    await db_session.commit()
    vlan = {"uuid": None, "vlan_descr": "iot", "interface_id": "opt1"}
    made = {"interface": "opt1", "real_if": "igb0.40", "vlan_descr": "iot"}
    box.answers = {
        ("gw0", "create_vlan_interface"): vlan,
        ("gw1", "create_vlan"): vlan,
        scope: {**made, "range": "10.40.0.100-10.40.0.200"},
    }
    service = DistributionService(db_session)
    first = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    box.existed = {
        ("gw0", "create_vlan_interface"),
        ("gw1", "create_vlan"),
        ("gw0", "create_alias"),
    }
    second = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    box.calls.clear()

    box.refuse = {("gw0", "delete_vlan_interface")}
    failed = await service.rollback_distribution(first, triggered_by=None)
    assert failed.status == "failed" and ("gw0", "delete_dhcp_scope") not in box.calls
    box.refuse = set()
    assert (await service.rollback_distribution(second, triggered_by=None)).status == "completed"
    assert box.calls[-1] == ("gw0", "delete_dhcp_scope")
    retried = await service.retry_removal(failed, triggered_by=None)
    assert retried.status == "completed" and box.calls[-1] == ("gw0", "delete_vlan_interface")
    assert first.status == second.status == "rolled_back"


async def test_an_undo_takes_its_own_server_where_a_later_run_set_another(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    """L4: a later run that set DHCP on another interface (the VLAN moved to another parent)
    made another scope: the first run's is still its own, with the range it was given."""
    from app.modules.gateway.services.distribution_service import DistributionService

    box, scope = world.box, ("gw0", "create_dhcp_scope")
    world.gws[0].vendor = "pfsense"
    await db_session.commit()
    made = {"real_if": "igb0.40", "vlan_descr": "iot"}
    box.params, box.existed = [], {("gw0", "create_vlan_interface"), ("gw1", "create_vlan")}
    service = DistributionService(db_session)
    runs = []
    for server, last in (("opt1", "10.40.0.200"), ("opt5", "10.40.0.150")):
        world.vlan.dhcp_range_end = last
        await db_session.commit()
        box.answers = {scope: {**made, "interface": server, "range": f"10.40.0.100-{last}"}}
        runs.append(
            await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
        )

    await service.rollback_distribution(runs[0], triggered_by=None)
    [taken] = [kw for _, at, kw in box.params if at == "delete_dhcp_scope"]
    assert (taken["server"], taken["range"]) == ("opt1", "10.40.0.100-10.40.0.200")


async def test_a_range_a_failed_later_run_may_have_set_is_freesdns_too(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    """Review of 12-29: a second run set its range and failed after that. The undo of the
    first named the first range alone, and was refused for good by FreeSDN's own."""
    from app.modules.gateway.services.distribution_service import DistributionService

    box, scope = world.box, ("gw0", "create_dhcp_scope")
    service, runs = DistributionService(db_session), []
    box.params = []
    for last, refuse in (("10.40.0.200", set()), ("10.40.0.150", {scope})):
        world.vlan.dhcp_range_end, box.refuse = last, refuse
        await db_session.commit()
        runs.append(
            await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
        )
    assert [run.status for run in runs][0] == "completed" and runs[1].status != "completed"
    box.refuse = set()
    box.params.clear()

    await service.rollback_distribution(runs[0], triggered_by=None)
    [taken] = [kw for _, at, kw in box.params if at == "delete_dhcp_scope"]
    assert taken["range"] == "10.40.0.100-10.40.0.200 or 10.40.0.100-10.40.0.150"


async def test_an_undo_reads_the_range_in_the_subnet_it_was_set_in(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The VLAN got another subnet and was distributed again. The undo of the first run named
    the new range in the old subnet, so OpenWrt, which keeps a range as an offset, refused it
    and left the DHCP server on."""
    from app.modules.gateway.services.distribution_service import DistributionService

    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    box, scope = world.box, ("gw0", "create_dhcp_scope")
    world.gws[0].vendor = "openwrt"
    await db_session.commit()
    box.params, service = [], DistributionService(db_session)
    first = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    vlan = world.vlan
    vlan.subnet, vlan.gateway_ip = "198.51.100.0/24", "198.51.100.1"
    vlan.dhcp_range_start, vlan.dhcp_range_end = "198.51.100.100", "198.51.100.200"
    await db_session.commit()
    box.existed = {("gw0", "create_vlan_interface"), ("gw1", "create_vlan"), scope}
    await service.distribute_vlan(vlan, _engine_map(world), triggered_by=None)

    await service.rollback_distribution(first, triggered_by=None)
    [taken] = [kw for _, at, kw in box.params if at == "delete_dhcp_scope"]
    assert taken["range"] == "198.51.100.100-198.51.100.200"

    router = _Fw4Box()
    with apply_window():
        adapter = await _vlan40(router)
        made = await adapter.create_dhcp_scope(
            "vlan40", vlan.dhcp_range_start, vlan.dhcp_range_end, subnet=vlan.subnet
        )
        assert made.success, made.error
        gone = await adapter.delete_dhcp_scope(**taken)
    assert gone.success, gone.error
    assert "dhcp_vlan40" not in router.config["dhcp"]


async def test_what_a_later_run_made_again_is_not_an_earlier_ones(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    """L4 for what a gateway knows by its name alone: an OpenWrt's VLAN and scope, and an
    alias. All were removed by hand and a second run made them again: nothing of the first
    is left to remove, and that is the answer. Once the second is undone, the first can be."""
    from app.modules.gateway.services.distribution_service import (
        DistributionError,
        DistributionService,
    )

    box = world.box
    for gw in world.gws:
        gw.vendor = "openwrt"
    await db_session.commit()
    no_id = {"uuid": None, "parent": None}
    box.answers = {("gw0", "create_vlan_interface"): no_id, ("gw1", "create_vlan"): no_id}
    service = DistributionService(db_session)
    first = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    second = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    box.calls.clear()

    with pytest.raises(DistributionError, match="a later distribution made it again"):
        await service.rollback_distribution(first, triggered_by=None)
    assert box.calls == [] and not first.rollback_executed

    assert (await service.rollback_distribution(second, triggered_by=None)).status == "completed"
    assert (await service.rollback_distribution(first, triggered_by=None)).status == "completed"


async def test_a_run_is_rolled_back_when_only_another_ones_vlan_is_there(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    """Review of 12-29: MikroTik and OPNsense know their VLANs by an id, and say that another
    one with the tag is there. The first run stayed "distributed" for that, also once the
    second was undone, and the VLAN could not be deleted."""
    from app.adapters.dhcp_scope_notes import another_vlan
    from app.modules.gateway.services.distribution_service import DistributionService

    box, vlan = world.box, ("gw0", "delete_vlan_interface")
    service = DistributionService(db_session)
    first = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    box.answers = {vlan: {"already_absent": True, **another_vlan(40, ["vlan40"])}}

    undo = await service.rollback_distribution(first, triggered_by=None)

    assert undo.error_message is None and first.status == "rolled_back"
    [said] = [s for s in undo.step_results if s["action"] == "delete_vlan_interface"]
    assert "which this distribution did not make" in said["reason"]
    assert await service.distributed_to(world.vlan) == []


async def test_a_run_that_ends_right_before_an_undo_is_looked_at(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review of 12-29: the later runs were read before the undo had the site to itself."""
    from app.modules.gateway.services.distribution_service import (
        DistributionError,
        DistributionService,
    )

    for gw in world.gws:
        gw.vendor = "openwrt"
    await db_session.commit()
    no_id = {"uuid": None, "parent": None}
    world.box.answers = {("gw0", "create_vlan_interface"): no_id, ("gw1", "create_vlan"): no_id}
    service, other = DistributionService(db_session), DistributionService(db_session)
    first = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)

    async def meanwhile(*_: Any, **__: Any) -> None:
        await other.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
        world.box.calls.clear()

    monkeypatch.setattr(service, "_refuse_cutting_off", meanwhile)
    with pytest.raises(DistributionError, match="ended in the meantime"):
        await service.rollback_distribution(first, triggered_by=None)
    assert world.box.calls == [] and first.status == "completed"


async def test_an_undo_waits_for_a_later_run_that_has_not_said_what_it_made(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    """L4: a later run that stopped before it recorded its results may have made the scope
    that is there now. Not known: nothing is removed until it is."""
    from app.modules.gateway.services.distribution_service import (
        DistributionError,
        DistributionService,
    )

    service = DistributionService(db_session)
    first = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    second = await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    results, second.step_results, second.status = second.step_results, None, "executing"
    await db_session.commit()
    world.box.calls.clear()

    with pytest.raises(DistributionError, match=f"{second.id}.*has not recorded yet"):
        await service.rollback_distribution(first, triggered_by=None)
    assert world.box.calls == []
    second.step_results, second.status = results, "completed"
    await db_session.commit()


async def test_a_scope_that_was_there_before_is_not_freesdns(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    """E1603: only a scope that a distribution made may take an edited range. One it found
    there stays protected, and so does every scope of a gateway pointed at other hardware."""
    from app.modules.gateway.services.distribution_service import DistributionService

    box, scope = world.box, ("gw0", "create_dhcp_scope")
    world.gws[0].vendor = "pfsense"
    await db_session.commit()
    box.params, box.existed = [], {scope}
    service = DistributionService(db_session)

    async def second(end: str) -> dict[str, Any]:
        world.vlan.dhcp_range_end = end
        await db_session.commit()
        await service.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
        return [kw for name, at, kw in box.params if (name, at) == scope][-1]

    assert "own_range" not in await second("10.40.0.200")
    assert "own_range" not in await second("10.40.0.150")

    box.existed = set()
    assert "own_range" not in await second("10.40.0.151")  # this run makes one
    assert (await second("10.40.0.152"))["own_range"] == "10.40.0.100-10.40.0.151"


async def test_openwrts_own_section_takes_the_edited_range(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1603: the same on OpenWrt, where the section of FreeSDN's own name was refused too;
    a range changed in it by hand since stays."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    box = _Fw4Box()
    with apply_window():
        adapter = await _vlan40(box)
        assert (await adapter.create_dhcp_scope(**_SCOPE)).success
        section = box.config["dhcp"]["dhcp_vlan40"]
        before = (section["start"], section["limit"])
        base, last = _SCOPE["range_end"].rsplit(".", 1)
        shorter = {**_SCOPE, "range_end": f"{base}.{int(last) - 10}"}
        own = f"{_SCOPE['range_start']}-{_SCOPE['range_end']}"

        moved = await adapter.create_dhcp_scope(**shorter, own_range=own)
        assert moved.success, moved.error
        section = box.config["dhcp"]["dhcp_vlan40"]
        assert int(section["limit"]) == int(before[1]) - 10 and section["start"] == before[0]

        section["limit"] = "7"
        by_hand = await adapter.create_dhcp_scope(**_SCOPE, own_range=own)
        assert not by_hand.success and box.config["dhcp"]["dhcp_vlan40"]["limit"] == "7"


async def test_openwrts_section_of_an_older_version_is_set_right(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Up to 27.01.0-beta.7 a range from .1 ended an address later (E1495). The drift check
    said to distribute it again, and that was refused as "other settings"."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    box = _Fw4Box()
    base = _SCOPE["range_start"].rsplit(".", 1)[0]
    scope = {**_SCOPE, "range_start": f"{base}.1", "range_end": f"{base}.50"}
    with apply_window():
        adapter = await _vlan40(box)
        assert (await adapter.create_dhcp_scope(**scope)).success
        section = box.config["dhcp"]["dhcp_vlan40"]
        assert (section["start"], section["limit"]) == ("2", "49")
        section["limit"] = "50"
        again = await adapter.create_dhcp_scope(**scope, own_range=f"{base}.1-{base}.50")
        assert again.success, again.error
        assert box.config["dhcp"]["dhcp_vlan40"]["limit"] == "49"
        assert f"(before: {base}.2-{base}.51)" in again.data["left_in_place"]


async def test_openwrts_section_follows_a_subnet_and_a_range_edited_together(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenWrt keeps an offset: read in the new subnet, the old range was somebody else's."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    box = _Fw4Box()
    new = {
        **_SCOPE,
        "subnet": "203.0.113.0/24",
        "gateway": "203.0.113.1",
        "range_start": "203.0.113.20",
        "range_end": "203.0.113.60",
    }
    own = {"own_range": f"{_SCOPE['range_start']}-{_SCOPE['range_end']}"}
    with apply_window():
        adapter = await _vlan40(box)
        assert (await adapter.create_dhcp_scope(**_SCOPE)).success
        assert not (await adapter.create_dhcp_scope(**new, **own)).success
        moved = await adapter.create_dhcp_scope(**new, **own, own_subnet=_SCOPE["subnet"])
        assert moved.success, moved.error
    section = box.config["dhcp"]["dhcp_vlan40"]
    assert (section["start"], section["limit"]) == ("20", "41")


async def test_openwrts_section_follows_a_subnet_that_begins_elsewhere(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The VLAN got a wider subnet and kept its range: the same addresses are another offset.
    The step said "nothing changed" and the router handed out others."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    box = _Fw4Box()
    scope = {**_SCOPE, "range_start": "203.0.113.20", "range_end": "203.0.113.60"}
    old = {**scope, "subnet": "203.0.113.0/24", "gateway": "203.0.113.1"}
    new = {**scope, "subnet": "203.0.112.0/23", "gateway": "203.0.113.1"}
    with apply_window():
        adapter = await _vlan40(box)
        assert (await adapter.create_dhcp_scope(**old)).success
        again = await adapter.create_dhcp_scope(
            **new, own_range="203.0.113.20-203.0.113.60", own_subnet=old["subnet"]
        )
        assert again.success, again.error
    section = box.config["dhcp"]["dhcp_vlan40"]
    assert (section["start"], section["limit"]) == ("276", "41")
    assert (
        "range now 203.0.113.20-203.0.113.60 (before: 203.0.112.20-203.0.112.60)"
        in (again.data["left_in_place"])
    )


@pytest.mark.parametrize(
    ("subnet", "first", "last"),
    [
        ("203.0.113.0/24", "203.0.113.30", "203.0.113.70"),
        ("203.0.112.0/23", "203.0.113.20", "203.0.113.60"),
        ("203.0.112.0/23", "203.0.113.30", "203.0.113.70"),
        ("198.51.100.0/24", "198.51.100.30", "198.51.100.70"),
    ],
    ids=["another range", "a wider subnet", "both", "another subnet"],
)
async def test_openwrts_undo_takes_what_a_failed_run_set_in_another_subnet(
    monkeypatch: pytest.MonkeyPatch, subnet: str, first: str, last: str
) -> None:
    """A later run set its range and failed after it. The undo of the first one read that
    range in the first one's subnet, and called FreeSDN's own section changed by hand."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    monkeypatch.setattr(ds, "_device_identity", lambda _gw: "x")
    gw, box = SimpleNamespace(id=uuid4(), vendor="openwrt"), _Fw4Box()
    old = {
        "interface": "vlan40",
        "subnet": "203.0.113.0/24",
        "range_start": "203.0.113.20",
        "range_end": "203.0.113.60",
    }
    new = {"interface": "vlan40", "subnet": subnet, "range_start": first, "range_end": last}
    step = {
        "action": "create_dhcp_scope",
        "device_id": str(gw.id),
        "device_identity": "x",
        "status": "success",
        "created": True,
        "params": old,
    }
    made, failed = uuid4(), uuid4()
    runs = [(failed, [{**step, "status": "failed", "params": new}]), (made, [step])]
    with apply_window():
        adapter = await _vlan40(box)
        monkeypatch.setattr(ds, "build_adapter", lambda _gw: adapter)
        plan = ds.DistributionService._build_undo_plan(
            [ds._as_left(step, made, runs, {made})], {gw.id: gw}
        )
        (undo,) = [s["params"] for s in plan["steps"] if s["action"] == "delete_dhcp_scope"]
        for asked in (old, new):  # it failed before it set its own, or after that
            assert (await adapter.create_dhcp_scope(**asked)).success
            section = box.config["dhcp"]["dhcp_vlan40"]
            set_there, section["limit"] = section["limit"], "7"
            by_hand = await adapter.delete_dhcp_scope(**undo)
            assert not by_hand.success and "dhcp_vlan40" in box.config["dhcp"]
            section["limit"] = set_there
            gone = await adapter.delete_dhcp_scope(**undo)
            assert gone.success, gone.error
            assert "dhcp_vlan40" not in box.config["dhcp"]


async def test_the_subnet_of_the_old_range_is_named_to_openwrt_only(
    db_session: Any,
    world: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    from app.modules.gateway.services.distribution_service import DistributionService

    box, scope, vlan = world.box, ("gw0", "create_dhcp_scope"), world.vlan
    for vendor in ("openwrt", "pfsense"):
        world.gws[0].vendor, old = vendor, str(vlan.subnet)
        await db_session.commit()
        box.params, box.existed, service = [], set(), DistributionService(db_session)
        await service.distribute_vlan(vlan, _engine_map(world), triggered_by=None)
        await service.distribute_vlan(vlan, _engine_map(world), triggered_by=None)
        sent = [kw for name, at, kw in box.params if (name, at) == scope][-1]
        assert sent["own_range"]
        assert sent.get("own_subnet") == (old if vendor == "openwrt" else None)


async def test_openwrts_usual_range_is_undone_while_it_is_the_usual_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L5, from the create to the undo: a VLAN without a range gets the router's usual one."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    box = _Fw4Box()
    usual: dict[str, Any] = {**_SCOPE, "range_start": None, "range_end": None}
    undo = {"interface": "vlan40", "range": "-", "subnet": _SCOPE["subnet"]}
    with apply_window():
        adapter = await _vlan40(box)
        assert (await adapter.create_dhcp_scope(**usual)).success
        section = box.config["dhcp"]["dhcp_vlan40"]
        made, section["limit"] = section["limit"], "20"
        assert not (await adapter.delete_dhcp_scope(**undo)).success
        assert "dhcp_vlan40" in box.config["dhcp"]
        assert "fsdn_dhcp_vlan40" in box.config["firewall"]

        section["limit"] = made
        assert (await adapter.delete_dhcp_scope(**undo)).success
        assert "dhcp_vlan40" not in box.config["dhcp"]


async def test_the_usual_range_openwrt_gets_is_the_one_drift_expects(
    monkeypatch: pytest.MonkeyPatch,
    device: dict[str, Any],  # noqa: F811
) -> None:
    """Review of 12-29, from the create to the check: what the adapter sets for a VLAN
    without a range is no drift, and one changed on the router is."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    box = _Fw4Box()

    async def drift() -> list[str]:
        listed = await adapter.get_dhcp_scopes()
        assert listed.success, listed.error
        device["adapter"] = _Adapter(listed.data["scopes"])
        gw, _scope, vlan = _brain_inputs(40)
        gw.vendor, vlan.subnet = "openwrt", _SCOPE["subnet"]
        vlan.organization_id = vlan.site_id = uuid4()
        vlan.dhcp_range_start = vlan.dhcp_range_end = None
        service = DriftService(_DB([gw], [], [vlan]))  # type: ignore[arg-type]
        events = await service._check_brain_dhcp(_role_map(gw))
        assert service.not_checked == []
        return [e.message for e in events]

    with apply_window():
        adapter = await _vlan40(box)
        usual: dict[str, Any] = {**_SCOPE, "range_start": None, "range_end": None}
        assert (await adapter.create_dhcp_scope(**usual)).success
        assert await drift() == []
        box.config["dhcp"]["dhcp_vlan40"]["limit"] = "20"
        [message] = await drift()
        assert "usual range" in message


def test_nothing_else_is_compared_by_its_message() -> None:
    """E1603: only a range's event is told apart by its text; a VLAN switched off on the
    device keeps one event whatever its text says."""
    from app.modules.gateway.services.drift_service import _drift_key

    def event(kind: str, message: str) -> Any:
        return SimpleNamespace(
            device_id=device_id,
            drift_type=DriftType.RESOURCE_MODIFIED,
            resource_type=kind,
            resource_id=resource_id,
            message=message,
        )

    device_id, resource_id = uuid4(), uuid4()
    assert _drift_key(event("vlan", "a")) == _drift_key(event("vlan", "b"))
    assert _drift_key(event("dhcp_scope", "a")) != _drift_key(event("dhcp_scope", "b"))
