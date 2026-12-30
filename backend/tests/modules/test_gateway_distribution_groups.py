# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Distribute to limbs and the distribution engine are one staged change group,
and neither writes to a soft-deleted gateway.

``ReconciliationService.distribute_to_limbs`` wrote one ledger row per limb
and VLAN, each on its own: a limb that could never take the VLAN did not stop
the others, so a site ended half-distributed by design. The distribution engine
(``DistributionService._execute_plan``) dispatched each planned step with
``getattr(adapter, action)(**params)``, straight to the device with no staged
row at all. Both now stage one group per run: every device preflighted before
anything is written, the first failure stops the rest, and nothing already
written is deleted again automatically (a limb or brain may have had the VLAN
before; the engine keeps its rollback plan for the operator, as it did).

Soft-deleted gateways: ``_get_gateway_adapter`` loaded the gateway with
``db.get``, which ignores ``deleted_at``, and the engine's gateway cache did not
filter it either, so a distribution reached a gateway the operator had removed.
The adapter builders now refuse a soft-deleted gateway outright.

Adapters are fakes built through the adapter registry; nothing is contacted.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, select, update

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.adapters.opnsense.client import ConfigHistoryEntry
from app.core.crypto import encrypt_dict
from app.db.models import Controller
from app.models.alert_rules import Alert
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.models import CanonicalVLAN, DistributionStatus, NetworkRole
from app.services.adapter_opnsense_firewall import FILTER_HISTORY
from app.services.alert_rules import AlertRuleService
from app.services.opnsense_waiting_loads import load_cut_off, resolved_by_a_person
from tests.services.gateway._opnsense_left_behind import HELD_RULE, left_behind


class _Device:
    """A fake controller or gateway; ``box.refuse`` names methods that refuse."""

    def __init__(self, box: SimpleNamespace, name: str) -> None:
        self.box, self.name = box, name
        # With a history entry to go back to, as an OPNsense's alias step needs one.
        # ``box.clients``: one of its own, by name; two with the same history and the same
        # items are one box to FreeSDN (E879).
        own = getattr(box, "clients", {}).get(name)
        self.client = own or getattr(box, "client", None) or _Kea([])

    async def __aenter__(self) -> _Device:
        if self.name in self.box.unreachable:
            raise ConnectionError("no route to host")
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None

    async def _do(self, method: str, *args: Any, **kwargs: Any) -> Any:
        self.box.calls.append((self.name, method))
        if hasattr(self.box, "params"):
            self.box.params.append((self.name, method, kwargs))
        during = getattr(self.box, "during", {}).get((self.name, method))
        if during is not None:
            await during()
        if (self.name, method) in self.box.refuse:
            said = getattr(self.box, "refusals", {}).get((self.name, method))
            return AdapterResult.fail(said or f"{self.name} refused {method}")
        if (self.name, method) in getattr(self.box, "lost", set()):
            import httpx

            raise httpx.ReadTimeout("no answer")
        data: dict[str, Any] = {"id": f"{self.name}-{method}"}
        if method in ("create_vlan", "create_vlan_interface"):
            # As OPNsense answers a VLAN create: the item it made, on its parent.
            data.update({"uuid": f"{self.name}-{method}-item", "parent": "igb0"})
        if (self.name, method) in getattr(self.box, "existed", set()):
            data["already_existed"] = True
        made = getattr(self.box, "made", {}).get((self.name, method))
        if made is not None:
            data["made"] = made
        data.update(getattr(self.box, "answers", {}).get((self.name, method), {}))
        return AdapterResult.ok(data)

    async def create_vlan(self, *args: Any, **kwargs: Any) -> Any:
        self.box.vlan_args.append((self.name, args))
        return await self._do("create_vlan", *args, **kwargs)

    async def create_vlan_interface(self, **kwargs: Any) -> Any:
        return await self._do("create_vlan_interface", **kwargs)

    async def create_dhcp_scope(self, **kwargs: Any) -> Any:
        return await self._do("create_dhcp_scope", **kwargs)

    async def create_alias(self, **kwargs: Any) -> Any:
        return await self._do("create_alias", **kwargs)

    async def delete_vlan(self, **kwargs: Any) -> Any:
        return await self._do("delete_vlan", **kwargs)

    async def delete_alias(self, **kwargs: Any) -> Any:
        return await self._do("delete_alias", **kwargs)

    async def delete_dhcp_scope(self, **kwargs: Any) -> Any:
        return await self._do("delete_dhcp_scope", **kwargs)

    async def delete_vlan_interface(self, **kwargs: Any) -> Any:
        return await self._do("delete_vlan_interface", **kwargs)

    async def suppress_dhcp(
        self, vlan_id: Any, bridge: Any = None, interface_id: Any = None
    ) -> Any:
        return await self._do(
            "suppress_dhcp", vlan_id=vlan_id, bridge=bridge, interface_id=interface_id
        )

    async def has_dnsmasq_scope(self, interface: str) -> bool:
        return getattr(self.box, "scopes", {"vlan40"}) >= {interface}

    async def has_alias(self, name: str) -> bool | None:
        return getattr(self.box, "alias_there", None)


@pytest.fixture
def mode(monkeypatch: pytest.MonkeyPatch) -> dict[str, bool]:
    state = {"read_only": False}
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: state["read_only"])
    return state


@pytest_asyncio.fixture
async def world(db_session, monkeypatch: pytest.MonkeyPatch):
    from app.modules.firewall import gateway_service
    from app.services import adapter_factory

    org = Organization(name="distribution groups", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrls = [
        Controller(
            name=f"ctrl{i}",
            site_id=site.id,
            controller_type="omada",
            host=f"192.0.2.10{i}",
            port=443,
        )
        for i in range(2)
    ]
    gws = [
        GatewayConnection(
            org_id=org.id,
            site_id=site.id,
            name=f"gw{i}",
            vendor="opnsense",
            host=f"192.0.2.11{i}",
            port=443,
            verify_ssl=True,
            credentials=encrypt_dict({"api_key": "k", "api_secret": "s"}),
            settings={},
            sync_enabled=False,
        )
        for i in range(2)
    ]
    db_session.add_all([*ctrls, *gws])
    await db_session.flush()
    vlan = CanonicalVLAN(
        organization_id=org.id,
        site_id=site.id,
        vlan_id=40,
        name="iot",
        subnet="10.40.0.0/24",
        gateway_ip="10.40.0.1",
        dhcp_enabled=True,
        dhcp_range_start="10.40.0.100",
        dhcp_range_end="10.40.0.200",
    )
    db_session.add(vlan)
    await db_session.commit()

    box = SimpleNamespace(calls=[], refuse=set(), unreachable=set(), built=[], vlan_args=[])
    names = {str(c.host): c.name for c in ctrls} | {str(g.host): g.name for g in gws}

    def _create(**kwargs: Any) -> _Device:
        name = names[kwargs["host"]]
        box.built.append(name)
        return _Device(box, name)

    def _controller_adapter(ctrl: Any) -> _Device:
        box.built.append(ctrl.name)
        return _Device(box, ctrl.name)

    monkeypatch.setattr(gateway_service.adapter_registry, "create_adapter", _create)
    monkeypatch.setattr(adapter_factory, "build_adapter_for_controller", _controller_adapter)
    return SimpleNamespace(org=org, site=site, ctrls=ctrls, gws=gws, vlan=vlan, box=box)


async def _ledger(db_session) -> list[AdapterPendingChange]:
    return list(
        (
            await db_session.execute(
                select(AdapterPendingChange).where(AdapterPendingChange.feature.like("direct.%"))
            )
        ).scalars()
    )


def _assignment(role: str, *, ctrl: Any = None, gw: Any = None) -> Any:
    return SimpleNamespace(
        role=role,
        device_type="controller" if ctrl is not None else "gateway",
        controller_id=ctrl.id if ctrl is not None else None,
        gateway_id=gw.id if gw is not None else None,
        device_id=(ctrl or gw).id,
        suppress_dhcp=False,
    )


def _role_map(w, *assignments: Any) -> Any:
    return SimpleNamespace(
        site_id=w.site.id, assignments=list(assignments), last_reconciled_at=None
    )


# ── distribute to limbs ──────────────────────────────────────────────────────


def _limbs(w) -> Any:
    return _role_map(
        w,
        _assignment(NetworkRole.LIMB, ctrl=w.ctrls[0]),
        _assignment(NetworkRole.LIMB, ctrl=w.ctrls[1]),
        _assignment(NetworkRole.LIMB, gw=w.gws[0]),
    )


async def _distribute(db_session, w, role_map: Any) -> Any:
    from app.modules.gateway.services.reconciliation_service import ReconciliationService

    return await ReconciliationService(db_session).distribute_to_limbs(role_map, org_id=w.org.id)


async def test_every_limb_takes_the_vlan_as_one_group(db_session, world, mode) -> None:
    out = await _distribute(db_session, world, _limbs(world))

    assert out.distributed == 3 and out.failed == 0 and not out.partial_failure
    # A gateway limb is written with the adapter's own limb entrypoint, as the
    # distribution engine writes one (no adapter has the create_vlan_device it called).
    assert [c[1] for c in world.box.calls] == ["create_vlan", "create_vlan", "create_vlan"]
    rows = await _ledger(db_session)
    assert [r.status for r in rows] == ["applied"] * 3
    assert len({r.group_id for r in rows}) == 1
    assert {r.feature for r in rows} == {
        "direct.network.vlan.limb",
        "direct.network.vlan.limb_gateway",
    }


@pytest.mark.parametrize("limb", ["ctrl1", "gw0"])
async def test_no_limb_is_written_when_one_cannot_take_the_vlan(
    db_session, world, mode, monkeypatch, limb: str
) -> None:
    """E607: a MikroTik whose bridge is not clear refused at its own write, after the
    limbs before it had the VLAN. Each is asked first, as the distribution asks (E262),
    in the one connection its preflight opens (review of E607)."""
    asked: list[tuple[str, int, int]] = []
    opened: list[str] = []

    async def connect(self: Any) -> Any:
        opened.append(self.name)
        return self

    async def vlan_placement_problem(self: Any, vlan_id: int) -> str | None:
        assert opened[-1] == self.name
        asked.append((self.name, vlan_id, len(self.box.calls)))
        return "this router has several bridges (a, b)" if self.name == limb else None

    monkeypatch.setattr(_Device, "__aenter__", connect)
    monkeypatch.setattr(_Device, "vlan_placement_problem", vlan_placement_problem, raising=False)

    out = await _distribute(db_session, world, _limbs(world))

    assert world.box.calls == [] and out.distributed == 0 and out.partial_failure
    assert (limb, 40, 0) in asked
    assert len(opened) == len(set(opened))
    said = [d["error"] for d in out.details if "several bridges" in d["error"]]
    assert any(f"{limb} cannot take VLAN 40: this router has several bridges" in s for s in said)


async def test_each_controller_limb_gets_its_own_vendors_call_shape(
    db_session, world, mode
) -> None:
    world.ctrls[1].controller_type = "unifi"
    await db_session.commit()

    out = await _distribute(db_session, world, _limbs(world))

    assert out.distributed == 3 and out.failed == 0
    (omada, unifi, gateway) = world.box.vlan_args
    name, (body,) = omada
    assert name == "ctrl0" and body["vlan_id"] == 40 and body["name"] == "iot"
    assert unifi == ("ctrl1", (40, "iot")), "UniFi takes (vlan_id, name), never the dict"
    # The gateway limb: its adapter's own create_vlan, by keyword (the fake records the
    # positional arguments only).
    assert gateway == ("gw0", ())


async def _missing(db_session, w, role_map: Any) -> set[str]:
    from app.modules.gateway.services.reconciliation_service import ReconciliationService

    svc, name = ReconciliationService(db_session), {str(c.id): c.name for c in w.ctrls}
    said: set[str] = set()
    for assignment in role_map.assignments:
        for item in await svc._check_device_alignment(assignment, {40: w.vlan}, []):
            if item.status == "missing":
                said.add(name[str(item.device_id)])
    return said


async def test_a_controller_limb_has_the_vlan_as_soon_as_it_took_it(
    db_session, world, mode, monkeypatch
) -> None:
    """E1693, lab 12-29: after "created" the alignment went on saying "missing" until the
    next sync of the UniFi console, and a second distribution failed there."""
    from app.modules.network.models import Network
    from app.services import vlan_records

    limbs = _role_map(
        world,
        _assignment(NetworkRole.LIMB, ctrl=world.ctrls[0]),
        _assignment(NetworkRole.LIMB, ctrl=world.ctrls[1]),
    )

    async def get_vlans(self: Any) -> list[dict[str, Any]]:
        if self.name == "ctrl1":
            raise ConnectionError("the list was not read")
        return [{"id": "n-40", "vlan": 40}, {"id": "n-1", "vlan": 1}]

    monkeypatch.setattr(_Device, "get_vlans", get_vlans, raising=False)
    assert await _missing(db_session, world, limbs) == {"ctrl0", "ctrl1"}

    out = await _distribute(db_session, world, limbs)

    assert out.distributed == 2 and out.failed == 0
    # Without the controller's own id a record would stand beside the sync's own.
    assert await _missing(db_session, world, limbs) == {"ctrl1"}
    (record,) = (await db_session.execute(select(Network))).scalars().all()
    assert (record.controller_id, record.external_id) == (world.ctrls[0].id, "n-40")
    assert (record.site_id, record.vlan_id, record.name) == (world.site.id, 40, "iot")
    assert vlan_records.reaches_controller(record) and not vlan_records.not_created(record)

    # A second run leaves the one record: a sync may have made it meanwhile, too.
    await _distribute(db_session, world, limbs)
    assert len((await db_session.execute(select(Network))).scalars().all()) == 1


async def _listed_as(monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    async def get_vlans(self: Any) -> list[dict[str, Any]]:
        return [{"id": key, "vlan": 40}]

    monkeypatch.setattr(_Device, "get_vlans", get_vlans, raising=False)


async def test_the_record_belongs_to_the_site_a_sync_would_give_it(
    db_session, world, mode, monkeypatch
) -> None:
    """Review of 12-29: a role map can name a controller of another site. Its VLAN was kept
    at the role map's site, where no sync looks for it."""
    from app.modules.network.models import Network

    other = Site(name="o", slug=uuid4().hex, organization_id=world.org.id)
    db_session.add(other)
    await db_session.flush()
    for ctrl in world.ctrls:
        ctrl.site_id = other.id
    world.ctrls[1].site_mappings = {"upstream": str(world.site.id)}
    await db_session.commit()
    await _listed_as(monkeypatch, "n-40")
    limbs = [_assignment(NetworkRole.LIMB, ctrl=c) for c in world.ctrls]

    await _distribute(db_session, world, _role_map(world, *limbs))

    kept = (await db_session.execute(select(Network))).scalars().all()
    assert {r.controller_id: r.site_id for r in kept} == {
        world.ctrls[0].id: other.id,
        world.ctrls[1].id: world.site.id,
    }


async def test_one_record_changes_a_vlan_that_was_distributed(
    db_session, world, mode, monkeypatch
) -> None:
    """D4: a record FreeSDN made whose id was never read writes by the tag. Deleting it
    deleted the VLAN of the new record."""
    from app.modules.network.models import Network
    from app.services import vlan_records

    older = Network(controller_id=world.ctrls[0].id, site_id=world.site.id, name="x", vlan_id=40)
    vlan_records.mark(older, vlan_records.CREATED)
    db_session.add(older)
    await db_session.commit()
    await _listed_as(monkeypatch, "n-40")

    await _distribute(
        db_session, world, _role_map(world, _assignment(NetworkRole.LIMB, ctrl=world.ctrls[0]))
    )

    new = (await db_session.execute(select(Network).where(Network.external_id == "n-40"))).scalar()
    assert vlan_records.not_created(new) and vlan_records.reaches_controller(older)


async def test_a_record_that_cannot_be_kept_does_not_undo_the_answer(
    db_session, world, mode, monkeypatch
) -> None:
    """The VLANs are on the controllers by then: a database error answered "Distribution
    failed", without a word on which of them took it."""
    from app.modules.network.models import Network
    from app.services import vlan_records

    asked: list[Any] = []

    async def _lock(_session: Any, controller_id: Any) -> None:
        asked.append(controller_id)
        if len(asked) > 1:
            raise RuntimeError("deadlock detected")

    monkeypatch.setattr(vlan_records, "lock_controller", _lock)
    await _listed_as(monkeypatch, "n-40")
    limbs = [_assignment(NetworkRole.LIMB, ctrl=c) for c in world.ctrls]
    ids = sorted((c.id for c in world.ctrls), key=str)
    if [c.id for c in world.ctrls] == ids:
        limbs.reverse()

    out = await _distribute(db_session, world, _role_map(world, *limbs))

    assert (out.distributed, out.failed, out.errors) == (2, 0, [])
    assert asked == ids  # one order, whatever the role map's is
    assert (await db_session.execute(select(Network))).scalars().all() == []


async def test_a_vlan_the_controller_already_had_gets_no_record(
    db_session, world, mode, monkeypatch
) -> None:
    from app.modules.network.models import Network

    async def get_vlans(self: Any) -> list[dict[str, Any]]:
        return [{"id": "n-40", "vlan": 40}]

    monkeypatch.setattr(_Device, "get_vlans", get_vlans, raising=False)
    world.box.existed = {("ctrl0", "create_vlan")}

    await _distribute(
        db_session, world, _role_map(world, _assignment(NetworkRole.LIMB, ctrl=world.ctrls[0]))
    )

    assert (await db_session.execute(select(Network))).scalars().all() == []


async def test_a_limb_that_cannot_answer_stops_the_whole_distribution(
    db_session, world, mode
) -> None:
    world.box.unreachable.add("gw0")

    out = await _distribute(db_session, world, _limbs(world))

    assert world.box.calls == [], "a refused preflight must create the VLAN nowhere"
    assert out.distributed == 0
    assert out.partial_failure is True
    assert set(out.failed_devices) == {str(c.id) for c in world.ctrls} | {str(world.gws[0].id)}
    assert [r.status for r in await _ledger(db_session)] == ["failed"] * 3


async def test_the_first_refusal_stops_the_rest_and_nothing_is_deleted_again(
    db_session, world, mode
) -> None:
    world.box.refuse.add(("ctrl1", "create_vlan"))

    out = await _distribute(db_session, world, _limbs(world))

    assert world.box.calls == [("ctrl0", "create_vlan"), ("ctrl1", "create_vlan")]
    assert out.distributed == 1 and out.failed == 1 and out.skipped == 1
    assert out.failed_devices == sorted([str(world.ctrls[1].id), str(world.gws[0].id)])
    assert [d["action"] for d in out.details] == ["created", "failed", "not_applied"]


async def test_a_soft_deleted_gateway_limb_is_never_built_or_written(
    db_session, world, mode
) -> None:
    world.gws[0].deleted_at = datetime.now(UTC)
    await db_session.commit()

    out = await _distribute(db_session, world, _limbs(world))

    assert "gw0" not in world.box.built
    assert world.box.calls == []
    detail = next(d for d in out.details if d["device_id"] == str(world.gws[0].id))
    assert "no longer registered" in detail["error"]


async def test_a_gateway_moved_while_earlier_limbs_ran_is_sent_nothing(
    db_session, world, mode
) -> None:
    """12-17 evening logic review (High): the gateway limb's adapter was built before
    the group ran and reused for the create; a gateway pointed at other hardware while
    the controller limbs ran got the VLAN on the box it no longer names."""
    moved = update(GatewayConnection).where(GatewayConnection.id == world.gws[0].id)

    async def _move() -> None:
        await db_session.execute(moved.values(host="192.0.2.199"))

    world.box.during = {("ctrl0", "create_vlan"): _move, ("ctrl1", "create_vlan"): _move}

    out = await _distribute(db_session, world, _limbs(world))

    assert ("gw0", "create_vlan") not in world.box.calls
    detail = next(d for d in out.details if d["device_id"] == str(world.gws[0].id))
    assert "pointed at other hardware" in detail["error"]


async def test_a_gateway_moved_to_another_site_meanwhile_is_sent_nothing(
    db_session, world, mode
) -> None:
    """12-17 late review (High): the recheck compared the gateway's address, vendor and
    organization, so one moved to another site of the organization while the controller
    limbs ran still got this site's VLAN."""
    other = Site(name="other", slug=uuid4().hex, organization_id=world.org.id)
    db_session.add(other)
    await db_session.flush()
    moved = update(GatewayConnection).where(GatewayConnection.id == world.gws[0].id)

    async def _move() -> None:
        await db_session.execute(moved.values(site_id=other.id))

    world.box.during = {("ctrl0", "create_vlan"): _move, ("ctrl1", "create_vlan"): _move}

    out = await _distribute(db_session, world, _limbs(world))

    assert ("gw0", "create_vlan") not in world.box.calls
    detail = next(d for d in out.details if d["device_id"] == str(world.gws[0].id))
    assert "pointed at other hardware" in detail["error"]


async def test_a_gateway_moved_to_another_site_before_the_plan_is_sent_nothing(
    db_session, world, mode
) -> None:
    """12-18 review (High): moved before the plan, its old site's role map left, the
    gateway's two snapshots agreed, and it took the old site's VLAN at its new site."""
    other = Site(name="moved before", slug=uuid4().hex, organization_id=world.org.id)
    db_session.add(other)
    await db_session.flush()
    await db_session.execute(
        update(GatewayConnection)
        .where(GatewayConnection.id == world.gws[0].id)
        .values(site_id=other.id)
    )
    await db_session.flush()

    out = await _distribute(db_session, world, _limbs(world))

    assert ("gw0", "create_vlan") not in world.box.calls
    detail = next(d for d in out.details if d["device_id"] == str(world.gws[0].id))
    assert "another site" in detail["error"]


async def test_the_gateway_row_is_held_from_its_recheck_to_the_end_of_its_send(
    db_session, world, mode
) -> None:
    """12-17 late review (High): a gateway has no reach lock, so a save moving it after
    the recheck and before the send still reached the old box. The recheck reads the row
    FOR SHARE, which a save's update waits for until the write's transaction ends."""
    from sqlalchemy import event

    sent: list[str] = []
    engine = db_session.bind.sync_engine

    def _record(conn, cursor, statement, parameters, context, executemany) -> None:
        if "gateway_connections" in statement:
            sent.append(statement)

    event.listen(engine, "before_cursor_execute", _record)
    try:
        await _distribute(db_session, world, _limbs(world))
    finally:
        event.remove(engine, "before_cursor_execute", _record)

    assert ("gw0", "create_vlan") in world.box.calls
    assert any("FOR SHARE" in statement for statement in sent)


async def test_the_gateway_row_is_held_for_its_send_only(
    db_session, world, mode, monkeypatch
) -> None:
    """12-18 review (Medium): the hold was taken on the request's session, so it lasted
    until the request ended, and a save of the gateway waited through every later limb.
    It is taken in a session of its own (tests share theirs), closed as the send ends."""
    import contextlib

    from app.modules.gateway.services import reconciliation_service as rs

    held: list[tuple[str, list[Any]]] = []
    real = rs.ledger_session

    @contextlib.asynccontextmanager
    async def _recorded(db: Any) -> Any:
        held.append(("open", list(world.box.calls)))
        async with real(db) as session:
            yield session
        held.append(("closed", list(world.box.calls)))

    monkeypatch.setattr(rs, "ledger_session", _recorded)

    await _distribute(db_session, world, _limbs(world))

    assert [what for what, _ in held] == ["open", "closed"]
    assert ("gw0", "create_vlan") not in held[0][1]
    assert held[1][1][-1] == ("gw0", "create_vlan")


async def test_the_gateway_limb_is_written_with_an_adapter_built_for_the_write(
    db_session, world, mode
) -> None:
    """The preflight's adapter was opened and closed by it; the write builds its own."""
    out = await _distribute(db_session, world, _limbs(world))

    assert out.distributed == 3 and world.box.built.count("gw0") == 2


async def test_read_only_mode_distributes_nothing(db_session, world, mode) -> None:
    mode["read_only"] = True

    out = await _distribute(db_session, world, _limbs(world))

    assert world.box.calls == []
    assert out.distributed == 0 and out.partial_failure is True
    assert any("Read-only mode is on" in e for e in out.errors)
    assert await _ledger(db_session) == []


# ── the distribution engine ──────────────────────────────────────────────────


def _engine_map(w) -> Any:
    return _role_map(
        w,
        _assignment(NetworkRole.BRAIN, gw=w.gws[0]),
        _assignment(NetworkRole.LIMB, gw=w.gws[1]),
    )


async def _engine(db_session, w) -> Any:
    from app.modules.gateway.services.distribution_service import DistributionService

    svc = DistributionService(db_session)
    return await svc.distribute_vlan(w.vlan, _engine_map(w), triggered_by=None)


async def test_a_distribution_is_one_group_in_tier_order(db_session, world, mode) -> None:
    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.COMPLETED
    assert world.box.calls == [
        ("gw0", "create_vlan_interface"),
        ("gw0", "create_dhcp_scope"),
        ("gw0", "create_alias"),
        ("gw1", "create_vlan"),
    ]
    assert {s["status"] for s in record.step_results} == {"success"}
    assert [s["action"] for s in record.step_results] == [
        "verify_reachable",
        "verify_reachable",
        "create_vlan_interface",
        "create_dhcp_scope",
        "create_alias",
        "create_vlan",
        "verify_all",
    ]
    rows = await _ledger(db_session)
    assert sorted(r.feature for r in rows) == sorted(
        [
            "direct.gateway.distribution.create_vlan_interface",
            "direct.gateway.distribution.create_dhcp_scope",
            "direct.gateway.distribution.create_alias",
            "direct.gateway.distribution.create_vlan",
        ]
    )
    assert len({r.group_id for r in rows}) == 1
    assert all(r.status == "applied" for r in rows)


async def test_a_task_that_runs_twice_writes_once(db_session, world, mode) -> None:
    """A redelivered task carries the same operation key: its second run is refused
    before any device is written, and is not recorded as a failed distribution."""
    from app.modules.gateway.services.distribution_service import (
        DistributionService,
        RepeatedDistributionError,
    )

    svc = DistributionService(db_session)
    svc.operation_key = "gateway.execute_distribution:task-1"
    first = await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    written = list(world.box.calls)

    with pytest.raises(RepeatedDistributionError, match="already ran as change group"):
        await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)

    assert first.status == DistributionStatus.COMPLETED
    assert world.box.calls == written


async def test_a_write_with_an_unknown_outcome_holds_retry_and_rollback(
    db_session, world, mode
) -> None:
    """The device may have taken it: a retry would repeat it, a rollback would leave
    it. Both wait until an operator checks the device and discards the change."""
    from app.modules.gateway.services.distribution_service import (
        DistributionError,
        DistributionService,
    )

    world.box.lost = {("gw1", "create_vlan")}
    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.FAILED
    (step,) = [s for s in record.step_results if s["status"] == "failed"]
    assert step["error"].startswith("outcome unknown:")
    svc = DistributionService(db_session)
    with pytest.raises(DistributionError, match="have an unknown outcome"):
        await svc.rollback_distribution(record)
    with pytest.raises(DistributionError, match="have an unknown outcome"):
        await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None, retries=record)


@pytest.mark.parametrize("status", ["pending", "applying", "reconciliation_required"])
async def test_a_write_still_in_flight_holds_retry_and_rollback(
    db_session, world, mode, status
) -> None:
    """A row whose outcome could not be recorded stays ``applying`` until the
    sweep marks it: retry and rollback wait for it as for an unresolved one."""
    from app.modules.gateway.services.distribution_service import DistributionError

    world.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, world)
    (row, *_rest) = await _ledger(db_session)
    row.status = status
    await db_session.flush()

    with pytest.raises(DistributionError, match="in flight or have an unknown outcome"):
        await svc.rollback_distribution(first, triggered_by=None)
    with pytest.raises(DistributionError, match="in flight or have an unknown outcome"):
        await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None, retries=first)
    assert world.box.calls == []


async def test_a_removal_whose_record_was_lost_still_holds_the_rollback(
    db_session, world, mode
) -> None:
    """A removal's request stopped after a delete it cannot account for: its own
    record and the rollback mark may go with that request, but its rows name what
    they roll back, so a second rollback is refused before it writes."""
    from app.modules.gateway.services.distribution_service import DistributionError

    svc, first = await _first(db_session, world)
    world.box.lost = {("gw1", "delete_vlan")}
    await svc.rollback_distribution(first, triggered_by=None)
    removals = [r for r in await _ledger(db_session) if r.operation == "delete"]
    assert removals and all(f"; rolls back {first.id})" in (r.notes or "") for r in removals)
    # As if the removal's record and the mark were lost with its request.
    first.rollback_executed = False
    first.status = DistributionStatus.COMPLETED
    await db_session.flush()
    world.box.calls.clear()

    with pytest.raises(DistributionError, match="in flight or have an unknown outcome"):
        await svc.rollback_distribution(first, triggered_by=None)
    assert world.box.calls == []


async def test_a_retry_names_the_run_it_retries(db_session, world, mode) -> None:
    world.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, world)
    world.box.refuse.clear()

    retry = await svc.distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None, retries=first
    )

    rows = [
        r
        for r in await _ledger(db_session)
        if (r.notes or "").startswith(f"distribution {retry.id} (")
    ]
    assert rows and all(f"; retries {first.id}" in (r.notes or "") for r in rows)


@pytest.mark.parametrize(("status", "held"), [("applied", True), ("failed", False)])
async def test_a_later_run_whose_record_was_lost(db_session, world, mode, status, held) -> None:
    """A retry or removal whose record was lost with its request: when its rows
    show it changed a device, FreeSDN cannot tell what it left, so a rollback is
    refused; when the device took nothing, the rollback goes ahead."""
    from app.modules.gateway.services.distribution_service import DistributionError

    world.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, world)
    (row, *_rest) = await _ledger(db_session)
    row.notes = f"distribution {uuid4()} (create vlan; retries {first.id})"
    row.status = status
    await db_session.flush()
    world.box.refuse.clear()

    if held:
        with pytest.raises(DistributionError, match="stopped before its record was saved"):
            await svc.rollback_distribution(first, triggered_by=None)
        assert world.box.calls == []
    else:
        undo = await svc.rollback_distribution(first, triggered_by=None)
        assert undo.action == "delete"


async def test_a_limb_whose_outcome_is_unknown_is_not_offered_for_retry(
    db_session, world, mode
) -> None:
    world.box.lost = {("ctrl1", "create_vlan")}

    out = await _distribute(db_session, world, _limbs(world))

    assert out.partial_failure
    assert str(world.ctrls[1].id) not in (out.failed_devices or [])
    assert any("may have the VLAN" in e for e in out.errors)
    (detail,) = [d for d in out.details if d["device_id"] == str(world.ctrls[1].id)]
    assert detail["error"].startswith("outcome unknown:")


async def test_a_failed_step_stops_the_plan_and_keeps_the_rollback_plan(
    db_session, world, mode
) -> None:
    world.box.refuse.add(("gw1", "create_vlan"))

    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.FAILED
    assert "create_vlan" in record.error_message
    assert record.rollback_executed is False
    # The steps that ran, most recent first (the engine's own inverse map
    # decides which become a delete and which a manual review).
    assert [s["tier"] for s in record.rollback_plan["steps"]] == [2, 2, 1]
    failed = [s for s in record.step_results if s["status"] == "failed"]
    assert [s["action"] for s in failed] == ["create_vlan"]
    # Nothing was undone automatically.
    assert not [c for c in world.box.calls if c[1].startswith("delete_")]


async def test_the_rollback_plan_inverts_the_alias_and_the_vlan_interface(
    db_session, world, mode
) -> None:
    world.box.refuse.add(("gw1", "create_vlan"))

    record = await _engine(db_session, world)

    plan = {s["action"]: s for s in record.rollback_plan["steps"]}
    assert set(plan) == {"delete_alias", "delete_dhcp_scope", "delete_vlan_interface"}
    # Addressed by what the deletes take, not the create's arguments.
    assert plan["delete_alias"]["params"] == {"name": "FreeSdn_VLAN40_net"}
    assert plan["delete_vlan_interface"]["params"] == {"vlan_id": 40}
    # Not the create's range and subnet: delete_dhcp_scope takes the interface.
    assert plan["delete_dhcp_scope"]["params"] == {"interface": "vlan40"}


async def test_the_rollback_plan_never_deletes_a_vlan_the_brain_already_had(
    db_session, world, mode
) -> None:
    """The brain reported the VLAN as already there: undoing must not delete it."""
    world.box.existed = {("gw0", "create_vlan_interface")}
    world.box.refuse.add(("gw1", "create_vlan"))

    record = await _engine(db_session, world)

    steps = record.rollback_plan["steps"]
    assert "delete_vlan_interface" not in [s["action"] for s in steps]
    (kept,) = [s for s in steps if s.get("original_action") == "create_vlan_interface"]
    assert kept["action"] == "manual_review"
    assert "existed before this distribution" in kept["reason"]


async def test_a_rollback_step_without_the_matching_delete_stays_manual_with_a_reason(
    world, monkeypatch
) -> None:
    from app.modules.gateway.services import distribution_service as ds

    class _NoDeletes:
        async def create_alias(self, **_kwargs: Any) -> Any:
            return None

    monkeypatch.setattr(ds, "build_adapter", lambda _gw: _NoDeletes())
    gw = world.gws[0]
    steps = [
        {
            "tier": 1,
            "device_id": str(gw.id),
            "action": "create_vlan_interface",
            "params": {"vlan_id": 40, "name": "iot", "subnet": "10.40.0.0/24"},
        },
        {
            "tier": 2,
            "device_id": str(gw.id),
            "action": "create_alias",
            "params": {"name": "FreeSdn_VLAN40_net", "members": ["10.40.0.0/24"]},
        },
    ]

    plan = ds.DistributionService._build_compensation_plan(steps, {gw.id: gw})

    assert [s["action"] for s in plan["steps"]] == ["manual_review", "manual_review"]
    assert [s["original_action"] for s in plan["steps"]] == [
        "create_alias",
        "create_vlan_interface",
    ]
    assert plan["steps"][0]["reason"] == "the gateway's adapter has no delete_alias"
    assert plan["steps"][1]["reason"] == "the gateway's adapter has no delete_vlan_interface"


async def test_an_unreachable_device_runs_nothing(db_session, world, mode) -> None:
    world.box.unreachable.add("gw1")

    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.FAILED
    assert world.box.calls == []
    assert "unreachable" in record.error_message
    verify = [s for s in record.step_results if s["action"] == "verify_reachable"]
    assert [s["status"] for s in verify] == ["success", "failed"]
    assert record.rollback_plan is None


async def test_a_soft_deleted_gateway_in_the_plan_runs_nothing(db_session, world, mode) -> None:
    world.gws[1].deleted_at = datetime.now(UTC)
    await db_session.commit()

    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.FAILED
    assert world.box.calls == []
    assert "not found" in record.error_message


async def test_read_only_mode_runs_no_step(db_session, world, mode) -> None:
    mode["read_only"] = True

    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.FAILED
    assert "Read-only mode is on" in record.error_message
    assert world.box.calls == []
    assert await _ledger(db_session) == []


# ── rollback (27.01): undo only what the distribution's steps created ────────


async def _first(db_session, w) -> Any:
    from app.modules.gateway.services.distribution_service import DistributionService

    svc = DistributionService(db_session)
    record = await svc.distribute_vlan(w.vlan, _engine_map(w), triggered_by=None)
    w.box.calls.clear()
    return svc, record


_EVERY_UNDO = [
    ("gw0", "delete_alias"),
    ("gw0", "delete_dhcp_scope"),
    ("gw1", "delete_vlan"),
    ("gw0", "delete_vlan_interface"),
]
#: The undo without the limb's VLAN.
_BRAIN_UNDO = [step for step in _EVERY_UNDO if step != ("gw1", "delete_vlan")]


def test_an_undo_removes_what_rides_on_a_vlan_before_any_vlan() -> None:
    """a gateway that was a limb in one run
    of a retry chain and the brain in the next had its VLAN removed first, which pfSense
    refuses while the VLAN's DHCP scope is on; the undo stopped before the scope."""
    from app.modules.gateway.services.distribution_service import _UNDO_TIER

    for service in ("delete_alias", "delete_dhcp_scope"):
        for vlan in ("delete_vlan", "delete_vlan_interface"):
            assert _UNDO_TIER[service] < _UNDO_TIER[vlan]


async def test_each_create_records_what_it_made_and_where(db_session, world, mode) -> None:
    world.box.existed = {("gw0", "create_alias")}
    _svc, record = await _first(db_session, world)

    creates = {s["action"]: s for s in record.step_results if s["action"].startswith("create_")}
    assert {a: s["created"] for a, s in creates.items()} == {
        "create_vlan_interface": True,
        "create_dhcp_scope": True,
        "create_alias": False,
        "create_vlan": True,
    }
    assert creates["create_alias"]["already_existed"] is True
    assert creates["create_vlan"]["device_identity"] == "opnsense|192.0.2.111|443"


async def test_a_rollback_removes_what_the_distribution_created(db_session, world, mode) -> None:
    svc, first = await _first(db_session, world)

    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert undo.status == DistributionStatus.COMPLETED and undo.action == "delete"
    assert undo.plan["rolls_back"] == str(first.id)
    assert world.box.calls == _EVERY_UNDO
    assert first.status == DistributionStatus.ROLLED_BACK and first.rollback_executed
    deletes = [s for s in undo.step_results if s["action"].startswith("delete_")]
    assert [s["undoes"] for s in deletes] == [
        "create_alias",
        "create_dhcp_scope",
        "create_vlan",
        "create_vlan_interface",
    ]
    rows = [r for r in await _ledger(db_session) if r.operation == "delete"]
    assert len(rows) == 4 and len({r.group_id for r in rows}) == 1


async def _in_the_way(world, monkeypatch: pytest.MonkeyPatch, on: str) -> None:
    async def vlan_removal_problem(self: Any, **params: Any) -> str | None:
        assert params["vlan_id"] == 40
        theirs = getattr(self.box, "theirs", None) if self.name == on else None
        return f"the DHCP server {theirs} is not FreeSDN's" if theirs else None

    monkeypatch.setattr(_Device, "vlan_removal_problem", vlan_removal_problem, raising=False)


@pytest.mark.parametrize("on", ["gw0", "gw1"])
async def test_an_undo_asks_for_somebodys_dhcp_server_before_its_first_write(
    db_session, world, mode, monkeypatch, on: str
) -> None:
    """Review of 12-29: only the interface's delete asked, the undo's last step. The alias
    and the VLANs of the other gateways were gone by then, "nothing was deleted" was said,
    and that server's clients were cut off."""
    svc, first = await _first(db_session, world)
    await _in_the_way(world, monkeypatch, on)
    world.box.theirs = "office"

    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert undo.status == DistributionStatus.FAILED and world.box.calls == []
    assert f"VLAN 40 stays on {on}: the DHCP server office" in undo.error_message

    world.box.theirs = None
    undo = await svc.retry_removal(undo, triggered_by=None)
    assert undo.status == DistributionStatus.COMPLETED and world.box.calls == _EVERY_UNDO
    assert first.status == DistributionStatus.ROLLED_BACK


async def test_somebodys_dhcp_server_made_during_an_undo_keeps_its_interface(
    db_session, world, mode, monkeypatch
) -> None:
    svc, first = await _first(db_session, world)
    await _in_the_way(world, monkeypatch, "gw0")

    async def _made_now() -> None:
        world.box.theirs = "office"

    world.box.during = {("gw1", "delete_vlan"): _made_now}
    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert undo.status == DistributionStatus.FAILED
    assert world.box.calls == _EVERY_UNDO[:-1]
    assert "Tier 4 failed on delete_vlan_interface: VLAN 40 stays on gw0" in undo.error_message


class _Dnsmasq:
    """The client of an OPNsense whose Dnsmasq serves DHCP; ``holds``: its rules, by id."""

    def __init__(self, holds: list[str]) -> None:
        self.holds = holds

    async def dhcp_servers_26(self) -> dict[str, bool]:
        return {"kea_on": False, "dnsmasq_on": True}

    async def get_system_time(self) -> dict[str, str]:
        return {}

    async def running_rule_ids(self) -> set[str]:
        return set()

    async def config_history(self) -> list[Any]:
        return [ConfigHistoryEntry("config-1796474000.0001.xml", "(root)", "Factory defaults")]

    async def get_firewall_rule(self, uuid: str) -> Any:
        return {"rule": {"enabled": "1"}} if uuid in self.holds else []

    async def get_alias(self, uuid: str) -> Any:
        return {"alias": {"enabled": "1"}} if uuid in self.holds else []

    async def get_aliases(self) -> dict[str, Any]:
        return {"rows": []}

    async def each_load_fills_the_tables(self) -> bool:
        return False

    async def last_loads(self) -> None:
        return None


class _Kea(_Dnsmasq):
    """One where Kea does."""

    async def dhcp_servers_26(self) -> dict[str, bool]:
        return {"kea_on": True, "dnsmasq_on": False}


async def test_a_dhcp_step_does_not_start_a_rule_that_cuts_freesdn_off(
    db_session, world, mode
) -> None:
    """E503: where Dnsmasq serves DHCP, OPNsense reloads its rules with a scope, so a
    distribution or its rollback started the saved rule that cuts FreeSDN off, once a person
    had resolved the alert about it. Nobody can be asked there: refused before the first
    step, so that neither ends half done, and retried once the rule is gone."""
    svc, first = await _first(db_session, world)
    held = left_behind(world.org.id, world.gws[0].id, resolved=True)
    db_session.add(held)
    await db_session.commit()
    world.box.client = _Dnsmasq([held.payload["cut_off"]["uuid"]])

    undo = await svc.rollback_distribution(first, triggered_by=None)
    again = await _engine(db_session, world)

    assert world.box.calls == []
    for run in (undo, again):
        assert run.status == DistributionStatus.FAILED
        assert HELD_RULE in run.error_message
    # The rollback's alias step says no first, and no page can confirm that one (E714).
    assert "on the gateway's own page, where that can be confirmed" in again.error_message
    world.box.client.holds.clear()
    undo = await svc.retry_removal(undo, triggered_by=None)
    assert undo.status == DistributionStatus.COMPLETED, undo.error_message
    assert world.box.calls == _EVERY_UNDO


async def test_a_limbs_dhcp_suppression_does_not_start_a_rule_that_cuts_freesdn_off(
    db_session, world, mode
) -> None:
    """E706: taking FreeSDN's own range out of a limb's Dnsmasq reloads the rules there like
    any other DHCP step, and was the one step nobody asked about."""
    from app.modules.gateway.services.distribution_service import DistributionService

    limb = _assignment(NetworkRole.LIMB, gw=world.gws[1])
    limb.suppress_dhcp = True
    role_map = _role_map(world, _assignment(NetworkRole.BRAIN, gw=world.gws[0]), limb)
    held = left_behind(world.org.id, world.gws[1].id, resolved=True)
    db_session.add(held)
    await db_session.commit()
    world.box.clients = {"gw1": _Dnsmasq([held.payload["cut_off"]["uuid"]])}
    svc = DistributionService(db_session)

    record = await svc.distribute_vlan(world.vlan, role_map, triggered_by=None)

    assert record.status == DistributionStatus.FAILED and world.box.calls == []
    assert HELD_RULE in record.error_message
    world.box.clients["gw1"].holds.clear()
    record = await svc.distribute_vlan(world.vlan, role_map, triggered_by=None)
    assert record.status == DistributionStatus.COMPLETED, record.error_message
    assert ("gw1", "suppress_dhcp") in world.box.calls


@pytest.mark.parametrize("resolved", [True, False], ids=["alert-resolved", "alert-open"])
async def test_a_dhcp_step_does_not_start_an_alias_that_cuts_freesdn_off(
    db_session, world, mode, resolved: bool
) -> None:
    """E709: the rules that Dnsmasq's reload loads hold port aliases, so a saved alias change
    that cuts FreeSDN off counts there like a rule, and is refused before the first step."""
    svc, first = await _first(db_session, world)
    held = left_behind(
        world.org.id, world.gws[0].id, resolved=resolved, feature="direct.gateway.alias"
    )
    db_session.add(held)
    await db_session.commit()
    world.box.client = _Dnsmasq([held.payload["cut_off"]["uuid"]])

    undo = await svc.rollback_distribution(first, triggered_by=None)
    again = await _engine(db_session, world)

    assert world.box.calls == []
    for run in (undo, again):
        assert run.status == DistributionStatus.FAILED
        assert "nothing was sent" in run.error_message
    world.box.client.holds.clear()
    undo = await svc.retry_removal(undo, triggered_by=None)
    assert undo.status == DistributionStatus.COMPLETED, undo.error_message
    assert world.box.calls == _EVERY_UNDO


async def test_a_limb_without_a_scope_of_freesdns_is_not_refused(db_session, world, mode) -> None:
    """E716: most limbs have no range of FreeSDN's, so there is none to delete and OPNsense
    reloads nothing. The distribution was refused all the same."""
    from app.modules.gateway.services.distribution_service import DistributionService

    limb = _assignment(NetworkRole.LIMB, gw=world.gws[1])
    limb.suppress_dhcp = True
    role_map = _role_map(world, _assignment(NetworkRole.BRAIN, gw=world.gws[0]), limb)
    held = left_behind(world.org.id, world.gws[1].id, resolved=True)
    db_session.add(held)
    await db_session.commit()
    world.box.clients = {"gw1": _Dnsmasq([held.payload["cut_off"]["uuid"]])}
    world.box.scopes = set()

    record = await DistributionService(db_session).distribute_vlan(
        world.vlan, role_map, triggered_by=None
    )

    assert record.status == DistributionStatus.COMPLETED, record.error_message
    assert ("gw1", "suppress_dhcp") in world.box.calls


@pytest.mark.parametrize("scope", ["there", "gone"])
async def test_a_rollback_of_a_scope_that_is_gone_is_not_refused(
    db_session, world, mode, scope: str
) -> None:
    """E716: the same for a scope somebody deleted already."""
    world.box.existed = {("gw0", "create_alias")}  # the rollback has no alias step
    svc, first = await _first(db_session, world)
    held = left_behind(world.org.id, world.gws[0].id, resolved=True)
    db_session.add(held)
    await db_session.commit()
    world.box.client = _Dnsmasq([held.payload["cut_off"]["uuid"]])
    world.box.scopes = {"vlan40"} if scope == "there" else set()

    undo = await svc.rollback_distribution(first, triggered_by=None)

    if scope == "there":
        assert undo.status == DistributionStatus.FAILED and world.box.calls == []
        assert HELD_RULE in undo.error_message
    else:
        assert undo.status == DistributionStatus.COMPLETED, undo.error_message
        assert world.box.calls == [step for step in _EVERY_UNDO if step[1] != "delete_alias"]


async def test_a_rollback_does_not_load_what_cut_freesdn_off_again(
    db_session, world, mode
) -> None:
    """E707: with the alert still open, the alias step at its start let the run through, and
    that step loaded the rule that cuts FreeSDN off once more."""
    svc, first = await _first(db_session, world)
    held = left_behind(world.org.id, world.gws[0].id, resolved=False)
    db_session.add(held)
    await db_session.commit()
    world.box.client = _Dnsmasq([held.payload["cut_off"]["uuid"]])

    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert undo.status == DistributionStatus.FAILED and world.box.calls == []
    assert HELD_RULE in undo.error_message
    assert "remove them first, on the firewall itself" in undo.error_message


@pytest.mark.parametrize("resolved", [True, False], ids=["alert-resolved", "alert-open"])
@pytest.mark.parametrize("what", ["firewall_rule", "alias"])
async def test_an_alias_step_does_not_load_what_cut_freesdn_off_again(
    db_session, world, mode, what: str, resolved: bool
) -> None:
    """E714: with Kea the DHCP steps reload no rules, so a distribution made the VLAN and its
    scope, and then its alias step loaded the rule that cuts FreeSDN off once more. Refused
    before the first step, and so are its rollback and their retries, until it is gone."""
    svc, first = await _first(db_session, world)
    held = left_behind(
        world.org.id, world.gws[0].id, resolved=resolved, feature=f"direct.gateway.{what}"
    )
    db_session.add(held)
    await db_session.commit()
    world.box.client = _Kea([held.payload["cut_off"]["uuid"]])

    undo = await svc.rollback_distribution(first, triggered_by=None)
    undo_again = await svc.retry_removal(undo, triggered_by=None)
    run = await _engine(db_session, world)
    again = await svc.distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None, retries=run
    )

    assert world.box.calls == []
    for refused in (run, again, undo, undo_again):
        assert refused.status == DistributionStatus.FAILED
        assert f"direct.gateway.{what} create of " in refused.error_message
        assert "remove them first" in refused.error_message
        assert "make a change of this kind" not in refused.error_message
    world.box.client.holds.clear()
    undo = await svc.retry_removal(undo_again, triggered_by=None)
    assert undo.status == DistributionStatus.COMPLETED, undo.error_message
    assert world.box.calls == _EVERY_UNDO


@pytest.mark.parametrize("code", ["LOAD_NOT_PUT_BACK", "LOAD_ROLLS_BACK"])
async def test_a_distribution_after_a_load_freesdn_stayed_out_from_is_refused_whole(
    db_session, world, mode, code: str
) -> None:
    """E888: nothing of FreeSDN's was marked, so only the alert says that a load goes back to
    a rule that cuts it off (E876). With Kea no DHCP step asks: the VLAN and its scope were
    made, and the alias step was refused at its own turn. Refused before the first step."""
    svc, first = await _first(db_session, world)
    gateway = world.gws[0].id
    await load_cut_off(db_session, gateway, FILTER_HISTORY, code, "It cut off.", [])

    undo = await svc.rollback_distribution(first, triggered_by=None)
    run = await _engine(db_session, world)

    assert world.box.calls == []
    for refused in (run, undo):
        assert refused.status == DistributionStatus.FAILED
        assert "resolves the alert about it on the Alerts page" in refused.error_message
    found = await db_session.execute(select(Alert).where(Alert.source == "opnsense_load"))
    alert = found.scalar_one()
    person = SimpleNamespace(
        id=None, email=None, has_permission=lambda _p: True, site_level_allows=lambda _p, _s: True
    )
    await AlertRuleService(db_session).resolve_alert(alert.id, None)
    await resolved_by_a_person(db_session, alert, person)
    await db_session.commit()
    undo = await svc.retry_removal(undo, triggered_by=None)
    assert undo.status == DistributionStatus.COMPLETED, undo.error_message
    assert world.box.calls == _EVERY_UNDO


@pytest.mark.parametrize("alias", ["made-by-it", "there-before"])
async def test_a_rollback_with_staged_rules_waiting_is_whole_or_nothing(
    db_session, world, mode, alias: str
) -> None:
    """E503: the alias step before the DHCP one loads the staged rules, with a way back.
    Without one the DHCP step was refused at its turn, after the steps before it."""
    if alias == "there-before":
        world.box.existed = {("gw0", "create_alias")}
    svc, first = await _first(db_session, world)
    brain = world.gws[0]
    db_session.add(
        Controller(
            id=brain.id,
            name="gw0",
            site_id=world.site.id,
            controller_type="opnsense",
            host=brain.host,
            port=brain.port,
        )
    )
    await db_session.flush()
    db_session.add(
        AdapterPendingChange(
            organization_id=world.org.id,
            controller_id=brain.id,
            site_id=world.site.id,
            feature="opnsense.firewall.rule",
            operation="create",
            payload={},
            status="applied",
            applied_at=datetime.now(UTC),
            applied_response={"restore_point": "config-1796474000.0001.xml"},
        )
    )
    await db_session.commit()
    world.box.client = _Dnsmasq([])

    undo = await svc.rollback_distribution(first, triggered_by=None)

    if alias == "made-by-it":
        assert undo.status == DistributionStatus.COMPLETED, undo.error_message
        assert world.box.calls == _EVERY_UNDO
    else:
        assert undo.status == DistributionStatus.FAILED
        assert "load the staged changes first" in undo.error_message
        assert world.box.calls == []


async def test_a_distribution_asks_its_alias_steps_question_before_the_first_step(
    db_session, world, mode
) -> None:
    """E764: only changes that cut FreeSDN off were looked at before the run. An ordinary one
    that waits, with a history that does not hold the entry from before it, stopped the run at
    its alias step, with the VLAN and its DHCP scope made."""
    brain = world.gws[0]
    db_session.add(
        Controller(
            id=brain.id,
            name="gw0",
            site_id=world.site.id,
            controller_type="opnsense",
            host=brain.host,
            port=brain.port,
        )
    )
    await db_session.flush()
    db_session.add(
        AdapterPendingChange(
            organization_id=world.org.id,
            controller_id=brain.id,
            site_id=world.site.id,
            feature="opnsense.firewall.rule",
            operation="create",
            payload={},
            status="applied",
            applied_at=datetime.now(UTC),
            applied_response={"restore_point": "config-1796400000.0001.xml"},
        )
    )
    await db_session.commit()
    world.box.client = _Kea([])

    run = await _engine(db_session, world)

    assert world.box.calls == []
    assert run.status == DistributionStatus.FAILED
    assert "Load the staged changes first (opnsense.firewall.apply" in run.error_message


@pytest.mark.parametrize(
    ("alias_there", "sent"), [(True, _BRAIN_UNDO), (None, _BRAIN_UNDO), (False, [])]
)
async def test_an_alias_step_that_deletes_nothing_does_not_load_what_waits(
    db_session, world, mode, monkeypatch, alias_there: bool | None, sent: list[Any]
) -> None:
    """E766: somebody removed the distribution's alias on the firewall. The rollback counted
    on that step to load the changes that wait there; it sent nothing, and the run stopped
    half done at the DHCP scope."""
    from app.services import adapter_opnsense_firewall as firewall

    svc, first = await _first(db_session, world)
    world.box.alias_there = alias_there

    async def waits(*_args: Any) -> Any:
        if ("gw0", "delete_alias") in world.box.calls and alias_there is not False:
            return None  # loaded with the alias
        return SimpleNamespace(cut_off=False, reason="Rules wait there", way_on="load them")

    monkeypatch.setattr(firewall, "why_rules_wait", waits)
    monkeypatch.setattr(firewall, "why_no_alias_step", AsyncMock(return_value=None))
    monkeypatch.setattr(firewall, "hand_down_restore_point", AsyncMock(return_value=None))

    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert [call for call in world.box.calls if call[0] == "gw0"] == [
        call for call in sent if call[0] == "gw0"
    ]
    if not sent:
        assert "Rules wait there; load them; nothing was sent" in str(undo.error_message)


async def test_a_rollback_leaves_what_the_devices_already_had(db_session, world, mode) -> None:
    world.box.existed = {("gw0", "create_vlan_interface"), ("gw1", "create_vlan")}
    svc, first = await _first(db_session, world)

    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert world.box.calls == [("gw0", "delete_alias"), ("gw0", "delete_dhcp_scope")]
    kept = [s for s in undo.step_results if s["status"] == "kept"]
    assert sorted(s["action"] for s in kept) == ["create_vlan", "create_vlan_interface"]
    assert {s["reason"] for s in kept} == {"it was there before this distribution"}


async def test_a_rollback_never_follows_a_gateway_pointed_at_other_hardware(
    db_session, world, mode
) -> None:
    svc, first = await _first(db_session, world)
    world.gws[1].host = "192.0.2.199"  # the limb's record now names another box
    await db_session.flush()

    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert world.box.calls == _BRAIN_UNDO
    kept = [s for s in undo.step_results if s["status"] == "kept"]
    assert [(s["action"], s["reason"]) for s in kept] == [
        ("create_vlan", "the gateway now points at other hardware")
    ]


async def test_a_rollback_of_a_failed_distribution_removes_what_ran(
    db_session, world, mode
) -> None:
    world.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, world)
    assert first.status == DistributionStatus.FAILED

    await svc.rollback_distribution(first, triggered_by=None)

    assert world.box.calls == _BRAIN_UNDO


async def test_a_second_rollback_removes_nothing(db_session, world, mode) -> None:
    from app.modules.gateway.services.distribution_service import DistributionError

    svc, first = await _first(db_session, world)
    await svc.rollback_distribution(first, triggered_by=None)
    world.box.calls.clear()

    with pytest.raises(DistributionError, match="already rolled back"):
        await svc.rollback_distribution(first, triggered_by=None)
    assert world.box.calls == []


async def test_a_record_from_before_27_01_is_not_undone(db_session, world, mode) -> None:
    from app.modules.gateway.services.distribution_service import (
        UNDO_UNRECORDED,
        DistributionError,
    )

    svc, first = await _first(db_session, world)
    first.step_results = [
        {k: v for k, v in s.items() if k not in ("created", "device_identity")}
        for s in first.step_results
    ]
    await db_session.flush()

    with pytest.raises(DistributionError) as refused:
        await svc.rollback_distribution(first, triggered_by=None)
    assert str(refused.value) == UNDO_UNRECORDED
    assert world.box.calls == [] and not first.rollback_executed


async def test_a_failed_rollback_is_retried_for_what_is_left(db_session, world, mode) -> None:
    from app.modules.gateway.services.distribution_service import DistributionError

    svc, first = await _first(db_session, world)
    world.box.refuse.add(("gw0", "delete_dhcp_scope"))
    failed = await svc.rollback_distribution(first, triggered_by=None)
    assert failed.status == DistributionStatus.FAILED
    assert world.box.calls == _EVERY_UNDO[:2]
    assert first.rollback_executed and first.status == DistributionStatus.COMPLETED
    assert failed.rollback_plan is None  # a removal has no inverse to plan
    world.box.refuse.clear()
    world.box.calls.clear()

    retried = await svc.retry_removal(failed, triggered_by=None)

    assert retried.status == DistributionStatus.COMPLETED
    assert world.box.calls == _EVERY_UNDO[1:]
    assert first.status == DistributionStatus.ROLLED_BACK
    world.box.calls.clear()
    with pytest.raises(DistributionError, match="already retried"):
        await svc.retry_removal(failed, triggered_by=None)
    with pytest.raises(DistributionError, match="Only a failed"):
        await svc.retry_removal(retried, triggered_by=None)
    assert world.box.calls == []


async def test_read_only_mode_rolls_back_nothing(db_session, world, mode) -> None:
    svc, first = await _first(db_session, world)
    mode["read_only"] = True

    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert undo.status == DistributionStatus.FAILED
    assert world.box.calls == []
    mode["read_only"] = False
    retried = await svc.retry_removal(undo, triggered_by=None)
    assert retried.status == DistributionStatus.COMPLETED
    assert world.box.calls == _EVERY_UNDO


# ── a retry owns what the failed run before it created (27.01, found live) ───
# On the lab firewalls (2026-12-09): a distribution failed on one limb after the
# brain and another limb took the VLAN; the retry found those already there and
# completed; its rollback then kept them as "there before this distribution", so
# the VLAN, its DHCP scope and alias stayed on two boxes after a "completed" undo.

_FIRST_RUN_MADE = {
    ("gw0", "create_vlan_interface"),
    ("gw0", "create_dhcp_scope"),
    ("gw0", "create_alias"),
}


async def _failed_then_retried(db_session, w) -> Any:
    w.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, w)
    assert first.status == DistributionStatus.FAILED
    w.box.refuse.clear()
    w.box.existed = set(_FIRST_RUN_MADE)  # the brain kept what the first run made
    retry = await svc.distribute_vlan(w.vlan, _engine_map(w), triggered_by=None, retries=first)
    assert retry.status == DistributionStatus.COMPLETED
    w.box.calls.clear()
    return svc, first, retry


async def test_a_retrys_rollback_removes_what_the_failed_run_made(db_session, world, mode) -> None:
    svc, first, retry = await _failed_then_retried(db_session, world)
    assert retry.plan["retry_of"] == str(first.id)
    assert first.plan["retried_by"] == str(retry.id)

    undo = await svc.rollback_distribution(retry, triggered_by=None)

    assert undo.status == DistributionStatus.COMPLETED
    assert world.box.calls == _EVERY_UNDO
    assert [s for s in undo.step_results if s["status"] == "kept"] == []
    for run in (first, retry):
        assert run.rollback_executed and run.status == DistributionStatus.ROLLED_BACK


async def test_a_retried_run_is_not_rolled_back_or_retried_on_its_own(
    db_session, world, mode
) -> None:
    from app.modules.gateway.services.distribution_service import (
        RETRY_ALREADY_RETRIED,
        DistributionError,
    )

    svc, first, retry = await _failed_then_retried(db_session, world)

    with pytest.raises(DistributionError, match="was retried"):
        await svc.rollback_distribution(first, triggered_by=None)
    with pytest.raises(DistributionError) as again:
        await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None, retries=first)
    assert str(again.value) == RETRY_ALREADY_RETRIED
    assert world.box.calls == [] and not first.rollback_executed


async def test_a_retry_chain_is_never_longer_than_a_rollback_reads(
    db_session, world, mode, monkeypatch
) -> None:
    """Gate 10 (Medium): a rollback reads a retry chain up to a limit, so a
    longer chain left an earlier run's creations on the devices. A retry that would
    make the chain longer is refused, and a chain longer than the read (made before the
    limit held) is not rolled back; neither writes anything."""
    from app.modules.gateway.services import distribution_service as ds

    monkeypatch.setattr(ds, "_MAX_RETRY_CHAIN", 3)
    world.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, world)
    second = await svc.distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None, retries=first
    )
    third = await svc.distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None, retries=second
    )
    assert {r.status for r in (first, second, third)} == {DistributionStatus.FAILED}
    world.box.calls.clear()

    with pytest.raises(ds.DistributionError) as full:
        await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None, retries=third)
    assert str(full.value) == ds.RETRY_CHAIN_FULL
    assert world.box.calls == [] and not third.plan.get("retried_by")

    monkeypatch.setattr(ds, "_MAX_RETRY_CHAIN", 2)
    with pytest.raises(ds.DistributionError) as unread:
        await svc.rollback_distribution(third, triggered_by=None)
    assert str(unread.value) == ds.RETRY_CHAIN_UNREAD
    assert world.box.calls == []
    assert not any(r.rollback_executed for r in (first, second, third))


async def test_a_rolled_back_failure_is_not_retried(db_session, world, mode) -> None:
    from app.modules.gateway.services.distribution_service import (
        RETRY_AFTER_ROLLBACK,
        DistributionError,
    )

    world.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, world)
    world.box.refuse = {("gw0", "delete_dhcp_scope")}
    undo = await svc.rollback_distribution(first, triggered_by=None)
    assert undo.status == DistributionStatus.FAILED and first.status == DistributionStatus.FAILED
    world.box.refuse.clear()
    world.box.calls.clear()

    with pytest.raises(DistributionError) as refused:
        await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None, retries=first)
    assert str(refused.value) == RETRY_AFTER_ROLLBACK
    assert world.box.calls == []


async def test_a_failed_rollback_of_a_retry_is_retried_for_what_is_left(
    db_session, world, mode
) -> None:
    svc, first, retry = await _failed_then_retried(db_session, world)
    world.box.refuse.add(("gw0", "delete_dhcp_scope"))
    failed = await svc.rollback_distribution(retry, triggered_by=None)
    assert failed.status == DistributionStatus.FAILED
    world.box.refuse.clear()
    world.box.calls.clear()

    retried = await svc.retry_removal(failed, triggered_by=None)

    assert retried.status == DistributionStatus.COMPLETED
    assert world.box.calls == _EVERY_UNDO[1:]
    assert first.status == retry.status == DistributionStatus.ROLLED_BACK


# ── the gateway as planned, read when it is written ──


@pytest.mark.parametrize("change", ["repointed", "deleted", "moved"])
async def test_a_gateway_changed_after_the_preflight_is_not_written(
    db_session, world, mode, change
) -> None:
    """Every gateway is preflighted before the first step runs, and each step wrote to
    the gateway as cached then: one another session deleted, or pointed at other
    hardware, while an earlier step ran was still written at its old address. (The
    change is made beside the session's cached copy, as another session's would be.)
    one moved to another site was written too; the staged write checks the
    operator's permissions at the site it was planned at."""
    from sqlalchemy import update

    limb = world.gws[1]
    other = Site(name="elsewhere", slug=uuid4().hex, organization_id=world.org.id)
    db_session.add(other)
    await db_session.flush()
    # Repointed at the brain's box: a write sent there would show as its call.
    values: dict[str, Any] = {
        "repointed": {"host": world.gws[0].host},
        "deleted": {"deleted_at": datetime.now(UTC)},
        "moved": {"site_id": other.id},
    }[change]

    async def _elsewhere() -> None:
        await db_session.execute(
            update(GatewayConnection)
            .where(GatewayConnection.id == limb.id)
            .values(**values)
            .execution_options(synchronize_session=False)
        )

    world.box.during = {("gw0", "create_alias"): _elsewhere}

    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.FAILED
    assert [call for call in world.box.calls if call[1] == "create_vlan"] == []
    rows = {r.feature.rsplit(".", 1)[1]: r for r in await _ledger(db_session)}
    assert rows["create_vlan"].status == "failed"
    assert rows["create_alias"].status == "applied"


async def test_each_step_records_the_hardware_it_was_planned_for(db_session, world, mode) -> None:
    """Committed with the plan before any device is written: a step that stopped can
    be looked for where it was sent."""
    await _engine(db_session, world)

    rows = await _ledger(db_session)
    assert {r.payload["gateway_id"]: r.payload["destination"] for r in rows} == {
        str(world.gws[0].id): "opnsense|192.0.2.110|443",
        str(world.gws[1].id): "opnsense|192.0.2.111|443",
    }
    assert {r.payload["destination_site"] for r in rows} == {str(world.site.id)}


async def test_a_limb_vlan_create_records_what_it_made(db_session, world, mode) -> None:
    """its undo removes that kind only (a RouterOS limb makes
    a bridge VLAN entry or an L3 interface)."""
    world.box.made = {("gw1", "create_vlan"): "bridge_vlan"}
    world.box.answers = {("gw1", "create_vlan"): {"bridge": "bridge1", "entry_id": "*9"}}
    _svc, record = await _first(db_session, world)

    creates = {s["action"]: s for s in record.step_results if s["action"].startswith("create_")}
    assert creates["create_vlan"]["made"] == "bridge_vlan"
    # and which entry, by its id on the router and its bridge.
    assert creates["create_vlan"]["entry"] == {"id": "*9", "bridge": "bridge1"}
    assert "made" not in creates["create_vlan_interface"]


async def test_a_gateway_at_another_site_than_the_distribution_is_not_written(
    db_session, world, mode
) -> None:
    """a gateway moved to another site keeps its old
    site's role map, and a distribution of the old site (a reapply runs in the worker,
    with no operator's grant to check) was planned and written at the gateway's new
    site. A step is written only at the distribution's own site."""
    limb = world.gws[1]
    other = Site(name="elsewhere", slug=uuid4().hex, organization_id=world.org.id)
    db_session.add(other)
    await db_session.flush()
    limb.site_id = other.id
    await db_session.flush()

    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.FAILED
    # refused in the preflight, before any gateway is written (the
    # brain's steps ran first, then the moved limb was refused at its write).
    assert world.box.calls == []
    rows = await _ledger(db_session)
    assert {r.payload["destination_site"] for r in rows} == {str(world.site.id)}
    assert all(r.status != "applied" for r in rows if r.payload["gateway_id"] == str(limb.id))


async def test_a_routeros_limb_interface_is_rolled_back_by_its_id_and_parent(
    db_session, world, mode
) -> None:
    """the undo of an L3 interface a RouterOS limb made took
    only its tag, so with that interface replaced it removed the replacement and its
    addresses. The create's id and parent go with the plan to the removal (which by
    id leaves a replacement alone: test_mikrotik_adapter_fixes)."""
    world.gws[1].vendor = "mikrotik"
    await db_session.flush()
    world.box.made = {("gw1", "create_vlan"): "vlan_interface"}
    world.box.answers = {("gw1", "create_vlan"): {"interface_id": "*B", "parent": "ether1"}}
    svc, first = await _first(db_session, world)
    creates = {s["action"]: s for s in first.step_results if s["action"].startswith("create_")}
    assert creates["create_vlan"]["entry"] == {"id": "*B", "parent": "ether1"}
    world.box.params = []

    await svc.rollback_distribution(first, triggered_by=None)

    assert [
        kwargs
        for name, method, kwargs in world.box.params
        if (name, method) == ("gw1", "delete_vlan_interface")
    ] == [{"vlan_id": 40, "iface_id": "*B", "parent": "ether1"}]


async def test_a_routeros_limb_bridge_entry_is_rolled_back_by_its_id_and_bridge(
    db_session, world, mode
) -> None:
    """The same for a bridge VLAN entry, from the router's answer to the removal: the
    tests of its undo wrote the id into the step themselves (E46)."""
    world.gws[1].vendor = "mikrotik"
    await db_session.flush()
    world.box.made = {("gw1", "create_vlan"): "bridge_vlan"}
    world.box.answers = {("gw1", "create_vlan"): {"bridge": "bridge1", "entry_id": "*9"}}
    svc, first = await _first(db_session, world)
    world.box.params = []

    await svc.rollback_distribution(first, triggered_by=None)

    assert [
        kwargs
        for name, method, kwargs in world.box.params
        if (name, method) == ("gw1", "delete_vlan")
    ] == [{"vlan_id": 40, "bridge_only": True, "bridge": "bridge1", "entry_id": "*9"}]


# ── gate 10, ──────────────────────────────────────


async def test_a_refusal_postgresql_cannot_store_ends_the_distribution_recorded(
    db_session, world, mode
) -> None:
    """the staging row stored a device's text without
    what PostgreSQL refuses, and the distribution then stored the same text as it came:
    its record's results and error, and the group's detail, could not be written. Each
    is stored without U+0000 and lone surrogates."""
    from app.models.staging import AdapterChangeGroup

    world.box.refuse = {("gw1", "create_vlan")}
    world.box.refusals = {("gw1", "create_vlan"): "VLAN\x00 in use \ud800"}

    record = await _engine(db_session, world)
    await db_session.commit()
    await db_session.refresh(record)

    assert record.status == DistributionStatus.FAILED
    (step,) = [s for s in record.step_results if s["status"] == "failed"]
    assert step["error"] == "VLAN\ufffd in use \ufffd"
    assert "\x00" not in (record.error_message or "")
    group = (await db_session.execute(select(AdapterChangeGroup))).scalars().one()
    assert "\x00" not in (group.detail or "")


async def test_an_entry_postgresql_cannot_store_is_kept_for_the_operator(
    db_session, world, mode
) -> None:
    """A RouterOS limb's create named its bridge entry with an id PostgreSQL cannot
    store: the undo could not name it either. The step is recorded without the entry,
    and its undo is left to the operator."""
    world.box.made = {("gw1", "create_vlan"): "bridge_vlan"}
    world.box.answers = {("gw1", "create_vlan"): {"bridge": "bridge1", "entry_id": "*9\x00"}}

    record = await _engine(db_session, world)
    await db_session.commit()
    await db_session.refresh(record)

    assert record.status == DistributionStatus.COMPLETED
    creates = {s["action"]: s for s in record.step_results if s.get("status") == "success"}
    assert creates["create_vlan"]["made"] == "bridge_vlan"
    assert "entry" not in creates["create_vlan"]


# ── gate 10, ──────────────────────────────────────


async def test_a_routeros_brain_interface_is_rolled_back_by_its_id_and_parent(
    db_session, world, mode
) -> None:
    """the distribution kept a RouterOS create's id
    and parent for a limb's VLAN only, so a brain's interface was undone by its tag,
    and with it replaced the undo removed the replacement. The brain's create is kept
    with its id and parent, and its undo names them."""
    world.gws[0].vendor = "mikrotik"
    await db_session.flush()
    world.box.made = {("gw0", "create_vlan_interface"): "vlan_interface"}
    world.box.answers = {
        ("gw0", "create_vlan_interface"): {"interface_id": "*A", "parent": "bridge1"}
    }
    svc, first = await _first(db_session, world)
    creates = {s["action"]: s for s in first.step_results if s["action"].startswith("create_")}
    assert creates["create_vlan_interface"]["made"] == "vlan_interface"
    assert creates["create_vlan_interface"]["entry"] == {"id": "*A", "parent": "bridge1"}
    world.box.params = []

    await svc.rollback_distribution(first, triggered_by=None)

    assert [
        kwargs
        for name, method, kwargs in world.box.params
        if (name, method) == ("gw0", "delete_vlan_interface")
    ] == [{"vlan_id": 40, "iface_id": "*A", "parent": "bridge1"}]


async def test_a_routeros_create_named_by_no_usable_id_leaves_the_run_not_rolled_back(
    db_session, world, mode
) -> None:
    """a create whose answer named no id FreeSDN can
    use is kept for the operator, rightly; but the other deletes went and the run read
    rolled back, and the reason said the run came before FreeSDN recorded ids. The
    reason now says the router's answer named none, and the run is not rolled back."""
    world.gws[0].vendor = "mikrotik"
    await db_session.flush()
    world.box.made = {("gw0", "create_vlan_interface"): "vlan_interface"}
    world.box.answers = {
        ("gw0", "create_vlan_interface"): {"interface_id": " *A", "parent": "bridge1"}
    }
    svc, first = await _first(db_session, world)
    creates = {s["action"]: s for s in first.step_results if s["action"].startswith("create_")}
    assert creates["create_vlan_interface"]["made"] == "vlan_interface"
    assert "entry" not in creates["create_vlan_interface"]

    undo = await svc.rollback_distribution(first, triggered_by=None)

    kept = [s for s in undo.step_results if s["status"] == "kept"]
    assert [(s["action"], s["reason"]) for s in kept] == [
        (
            "create_vlan_interface",
            "the router's answer did not name the VLAN interface it made by an id "
            "FreeSDN can use: remove it there",
        )
    ]
    assert undo.status == DistributionStatus.COMPLETED
    assert first.rollback_executed
    assert first.status == DistributionStatus.COMPLETED


async def test_a_step_whose_claim_recovery_took_meanwhile_is_not_written(
    db_session, world, mode, monkeypatch
) -> None:
    """a step's last read of its gateway can wait on
    another transaction's lock; recovery took the step's claim over meanwhile, and the
    step still created its VLAN interface. The claim is renewed after that read: one
    recovery took is not written, and stays as recovery left it."""
    from app.modules.gateway.services.distribution_service import DistributionService

    real = DistributionService._gateway_as_planned
    took: list[str] = []

    async def _recovery_meanwhile(self: Any, *args: Any, **kwargs: Any) -> Any:
        if not took:
            row = (
                await db_session.execute(
                    select(AdapterPendingChange).where(AdapterPendingChange.status == "applying")
                )
            ).scalar_one()
            took.append(str(row.id))
            await db_session.execute(
                update(AdapterPendingChange)
                .where(AdapterPendingChange.id == row.id)
                .values(status="reconciliation_required", failure_reason="recovery")
                .execution_options(synchronize_session=False)
            )
            await db_session.commit()
        return await real(self, *args, **kwargs)

    monkeypatch.setattr(DistributionService, "_gateway_as_planned", _recovery_meanwhile)

    await _engine(db_session, world)

    assert world.box.calls == []  # no gateway was written
    (row,) = [r for r in await _ledger(db_session) if str(r.id) == took[0]]
    await db_session.refresh(row)
    assert (row.status, row.failure_reason) == ("reconciliation_required", "recovery")


# ── gate 10 piece 10, ────────────────────────────────────


async def test_a_switch_turned_on_while_a_step_read_the_database_sends_nothing(
    db_session, world, mode, monkeypatch
) -> None:
    """A step passed the read-only check before its claim, then waited on the database
    (its gateway's preflight read); read-only mode was turned on meanwhile, and the
    claim's renewal right before the send did not read the switch again, so the step
    still wrote. The renewal reads it: refused, nothing sent, recorded as failed."""
    from app.modules.gateway.services.distribution_service import DistributionService
    from app.services import adapter_staging as staging

    real = DistributionService._gateway_as_planned

    async def _read_while_the_switch_turns_on(self, *args, **kwargs):
        if staging._CLAIMED.get() is not None:  # inside the step, after its claim
            mode["read_only"] = True
        return await real(self, *args, **kwargs)

    monkeypatch.setattr(DistributionService, "_gateway_as_planned", _read_while_the_switch_turns_on)
    record = await _engine(db_session, world)

    assert world.box.calls == []
    assert record.status == DistributionStatus.FAILED
    reasons = {
        r.feature.rsplit(".", 1)[-1]: r.failure_reason or ""
        for r in await _ledger(db_session)
        if r.status == "failed"
    }
    # The step that read the switch; the members after it were never sent either.
    assert "Read-only mode is on" in reasons["create_vlan_interface"]


async def test_a_renewal_statement_that_fails_leaves_the_distribution_whole(
    db_session, world, mode, monkeypatch
) -> None:
    """Found with the logic review's Medium A2 (gate 10 piece 10): a statement of the claim's
    renewal right before a send failed (a lock wait cut short); the renewal rolled back
    the request's whole session, which expired the distribution's record, and the
    distribution died reading it (MissingGreenlet, a 500). The renewal's statements
    run in a SAVEPOINT; the step is closed as failed, nothing sent (Medium A2)."""
    from sqlalchemy.exc import OperationalError

    from app.modules.gateway.services.distribution_service import DistributionService
    from app.services import adapter_staging as staging

    armed = {"renewal": False}
    real_execute = db_session.execute

    async def _execute(statement: Any, *args: Any, **kwargs: Any) -> Any:
        if armed["renewal"]:
            armed["renewal"] = False
            raise OperationalError("SELECT", {}, TimeoutError("lock wait cut short"))
        return await real_execute(statement, *args, **kwargs)

    real = DistributionService._gateway_as_planned

    async def _then_the_renewal_fails(self, *args, **kwargs):
        answer = await real(self, *args, **kwargs)
        if staging._CLAIMED.get() is not None:  # inside the step, after its reads
            armed["renewal"] = True
        return answer

    monkeypatch.setattr(db_session, "execute", _execute)
    monkeypatch.setattr(DistributionService, "_gateway_as_planned", _then_the_renewal_fails)
    record = await _engine(db_session, world)

    assert world.box.calls == []
    assert record.status == DistributionStatus.FAILED
    assert "could not confirm the change" in (record.error_message or "")
    rows = {r.feature.rsplit(".", 1)[-1]: r for r in await _ledger(db_session)}
    assert rows["create_vlan_interface"].status == "failed"
    assert all(r.status != "applying" for r in rows.values())


async def test_a_step_saved_but_not_loaded_says_so(db_session, world, mode) -> None:
    """A VLAN an OpenWrt limb saved while refusing its network reload: the step is done
    (its undo removes it) but not running. The step said success with nothing more and
    the distribution completed with the VLAN not up."""
    from app.modules.gateway.schemas import DistributionStepResult

    note = "the network was not reloaded (Access denied)"
    world.box.answers = {("gw1", "create_vlan"): {"loaded": False, "not_loaded": [note]}}
    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.COMPLETED
    steps = {s["action"]: s for s in record.step_results}
    assert steps["create_vlan"]["status"] == "success"
    assert steps["create_vlan"]["created"] is True
    assert steps["create_vlan"]["not_loaded"] == [note]
    assert steps["verify_all"]["not_loaded"] == [note]
    assert all("not_loaded" not in steps[a] for a in ("create_vlan_interface", "create_alias"))
    assert DistributionStepResult.model_validate(steps["create_vlan"]).not_loaded == [note]


async def test_steps_the_device_loaded_carry_no_note(db_session, world, mode) -> None:
    record = await _engine(db_session, world)
    assert all("not_loaded" not in s for s in record.step_results)


_NOTE = "the network was not reloaded (Access denied)"
_CARRIED_NOTE = f"from the run this retries: {_NOTE}"


async def test_a_retry_says_what_the_run_it_retries_left_not_loaded(
    db_session, world, mode
) -> None:
    """The brain saved the VLAN with its reload refused and a limb failed; the retry finds
    the VLAN there (``already_existed``) and loads nothing either. It completed clean, the
    VLAN still down."""
    world.box.answers = {("gw0", "create_vlan_interface"): {"loaded": False, "not_loaded": [_NOTE]}}
    world.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, world)
    assert first.status == DistributionStatus.FAILED
    world.box.refuse.clear()
    world.box.answers = {}
    world.box.existed = set(_FIRST_RUN_MADE)

    retry = await svc.distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None, retries=first
    )

    assert retry.status == DistributionStatus.COMPLETED
    steps = {s["action"]: s for s in retry.step_results}
    assert steps["create_vlan_interface"]["not_loaded"] == [_CARRIED_NOTE]
    assert steps["verify_all"]["not_loaded"] == [_CARRIED_NOTE]
    assert "not_loaded" not in steps["create_vlan"]
    assert retry.plan["carried_not_loaded"] == [
        {
            "device_id": str(world.gws[0].id),
            "action": "create_vlan_interface",
            "not_loaded": [_CARRIED_NOTE],
        }
    ]


async def test_a_retry_that_makes_and_loads_it_again_carries_nothing(
    db_session, world, mode
) -> None:
    world.box.answers = {("gw0", "create_vlan_interface"): {"loaded": False, "not_loaded": [_NOTE]}}
    world.box.refuse.add(("gw1", "create_vlan"))
    svc, first = await _first(db_session, world)
    world.box.refuse.clear()
    world.box.answers = {}  # the VLAN was gone: made again, and loaded

    retry = await svc.distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None, retries=first
    )

    assert retry.status == DistributionStatus.COMPLETED
    assert all("not_loaded" not in s for s in retry.step_results)


async def test_a_retried_removal_says_what_a_skipped_delete_left_not_loaded(
    db_session, world, mode
) -> None:
    """A rollback whose alias delete ran with the reload refused, then failed on the DHCP
    scope: its retry skips the alias delete and said nothing of it."""
    svc, first = await _first(db_session, world)
    world.box.answers = {("gw0", "delete_alias"): {"loaded": False, "not_loaded": [_NOTE]}}
    world.box.refuse.add(("gw0", "delete_dhcp_scope"))
    failed = await svc.rollback_distribution(first, triggered_by=None)
    assert failed.status == DistributionStatus.FAILED
    assert {s["action"]: s for s in failed.step_results}["delete_alias"]["not_loaded"] == [_NOTE]
    world.box.refuse.clear()
    world.box.answers = {}

    retried = await svc.retry_removal(failed, triggered_by=None)

    assert retried.status == DistributionStatus.COMPLETED
    steps = {s["action"]: s for s in retried.step_results}
    assert "delete_alias" not in steps  # skipped: it ran
    assert steps["verify_all"]["not_loaded"] == [_CARRIED_NOTE]


# ── G10-3: a run's record outlives a request that stopped ───────────────────
# a distribution's record was flushed with its
# request only. A request that stopped after a device took a step lost the record and
# its rollback, while the devices kept what the run made.


def _g103_as_stopped(record: Any) -> None:
    """``record`` as its request left it when it stopped: committed before the writes,
    nothing of how the run ended recorded."""
    from datetime import timedelta

    record.status = DistributionStatus.PENDING
    record.step_results = []
    record.rollback_plan = None
    record.rollback_executed = False
    record.error_message = None
    record.completed_at = None
    record.created_at = datetime.now(UTC) - timedelta(hours=1)


def _g103_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Step results as a rebuild has them: no reachability check (read before the
    writes, not in the ledger), and no durations."""
    return [
        {k: v for k, v in r.items() if k != "duration_ms"}
        for r in results
        if r.get("action") != "verify_reachable"
    ]


async def test_a_runs_record_is_committed_before_any_device_is_written(
    db_session, world, mode, monkeypatch
) -> None:
    import app.services.device_writes as dw
    from app.modules.gateway.models import DistributionRecord

    log: list[str] = []

    class _Own:
        """The ledger's own session, as in production, logging what it commits."""

        def __init__(self, db: Any) -> None:
            self.db, self.added = db, []

        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

        def add(self, row: Any) -> None:
            self.added.append(row)
            self.db.add(row)

        async def commit(self) -> None:
            await self.db.commit()
            log.extend(f"committed {r.id}" for r in self.added if isinstance(r, DistributionRecord))
            self.added.clear()

        def __getattr__(self, name: str) -> Any:
            return getattr(self.db, name)

    async def _written() -> None:
        log.append("device written")

    monkeypatch.setattr(dw, "ledger_session_factory", _Own)
    world.box.during = {("gw0", "create_vlan_interface"): _written}

    record = await _engine(db_session, world)

    assert record.status == DistributionStatus.COMPLETED
    assert log == [f"committed {record.id}", "device written"]


@pytest.mark.parametrize("ended", ["completed", "failed", "failed first"])
async def test_a_stopped_runs_results_are_rebuilt_from_its_ledger(
    db_session, world, mode, ended
) -> None:
    """``failed first``: the steps after the one that failed were never tried, and are
    rebuilt as such, not as writes the devices failed."""
    from app.modules.gateway.services.distribution_service import DistributionService

    if ended == "failed":
        world.box.refuse.add(("gw1", "create_vlan"))
    if ended == "failed first":
        world.box.refuse.add(("gw0", "create_vlan_interface"))
    svc = DistributionService(db_session)
    record = await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    ran = (record.status, list(record.step_results), record.rollback_plan, record.error_message)
    if ended == "completed":
        assert ran[0] == DistributionStatus.COMPLETED
    elif ended == "failed":
        assert ran[2]
    else:
        assert ran[0] == DistributionStatus.FAILED and not ran[2]
        assert [r["status"] for r in _g103_results(ran[1])] == ["failed"]
    _g103_as_stopped(record)
    await db_session.commit()

    assert await svc.recover_interrupted() == 1

    rebuilt = await svc._lock_record(record.id)
    assert rebuilt.status == ran[0]
    assert _g103_results(rebuilt.step_results) == _g103_results(ran[1])
    assert rebuilt.rollback_plan == ran[2]
    if ended != "completed":
        assert rebuilt.error_message.startswith("The run's request stopped before")
        assert rebuilt.error_message.endswith(ran[3])
    # Finished: the next sweep leaves it.
    assert await svc.recover_interrupted() == 0


async def test_a_stopped_runs_rollback_removes_what_it_made(db_session, world, mode) -> None:
    from app.modules.gateway.services.distribution_service import DistributionService

    svc = DistributionService(db_session)
    record = await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    _g103_as_stopped(record)
    await db_session.commit()
    await svc.recover_interrupted()
    world.box.calls.clear()

    undo = await svc.rollback_distribution(record, triggered_by=None)

    assert undo.status == DistributionStatus.COMPLETED
    assert world.box.calls == _EVERY_UNDO


async def test_a_run_stopped_before_its_group_was_written_leaves_no_record(
    db_session, world, mode
) -> None:
    from app.modules.gateway.models import DistributionRecord
    from app.modules.gateway.services.distribution_service import DistributionService

    svc = DistributionService(db_session)
    record_id = uuid4()
    record = await svc._committed_record(
        record_id,
        organization_id=world.org.id,
        site_id=world.site.id,
        resource_type="vlan",
        resource_id=world.vlan.id,
        action="create",
        plan={"steps": []},
        status=DistributionStatus.PENDING,
        triggered_by=None,
    )
    _g103_as_stopped(record)
    await db_session.commit()

    assert await svc.recover_interrupted() == 1
    assert await db_session.get(DistributionRecord, record_id) is None


#: Whose staged change it is that names a run in its notes, a staged change's free text.
_NOT_A_RUNS = ["a staged change", "another organization's run"]


async def _names_a_run(db_session: Any, w: Any, whose: str, **row: Any) -> None:
    organization, feature = w.org.id, "opnsense.firewall.rule"
    if whose == "another organization's run":
        other = Organization(name="other", slug=uuid4().hex)
        db_session.add(other)
        await db_session.flush()
        organization, feature = other.id, "direct.gateway.distribution.create_alias"
    db_session.add(
        AdapterPendingChange(
            organization_id=organization, feature=feature, operation="create", **row
        )
    )
    await db_session.commit()


@pytest.mark.parametrize("whose", _NOT_A_RUNS)
async def test_a_change_that_names_a_stopped_run_is_not_its_step(
    db_session, world, mode, whose: str
) -> None:
    """Review of G10-3: a run whose request stopped before it wrote anything was rebuilt
    from any staged change whose notes named it. It read as done, and its rollback deleted
    an alias, a DHCP scope and VLANs that no distribution had made."""
    from app.modules.gateway.models import DistributionRecord

    svc, record = await _first(db_session, world)
    # As if its request had stopped before its group was written.
    written = [
        {"payload": r.payload, "applied_response": r.applied_response, "notes": r.notes}
        for r in await _ledger(db_session)
    ]
    await db_session.execute(delete(AdapterPendingChange))
    _g103_as_stopped(record)
    await db_session.commit()
    for row in written:
        await _names_a_run(
            db_session, world, whose, **row, status="applied", applied_at=datetime.now(UTC)
        )

    assert await svc.recover_interrupted() == 1

    left = await db_session.get(DistributionRecord, record.id)
    if left is not None:
        await svc.rollback_distribution(left, triggered_by=None)
    assert (left, world.box.calls) == (None, [])


@pytest.mark.parametrize("whose", _NOT_A_RUNS)
@pytest.mark.parametrize("says", ["rolls back", "retries"])
async def test_a_change_that_names_a_run_does_not_hold_its_rollback(
    db_session, world, mode, says: str, whose: str
) -> None:
    """Review of G10-3: one staged change with such a note, of any organization, refused
    the rollback of a run for as long as it waited."""
    svc, first = await _first(db_session, world)
    notes = f"distribution {uuid4()} (create vlan; {says} {first.id})"
    await _names_a_run(db_session, world, whose, notes=notes, status="pending", payload={})

    undo = await svc.rollback_distribution(first, triggered_by=None)

    assert undo.status == DistributionStatus.COMPLETED
    assert world.box.calls == _EVERY_UNDO


async def test_a_stopped_run_waits_while_a_write_of_it_is_unsettled(
    db_session, world, mode
) -> None:
    from app.modules.gateway.services.distribution_service import DistributionService

    svc = DistributionService(db_session)
    record = await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    _g103_as_stopped(record)
    (row, *_rest) = [
        r
        for r in await _ledger(db_session)
        if (r.notes or "").startswith(f"distribution {record.id} (")
    ]
    row.status = "applying"
    await db_session.commit()

    assert await svc.recover_interrupted() == 0
    assert (await svc._lock_record(record.id)).status == DistributionStatus.PENDING


async def test_a_stopped_retry_holds_its_runs_rollback_until_rebuilt(
    db_session, world, mode
) -> None:
    from app.modules.gateway.services.distribution_service import DistributionError

    svc, first, retry = await _failed_then_retried(db_session, world)
    # The retry's request stopped: its results and its mark on the run it retried
    # went with it.
    _g103_as_stopped(retry)
    first.plan = {k: v for k, v in first.plan.items() if k != "retried_by"}
    await db_session.commit()

    with pytest.raises(DistributionError, match="stopped before it recorded its results"):
        await svc.rollback_distribution(first, triggered_by=None)
    assert world.box.calls == []

    assert await svc.recover_interrupted() == 1
    assert retry.status == DistributionStatus.COMPLETED
    assert first.plan["retried_by"] == str(retry.id)
    with pytest.raises(DistributionError, match="This distribution was retried"):
        await svc.rollback_distribution(first, triggered_by=None)

    undo = await svc.rollback_distribution(retry, triggered_by=None)
    assert undo.status == DistributionStatus.COMPLETED
    assert world.box.calls == _EVERY_UNDO


async def test_a_stopped_removal_is_rebuilt_and_marks_what_it_rolled_back(
    db_session, world, mode
) -> None:
    svc, first = await _first(db_session, world)
    undo = await svc.rollback_distribution(first, triggered_by=None)
    ran = list(undo.step_results)
    # The removal's request stopped: its results and the marks on the run went with it.
    _g103_as_stopped(undo)
    first.rollback_executed = False
    first.status = DistributionStatus.COMPLETED
    await db_session.commit()

    assert await svc.recover_interrupted() == 1

    assert undo.status == DistributionStatus.COMPLETED
    assert _g103_results(undo.step_results) == _g103_results(ran)
    assert first.rollback_executed and first.status == DistributionStatus.ROLLED_BACK


async def test_a_repeated_runs_record_is_removed(db_session, world, mode) -> None:
    from app.modules.gateway.models import DistributionRecord
    from app.modules.gateway.services.distribution_service import (
        DistributionService,
        RepeatedDistributionError,
    )

    svc = DistributionService(db_session)
    svc.operation_key = "gateway.execute_distribution:task-g103"
    await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    with pytest.raises(RepeatedDistributionError) as caught:
        await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    await db_session.rollback()

    record_id = caught.value.record_id
    assert record_id is not None
    assert await svc.discard_unrun(record_id)
    assert await db_session.get(DistributionRecord, record_id) is None


@pytest.mark.parametrize(
    ("answer", "told"),
    [
        pytest.param({"bridge": "bridge-lan"}, {"bridge": "bridge-lan"}, id="bridge"),
        pytest.param({"interface_id": "*7"}, {"interface_id": "*7"}, id="L3 interface"),
    ],
)
async def test_a_limbs_dhcp_is_turned_off_where_its_vlan_was_made(
    db_session, world, mode, answer, told
) -> None:
    """the limb's suppression is told where its
    create answered it put the VLAN (its bridge, or the interface of a router without
    one), so a router whose bridges changed between the two steps does not turn off
    another segment's server."""
    from app.modules.gateway.services.distribution_service import DistributionService

    world.box.params = []
    world.box.answers = {("gw1", "create_vlan"): answer}
    limb = _assignment(NetworkRole.LIMB, gw=world.gws[1])
    limb.suppress_dhcp = True
    role_map = _role_map(world, _assignment(NetworkRole.BRAIN, gw=world.gws[0]), limb)

    record = await DistributionService(db_session).distribute_vlan(
        world.vlan, role_map, triggered_by=None
    )

    assert record.status == DistributionStatus.COMPLETED
    sent = {"vlan_id": 40, "bridge": None, "interface_id": None, **told}
    assert ("gw1", "suppress_dhcp", sent) in world.box.params


async def test_a_stopped_runs_steps_keep_the_hardware_they_were_written_to(
    db_session, world, mode
) -> None:
    """a rebuild took each step's hardware from the gateway
    as it is now. A gateway pointed at another box before the rebuild had the run's
    VLAN recorded there, and the run's rollback then removed it from that box."""
    from app.modules.gateway.services.distribution_service import (
        DistributionService,
        _device_identity,
    )

    svc = DistributionService(db_session)
    record = await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    written = _device_identity(world.gws[0])
    _g103_as_stopped(record)
    world.gws[0].host = "192.0.2.199"
    await db_session.commit()
    assert _device_identity(world.gws[0]) != written

    assert await svc.recover_interrupted() == 1

    rebuilt = await svc._lock_record(record.id)
    on_gw0 = [
        r
        for r in rebuilt.step_results
        if r.get("device_id") == str(world.gws[0].id) and r.get("status") == "success"
    ]
    assert on_gw0
    assert {r["device_identity"] for r in on_gw0} == {written}


def test_a_stopped_runs_rows_are_matched_to_the_steps_they_name() -> None:
    """two steps with one action, gateway and tier (two
    entries of a retry chain on one router) were matched to rows in the order the
    ledger listed them. One transaction writes the rows, with one time and random ids:
    the entry whose delete failed could be recorded as removed."""
    from app.modules.gateway.services.distribution_service import DistributionService

    gw = str(uuid4())

    def _step(entry: str) -> dict[str, Any]:
        return {
            "tier": 3,
            "device_id": gw,
            "action": "delete_vlan",
            "params": {"vlan_id": 40, "entry_id": entry},
        }

    def _row(index: int, status: str, reason: str | None = None) -> Any:
        return SimpleNamespace(
            id=uuid4(),
            feature="gateway.distribution.delete_vlan",
            status=status,
            failure_reason=reason,
            applied_response={"data": {}},
            payload={
                "gateway_id": gw,
                "tier": 3,
                "destination": "opnsense|192.0.2.110|443",
                "distribution_step": f"{index}:delete_vlan:{gw}",
            },
        )

    ordered = [_step("*1"), _step("*2")]
    # Listed in another order than the steps ran.
    rows = [_row(1, "failed", "gw refused delete_vlan"), _row(0, "applied")]

    _by_key, members, *_rest = DistributionService._members_from_rows(ordered, rows)

    assert {m.key: m.status for m in members} == {
        f"0:delete_vlan:{gw}": "applied",
        f"1:delete_vlan:{gw}": "failed",
    }


async def test_a_stopped_removal_that_removed_nothing_holds_another_removal(
    db_session, world, mode
) -> None:
    """only a run with an applied row held its
    distribution. A removal whose first delete failed and whose request stopped left
    none: the distribution was rolled back again before the removal was rebuilt, and
    the rebuilt removal could then be retried over what was made since."""
    from app.modules.gateway.services.distribution_service import DistributionError

    svc, first = await _first(db_session, world)
    world.box.refuse = {_EVERY_UNDO[0]}
    undo = await svc.rollback_distribution(first, triggered_by=None)
    assert undo.status == DistributionStatus.FAILED
    _g103_as_stopped(undo)
    first.rollback_executed = False
    first.status = DistributionStatus.COMPLETED
    await db_session.commit()
    world.box.refuse = set()
    world.box.calls.clear()

    with pytest.raises(DistributionError, match="stopped before it recorded its results"):
        await svc.rollback_distribution(first, triggered_by=None)
    assert world.box.calls == []

    assert await svc.recover_interrupted() == 1
    assert undo.status == DistributionStatus.FAILED


def test_a_stopped_runs_rows_without_step_names_are_matched_by_their_entries() -> None:
    """a row written before rows named their step was
    matched to the first of two like steps by row order. Its parameters (the entry it
    removes) name its step."""
    from app.modules.gateway.services.distribution_service import DistributionService

    gw = str(uuid4())

    def _step(entry: str) -> dict[str, Any]:
        return {
            "tier": 3,
            "device_id": gw,
            "action": "delete_vlan",
            "params": {"vlan_id": 40, "entry_id": entry},
        }

    def _row(entry: str, status: str, reason: str | None = None) -> Any:
        return SimpleNamespace(
            id=uuid4(),
            feature="gateway.distribution.delete_vlan",
            status=status,
            failure_reason=reason,
            applied_response={"data": {}},
            payload={"gateway_id": gw, "tier": 3, "vlan_id": 40, "entry_id": entry},
        )

    ordered = [_step("*1"), _step("*2")]
    rows = [_row("*2", "failed", "gw refused delete_vlan"), _row("*1", "applied")]

    _by_key, members, *_rest = DistributionService._members_from_rows(ordered, rows)

    assert {m.key: m.status for m in members} == {
        f"0:delete_vlan:{gw}": "applied",
        f"1:delete_vlan:{gw}": "failed",
    }


async def test_a_rebuilt_run_is_announced_only_once_committed(
    db_session, world, mode, monkeypatch
) -> None:
    """the rebuild announced the run's end before its
    caller committed it; a failed commit left a trigger told of an end the record does
    not have, and the next sweep announced it again."""
    import app.modules.gateway.services.distribution_service as mod
    from app.modules.gateway.services.distribution_service import DistributionService

    svc = DistributionService(db_session)
    record = await svc.distribute_vlan(world.vlan, _engine_map(world), triggered_by=None)
    _g103_as_stopped(record)
    await db_session.commit()
    published: list[Any] = []

    class _Bus:
        async def publish(self, event: Any, **_: Any) -> None:
            published.append(event)

    monkeypatch.setattr(mod, "get_event_bus", lambda: _Bus())

    assert await svc.recover_interrupted() == 1
    assert published == []  # not committed yet
    await db_session.commit()
    await svc.publish_recovered()

    assert [(e.event_type, e.payload["distribution_id"]) for e in published] == [
        ("gateway.distribution.completed", str(record.id))
    ]
    await svc.publish_recovered()  # announced once
    assert len(published) == 1


class _OwedBus:
    """The event bus of the row 144 tests: ``reaches`` says whether a publish reached
    another process (it raises as the real bus does when none did)."""

    def __init__(self, reaches: bool) -> None:
        self.reaches = reaches
        self.published: list[Any] = []

    async def publish(self, event: Any, **kwargs: Any) -> None:
        from app.core.events import EventNotDelivered

        assert kwargs == {"fanout_required": True}
        if not self.reaches:
            raise EventNotDelivered(event.event_type)
        self.published.append(event)


async def _owed_mark(db_session: Any, record_id: Any) -> Any:
    from app.modules.gateway.models import DistributionRecord

    return (
        await db_session.execute(
            select(DistributionRecord.lifecycle_announce_after).where(
                DistributionRecord.id == record_id
            )
        )
    ).scalar_one()


async def test_a_runs_end_no_other_process_heard_is_published_by_the_sweep(
    db_session, world, mode, monkeypatch
) -> None:
    """SORT row 144 (G10-3-M13): a run's lifecycle event was published once and
    forgotten; one that reached no other process was lost, and an automation waiting
    for the run's end never ran. It stays owed, and the lock cleanup's sweep publishes
    it under its own id, once."""
    from datetime import timedelta

    import app.modules.gateway.services.distribution_service as mod
    from app.modules.gateway.services.distribution_service import DistributionService

    bus = _OwedBus(reaches=False)
    monkeypatch.setattr(mod, "get_event_bus", lambda: bus)
    # The in-line attempt's claim lapses at once, so the sweep may take it now.
    monkeypatch.setattr(mod, "LIFECYCLE_ANNOUNCE_CLAIM", timedelta(0))

    record = await DistributionService(db_session).distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None
    )
    await db_session.commit()
    assert bus.published == []
    assert await _owed_mark(db_session, record.id) is not None

    bus.reaches = True
    assert await DistributionService(db_session).announce_owed() == 1
    assert [e.payload["distribution_id"] for e in bus.published] == [str(record.id)]
    assert await _owed_mark(db_session, record.id) is None
    assert await DistributionService(db_session).announce_owed() == 0
    assert len(bus.published) == 1


async def test_a_runs_end_another_process_heard_is_not_published_again(
    db_session, world, mode, monkeypatch
) -> None:
    """Row 144: the publish that reached another process clears the mark in the run's
    own transaction, so the sweep sends nothing."""
    from datetime import timedelta

    import app.modules.gateway.services.distribution_service as mod
    from app.modules.gateway.services.distribution_service import DistributionService

    bus = _OwedBus(reaches=True)
    monkeypatch.setattr(mod, "get_event_bus", lambda: bus)
    monkeypatch.setattr(mod, "LIFECYCLE_ANNOUNCE_CLAIM", timedelta(0))

    record = await DistributionService(db_session).distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None
    )
    await db_session.commit()

    assert len(bus.published) == 1
    assert await _owed_mark(db_session, record.id) is None
    assert await DistributionService(db_session).announce_owed() == 0
    assert len(bus.published) == 1


async def test_an_owed_end_older_than_twelve_hours_is_given_up(
    db_session, world, mode, monkeypatch
) -> None:
    """Row 144: automation starts no run for an event that old, so the sweep drops it
    (and logs it) instead of sending it for ever."""
    from datetime import timedelta

    import app.modules.gateway.services.distribution_service as mod
    from app.modules.gateway.models import DistributionRecord
    from app.modules.gateway.services.distribution_service import DistributionService

    bus = _OwedBus(reaches=False)
    monkeypatch.setattr(mod, "get_event_bus", lambda: bus)
    monkeypatch.setattr(mod, "LIFECYCLE_ANNOUNCE_CLAIM", timedelta(0))

    record = await DistributionService(db_session).distribute_vlan(
        world.vlan, _engine_map(world), triggered_by=None
    )
    await db_session.commit()
    await db_session.execute(
        update(DistributionRecord)
        .where(DistributionRecord.id == record.id)
        .values(completed_at=datetime.now(UTC) - timedelta(hours=13))
    )
    await db_session.commit()

    bus.reaches = True
    assert await DistributionService(db_session).announce_owed() == 0
    assert bus.published == []
    assert await _owed_mark(db_session, record.id) is None


@pytest.mark.parametrize("said", [None, "this router has several bridges (a, b)"])
async def test_a_limb_is_asked_before_the_brain_is_written(
    db_session, world, mode, monkeypatch, said: str | None
) -> None:
    """E262: a MikroTik limb whose bridge is not clear refused the VLAN at its own step,
    after the brain had its VLAN interface, DHCP scope and alias."""
    asked: list[tuple[str, int, int]] = []

    async def vlan_placement_problem(self: Any, vlan_id: int) -> str | None:
        asked.append((self.name, vlan_id, len(self.box.calls)))
        return said

    monkeypatch.setattr(_Device, "vlan_placement_problem", vlan_placement_problem, raising=False)

    record = await _engine(db_session, world)

    assert asked == [("gw1", 40, 0)]  # the limb only, and before any write
    if said is None:
        assert record.status == DistributionStatus.COMPLETED
        assert world.box.calls[-1] == ("gw1", "create_vlan")
    else:
        assert record.status == DistributionStatus.FAILED
        assert world.box.calls == []
        assert record.error_message == f"Preflight refused: gw1 cannot take VLAN 40: {said}"


def _scope_asked(w: Any) -> tuple[Any, Any, Any]:
    """The DNS servers, domain and lease time of the last DHCP step the brain got."""
    params = [p for name, method, p in w.box.params if method == "create_dhcp_scope"][-1]
    return params["dns_servers"], params["domain_name"], params["lease_time"]


_NOT_ASKED = (None, None, None)
_SCOPE_VALUES = ["dns_servers", "domain_name", "lease_time"]


async def test_a_clear_goes_out_again_until_the_gateway_says_it_did_it(
    db_session, world, mode
) -> None:
    """Review of E121: pfSense's adapter dropped the empty value, the record said it was
    sent, and it was never sent again: the scope kept the old DNS server. Each value
    stands for itself."""
    world.box.params = []
    step = ("gw0", "create_dhcp_scope")
    vlan = world.vlan
    vlan.dhcp_dns_servers, vlan.dhcp_domain = ["192.0.2.53"], "iot.example"
    vlan.dhcp_lease_time = 3600
    await db_session.commit()
    await _engine(db_session, world)
    vlan.dhcp_dns_servers, vlan.dhcp_domain, vlan.dhcp_lease_time = [], None, 86400
    await db_session.commit()

    async def _run(*cleared: str) -> tuple[Any, Any, Any]:
        world.box.answers = {step: {"cleared": list(cleared)}} if cleared else {}
        await _engine(db_session, world)
        return _scope_asked(world)

    assert await _run() == ([], "", 86400)
    assert await _run("dns_servers") == ([], "", 86400)
    assert await _run("domain_name", "lease_time") == (None, "", 86400)
    assert await _run() == _NOT_ASKED


@pytest.mark.parametrize("since", ["the removal failed", "an earlier run had made the scope"])
async def test_a_rolled_back_run_whose_scope_is_still_there_is_cleared(
    db_session, world, mode, since: str
) -> None:
    """Review of E121: a run that reads rolled back was taken for a scope that is gone, so
    what FreeSDN had written in it was never taken back."""
    from app.modules.gateway.services.distribution_service import DistributionService

    world.box.params = []
    vlan = world.vlan
    vlan.dhcp_dns_servers, vlan.dhcp_domain = ["192.0.2.53"], "iot.example"
    await db_session.commit()
    record = await _engine(db_session, world)
    if since == "the removal failed":
        world.box.refuse.add(("gw0", "delete_dhcp_scope"))
    else:
        world.box.existed = {("gw0", "create_dhcp_scope")}
        vlan.dhcp_domain = None  # the second run writes the DNS server only
        await db_session.commit()
        record = await _engine(db_session, world)
    await DistributionService(db_session).rollback_distribution(record, triggered_by=None)
    assert record.rollback_executed
    vlan.dhcp_dns_servers, vlan.dhcp_domain = [], None
    await db_session.commit()

    await _engine(db_session, world)

    assert _scope_asked(world) == ([], "", None)


@pytest.mark.parametrize("vendor", ["mikrotik", "openwrt", "opnsense", "pfsense"])
async def test_what_a_vlan_does_not_set_is_left_on_the_gateway(
    db_session, world, mode, vendor: str
) -> None:
    """Review of E121: an unset DNS server, domain or lease time went out as empty and a
    day, which erased what an operator had set on the gateway. Empty goes out once, when
    the user takes back what FreeSDN had written there."""
    world.box.params = []
    world.box.answers = {("gw0", "create_dhcp_scope"): {"cleared": _SCOPE_VALUES}}
    world.gws[0].vendor = vendor
    await db_session.commit()

    async def _asked(**fields: Any) -> tuple[Any, Any, Any]:
        for name, value in fields.items():
            setattr(world.vlan, name, value)
        await db_session.commit()
        await _engine(db_session, world)
        return _scope_asked(world)

    assert await _asked() == _NOT_ASKED
    assert await _asked(
        dhcp_dns_servers=["192.0.2.53"], dhcp_domain="iot.example", dhcp_lease_time=3600
    ) == (["192.0.2.53"], "iot.example", 3600)
    world.box.refuse.add(("gw0", "create_dhcp_scope"))
    cleared = {"dhcp_dns_servers": [], "dhcp_domain": None, "dhcp_lease_time": 86400}
    assert await _asked(**cleared) == ([], "", 86400)
    world.box.refuse.clear()
    assert await _asked() == ([], "", 86400)  # refused before, so not taken back yet
    assert await _asked() == _NOT_ASKED


@pytest.mark.parametrize("since", ["rolled back", "another box"])
async def test_a_scope_that_is_not_freesdns_any_more_is_not_cleared(
    db_session, world, mode, since: str
) -> None:
    """Review of E121: what an earlier distribution wrote is gone with it, or is on
    another box; the scope there now is somebody else's."""
    from app.modules.gateway.services.distribution_service import DistributionService

    world.box.params = []
    world.vlan.dhcp_dns_servers, world.vlan.dhcp_domain = ["192.0.2.53"], "iot.example"
    await db_session.commit()
    record = await _engine(db_session, world)
    world.vlan.dhcp_dns_servers, world.vlan.dhcp_domain = [], None
    if since == "rolled back":
        await DistributionService(db_session).rollback_distribution(record, triggered_by=None)
        assert ("gw0", "delete_dhcp_scope") in world.box.calls
    else:
        world.gws[0].port = 8443
    await db_session.commit()

    await _engine(db_session, world)

    assert _scope_asked(world) == _NOT_ASKED


async def test_what_the_dhcp_step_did_as_it_could_is_said_with_it(db_session, world, mode) -> None:
    """Review of E115 and E121: an OpenWrt brain hands out its usual range for a VLAN
    without one, and what the gateway says it did not set (``left_in_place``, E527) comes
    after it. The undo is built from the steps without these words."""
    world.gws[0].vendor = "openwrt"
    world.vlan.dhcp_range_start = world.vlan.dhcp_range_end = None
    await db_session.commit()
    not_set = "the domain iot.example is not set: this DHCP server has no place for it"
    world.box.answers = {("gw0", "create_dhcp_scope"): {"left_in_place": not_set}}
    world.box.refuse.add(("gw1", "create_vlan"))

    record = await _engine(db_session, world)

    [step] = [s for s in record.step_results if s["action"] == "create_dhcp_scope"]
    assert step["status"] == "success"
    assert step["reason"] == (
        "the VLAN has no DHCP range, so the router's usual one is used: "
        f"10.40.0.100 to 10.40.0.249; {not_set}"
    )
    undo = record.rollback_plan["steps"]
    assert [s for s in undo if s["action"] == "delete_dhcp_scope"]
    assert not [s for s in undo if "usual one" in str(s.get("reason"))]
