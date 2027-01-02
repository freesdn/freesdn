# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
A change to several devices is one staged change group.

A site-to-site tunnel push wrote to both gateways concurrently, straight from
the request, with no staged row and nothing to undo side A when side B
refused; only OPNsense can receive a tunnel, so a tunnel between an OPNsense
and anything else always ended configured on one gateway. VLAN distribution
created the VLAN controller by controller the same way.

Now: a staged row per device under one group_id, every member preflighted
before any is applied (a refused preflight anywhere applies nothing), the
first failure stops the group and the members already applied are undone
where they can be, and the outcome reports every device.
"""

from __future__ import annotations

import asyncio
import base64
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import func, select, update
from sqlalchemy.exc import OperationalError

import app.core.runtime_flags as rf
from app.adapters.base import OUTCOME_UNKNOWN, AdapterResult
from app.adapters.exceptions import AdapterError, AdapterRefusedError
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.devices import Device
from app.models.staging import AdapterChangeGroup, AdapterPendingChange
from app.services.adapter_staging import AdapterStagingService, GroupMember


@pytest.fixture
def mode(monkeypatch: pytest.MonkeyPatch) -> dict[str, bool]:
    state = {"read_only": False}
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: state["read_only"])
    return state


@pytest_asyncio.fixture
async def world(db_session):
    org = Organization(name="groups", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(name=f"s{i}", slug=uuid4().hex, organization_id=org.id) for i in range(2)]
    db_session.add_all(sites)
    await db_session.flush()
    ctrls = [
        Controller(
            name=f"c{i}",
            site_id=sites[i].id,
            controller_type="opnsense",
            # Two boxes: two sides on one box are refused.
            host=f"127.0.0.{i + 1}",
            port=443,
        )
        for i in range(2)
    ]
    db_session.add_all(ctrls)
    await db_session.flush()
    gateways = [
        Device(
            name=f"gw{i}",
            site_id=sites[i].id,
            controller_id=ctrls[i].id,
            device_type="gateway",
            mac_address=f"aa:bb:cc:00:00:0{i}",
            status="online",
        )
        for i in range(2)
    ]
    db_session.add_all(gateways)
    await db_session.commit()
    return SimpleNamespace(org=org, sites=sites, ctrls=ctrls, gateways=gateways)


async def _rows(db_session) -> list[AdapterPendingChange]:
    return list(
        (
            await db_session.execute(
                select(AdapterPendingChange)
                .where(AdapterPendingChange.feature.like("direct.%"))
                # A group's rows are written in one transaction: one created_at.
                .order_by(
                    AdapterPendingChange.created_at,
                    AdapterPendingChange.feature,
                    AdapterPendingChange.target_id,
                )
            )
        ).scalars()
    )


def _member(world, i: int, log: list[str], *, refuse: str | None = None, fail: bool = False):
    async def _preflight() -> str | None:
        log.append(f"preflight {i}")
        return refuse

    async def _perform() -> AdapterResult:
        log.append(f"apply {i}")
        if fail:
            return AdapterResult.fail(f"device {i} said no")
        return AdapterResult.ok({"id": f"obj-{i}"})

    async def _undo(result: Any) -> AdapterResult:
        log.append(f"undo {i} {result.data['id']}")
        return AdapterResult.ok()

    return GroupMember(
        key=f"dev{i}",
        organization_id=world.org.id,
        controller_id=world.ctrls[i].id,
        site_id=world.sites[i].id,
        feature="test.group",
        operation="create",
        target_id=f"t{i}",
        payload={"i": i},
        perform=_perform,
        preflight=_preflight,
        compensate=_undo,
    )


async def test_every_member_is_preflighted_then_applied(db_session, world, mode) -> None:
    log: list[str] = []
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_member(world, 0, log), _member(world, 1, log)], force=True, actor_id=None
    )

    assert log == ["preflight 0", "preflight 1", "apply 0", "apply 1"]
    assert outcome.applied
    assert [m.status for m in outcome.members] == ["applied", "applied"]
    rows = await _rows(db_session)
    assert [r.status for r in rows] == ["applied", "applied"]
    assert {r.group_id for r in rows} == {outcome.group_id}
    assert {r.controller_id for r in rows} == {c.id for c in world.ctrls}


async def test_a_refused_preflight_on_any_member_applies_nothing(db_session, world, mode) -> None:
    log: list[str] = []
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_member(world, 0, log), _member(world, 1, log, refuse="cannot take it")],
        force=True,
        actor_id=None,
    )

    assert not any(entry.startswith("apply") for entry in log)
    assert outcome.preflight_refused and not outcome.applied
    assert [m.status for m in outcome.members] == ["not_applied", "not_applied"]
    assert outcome.members[1].reason == "cannot take it"
    rows = await _rows(db_session)
    assert [r.status for r in rows] == ["failed", "failed"]
    assert "preflight refused: cannot take it" in rows[1].failure_reason
    assert "dev1: cannot take it" in rows[0].failure_reason


async def test_a_failure_stops_the_group_and_undoes_what_was_applied(
    db_session, world, mode
) -> None:
    log: list[str] = []
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_member(world, 0, log), _member(world, 1, log, fail=True)],
        force=True,
        actor_id=None,
    )

    assert log == ["preflight 0", "preflight 1", "apply 0", "apply 1", "undo 0 obj-0"]
    assert not outcome.applied
    statuses = {m.key: m.status for m in outcome.members}
    assert statuses == {"dev0": "compensated", "dev1": "failed"}
    assert outcome.members[1].reason == "device 1 said no"
    rows = await _rows(db_session)
    by_feature = [(r.feature, r.status) for r in rows]
    assert by_feature == [
        ("direct.test.group", "applied"),
        ("direct.test.group", "failed"),
        ("direct.test.group.compensate", "applied"),
    ]
    assert len({r.group_id for r in rows}) == 1


class _Coded(AdapterError):
    refusal_words = "the console's answer: api.err.VlanUsed"


@pytest.mark.parametrize(
    ("raised", "says"),
    [
        (_Coded("POST /x said x_passphrase abc"), "the console's answer: api.err.VlanUsed"),
        (AdapterRefusedError("Alias in use"), "Alias in use"),
        (AdapterError("POST /x said x_passphrase abc"), "AdapterError"),
    ],
    ids=["its words", "a refusal", "no words"],
)
async def test_a_member_that_raised_says_why(db_session, world, mode, raised, says: str) -> None:
    """E1692: a change of a group said only the name of the error's class."""
    member = _member(world, 0, [])

    async def _perform() -> AdapterResult:
        raise raised

    member.perform = _perform
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [member], force=True, actor_id=None
    )

    assert outcome.members[0].status == "failed" and outcome.members[0].reason == says
    (row,) = await _rows(db_session)
    assert row.failure_reason == says


async def test_a_member_whose_device_did_not_answer_says_so(db_session, world, mode) -> None:
    """Review of 12-29: the row said "the device did not answer; nothing was sent", and the
    group's answer for it the error's class name."""
    from app.adapters.apply_context import count_device_read

    member = _member(world, 0, [])

    async def _silent() -> AdapterResult:
        raise httpx.ReadTimeout("")

    async def _perform() -> AdapterResult:
        return await count_device_read(_silent())

    member.perform = _perform
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [member], force=True, actor_id=None
    )
    (row,) = await _rows(db_session)
    assert outcome.members[0].status == "failed"
    assert outcome.members[0].reason == row.failure_reason == (
        "the device did not answer; nothing was sent"
    )


async def test_read_only_mode_refuses_the_whole_group(db_session, world, mode) -> None:
    mode["read_only"] = True
    log: list[str] = []
    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session).apply_group_now(
            [_member(world, 0, log), _member(world, 1, log)], force=True, actor_id=None
        )
    assert refused.value.status_code == 403
    assert log == []
    assert await _rows(db_session) == []


# ── site-to-site tunnel push ────────────────────────────────────────────────


class _Gateway:
    """An adapter that can receive a tunnel."""

    def __init__(self, log: list[str], name: str, *, refuse: bool = False) -> None:
        self.log, self.name, self.refuse = log, name, refuse
        self.configs: list[Any] = []
        self.removals: list[str | None] = []

    async def __aenter__(self) -> _Gateway:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
        self.log.append(f"push {self.name}")
        self.configs.append(config)
        if self.refuse:
            return AdapterResult.fail(f"{self.name} refused the tunnel")
        return AdapterResult.ok({"configured": True})

    async def remove_vpn_config(
        self, mac: str, tunnel_id: str, vpn_type: str | None = None
    ) -> AdapterResult:
        self.log.append(f"remove {self.name}")
        self.removals.append(vpn_type)
        return AdapterResult.ok()


class _ChangesInPlace(_Gateway):
    """A gateway that had the side already and gives it its old values back."""

    def undo_ends_the_side(self, tunnel_id: str) -> bool:
        return False

    async def undo_vpn_push(self, mac: str, tunnel_id: str) -> AdapterResult:
        self.log.append(f"put back {self.name}")
        return AdapterResult.ok({"put_back": True}, message="its key has to be entered again")


class _NoTunnels:
    """An adapter that cannot receive a tunnel (anything but OPNsense today)."""

    async def __aenter__(self) -> _NoTunnels:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False


def _tunnel(world) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=world.org.id,
        # Each side at its gateway's site, as the tunnel names them.
        site_a_id=world.gateways[0].site_id,
        site_b_id=world.gateways[1].site_id,
        gateway_a_device_id=world.gateways[0].id,
        gateway_b_device_id=world.gateways[1].id,
        config_a={"peer": "b"},
        config_b={"peer": "a"},
        error_message=None,
    )


def _service(db_session, adapters: dict[Any, Any]) -> Any:
    from app.services.vpn_orchestration import VPNOrchestrationService

    svc = VPNOrchestrationService(db_session)
    svc._gateway_adapter = lambda device, *_: adapters[device.id]  # type: ignore[method-assign]
    return svc


async def test_a_tunnel_is_pushed_to_both_gateways_as_one_group(db_session, world, mode) -> None:
    log: list[str] = []
    a, b = world.gateways
    gateway_a, gateway_b = _Gateway(log, "a"), _Gateway(log, "b")
    svc = _service(db_session, {a.id: gateway_a, b.id: gateway_b})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is True
    assert log == ["push a", "push b"]
    # Each side's config goes with the tunnel's id, which the gateway marks what it
    # makes with, so the tunnel's delete (and an undo) finds it again.
    assert gateway_a.configs == [{"peer": "b", "tunnel_id": str(tunnel.id)}]
    assert gateway_b.configs == [{"peer": "a", "tunnel_id": str(tunnel.id)}]
    assert tunnel.error_message is None
    rows = await _rows(db_session)
    assert [(r.feature, r.status) for r in rows] == [("direct.vpn.s2s.push", "applied")] * 2
    assert len({r.group_id for r in rows}) == 1


async def test_a_side_that_cannot_take_the_tunnel_stops_both(db_session, world, mode) -> None:
    """The half-provisioned tunnel: side A configured, side B could never be."""
    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _NoTunnels()})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == []  # nothing reached side A either
    assert "Side b" in tunnel.error_message
    assert "cannot receive a site-to-site tunnel" in tunnel.error_message
    assert "nothing was pushed to either gateway" in tunnel.error_message
    assert [r.status for r in await _rows(db_session)] == ["failed", "failed"]


async def test_a_refused_push_removes_the_side_already_pushed(db_session, world, mode) -> None:
    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Gateway(log, "b", refuse=True)})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == ["push a", "push b", "remove a"]
    assert "Side b: b refused the tunnel" in tunnel.error_message
    assert "undone because Side b failed" in tunnel.error_message


async def test_a_side_whose_first_read_is_lost_is_undone_on_the_other_gateway(
    db_session, world, mode
) -> None:
    """E1150: a router that stopped answering before the first write to it was taken for one
    that may have the tunnel: the other gateway kept a side whose peer it was not."""
    from app.adapters.mikrotik.adapter import MikroTikAdapter

    asked: list[str] = []

    def no_answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.method)
        raise httpx.ReadTimeout("no answer", request=request)

    router = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    router._api._client = httpx.AsyncClient(
        base_url=router._api.base_url, transport=httpx.MockTransport(no_answer)
    )

    class _Router(_Gateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            self.log.append(f"push {self.name}")
            return await router.push_vpn_config(mac, config)

    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Router(log, "b")})
    tunnel = _tunnel(world)
    key = base64.b64encode(bytes(range(32))).decode()
    tunnel.config_b = {
        "vpn_type": "wireguard",
        "private_key": key,
        "listen_port": 51822,
        "peer_public_key": key,
        "peer_endpoint": "198.51.100.11:51820",
        "allowed_ips": ["10.251.1.0/24"],
    }

    assert await svc._push_to_gateways(tunnel) is False
    assert set(asked) == {"GET"}
    assert log == ["push a", "push b", "remove a"]
    assert "undone because Side b failed" in tunnel.error_message


@pytest.mark.parametrize(
    ("config", "undo"),
    [
        pytest.param({"peer_public_key": "k"}, "put back a", id="FreeSDN's own side"),
        pytest.param({"server": {}, "peer": {}}, "remove a", id="a template's sections"),
        pytest.param({"vpn_type": "openvpn", "instance": {}}, "remove a", id="OpenVPN"),
    ],
)
async def test_the_undo_puts_back_only_a_side_that_is_changed_in_place(
    db_session, world, mode, config: dict[str, Any], undo: str
) -> None:
    """E1065: OPNsense changes a side with FreeSDN's generated keys in place, and makes a
    template's WireGuard sections and an OpenVPN instance new at every push: the undo of
    those still removes what the push made."""
    log: list[str] = []
    a, b = world.gateways
    svc = _service(
        db_session, {a.id: _ChangesInPlace(log, "a"), b.id: _Gateway(log, "b", refuse=True)}
    )
    tunnel = _tunnel(world)
    tunnel.config_a = config

    assert await svc._push_to_gateways(tunnel) is False
    assert log == ["push a", "push b", undo]
    # What the gateway says of the side it put back was in the change's record only.
    said = "undone because Side b failed (its key has to be entered again)"
    assert (said in tunnel.error_message) is undo.startswith("put back")


@pytest.mark.parametrize("unknown", [True, False], ids=["not known", "failed"])
@pytest.mark.parametrize(
    ("refusal", "told"),
    [
        ("b refused the tunnel", "b refused the tunnel"),
        ("no answer from https://admin:hunter2@192.0.2.2/", REPLY_TEXT_HIDDEN),
    ],
    ids=["a reason", "a login in it"],
)
async def test_both_sides_of_a_failed_push_are_told(
    db_session, world, mode, unknown: bool, refusal: str, told: str
) -> None:
    """E1619: side a could not be undone and said so of a preshared key; the "Side b:" after
    that had the whole text taken for a credential, and hidden. Each part is judged by itself,
    so a login in one of them still is."""
    lost = "its peer was made new, so a preshared key set on it by hand has to be entered again"

    class _NotUndone(_ChangesInPlace):
        async def undo_vpn_push(self, mac: str, tunnel_id: str) -> AdapterResult:
            code = OUTCOME_UNKNOWN if unknown else "WIREGUARD_UNDO_FAILED"
            said = f"pfSense did not take the side back as it was (ReadTimeout); {lost}"
            return AdapterResult.fail(said, error_code=code)

    class _Refuses(_Gateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            return AdapterResult.fail(refusal)

    a, b = world.gateways
    svc = _service(db_session, {a.id: _NotUndone([], "a"), b.id: _Refuses([], "b")})
    tunnel = _tunnel(world)
    tunnel.config_a = {"peer_public_key": "k"}

    assert await svc._push_to_gateways(tunnel) is False
    said = reply_text(tunnel.error_message)  # as the page gets it
    assert said.startswith("Side a: ") and f"; Side b: {told}" in said
    assert lost in said and "hunter2" not in said
    assert ("has an unknown outcome" if unknown else "still applied: undoing it failed") in said


async def test_a_push_keeps_only_what_somebody_has_to_act_on(db_session, world, mode) -> None:
    """E1103: both sides took the push, and what their gateways said was dropped."""
    a, b = world.gateways
    said = {
        a: "WireGuard tunnel x changed in place; it was switched off before and is on now; "
        "its peer was made new, so a preshared key set on it by hand has to be entered again",
        b: "WireGuard tunnel x changed in place",
    }

    class _Says(_Gateway):
        async def push_vpn_config(self, mac: str, config: dict[str, Any]) -> AdapterResult:
            await super().push_vpn_config(mac, config)
            return AdapterResult.ok({}, message=self.says)

    adapters = {device.id: _Says([], "x") for device in said}
    for device, words in said.items():
        adapters[device.id].says = words  # type: ignore[attr-defined]
    svc = _service(db_session, adapters)

    assert await svc._push_to_gateways(_tunnel(world)) is True
    assert svc.push_notes == (
        "Side a: it was switched off before and is on now; its peer was made new, so a "
        "preshared key set on it by hand has to be entered again"
    )
    # The next push has its own.
    said[a] = adapters[a.id].says = said[b]  # type: ignore[attr-defined]
    assert await svc._push_to_gateways(_tunnel(world)) is True
    assert svc.push_notes == ""


@pytest.mark.parametrize(
    ("config", "undone"),
    [
        pytest.param({"peer": "b"}, "wireguard", id="no type: pushed as WireGuard"),
        pytest.param({"vpn_type": "OpenVPN", "instance": {}}, "openvpn", id="OpenVPN"),
    ],
)
async def test_the_undo_of_a_push_names_the_service_it_wrote(
    db_session, world, mode, config: dict[str, Any], undone: str
) -> None:
    """the undo of a WireGuard push applied an OpenVPN instance
    still running under the tunnel's name. The undo removes, and applies, only the
    service its push wrote."""
    log: list[str] = []
    a, b = world.gateways
    gateway_a = _Gateway(log, "a")
    svc = _service(db_session, {a.id: gateway_a, b.id: _Gateway(log, "b", refuse=True)})
    tunnel = _tunnel(world)
    tunnel.config_a = config

    assert await svc._push_to_gateways(tunnel) is False
    assert log == ["push a", "push b", "remove a"]
    assert gateway_a.removals == [undone]


async def test_read_only_mode_pushes_nothing(db_session, world, mode) -> None:
    mode["read_only"] = True
    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == []
    assert "Read-only mode is on" in tunnel.error_message


# â”€â”€ a durable plan: every member accounted for (release gate 10) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
#
# The group staged its rows one commit at a time and kept its progress only in the
# request: a member that could not be staged left the others pending for good; a
# failed record after a device accepted escaped the group (only HTTP errors were
# caught), leaving the rest pending and nothing to say what happened; and a timeout
# on one member undid the others even though that member may have been applied.


def _keyed(world, key: str, ctrl: int, log: list[str], perform=None, **kw: Any) -> GroupMember:
    async def _perform() -> AdapterResult:
        log.append(f"apply {key}")
        return AdapterResult.ok({"id": f"obj-{key}"})

    async def _undo(result: Any) -> AdapterResult:
        log.append(f"undo {key}")
        return AdapterResult.ok()

    fields: dict[str, Any] = {
        "key": key,
        "organization_id": world.org.id,
        "controller_id": world.ctrls[ctrl].id,
        "site_id": world.sites[ctrl].id,
        "feature": "test.group",
        "operation": "create",
        "target_id": f"t-{key}",
        "payload": {"key": key},
        "perform": perform or _perform,
        "compensate": _undo,
    }
    fields.update(kw)
    return GroupMember(**fields)


async def _group(db_session, group_id) -> AdapterChangeGroup:
    return (
        await db_session.execute(
            select(AdapterChangeGroup)
            .where(AdapterChangeGroup.id == group_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def _group_rows(db_session, group_id) -> dict[str, str]:
    rows = (
        await db_session.execute(
            select(AdapterPendingChange)
            .where(AdapterPendingChange.group_id == group_id)
            .order_by(AdapterPendingChange.created_at)
            .execution_options(populate_existing=True)
        )
    ).scalars()
    return {f"{r.target_id} {r.feature.rsplit('.', 1)[-1]}": r.status for r in rows}


def _fail_commits(monkeypatch: pytest.MonkeyPatch, session, armed: dict[str, int]) -> None:
    """The next ``armed["n"]`` commits on ``session`` fail, once ``armed`` is set."""
    real = session.commit

    async def _commit() -> None:
        if armed.get("n"):
            armed["n"] -= 1
            raise OperationalError("COMMIT", {}, ConnectionResetError("database went away"))
        await real()

    monkeypatch.setattr(session, "commit", _commit)

    async def _elsewhere(*_: Any) -> None:
        """Where a write went is noted, and committed, in a session of its own."""

    monkeypatch.setattr(AdapterStagingService, "_note_sent_to", _elsewhere)


async def test_the_plan_records_how_the_group_ended(db_session, world, mode) -> None:
    svc = AdapterStagingService(db_session)
    log: list[str] = []

    done = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)],
        force=True,
        actor_id=None,
        notes="two devices",
    )
    group = await _group(db_session, done.group_id)
    assert (group.phase, group.member_count, group.notes) == ("finished", 2, "two devices")
    assert group.organization_id == world.org.id

    async def _refuse() -> str:
        return "cannot take it"

    refused = await svc.apply_group_now(
        [_keyed(world, "c", 0, log), _keyed(world, "d", 1, log, preflight=_refuse)],
        force=True,
        actor_id=None,
    )
    group = await _group(db_session, refused.group_id)
    assert (group.phase, group.detail) == ("finished", "preflight refused")

    async def _no() -> AdapterResult:
        log.append("apply f")
        return AdapterResult.fail("f said no")

    undone = await svc.apply_group_now(
        [_keyed(world, "e", 0, log), _keyed(world, "f", 1, log, perform=_no)],
        force=True,
        actor_id=None,
    )
    group = await _group(db_session, undone.group_id)
    assert (group.phase, group.detail) == ("finished", "f failed; nothing left applied")
    assert "undo e" in log


async def test_a_member_that_cannot_be_staged_leaves_nothing_behind(
    db_session, world, mode
) -> None:
    """Staged one commit at a time, the first member stayed pending for good."""
    log: list[str] = []
    org_id = world.org.id  # the refused group's rollback expires the test's own rows
    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session).apply_group_now(
            [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, operation="explode")],
            force=True,
            actor_id=None,
        )

    assert refused.value.status_code == 400
    assert log == []
    assert await _rows(db_session) == []
    groups = (
        await db_session.execute(
            select(AdapterChangeGroup).where(AdapterChangeGroup.organization_id == org_id)
        )
    ).all()
    assert groups == []


async def test_an_unknown_outcome_undoes_nothing(db_session, world, mode) -> None:
    """The device may have taken it: the group may stand, so nothing is undone."""
    log: list[str] = []

    async def _timeout() -> AdapterResult:
        log.append("apply b")
        raise httpx.ReadTimeout("no answer")

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [
            _keyed(world, "a", 0, log),
            _keyed(world, "b", 1, log, perform=_timeout),
            _keyed(world, "c", 0, log),
        ],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b"]
    assert [(m.key, m.status) for m in outcome.members] == [
        ("a", "applied"),
        ("b", "reconciliation_required"),
        ("c", "not_applied"),
    ]
    assert "the outcome on b is unknown" in outcome.members[0].reason
    assert outcome.members[2].reason == "not applied: the outcome on b is unknown"
    assert await _group_rows(db_session, outcome.group_id) == {
        "t-a group": "applied",
        "t-b group": "reconciliation_required",
        "t-c group": "failed",
    }
    group = await _group(db_session, outcome.group_id)
    assert group.phase == "needs_reconciliation"
    assert group.detail == "the outcome on b is unknown; nothing was undone (a applied)"


async def test_a_lost_record_after_the_device_accepted_keeps_the_group_going(
    db_session, world, mode, monkeypatch
) -> None:
    """The record of a's acceptance fails once; its second commit holds."""
    log: list[str] = []
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)

    async def _accept_then_fail_the_record() -> AdapterResult:
        log.append("apply a")
        armed["n"] = 1
        return AdapterResult.ok({"id": "obj-a"})

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [
            _keyed(world, "a", 0, log, perform=_accept_then_fail_the_record),
            _keyed(world, "b", 1, log),
        ],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b"]
    assert outcome.applied
    assert outcome.members[0].result.data == {"id": "obj-a"}
    assert await _group_rows(db_session, outcome.group_id) == {
        "t-a group": "applied",
        "t-b group": "applied",
    }
    assert (await _group(db_session, outcome.group_id)).phase == "finished"


async def test_an_unsaved_acceptance_stops_the_group_and_undoes_nothing(
    db_session, world, mode, monkeypatch
) -> None:
    """Neither commit of a's acceptance holds: a is unresolved, b is never sent."""
    log: list[str] = []
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)

    async def _accept_then_lose_the_database() -> AdapterResult:
        log.append("apply a")
        armed["n"] = 2
        return AdapterResult.ok({"id": "obj-a"})

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [
            _keyed(world, "z", 1, log),
            _keyed(world, "a", 0, log, perform=_accept_then_lose_the_database),
            _keyed(world, "b", 1, log),
        ],
        force=True,
        actor_id=None,
    )

    assert log == ["apply z", "apply a"]
    assert [(m.key, m.status) for m in outcome.members] == [
        ("z", "applied"),
        ("a", "reconciliation_required"),
        ("b", "not_applied"),
    ]
    assert outcome.members[1].reason.startswith("the device accepted the change, but recording")
    rows = await _group_rows(db_session, outcome.group_id)
    # a's row is left as the record says (the row sweep makes it unresolved); b is closed.
    assert rows == {"t-z group": "applied", "t-a group": "applying", "t-b group": "failed"}
    assert (await _group(db_session, outcome.group_id)).phase == "needs_reconciliation"


async def test_read_only_turned_on_while_a_member_waits_for_its_turn(
    db_session, world, mode, monkeypatch
) -> None:
    """RO-1 the switch was read before the wait for
    the device's turn and not again, and inside the apply window the vendor gates defer
    to that check: a member whose turn came after read-only was turned on was sent."""
    import app.core.device_slot as device_slot

    log: list[str] = []
    turns = {"n": 0}
    real_turn = device_slot.acquire_write_turn

    async def _turn(*args: Any, **kwargs: Any) -> Any:
        turns["n"] += 1
        turn = await real_turn(*args, **kwargs)
        if turns["n"] == 2:
            mode["read_only"] = True  # turned on while b waited for its turn
        return turn

    monkeypatch.setattr(device_slot, "acquire_write_turn", _turn)
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )

    # Nothing more is sent once read-only is on, the undo included: a is reported as
    # still applied, to be undone on the device, and the group needs reconciling.
    assert log == ["apply a"]
    assert [(m.key, m.status) for m in outcome.members] == [("a", "applied"), ("b", "failed")]
    assert "Read-only mode is on" in (outcome.members[1].reason or "")
    assert "undoing it failed (Read-only mode is on" in (outcome.members[0].reason or "")
    # Not "remove it": the member may have changed what was there and worked (E762 review).
    left = "; check the device and undo it there if needed"
    assert (outcome.members[0].reason or "").endswith(left)
    rows = await _group_rows(db_session, outcome.group_id)
    assert rows == {"t-a group": "applied", "t-b group": "failed", "t-a compensate": "failed"}
    assert (await _group(db_session, outcome.group_id)).phase == "needs_reconciliation"


async def test_a_member_whose_apply_breaks_before_sending_is_a_plain_failure(
    db_session, world, mode, monkeypatch
) -> None:
    """Not an HTTP refusal, but nothing was sent: the applied member is undone."""
    import app.core.device_slot as device_slot

    log: list[str] = []
    turns = {"n": 0}
    real_turn = device_slot.acquire_write_turn

    async def _turn(*args: Any, **kwargs: Any) -> Any:
        turns["n"] += 1
        if turns["n"] == 2:
            raise RuntimeError("slot store unavailable")
        return await real_turn(*args, **kwargs)

    monkeypatch.setattr(device_slot, "acquire_write_turn", _turn)
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )

    assert log == ["apply a", "undo a"]
    assert [(m.key, m.status) for m in outcome.members] == [
        ("a", "compensated"),
        ("b", "failed"),
    ]
    assert outcome.members[1].reason == "not sent: RuntimeError before the device was contacted"
    rows = await _group_rows(db_session, outcome.group_id)
    assert rows == {"t-a group": "applied", "t-b group": "failed", "t-a compensate": "applied"}
    assert (await _group(db_session, outcome.group_id)).phase == "finished"


async def test_a_turn_not_given_back_after_an_acknowledged_write_keeps_both(
    db_session, world, mode, monkeypatch
) -> None:
    """The second side's write was acknowledged; then giving the device's turn back
    failed. That bookkeeping says nothing about the device: both members stay applied
    and nothing is undone."""
    import app.core.device_slot as device_slot

    log: list[str] = []
    turns = {"n": 0}
    real_turn = device_slot.acquire_write_turn

    async def _turn(*args: Any, **kwargs: Any) -> Any:
        turns["n"] += 1
        turn = await real_turn(*args, **kwargs)
        if turns["n"] == 2:

            async def _release() -> None:
                raise RuntimeError("the slot store went away")

            turn.release = _release
        return turn

    monkeypatch.setattr(device_slot, "acquire_write_turn", _turn)
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )

    assert turns["n"] == 2
    assert log == ["apply a", "apply b"]
    assert [m.status for m in outcome.members] == ["applied", "applied"]
    rows = await _group_rows(db_session, outcome.group_id)
    assert rows == {"t-a group": "applied", "t-b group": "applied"}


async def test_an_undo_that_cannot_be_recorded_leaves_the_member_applied(
    db_session, world, mode, monkeypatch
) -> None:
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    real_stage = svc.stage_change

    async def _stage(**kwargs: Any) -> Any:
        if kwargs["feature"].endswith(".compensate"):
            raise HTTPException(429, detail="pending-change limit reached")
        return await real_stage(**kwargs)

    monkeypatch.setattr(svc, "stage_change", _stage)

    async def _no() -> AdapterResult:
        return AdapterResult.fail("b said no")

    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_no)],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a"]
    assert [(m.key, m.status) for m in outcome.members] == [("a", "applied"), ("b", "failed")]
    assert "the undo could not be recorded: pending-change limit reached" in (
        outcome.members[0].reason
    )
    group = await _group(db_session, outcome.group_id)
    assert (group.phase, group.detail) == ("needs_reconciliation", "b failed; still applied: a")


async def _age(db_session, group_id, minutes: int) -> None:
    then = datetime.now(UTC) - timedelta(minutes=minutes)
    await db_session.execute(
        update(AdapterChangeGroup).where(AdapterChangeGroup.id == group_id).values(updated_at=then)
    )
    await db_session.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.group_id == group_id)
        .values(updated_at=then)
    )
    await db_session.commit()


async def test_a_request_that_stops_part_way_is_accounted_for_by_the_sweep(
    db_session, world, mode
) -> None:
    """After a restart every member has an outcome; nothing is retried or undone."""
    log: list[str] = []

    async def _stopped() -> AdapterResult:
        log.append("apply b")
        raise asyncio.CancelledError

    svc = AdapterStagingService(db_session)
    with pytest.raises(asyncio.CancelledError):
        await svc.apply_group_now(
            [
                _keyed(world, "a", 0, log),
                _keyed(world, "b", 1, log, perform=_stopped),
                _keyed(world, "c", 0, log),
            ],
            force=True,
            actor_id=None,
        )
    group_id = (
        await db_session.execute(
            select(AdapterChangeGroup.id).where(AdapterChangeGroup.organization_id == world.org.id)
        )
    ).scalar_one()
    assert await _group_rows(db_session, group_id) == {
        "t-a group": "applied",
        "t-b group": "applying",
        "t-c group": "pending",
    }

    # A request's own sweep leaves groups to the scheduled one; a live group is kept.
    await svc._recover_stale_applying(world.org.id)
    await _age(db_session, group_id, 5)
    await svc._recover_stale_applying(None)
    group = await _group(db_session, group_id)
    assert group.phase == "applying"

    await _age(db_session, group_id, 20)
    await svc._recover_stale_applying(None)

    assert await _group_rows(db_session, group_id) == {
        "t-a group": "applied",
        "t-b group": "reconciliation_required",
        "t-c group": "failed",
    }
    group = await _group(db_session, group_id)
    assert group.phase == "interrupted"
    assert group.detail == (
        "its request stopped while applying (1 applied, 1 failed, 1 reconciliation_required);"
        " nothing was retried or undone: check the devices of the applied and unresolved members"
    )
    assert log == ["apply a", "apply b"]


async def test_a_same_request_row_left_pending_is_closed_by_the_sweep(
    db_session, world, mode
) -> None:
    svc = AdapterStagingService(db_session)
    row = await svc.stage_change(
        organization_id=world.org.id,
        controller_id=world.ctrls[0].id,
        site_id=world.sites[0].id,
        feature="direct.test.single",
        operation="update",
        payload={},
        _in_request=True,
    )
    await db_session.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.id == row.id)
        .values(updated_at=datetime.now(UTC) - timedelta(minutes=20))
    )
    await db_session.commit()

    await svc._recover_stale_applying(None)

    await db_session.refresh(row)
    assert row.status == "failed"
    assert row.failure_reason == (
        "not applied: the request that recorded this change stopped before it reached the device"
    )


# â”€â”€ every member accounted for, whatever a step failed to record â”€â”€â”€â”€


def _step_hook(monkeypatch: pytest.MonkeyPatch, svc: AdapterStagingService, phase: str, before):
    """Run ``before(group_id)`` ahead of the first ``phase`` step of the group."""
    real = svc._record_group_step
    seen = {"done": False}

    async def _step(group_id, step, actor_id, **kwargs: Any) -> bool:
        if step == phase and not seen["done"]:
            seen["done"] = True
            await before(group_id)
        return await real(group_id, step, actor_id, **kwargs)

    monkeypatch.setattr(svc, "_record_group_step", _step)


def _refusing(key: str, log: list[str]):
    async def _no() -> AdapterResult:
        log.append(f"apply {key}")
        return AdapterResult.fail(f"{key} said no")

    return _no


async def test_a_lost_cleanup_step_stops_the_request_and_the_sweep_closes_the_rest(
    db_session, world, mode, monkeypatch
) -> None:
    """The step closing c fails: whether the request still owns the group is not
    known, so it undoes nothing; the sweep then accounts for every member."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)

    async def _lose_the_next_commit(_group_id) -> None:
        armed["n"] = 1

    _step_hook(monkeypatch, svc, "compensating", _lose_the_next_commit)
    outcome = await svc.apply_group_now(
        [
            _keyed(world, "a", 0, log),
            _keyed(world, "b", 1, log, perform=_refusing("b", log)),
            _keyed(world, "c", 0, log),
        ],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b"]
    assert [(m.key, m.status) for m in outcome.members] == [
        ("a", "applied"),
        ("b", "failed"),
        ("c", "not_applied"),
    ]
    assert outcome.members[0].reason == (
        "kept: this change's progress could not be recorded; nothing was undone"
    )
    assert (await _group(db_session, outcome.group_id)).phase == "applying"
    assert (await _group_rows(db_session, outcome.group_id))["t-c group"] == "pending"

    await _age(db_session, outcome.group_id, 20)
    await svc._recover_stale_groups()

    assert await _group_rows(db_session, outcome.group_id) == {
        "t-a group": "applied",
        "t-b group": "failed",
        "t-c group": "failed",
    }
    assert (await _group(db_session, outcome.group_id)).phase == "interrupted"


async def test_a_group_the_sweep_took_over_is_left_alone(db_session, world, mode, monkeypatch):
    """The request goes quiet, the sweep closes the group, the request comes back."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)

    async def _sweep_first(group_id) -> None:
        await _age(db_session, group_id, 20)
        await svc._recover_stale_groups()

    _step_hook(monkeypatch, svc, "compensating", _sweep_first)
    outcome = await svc.apply_group_now(
        [
            _keyed(world, "a", 0, log),
            _keyed(world, "b", 1, log, perform=_refusing("b", log)),
            _keyed(world, "c", 0, log),
        ],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b"]  # nothing undone after recovery took over
    assert [(m.key, m.status) for m in outcome.members] == [
        ("a", "applied"),
        ("b", "failed"),
        ("c", "not_applied"),
    ]
    assert outcome.members[0].reason == "kept: recovery took this change over; nothing was undone"
    group = await _group(db_session, outcome.group_id)
    assert group.phase == "interrupted"  # not overwritten by the request
    assert (await _group_rows(db_session, outcome.group_id))["t-c group"] == "failed"


async def test_a_quiet_preflight_is_taken_over_before_anything_is_applied(
    db_session, world, mode, monkeypatch
) -> None:
    log: list[str] = []
    svc = AdapterStagingService(db_session)

    async def _sweep_first(group_id) -> None:
        await _age(db_session, group_id, 20)
        await svc._recover_stale_groups()

    _step_hook(monkeypatch, svc, "applying", _sweep_first)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )

    assert log == []
    assert [m.status for m in outcome.members] == ["not_applied", "not_applied"]
    assert (await _group(db_session, outcome.group_id)).phase == "interrupted"


@pytest.mark.parametrize("how", ["raised", "answered"])
async def test_an_undo_with_an_unknown_outcome_stays_unresolved(
    db_session, world, mode, how: str
) -> None:
    """The undo's answer was lost, or the adapter said the removal is unsettled."""
    from app.adapters.base import OUTCOME_UNKNOWN

    log: list[str] = []

    async def _undo_lost(_result: Any) -> AdapterResult:
        log.append("undo a")
        if how == "raised":
            raise httpx.ReadTimeout("no answer")
        return AdapterResult.fail("removed the peer only", error_code=OUTCOME_UNKNOWN)

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [
            _keyed(world, "a", 0, log, compensate=_undo_lost),
            _keyed(world, "b", 1, log, perform=_refusing("b", log)),
        ],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b", "undo a"]
    assert [(m.key, m.status) for m in outcome.members] == [
        ("a", "reconciliation_required"),
        ("b", "failed"),
    ]
    assert outcome.members[0].reason.startswith("undoing it after b failed has an unknown outcome")
    assert "verify the device" in outcome.members[0].reason
    group = await _group(db_session, outcome.group_id)
    assert (group.phase, group.detail) == (
        "needs_reconciliation",
        "b failed; undo outcome unknown: a",
    )


async def test_an_operation_runs_once(db_session, world, mode) -> None:
    """A redelivered or retried task cannot make the same writes a second time."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    first = await svc.apply_group_now(
        [_keyed(world, "a", 0, log)], force=True, actor_id=None, operation_key="task:once"
    )
    with pytest.raises(HTTPException) as again:
        await svc.apply_group_now(
            [_keyed(world, "a", 0, log)], force=True, actor_id=None, operation_key="task:once"
        )

    assert again.value.status_code == 409
    assert f"already ran as change group {first.group_id} (finished)" in again.value.detail
    assert log == ["apply a"]


async def test_one_change_group_belongs_to_one_organization(db_session, world, mode) -> None:
    log: list[str] = []
    other = _keyed(world, "b", 1, log, organization_id=uuid4())
    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session).apply_group_now(
            [_keyed(world, "a", 0, log), other], force=True, actor_id=None
        )
    assert refused.value.status_code == 400
    assert log == [] and await _rows(db_session) == []


async def test_a_row_grouped_before_the_plan_table_is_swept(db_session, world, mode) -> None:
    svc = AdapterStagingService(db_session)
    row = await svc.stage_change(
        organization_id=world.org.id,
        controller_id=world.ctrls[0].id,
        site_id=world.sites[0].id,
        feature="direct.test.group",
        operation="create",
        payload={},
        group_id=uuid4(),  # no plan row: grouped before migration 050
        _in_request=True,
    )
    await db_session.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.id == row.id)
        .values(updated_at=datetime.now(UTC) - timedelta(minutes=20))
    )
    await db_session.commit()

    await svc._recover_stale_applying(None)

    await db_session.refresh(row)
    assert row.status == "failed"


async def test_a_tunnel_side_that_may_be_up_keeps_the_other_side(db_session, world, mode) -> None:
    """OPNsense made side b and lost the answer to applying it: side a stays."""
    from app.adapters.base import OUTCOME_UNKNOWN

    class _HalfMade(_Gateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            self.log.append(f"push {self.name}")
            return AdapterResult.fail(
                f"{self.name} did not confirm the tunnel", error_code=OUTCOME_UNKNOWN
            )

    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _HalfMade(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == ["push a", "push b"]  # side a is not removed
    rows = await _rows(db_session)
    assert sorted(r.status for r in rows) == ["applied", "reconciliation_required"]
    assert "Side a: kept: the outcome on Side b is unknown" in tunnel.error_message
    assert "b did not confirm the tunnel" in tunnel.error_message


def test_the_distribution_task_names_its_operation(monkeypatch: pytest.MonkeyPatch) -> None:
    """A retry or redelivery of the task carries the same key, so it cannot run twice."""
    from app.modules.gateway.tasks import distribution_tasks

    seen: list[Any] = []

    async def _run(*args: Any) -> dict[str, Any]:
        seen.append(args)
        return {"status": "completed"}

    monkeypatch.setattr(distribution_tasks, "_execute_distribution", _run)
    distribution_tasks.execute_distribution.apply(args=("v", "s", "t"), task_id="task-123")

    # Last: whether the operator confirmed that it may cut FreeSDN off from a router.
    assert seen == [("v", "s", "t", "gateway.execute_distribution:task-123", False)]


# ── the undo is written only while the group is this request's ─────


async def test_a_group_taken_over_just_before_its_undo_is_written_undoes_nothing(
    db_session, world, mode, monkeypatch
) -> None:
    """The compensating step lands, the request goes quiet, the sweep closes the
    group: the undo row is never written and the undo never runs."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    real = svc._compensate_member

    async def _quiet_first(member, result, **kw: Any):
        await _age(db_session, kw["group_id"], 20)
        await svc._recover_stale_groups()
        return await real(member, result, **kw)

    monkeypatch.setattr(svc, "_compensate_member", _quiet_first)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_refusing("b", log))],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b"]
    assert outcome.members[0].reason == "kept: recovery took this change over; nothing was undone"
    assert await _group_rows(db_session, outcome.group_id) == {
        "t-a group": "applied",
        "t-b group": "failed",
    }
    assert (await _group(db_session, outcome.group_id)).phase == "interrupted"


async def test_an_undo_row_closed_by_the_sweep_is_never_applied(
    db_session, world, mode, monkeypatch
) -> None:
    """The undo row is written, then the sweep closes the group before it is applied."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    real = svc._apply_member

    async def _quiet_first(member, change_id, actor_id):
        if member.feature.endswith(".compensate"):
            group_id = (await db_session.get(AdapterPendingChange, change_id)).group_id
            await _age(db_session, group_id, 20)
            await svc._recover_stale_groups()
        return await real(member, change_id, actor_id)

    monkeypatch.setattr(svc, "_apply_member", _quiet_first)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_refusing("b", log))],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b"]
    assert outcome.members[0].status == "applied"
    assert outcome.members[0].reason == "kept: recovery took this change over; nothing was undone"
    assert await _group_rows(db_session, outcome.group_id) == {
        "t-a group": "applied",
        "t-b group": "failed",
        "t-a compensate": "failed",
    }
    assert (await _group(db_session, outcome.group_id)).phase == "interrupted"


async def test_a_pending_row_of_a_closed_group_is_swept(db_session, world, mode) -> None:
    """A row written into a group that was already closed is not stranded."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now([_keyed(world, "a", 0, log)], force=True, actor_id=None)
    row = await svc.stage_change(
        organization_id=world.org.id,
        controller_id=world.ctrls[0].id,
        site_id=world.sites[0].id,
        feature="direct.test.group.compensate",
        operation="delete",
        payload={},
        group_id=outcome.group_id,
        _in_request=True,
    )
    await db_session.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.id == row.id)
        .values(updated_at=datetime.now(UTC) - timedelta(minutes=20))
    )
    await db_session.commit()

    await svc._recover_stale_applying(None)

    await db_session.refresh(row)
    assert row.status == "failed"


def _same_session(db_session):
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def _session():
        yield db_session

    return _session


@pytest.mark.parametrize(
    ("phase", "member", "all_applied"),
    [
        ("finished", "applied", True),
        ("finished", "failed", False),
        ("applying", "applied", False),
        ("needs_reconciliation", "applied", False),
    ],
)
async def test_a_redelivered_distribution_task_reports_the_first_run(
    db_session, world, mode, monkeypatch, phase, member, all_applied
) -> None:
    """The task's key already has a group: report it, record no distribution. Whether all of
    it was applied decides about the drift event that asked for it (E1808)."""
    from app.modules.gateway.models import DistributionRecord
    from app.modules.gateway.tasks import distribution_tasks

    key = "gateway.execute_distribution:task-9"
    first = await AdapterStagingService(db_session).apply_group_now(
        [_keyed(world, "a", 0, [])], force=True, actor_id=None, operation_key=key
    )
    for row, values in (
        (AdapterChangeGroup.id, {"phase": phase}),
        (AdapterPendingChange.group_id, {"status": member}),
    ):
        await db_session.execute(
            update(row.class_)
            .where(row == first.group_id)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
    monkeypatch.setattr(distribution_tasks, "AsyncSessionLocal", _same_session(db_session))

    answer = await distribution_tasks._execute_distribution("v", "s", "", key)

    assert answer == {
        "status": "already_ran",
        "change_group_id": str(first.group_id),
        "phase": phase,
        "all_applied": all_applied,
    }
    assert (await db_session.execute(select(DistributionRecord))).scalars().all() == []


async def test_a_distribution_task_that_meets_its_own_group_records_nothing(
    db_session, monkeypatch
) -> None:
    """The first run made its group while this one was planning: no failed record."""
    from app.modules.gateway.services import distribution_service
    from app.modules.gateway.services.canonical_service import CanonicalService
    from app.modules.gateway.services.role_map_service import RoleMapService
    from app.modules.gateway.tasks import distribution_tasks

    async def _vlan(_self, _id):
        return SimpleNamespace(organization_id=uuid4(), site_id=uuid4())

    async def _repeated(_self, **_kw):
        raise distribution_service.RepeatedDistributionError("already ran")

    monkeypatch.setattr(distribution_tasks, "AsyncSessionLocal", _same_session(db_session))
    monkeypatch.setattr(CanonicalService, "get_vlan", _vlan)
    monkeypatch.setattr(RoleMapService, "get_role_map", _vlan)
    monkeypatch.setattr(distribution_service.DistributionService, "distribute_vlan", _repeated)

    answer = await distribution_tasks._execute_distribution(
        str(uuid4()), str(uuid4()), "", "gateway.execute_distribution:task-10"
    )

    assert answer == {"status": "already_ran", "message": "already ran"}


# ── a claimed row recovery took over is never sent ─────────────────


async def test_a_row_recovery_took_over_after_its_claim_is_never_sent(
    db_session, world, mode, monkeypatch
) -> None:
    """The request commits ``applying`` and goes quiet; both sweeps run (the row is
    unresolved, the group interrupted); the request comes back. The adapter is
    never called."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    real_refresh = db_session.refresh
    swept: list[bool] = []

    async def _quiet_after_claim(obj, *args: Any, **kwargs: Any) -> None:
        if isinstance(obj, AdapterPendingChange) and obj.status == "applying" and not swept:
            swept.append(True)
            old = datetime.now(UTC) - timedelta(minutes=20)
            await db_session.execute(
                update(AdapterPendingChange)
                .where(AdapterPendingChange.id == obj.id)
                .values(updated_at=old)
            )
            await db_session.execute(
                update(AdapterChangeGroup)
                .where(AdapterChangeGroup.id == obj.group_id)
                .values(updated_at=old)
            )
            await db_session.commit()
            await svc._recover_stale_applying(None)
        await real_refresh(obj, *args, **kwargs)

    monkeypatch.setattr(db_session, "refresh", _quiet_after_claim)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )

    assert swept and log == []
    assert outcome.members[0].status == "reconciliation_required"
    assert (await _group(db_session, outcome.group_id)).phase == "interrupted"


# ── the chokepoint believes what the device answered ───────────────


async def _device_took_a_write() -> None:
    from app.adapters.apply_context import count_device_write

    async def _saved() -> dict[str, str]:
        return {"result": "saved"}

    await count_device_write(_saved())


@pytest.mark.parametrize("how", ["answered", "raised"])
async def test_a_member_whose_device_took_a_write_is_never_recorded_as_refused(
    db_session, world, mode, how
) -> None:
    """The adapter made its first write, then its second was refused and it said
    "failed": the device has part of the change, so the row is unresolved."""
    log: list[str] = []

    async def _two_steps() -> AdapterResult:
        await _device_took_a_write()
        if how == "raised":
            raise AdapterError("the apply step said no", adapter_id="test")
        return AdapterResult.fail("the apply step said no")

    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log, perform=_two_steps)], force=True, actor_id=None
    )

    assert outcome.members[0].status == "reconciliation_required"


async def test_a_member_whose_device_took_nothing_is_refused(db_session, world, mode) -> None:
    log: list[str] = []

    async def _refused() -> AdapterResult:
        return AdapterResult.fail("the device said no")

    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log, perform=_refused)], force=True, actor_id=None
    )

    assert outcome.members[0].status == "failed"


async def test_a_firewall_saved_and_not_loaded_is_unresolved(db_session, world, mode) -> None:
    log: list[str] = []

    async def _saved_not_loaded() -> AdapterResult:
        return AdapterResult.fail("saved; fw4 did not load it", error_code="FIREWALL_NOT_LOADED")

    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log, perform=_saved_not_loaded)], force=True, actor_id=None
    )

    assert outcome.members[0].status == "reconciliation_required"
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER

    (row,) = await _rows(db_session)
    kept = row.applied_response[OUTCOME_UNKNOWN_ANSWER]
    assert (kept["success"], kept["error_code"], kept["data"]) == (
        False,
        "FIREWALL_NOT_LOADED",
        None,
    )
    assert "error" not in kept and "message" not in kept


#: A WireGuard public key with a segment a credential check reads as a login:
#: kept, as the live-read cache keeps it.
PUBLIC_KEY = "ab/pw/CDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklm="


async def test_a_kept_answer_hides_what_may_be_a_secret(db_session, world, mode) -> None:
    """the failed answer kept with an unresolved
    change was stored as it came. Its ids are kept; a secret's value, a text that may
    hold a credential and any device text that is no id are not, nor its error."""
    import json

    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER

    log: list[str] = []

    async def _partly() -> AdapterResult:
        return AdapterResult(
            success=False,
            error="saved; GET https://admin:hunter2@192.0.2.1/api failed",
            error_code="FIREWALL_NOT_LOADED",
            data={
                "uuid": "u1",
                "section": "fsdn_dhcp_vlan40",
                "public_key": PUBLIC_KEY,
                "private_key": "kZ1secret",
                "detail": "GET https://admin:hunter2@192.0.2.1/api failed",
                "items": {"*1A": "refused: Authorization: Bearer tok3n was rejected"},
                "url": "https://admin:hunter2@192.0.2.1/api",
                "note": "input does not match any value of interface",
                "rows": ["*1A", "*1B"],
            },
        )

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_keyed(world, "a", 0, log, perform=_partly)], force=True, actor_id=None
    )

    assert outcome.members[0].status == "reconciliation_required"
    (row,) = await _rows(db_session)
    kept = row.applied_response[OUTCOME_UNKNOWN_ANSWER]
    assert kept["data"] == {
        "uuid": "u1",
        "section": "fsdn_dhcp_vlan40",
        "public_key": PUBLIC_KEY,
        "private_key": "***",
        "detail": "***",
        "items": {"*1A": "***"},
        "url": "***",
        "note": "***",  # a device's text, no id: not kept
        "rows": ["*1A", "*1B"],  # RouterOS row ids
    }
    assert "error" not in kept and "message" not in kept
    for secret in ("hunter2", "kZ1secret", "tok3n"):
        assert secret not in json.dumps(kept)


async def test_a_gateway_timeout_on_the_second_side_keeps_the_first(
    db_session, world, mode, monkeypatch
) -> None:
    """The second side's first write is answered 504 by a real OPNsense client and
    its adapter reports a plain failure: the side may exist, so it is unresolved
    and the first side is not undone."""
    import app.adapters.opnsense.client as opn_client
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(504, text="gateway timeout")),
    )
    log: list[str] = []

    async def _second_side() -> AdapterResult:
        try:
            await client._request("POST", "/api/wireguard/server/addServer", data={}, force=True)
        except Exception as exc:  # an adapter's catch-all
            return AdapterResult.fail(f"WireGuard push failed ({type(exc).__name__})")
        return AdapterResult.ok()

    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_second_side)],
        force=True,
        actor_id=None,
    )

    assert [m.status for m in outcome.members] == ["applied", "reconciliation_required"]
    assert "undo a" not in log


# ── a client failure after the write left is not a refusal ──────────


def _second_side_sender(how: str, monkeypatch) -> Any:
    from unittest.mock import AsyncMock

    if how == "opnsense":
        import app.adapters.opnsense.client as opn_client
        from app.adapters.opnsense.adapter import OPNsenseAdapter

        def closed(_request: httpx.Request) -> httpx.Response:
            raise httpx.CloseError("connection closed")

        monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
        opn = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
        opn._client = httpx.AsyncClient(
            base_url=opn.base_url, transport=httpx.MockTransport(closed)
        )
        return lambda: opn._request("POST", "/api/wireguard/server/addServer", data={}, force=True)

    from app.adapters.openwrt.client import OpenWRTClient

    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    owrt = OpenWRTClient(host="192.0.2.1", username="root", password="x", port=80)
    owrt._ensure_session = AsyncMock()  # type: ignore[method-assign]
    deep = "[" * 100_000 + "]" * 100_000  # deeper than the JSON decoder goes
    owrt._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, text=deep)),
    )
    return lambda: owrt.call("uci", "set", {"config": "network"})


@pytest.mark.parametrize("how", ["opnsense", "openwrt"])
async def test_a_second_side_whose_answer_broke_after_sending_keeps_the_first(
    db_session, world, mode, monkeypatch, how
) -> None:
    """The second side's write left; then the connection closed (OPNsense) or its
    reply broke the decoder (OpenWrt), and the adapter reports a plain failure. The
    side may exist: it is unresolved, and the first side is not undone."""
    send = _second_side_sender(how, monkeypatch)
    log: list[str] = []

    async def _second_side() -> AdapterResult:
        try:
            await send()
        except Exception as exc:  # an adapter's catch-all
            return AdapterResult.fail(f"push failed ({type(exc).__name__})")
        return AdapterResult.ok()

    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_second_side)],
        force=True,
        actor_id=None,
    )

    assert [m.status for m in outcome.members] == ["applied", "reconciliation_required"]
    assert "undo a" not in log


async def test_a_second_side_whose_applier_wraps_an_unknown_outcome_keeps_the_first(
    db_session, world, mode
) -> None:
    """The second side's applier turned an outcome it could not tell (an OPNsense
    load whose answer was lost) into an HTTPException: that is no refusal, so the
    side is unresolved and the first side is not undone."""
    from app.adapters.exceptions import AdapterOutcomeUnknownError

    log: list[str] = []

    async def _second_side() -> AdapterResult:
        try:
            raise AdapterOutcomeUnknownError("the load's answer was lost")
        except AdapterOutcomeUnknownError as exc:
            raise HTTPException(502, detail="the load's outcome is unknown") from exc

    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_second_side)],
        force=True,
        actor_id=None,
    )

    assert [m.status for m in outcome.members] == ["applied", "reconciliation_required"]
    assert "undo a" not in log


async def test_an_unknown_outcome_discarded_before_it_is_read_again_undoes_nothing(
    db_session, world, mode, monkeypatch
) -> None:
    """Release gate 10, the apply commits b's unknown outcome, then
    an operator force-discards b before the group reads its row again. The group read
    ``discarded`` as a refusal and undid a, while the device may have taken b."""
    log: list[str] = []

    async def _timeout() -> AdapterResult:
        log.append("apply b")
        raise httpx.ReadTimeout("no answer")

    svc = AdapterStagingService(db_session)
    real = svc._fail_if_still_pending

    async def _discarded_first(change_id: Any, *args: Any) -> Any:
        # The operator's discard, committed between the apply and the group's read.
        await db_session.execute(
            update(AdapterPendingChange)
            .where(AdapterPendingChange.id == change_id)
            .values(status="discarded")
        )
        await db_session.commit()
        return await real(change_id, *args)

    monkeypatch.setattr(svc, "_fail_if_still_pending", _discarded_first)

    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_timeout)],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b"], "a is not undone"
    assert [(m.key, m.status) for m in outcome.members] == [
        ("a", "applied"),
        ("b", "reconciliation_required"),
    ]
    assert (await _group_rows(db_session, outcome.group_id))["t-a group"] == "applied"


async def test_a_success_after_a_write_went_unanswered_is_an_unknown_outcome(
    db_session, world, mode
) -> None:
    """an adapter that lost a write's answer and carried on
    (OpenWrt's network reload that timed out returns "skipped") reported success; it was
    recorded applied and the group went on. The write ledger counted the lost write:
    the outcome is unknown, and nothing after it runs."""
    from app.adapters.apply_context import count_device_write

    log: list[str] = []

    async def _no_answer() -> None:
        raise httpx.ReadTimeout("no answer")

    async def _reload_lost() -> AdapterResult:
        log.append("apply b")
        try:
            await count_device_write(_no_answer())
        except httpx.ReadTimeout:
            pass  # carried on, as the reload helper does
        return AdapterResult.ok({"id": "obj-b"})

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [
            _keyed(world, "a", 0, log),
            _keyed(world, "b", 1, log, perform=_reload_lost),
            _keyed(world, "c", 0, log),
        ],
        force=True,
        actor_id=None,
    )

    assert log == ["apply a", "apply b"]
    assert [(m.key, m.status) for m in outcome.members] == [
        ("a", "applied"),
        ("b", "reconciliation_required"),
        ("c", "not_applied"),
    ]
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER

    row_b = next(row for row in await _rows(db_session) if row.status == "reconciliation_required")
    assert row_b.applied_response[OUTCOME_UNKNOWN_ANSWER]["data"] == {"id": "obj-b"}


# ── gate 10, ───────────────────────────────────────────────────────


class _MadeGateway(_Gateway):
    """A gateway whose push answers the id of what it made (an OpenVPN instance), and
    whose removal takes the ids (``made``), as OPNsense's does."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.made: list[tuple[str, ...]] = []

    async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
        answer = await super().push_vpn_config(mac, config)
        if answer.success:
            answer.data = {"result": "saved", "uuid": f"inst-{self.name}"}
        return answer

    async def remove_vpn_config(
        self,
        mac: str,
        tunnel_id: str,
        vpn_type: str | None = None,
        *,
        made: tuple[str, ...] = (),
    ) -> AdapterResult:
        self.made.append(tuple(made))
        return await super().remove_vpn_config(mac, tunnel_id, vpn_type)


async def test_the_undo_of_a_push_tells_its_side_by_the_id_the_push_made(
    db_session, world, mode
) -> None:
    """an OpenVPN side is the tunnel's by the id its
    push made, never by a description anyone can write. The undo of a push passes the id
    the push's answer gave."""
    log: list[str] = []
    a, b = world.gateways
    gateway_a = _MadeGateway(log, "a")
    svc = _service(db_session, {a.id: gateway_a, b.id: _Gateway(log, "b", refuse=True)})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == ["push a", "push b", "remove a"]
    assert gateway_a.made == [("inst-a",)]


async def test_a_teardown_tells_each_side_by_the_ids_its_pushes_made(
    db_session, world, mode
) -> None:
    """The teardown reads them from the ledger's recorded answers, each side its own;
    a gateway whose removal does not take them is called as before."""
    log: list[str] = []
    a, b = world.gateways
    gateway_a, gateway_b = _MadeGateway(log, "a"), _Gateway(log, "b")
    svc = _service(db_session, {a.id: gateway_a, b.id: gateway_b})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is True
    assert await svc._remove_from_gateways(tunnel) is True, tunnel.error_message
    assert log == ["push a", "push b", "remove a", "remove b"]
    assert gateway_a.made == [("inst-a",)]
    assert gateway_b.removals == [None]


class _WireGuardGateway(_Gateway):
    """A gateway whose WireGuard push answers the ids of the instance and the peer it
    made, and whose teardown takes them (``made_wireguard``), as OPNsense's does."""

    def __init__(self, *args: Any, answer: dict[str, Any], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.answer = answer
        self.made_wireguard: list[tuple[str, ...] | None] = []

    async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
        result = await super().push_vpn_config(mac, config)
        if result.success:
            result.data = dict(self.answer)
        return result

    async def remove_vpn_config(
        self,
        mac: str,
        tunnel_id: str,
        vpn_type: str | None = None,
        *,
        made: tuple[str, ...] = (),
        made_wireguard: tuple[str, ...] | None = None,
    ) -> AdapterResult:
        self.made_wireguard.append(None if made_wireguard is None else tuple(made_wireguard))
        return await super().remove_vpn_config(mac, tunnel_id, vpn_type)


@pytest.mark.parametrize(
    ("answer", "passed"),
    [
        ({"server": "s-a", "peer": {"uuid": "p-a"}}, ("s-a", "p-a")),
        # A push from before ids were recorded: the teardown goes by the tunnel's mark.
        ({"configured": True}, None),
    ],
)
async def test_a_teardown_tells_a_wireguard_side_by_the_ids_its_pushes_made(
    db_session, world, mode, answer: dict[str, Any], passed: tuple[str, ...] | None
) -> None:
    """a teardown removed every WireGuard object carrying the
    tunnel's mark, an operator's copy of the side too. It passes the ids the side's
    WireGuard pushes recorded, when all of them did."""
    log: list[str] = []
    a, b = world.gateways
    gateway_a = _WireGuardGateway(log, "a", answer=answer)
    svc = _service(db_session, {a.id: gateway_a, b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is True
    assert await svc._remove_from_gateways(tunnel) is True, tunnel.error_message

    assert gateway_a.made_wireguard == [passed]


async def test_a_wireguard_side_whose_push_recorded_part_of_its_ids_is_not_torn_down(
    db_session, world, mode
) -> None:
    """a push that recorded its instance's id and lost its
    peer's went by the mark, and took an operator's copy of the peer with the side.
    Such a side is refused, as an OpenVPN side whose ids are part recorded is."""
    log: list[str] = []
    a, b = world.gateways
    gateway_a = _WireGuardGateway(log, "a", answer={"server": "s-a"})
    svc = _service(db_session, {a.id: gateway_a, b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is True
    assert await svc._remove_from_gateways(tunnel) is False

    assert "recorded the id of only part of what it made" in (tunnel.error_message or "")
    assert gateway_a.made_wireguard == []  # nothing was removed from either gateway
    assert log == ["push a", "push b"]


def test_the_id_a_push_made_is_read_from_its_answer() -> None:
    from app.services.vpn_orchestration import _made_ids

    assert _made_ids(AdapterResult.ok({"result": "saved", "uuid": "u-1"})) == ("u-1",)
    assert _made_ids({"success": True, "data": {"uuid": "u-2"}}) == ("u-2",)
    for answer in (
        {"success": True, "data": {"uuid": " u-2 "}},  # not as a listing names it
        AdapterResult.ok({"configured": True}),
        AdapterResult.ok({"uuid": ""}),
        AdapterResult.ok({"uuid": 7}),
        AdapterResult.ok(["u-3"]),
        {"data": None},
        None,
    ):
        assert _made_ids(answer) == ()


# ── gate 10, ───────────────────────────────────────────────────────


class _SavedNotAppliedGateway(_MadeGateway):
    """OPNsense's OpenVPN push when the instance was saved and its apply failed: the
    outcome is unknown, and the answer names the instance it made."""

    async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
        from app.adapters.base import OUTCOME_UNKNOWN

        self.log.append(f"push {self.name}")
        failed = AdapterResult.fail("saved, then applying it failed", error_code=OUTCOME_UNKNOWN)
        failed.data = {"result": "saved", "uuid": f"inst-{self.name}"}
        return failed


async def _push_rows(db_session, tunnel) -> dict[str, Any]:
    from app.models.staging import AdapterPendingChange
    from app.services.vpn_orchestration import PUSH_FEATURES

    rows = (
        await db_session.execute(
            select(AdapterPendingChange).where(
                AdapterPendingChange.feature.in_(PUSH_FEATURES),
                AdapterPendingChange.target_id == str(tunnel.id),
            )
        )
    ).scalars()
    return {row.payload["side"]: row for row in rows}


async def test_a_push_whose_outcome_is_unknown_keeps_the_id_it_made(
    db_session, world, mode
) -> None:
    """OPNsense saved the instance and its apply
    failed; the push was kept for reconciliation and its answer, the instance's id,
    was dropped, so a teardown could not tell the side by it. The answer is kept with
    the change under its own key, never as an applied answer's ``data``."""
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER

    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _SavedNotAppliedGateway(log, "a"), b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False
    assert "remove a" not in log, "a side whose outcome is unknown is not undone"

    row = (await _push_rows(db_session, tunnel))["a"]
    assert row.status == "reconciliation_required"
    assert set(row.applied_response) == {OUTCOME_UNKNOWN_ANSWER}
    assert row.applied_response[OUTCOME_UNKNOWN_ANSWER]["data"]["uuid"] == "inst-a"
    assert row.applied_at is None


async def test_a_teardown_from_a_fresh_session_tells_the_side_by_the_id_kept(
    db_session, world, mode
) -> None:
    """after a confirmed create and a failed apply, the
    operator settles the push (discards it after checking the gateway); a teardown in
    another session, which never saw the push's answer, removes the side by the id the
    ledger kept."""
    from sqlalchemy.ext.asyncio import AsyncSession

    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _SavedNotAppliedGateway(log, "a"), b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)
    assert await svc._push_to_gateways(tunnel) is False
    for row in (await _push_rows(db_session, tunnel)).values():
        row.status = "discarded"
    await db_session.commit()

    gateway_a, gateway_b = _MadeGateway(log, "a"), _Gateway(log, "b")
    async with AsyncSession(
        bind=db_session.bind,
        expire_on_commit=False,
        autoflush=False,
        join_transaction_mode="create_savepoint",
    ) as fresh:
        removed = await _service(fresh, {a.id: gateway_a, b.id: gateway_b})._remove_from_gateways(
            tunnel
        )

    assert removed is True, tunnel.error_message
    assert gateway_a.made == [("inst-a",)]


async def test_a_refused_push_keeps_no_answer(db_session, world, mode) -> None:
    """A refusal made nothing: its change keeps no answer, as before."""
    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _Gateway(log, "a", refuse=True), b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False

    row = (await _push_rows(db_session, tunnel))["a"]
    assert row.status == "failed" and row.applied_response is None


def test_the_id_kept_from_an_unknown_outcome_is_read() -> None:
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER
    from app.services.vpn_orchestration import _made_ids

    kept = {OUTCOME_UNKNOWN_ANSWER: {"success": False, "data": {"uuid": "u-4"}}}
    assert _made_ids(kept) == ("u-4",)
    assert _made_ids({OUTCOME_UNKNOWN_ANSWER: {"data": {"uuid": ""}}}) == ()
    assert _made_ids({OUTCOME_UNKNOWN_ANSWER: "u-5"}) == ()


# ── gate 10, ───────────────────────────────────────────────────────


async def test_the_id_kept_from_an_unknown_outcome_survives_a_lost_commit(
    db_session, world, mode, monkeypatch
) -> None:
    """the commit recording an unknown outcome failed
    once; the row was read back ``applying``, without the answer, and a teardown could
    no longer tell the side by the id the answer named. A second commit records the
    outcome with its answer, as one does for an applied answer; a teardown from a
    fresh session then removes the side by that id."""
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER

    log: list[str] = []
    a, b = world.gateways
    a_id, b_id = a.id, b.id  # a rollback below expires the objects
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)

    class _LosingTheCommit(_SavedNotAppliedGateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            armed["n"] = 1  # the commit after the device's answer fails
            return await super().push_vpn_config(mac, config)

    svc = _service(db_session, {a_id: _LosingTheCommit(log, "a"), b_id: _Gateway(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False
    assert armed["n"] == 0, "the commit after the answer was the one that failed"

    row = (await _push_rows(db_session, tunnel))["a"]
    assert row.status == "reconciliation_required"
    assert row.applied_response[OUTCOME_UNKNOWN_ANSWER]["data"]["uuid"] == "inst-a"
    for each in (await _push_rows(db_session, tunnel)).values():
        each.status = "discarded"
    await db_session.commit()

    gateway_a, gateway_b = _MadeGateway(log, "a"), _Gateway(log, "b")
    async with AsyncSession(
        bind=db_session.bind,
        expire_on_commit=False,
        autoflush=False,
        join_transaction_mode="create_savepoint",
    ) as fresh:
        removed = await _service(fresh, {a_id: gateway_a, b_id: gateway_b})._remove_from_gateways(
            tunnel
        )

    assert removed is True, tunnel.error_message
    assert gateway_a.made == [("inst-a",)]


# ── gate 10, ───────────────────────────────────────────────────────


@pytest.mark.parametrize("moved_to", ["reconciliation_required", "discarded"])
async def test_the_id_kept_from_an_unknown_outcome_survives_a_row_moved_before_the_retry(
    db_session, world, mode, monkeypatch, moved_to
) -> None:
    """the commit recording an unknown outcome failed,
    and before its retry the sweep marked the row unresolved (or an operator discarded
    it). The retry asked for a row still ``applying``, matched nothing, and the answer
    naming the instance the device made was lost. The row's decision stands, and the
    answer is kept with it."""
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER

    log: list[str] = []
    a, b = world.gateways
    a_id, b_id = a.id, b.id  # a rollback below expires the objects
    tunnel = _tunnel(world)
    target = str(tunnel.id)
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)
    real_rollback = db_session.rollback

    async def _rollback() -> None:
        await real_rollback()
        if armed.pop("move", 0):
            # Between the failed commit and its retry, the row is settled elsewhere.
            await db_session.execute(
                update(AdapterPendingChange)
                .where(
                    AdapterPendingChange.target_id == target,
                    AdapterPendingChange.status == "applying",
                )
                .values(status=moved_to, failure_reason="settled before the retry")
                .execution_options(synchronize_session=False)
            )
            await db_session.commit()

    monkeypatch.setattr(db_session, "rollback", _rollback)

    class _LosingTheCommit(_SavedNotAppliedGateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            armed["n"] = 1  # the commit after the device's answer fails
            armed["move"] = 1  # and the row moves on before the retry
            return await super().push_vpn_config(mac, config)

    svc = _service(db_session, {a_id: _LosingTheCommit(log, "a"), b_id: _Gateway(log, "b")})

    assert await svc._push_to_gateways(tunnel) is False
    assert armed == {"n": 0}, "the commit after the answer failed, and the row moved"

    row = (await _push_rows(db_session, tunnel))["a"]
    assert (row.status, row.failure_reason) == (moved_to, "settled before the retry")
    assert row.applied_response[OUTCOME_UNKNOWN_ANSWER]["data"]["uuid"] == "inst-a"


class _SavedWithAnUnstorableAnswer(_MadeGateway):
    """OPNsense saved the instance and its apply failed, in an answer that carries what
    PostgreSQL does not store: U+0000, a lone surrogate (both in a key too) and NaN."""

    async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
        from app.adapters.base import OUTCOME_UNKNOWN

        self.log.append(f"push {self.name}")
        failed = AdapterResult.fail(
            "saved, then applying it failed\x00", error_code=OUTCOME_UNKNOWN
        )
        failed.data = {
            "result": "saved",
            "uuid": f"inst-{self.name}",
            "message": "\x00 \ud800",
            "ratio": float("nan"),
            "key\x00": [float("inf"), "\udfff"],
        }
        return failed


async def test_the_id_kept_from_an_unknown_outcome_survives_an_answer_postgresql_refuses(
    db_session, world, mode
) -> None:
    """OPNsense answered ``{"result": "saved", "uuid":
    "u1", "message": "\\u0000"}`` and its apply failed. JSON took the answer and JSONB
    refused it, so both commits failed and the id was lost. What PostgreSQL refuses is
    replaced; the id is kept."""
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER

    log: list[str] = []
    a, b = world.gateways
    svc = _service(
        db_session, {a.id: _SavedWithAnUnstorableAnswer(log, "a"), b.id: _Gateway(log, "b")}
    )
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False

    row = (await _push_rows(db_session, tunnel))["a"]
    assert row.status == "reconciliation_required"
    kept = row.applied_response[OUTCOME_UNKNOWN_ANSWER]
    assert kept["data"]["uuid"] == "inst-a"
    # Text that is no id is not kept (gate 10 piece 1,); what is kept,
    # PostgreSQL stores.
    assert kept["data"]["message"] == "***"
    assert kept["data"]["ratio"] == "nan"
    assert kept["data"]["key�"] == ["inf", "***"]
    assert "error" not in kept


async def test_a_refusal_postgresql_could_not_store_is_recorded(db_session, world, mode) -> None:
    """The device's reason for a refusal is kept as it says it, without what PostgreSQL's
    text refuses: the refusal is recorded, not lost with its commit."""

    class _RefusingWithANul(_Gateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            self.log.append(f"push {self.name}")
            return AdapterResult.fail("Alias\x00 in use \ud800")

    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _RefusingWithANul(log, "a"), b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False

    row = (await _push_rows(db_session, tunnel))["a"]
    assert row.status == "failed"
    assert "Alias� in use �" in row.failure_reason


@pytest.mark.parametrize(
    ("value", "stored"),
    [
        pytest.param({"a\x00": "b\x00"}, {"a�": "b�"}, id="NUL in a key and a value"),
        pytest.param({"s": "\ud800x\udfff"}, {"s": "�x�"}, id="lone surrogates"),
        pytest.param({"n": [float("nan"), float("-inf")]}, {"n": ["nan", "-inf"]}, id="NaN"),
        pytest.param({"ok": "café \U0001f600", "n": 1.5}, None, id="nothing to replace"),
    ],
)
def test_a_kept_answer_is_what_postgresql_stores(value, stored) -> None:
    import json

    from app.services.adapter_staging import _jsonable_applied_response

    kept = _jsonable_applied_response(value)
    assert kept == (value if stored is None else stored)
    json.dumps(kept, allow_nan=False).encode("utf-8")  # what JSONB takes


# ── gate 10, ──────────────────────────────────────────


def test_a_member_s_reason_is_what_postgresql_stores() -> None:
    """a member's reason carries the device's text, and
    the tunnel, reconciliation and distribution records store it past the staging row."""
    from app.services.adapter_staging import MemberOutcome

    member = MemberOutcome("gw", None, "failed", reason="Alias\x00 in use \ud800")

    assert member.reason == "Alias\ufffd in use \ufffd"
    assert MemberOutcome("gw", None, "applied").reason is None


async def test_a_preflight_refusal_postgresql_cannot_store_closes_the_group(
    db_session, world, mode
) -> None:
    """A preflight's refusal is the device's text: the members it closed kept it as it
    came, and a NUL in it failed the commit that records them."""
    log: list[str] = []
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_member(world, 0, log), _member(world, 1, log, refuse="cannot\x00 take it \ud800")],
        force=True,
        actor_id=None,
    )

    assert outcome.preflight_refused and not outcome.applied
    rows = await _rows(db_session)
    assert [r.status for r in rows] == ["failed", "failed"]
    assert "preflight refused: cannot\ufffd take it \ufffd" in rows[1].failure_reason
    assert "dev1: cannot\ufffd take it \ufffd" in rows[0].failure_reason


# ── gate 10, ──────────────────────────────


@pytest.mark.parametrize("write", ["push", "removal"])
async def test_another_tunnels_unsettled_write_holds_the_gateway(
    db_session, world, mode, write
) -> None:
    """one tunnel's WireGuard server was saved and
    left unapplied (its peer refused, or the answer lost: the outcome unknown); another
    tunnel's push or removal on the same OPNsense reconfigured WireGuard and put that
    half-made server in effect. The unsettled guard was per tunnel. Every tunnel's
    write to that gateway now waits until the other is settled; the other gateway's
    side is not written either."""
    log: list[str] = []
    a, b = world.gateways
    gateway_a, gateway_b = _Gateway(log, "a"), _Gateway(log, "b")
    second = _tunnel(world)
    if write == "removal":
        svc = _service(db_session, {a.id: gateway_a, b.id: gateway_b})
        assert await svc._push_to_gateways(second) is True
    first = _tunnel(world)
    svc = _service(db_session, {a.id: _SavedNotAppliedGateway(log, "a"), b.id: gateway_b})
    assert await svc._push_to_gateways(first) is False  # side a's outcome is unknown
    log.clear()

    svc = _service(db_session, {a.id: gateway_a, b.id: gateway_b})
    if write == "push":
        assert await svc._push_to_gateways(second) is False
    else:
        assert await svc._remove_from_gateways(second) is False

    assert log == []  # neither gateway was written
    assert "another tunnel's earlier write to this gateway" in (second.error_message or "")


@pytest.mark.parametrize("lost", ["named no id", "named its id"])
async def test_an_openvpn_teardown_whose_ids_miss_a_push_removes_nothing(
    db_session, world, mode, lost
) -> None:
    """an OpenVPN push whose answer was lost, its row
    discarded after a look at the gateway, then pushed again: the teardown deleted the
    instance the second push recorded only, and the record went with the first one's
    instance (if made) still on the gateway. With a push whose id is not recorded the
    teardown removes nothing and says why; with every id recorded it removes them."""
    from app.adapters.base import OUTCOME_UNKNOWN

    class _LostAnswer(_Gateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            self.log.append(f"push {self.name}")
            return AdapterResult.fail("the answer was lost", error_code=OUTCOME_UNKNOWN)

    log: list[str] = []
    a, b = world.gateways
    tunnel = _tunnel(world)
    tunnel.config_a = {"vpn_type": "openvpn", "peer": "b"}
    tunnel.config_b = {"vpn_type": "openvpn", "peer": "a"}
    first = _LostAnswer(log, "a") if lost == "named no id" else _SavedNotAppliedGateway(log, "a")
    svc = _service(db_session, {a.id: first, b.id: _Gateway(log, "b")})
    assert await svc._push_to_gateways(tunnel) is False
    await db_session.execute(
        update(AdapterPendingChange)
        .where(
            AdapterPendingChange.target_id == str(tunnel.id),
            AdapterPendingChange.status == "reconciliation_required",
        )
        .values(status="discarded", failure_reason="checked the gateway")
        .execution_options(synchronize_session=False)
    )
    await db_session.commit()

    class _MadeAgain(_MadeGateway):
        # Another instance than the first push's: each push's id reaches the removal
        # (both answered ``inst-a``).
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            answer = await super().push_vpn_config(mac, config)
            if answer.success:
                answer.data = {"result": "saved", "uuid": f"inst-{self.name}-again"}
            return answer

    gateway_a = _MadeAgain(log, "a")
    svc = _service(db_session, {a.id: gateway_a, b.id: _Gateway(log, "b")})
    assert await svc._push_to_gateways(tunnel) is True
    log.clear()

    removed = await svc._remove_from_gateways(tunnel)

    if lost == "named no id":
        assert removed is False
        assert log == []
        assert "no recorded answer names" in tunnel.error_message
        assert "local_only" in tunnel.error_message
    else:
        assert removed is True, tunnel.error_message
        assert len(gateway_a.made) == 1
        assert sorted(gateway_a.made[0]) == ["inst-a", "inst-a-again"]


# ── gate 10, ───────────────────────


def _plan_sees_no_other_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """The plan's look at other tunnels' writes found none (the other tunnel's write was
    made after it): only the look right before each side write is left."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    real = VPNOrchestrationService.gateways_held_by_others

    async def _at_the_plan(self: Any, tunnel: Any, gateways: Any, *, sent_only: bool = False):
        if not sent_only:
            return set()
        return await real(self, tunnel, gateways, sent_only=sent_only)

    monkeypatch.setattr(VPNOrchestrationService, "gateways_held_by_others", _at_the_plan)


def _unsettled_write(world, tunnel_id: str, *, destination: str | None) -> AdapterPendingChange:
    """Another tunnel's push to side a's gateway, its outcome unknown."""
    payload: dict[str, Any] = {"tunnel_id": tunnel_id, "side": "a", "config": {}}
    if destination is not None:
        payload["destination"] = destination
    return AdapterPendingChange(
        organization_id=world.org.id,
        site_id=None,
        controller_id=world.gateways[0].controller_id,
        feature="direct.vpn.s2s.push",
        operation="update",
        status="reconciliation_required",
        target_id=tunnel_id,
        payload=payload,
    )


@pytest.mark.parametrize("write", ["push", "removal"])
async def test_another_tunnels_write_after_the_plan_holds_the_side_when_it_is_written(
    db_session, world, mode, monkeypatch, write
) -> None:
    """two tunnels sharing a gateway were planned at
    once and both passed the plan's look; the first saved a WireGuard server and lost
    its peer's answer, and the second's write applied WireGuard and put it in effect.
    The hold is looked at again right before each side is written."""
    log: list[str] = []
    a, b = world.gateways
    gateway_a, gateway_b = _Gateway(log, "a"), _Gateway(log, "b")
    second = _tunnel(world)
    if write == "removal":
        svc = _service(db_session, {a.id: gateway_a, b.id: gateway_b})
        assert await svc._push_to_gateways(second) is True
    first = _tunnel(world)
    svc = _service(db_session, {a.id: _SavedNotAppliedGateway(log, "a"), b.id: gateway_b})
    assert await svc._push_to_gateways(first) is False  # side a's outcome is unknown
    _plan_sees_no_other_write(monkeypatch)
    log.clear()

    svc = _service(db_session, {a.id: gateway_a, b.id: gateway_b})
    if write == "push":
        assert await svc._push_to_gateways(second) is False
    else:
        assert await svc._remove_from_gateways(second) is False

    assert "push a" not in log and "remove a" not in log  # side a's gateway not written
    assert "another tunnel's earlier write to this gateway" in (second.error_message or "")


async def test_an_undo_after_another_tunnels_write_leaves_the_side(db_session, world, mode) -> None:
    """a tunnel pushed its first side; another tunnel
    then wrote that gateway and left its change unsettled; the second side refused, and
    the undo of the first applied the service there, putting the other change in effect.
    The undo is held too: the side stays, for an operator to settle."""
    log: list[str] = []
    a, b = world.gateways
    other = str(uuid4())

    class _RefusesAfterAnotherWrite(_Gateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            db_session.add(_unsettled_write(world, other, destination=None))
            await db_session.flush()
            return await super().push_vpn_config(mac, config)

    svc = _service(
        db_session,
        {a.id: _Gateway(log, "a"), b.id: _RefusesAfterAnotherWrite(log, "b", refuse=True)},
    )
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == ["push a", "push b"]  # side a was not undone
    rows = {(r.feature, r.status) for r in await _rows(db_session) if r.target_id == str(tunnel.id)}
    assert ("direct.vpn.s2s.push.compensate", "failed") in rows


@pytest.mark.parametrize("recorded", ["its hardware", "its controller only"])
async def test_another_record_of_the_same_box_is_held(db_session, world, mode, recorded) -> None:
    """an unsettled push went through one controller
    record of an OPNsense; a push through another record of the same box was not held,
    and applied what the first left saved. A gateway is its hardware."""
    from app.services.vpn_orchestration import side_identity

    log: list[str] = []
    a, b = world.gateways
    first_ctrl = world.ctrls[0]
    again = Controller(
        name="c0-again",
        site_id=world.sites[0].id,
        controller_type=first_ctrl.controller_type,
        host=first_ctrl.host,
        port=first_ctrl.port,
    )
    db_session.add(again)
    await db_session.flush()
    a_again = Device(
        name="gw0-again",
        site_id=world.sites[0].id,
        controller_id=again.id,
        device_type="gateway",
        mac_address="aa:bb:cc:00:00:09",
        status="online",
    )
    db_session.add(a_again)
    await db_session.flush()
    identity = side_identity(first_ctrl) if recorded == "its hardware" else None
    db_session.add(_unsettled_write(world, str(uuid4()), destination=identity))
    await db_session.commit()

    tunnel = _tunnel(world)
    tunnel.gateway_a_device_id = a_again.id
    svc = _service(db_session, {a_again.id: _Gateway(log, "a"), b.id: _Gateway(log, "b")})

    assert await svc._push_to_gateways(tunnel) is False
    assert log == []
    assert "another tunnel's earlier write to this gateway" in (tunnel.error_message or "")


async def test_another_tunnels_write_only_staged_does_not_hold_the_side_when_it_is_written(
    db_session, world, mode, monkeypatch
) -> None:
    """Another tunnel's write staged and never sent left nothing on the gateway: the look
    right before a side is written passes it (it is looked at in its own turn), so two
    tunnels planned at once do not hold each other forever."""
    log: list[str] = []
    a, b = world.gateways
    staged = _unsettled_write(world, str(uuid4()), destination=None)
    staged.status = "pending"
    db_session.add(staged)
    await db_session.commit()
    _plan_sees_no_other_write(monkeypatch)
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)

    assert await svc._push_to_gateways(tunnel) is True
    assert log == ["push a", "push b"]


# ── gate 10, ──────────────────────────────────────


@pytest.mark.parametrize("taken", ["its row", "its group"])
async def test_a_side_whose_claim_recovery_took_meanwhile_is_not_written(
    db_session, world, mode, monkeypatch, taken
) -> None:
    """a side's last reads before its gateway is
    written can wait on other transactions; recovery took its claim over meanwhile
    (the row moved on, or its group closed), and the write went on to the device and
    wrote its own outcome over recovery's. The claim is renewed right before the write:
    one recovery took is not written, and stays as recovery left it."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    log: list[str] = []
    a, b = world.gateways
    tunnel = _tunnel(world)
    real = VPNOrchestrationService.gateways_held_by_others
    took: list[str] = []

    async def _recovery_meanwhile(self: Any, tun: Any, gateways: Any, *, sent_only: bool = False):
        if sent_only and not took:
            row = (
                await db_session.execute(
                    select(AdapterPendingChange).where(
                        AdapterPendingChange.target_id == str(tunnel.id),
                        AdapterPendingChange.status == "applying",
                    )
                )
            ).scalar_one()
            took.append(str(row.id))
            if taken == "its row":
                await db_session.execute(
                    update(AdapterPendingChange)
                    .where(AdapterPendingChange.id == row.id)
                    .values(status="reconciliation_required", failure_reason="recovery")
                    .execution_options(synchronize_session=False)
                )
            else:
                await db_session.execute(
                    update(AdapterChangeGroup)
                    .where(AdapterChangeGroup.id == row.group_id)
                    .values(phase="interrupted")
                    .execution_options(synchronize_session=False)
                )
            await db_session.commit()
        return await real(self, tun, gateways, sent_only=sent_only)

    monkeypatch.setattr(VPNOrchestrationService, "gateways_held_by_others", _recovery_meanwhile)
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Gateway(log, "b")})

    assert await svc._push_to_gateways(tunnel) is False

    assert log == []  # no gateway was written
    (row,) = [r for r in await _rows(db_session) if str(r.id) == took[0]]
    await db_session.refresh(row)
    if taken == "its row":
        assert (row.status, row.failure_reason) == ("reconciliation_required", "recovery")
    else:
        assert row.status == "applying"  # left for recovery's row sweep, never failed


@pytest.mark.parametrize("how", ["deleted, the soft-delete filter on", "pointed there since"])
async def test_an_unsettled_write_through_a_record_holds_the_box_it_points_at_now(
    db_session, world, mode, how
) -> None:
    """another tunnel's unsettled write recorded no
    hardware, only its controller record: that record deleted (read with the global
    soft-delete filter on) or pointed at this box after the session had read it, the
    hold missed it, and a push through another record of the box applied what it left.
    The record is read as stored, deleted or not."""
    from sqlalchemy import event

    from app.db.soft_delete_filter import _add_soft_delete_criteria, register_soft_delete_filter

    log: list[str] = []
    a, b = world.gateways
    first_ctrl = world.ctrls[0]
    through = Controller(
        name="c0-through",
        site_id=world.sites[0].id,
        controller_type=first_ctrl.controller_type,
        host=first_ctrl.host if how.startswith("deleted") else "198.51.100.77",
        port=first_ctrl.port,
    )
    db_session.add(through)
    await db_session.flush()
    write = _unsettled_write(world, str(uuid4()), destination=None)
    write.controller_id = through.id
    db_session.add(write)
    await db_session.commit()
    if how.startswith("deleted"):
        await db_session.execute(
            update(Controller)
            .where(Controller.id == through.id)
            .values(deleted_at=func.now())
            .execution_options(synchronize_session=False)
        )
    else:
        # Pointed at side a's box after this session read it.
        await db_session.execute(
            update(Controller)
            .where(Controller.id == through.id)
            .values(host=first_ctrl.host)
            .execution_options(synchronize_session=False)
        )
    await db_session.commit()
    sync = db_session.sync_session
    if how.startswith("deleted"):
        register_soft_delete_filter(sync)
    try:
        tunnel = _tunnel(world)
        svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Gateway(log, "b")})

        assert await svc._push_to_gateways(tunnel) is False
    finally:
        if event.contains(sync, "do_orm_execute", _add_soft_delete_criteria):
            event.remove(sync, "do_orm_execute", _add_soft_delete_criteria)
    assert log == []
    assert "another tunnel's earlier write to this gateway" in (tunnel.error_message or "")


@pytest.mark.parametrize(
    "recorded", ["inst-a\ufffd", " inst-a ", ""], ids=["changed when stored", "padded", "blank"]
)
async def test_an_openvpn_side_whose_only_recorded_id_names_nothing_is_not_removed(
    db_session, world, mode, recorded
) -> None:
    """the only OpenVPN push of a side recorded an id
    that cannot name an instance; taken for no id at all, the removal looked for the
    side's instance by its description and could remove an operator's. It removes
    nothing and says why."""
    log: list[str] = []
    a, b = world.gateways

    class _AnswersAnUnusableId(_MadeGateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            answer = await super().push_vpn_config(mac, config)
            if answer.success:
                answer.data = {"result": "saved", "uuid": recorded}
            return answer

    tunnel = _tunnel(world)
    tunnel.config_a = {"vpn_type": "openvpn", "peer": "b"}
    tunnel.config_b = {"vpn_type": "openvpn", "peer": "a"}
    gateway_a = _AnswersAnUnusableId(log, "a")
    svc = _service(db_session, {a.id: gateway_a, b.id: _Gateway(log, "b")})
    assert await svc._push_to_gateways(tunnel) is True
    log.clear()

    assert await svc._remove_from_gateways(tunnel) is False

    assert log == [] and gateway_a.made == []
    assert "recorded an id that cannot name the instance" in (tunnel.error_message or "")


async def test_the_other_side_s_writes_hold_a_side_on_that_hardware(
    db_session, world, mode
) -> None:
    """side b was pushed to a box, its gateway then
    pointed elsewhere, and side a, now on that box, was pushed there alone: both carry
    the tunnel's name, so it replaced what side b left (or applied b's unsettled
    write). The other side's writes are read by the hardware their rows recorded."""
    from app.services.vpn_orchestration import VPNOrchestrationService, side_identity

    tunnel = _tunnel(world)
    box = side_identity(world.ctrls[0])
    elsewhere = "opnsense|198.51.100.9|443"
    svc = VPNOrchestrationService(db_session)
    # One after another, as the requests that wrote them (in this test's one
    # transaction the database's clock would give every row the same time).
    written: list[datetime] = []

    def _row(side: str, feature: str, status: str, destination: str | None) -> None:
        payload: dict[str, Any] = {"tunnel_id": str(tunnel.id), "side": side, "config": {}}
        if destination is not None:
            payload["destination"] = destination
        written.append(datetime.now(UTC) + timedelta(seconds=len(written)))
        db_session.add(
            AdapterPendingChange(
                created_at=written[-1],
                organization_id=world.org.id,
                site_id=None,
                controller_id=world.gateways[0].controller_id,
                feature=feature,
                operation="update",
                status=status,
                target_id=str(tunnel.id),
                payload=payload,
            )
        )

    async def _left() -> bool:
        await db_session.commit()
        return await svc.other_side_left_on(tunnel, "a", box)

    assert await _left() is False
    _row("b", "direct.vpn.s2s.push", "applied", elsewhere)
    assert await _left() is False  # pushed to other hardware
    _row("a", "direct.vpn.s2s.push", "applied", box)
    assert await _left() is False  # side a's own push
    _row("b", "direct.vpn.s2s.push", "applied", box)
    assert await _left() is True  # side b was pushed to this box
    _row("b", "direct.vpn.s2s.remove", "applied", box)
    assert await _left() is False  # and removed from it after
    _row("b", "direct.vpn.s2s.remove", "reconciliation_required", box)
    assert await _left() is True  # a write of it here not settled
    await db_session.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.status == "reconciliation_required")
        .values(status="failed")
        .execution_options(synchronize_session=False)
    )
    _row("b", "direct.vpn.s2s.push", "discarded", None)  # by its controller, at this box now
    assert await _left() is True


# ── gate 10, ──────────────────────────────────────


async def test_a_claim_is_renewed_by_the_clock_not_by_its_transaction_s_start(
    db_session, world, mode
) -> None:
    """the ledger session's transaction can have been
    open since the claim, through the reads the renewal follows; a renewal dated by its
    start (``now()``) left the claim a second of its time, or none. It is dated by the
    database's clock."""
    from app.services import adapter_staging as staging

    row = AdapterPendingChange(
        organization_id=world.org.id,
        site_id=None,
        controller_id=world.gateways[0].controller_id,
        feature="direct.vpn.s2s.push",
        operation="update",
        status="applying",
        target_id=str(uuid4()),
        payload={},
    )
    db_session.add(row)
    await db_session.commit()
    began = (await db_session.execute(select(func.now()))).scalar_one()
    await asyncio.sleep(1.2)  # the reads before the device is written
    token = staging._CLAIMED.set((db_session, row.id, None, None))
    try:
        await staging.claim_renewed()
    finally:
        staging._CLAIMED.reset(token)

    renewed = (
        await db_session.execute(
            select(AdapterPendingChange.updated_at)
            .where(AdapterPendingChange.id == row.id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert renewed >= began + timedelta(seconds=1)


async def test_the_other_side_pushed_before_the_upgrade_holds_a_side_on_that_hardware(
    db_session, world, mode
) -> None:
    """side b was pushed to a box before 27.01, which
    kept no ledger row of it; the upgrade recorded that box in its config. Side a, its
    gateway pointed at that box since, was pushed there and replaced side b. The
    record counts as a push there before every row; a removal of side b there after
    it lets side a go there."""
    from app.services.vpn_orchestration import VPNOrchestrationService, side_identity

    tunnel = _tunnel(world)
    box = side_identity(world.ctrls[0])
    svc = VPNOrchestrationService(db_session)

    assert await svc.other_side_left_on(tunnel, "a", box) is False
    tunnel.config_b = {"pushed_to": [box]}
    assert await svc.other_side_left_on(tunnel, "a", box) is True
    assert await svc.other_side_left_on(tunnel, "b", box) is False  # side a's record
    db_session.add(
        AdapterPendingChange(
            organization_id=world.org.id,
            site_id=None,
            controller_id=world.gateways[0].controller_id,
            feature="direct.vpn.s2s.remove",
            operation="update",
            status="applied",
            target_id=str(tunnel.id),
            payload={"tunnel_id": str(tunnel.id), "side": "b", "destination": box},
        )
    )
    await db_session.commit()
    assert await svc.other_side_left_on(tunnel, "a", box) is False


async def test_a_row_of_the_other_side_is_matched_by_its_own_controller_s_hardware(
    db_session, world, mode
) -> None:
    """the rows that recorded no hardware were matched
    by where any of the side's controllers points now: a removal through a controller
    at other hardware cleared the hold of a push through one at this box. Each row is
    matched by its own controller."""
    from app.services.vpn_orchestration import VPNOrchestrationService, side_identity

    tunnel = _tunnel(world)
    box = side_identity(world.ctrls[0])
    assert side_identity(world.ctrls[1]) != box
    svc = VPNOrchestrationService(db_session)
    written: list[datetime] = []

    def _row(feature: str, controller_id: Any) -> None:
        written.append(datetime.now(UTC) + timedelta(seconds=len(written)))
        db_session.add(
            AdapterPendingChange(
                created_at=written[-1],
                organization_id=world.org.id,
                site_id=None,
                controller_id=controller_id,
                feature=feature,
                operation="update",
                status="applied",
                target_id=str(tunnel.id),
                payload={"tunnel_id": str(tunnel.id), "side": "b", "config": {}},
            )
        )

    _row("direct.vpn.s2s.push", world.gateways[0].controller_id)  # through the box's
    await db_session.commit()
    assert await svc.other_side_left_on(tunnel, "a", box) is True
    _row("direct.vpn.s2s.remove", world.gateways[1].controller_id)  # through another's
    await db_session.commit()
    assert await svc.other_side_left_on(tunnel, "a", box) is True
    _row("direct.vpn.s2s.remove", world.gateways[0].controller_id)  # through the box's
    await db_session.commit()
    assert await svc.other_side_left_on(tunnel, "a", box) is False


@pytest.mark.parametrize("held", ["a", "b"], ids=["the side pushed first", "the side after"])
async def test_a_grouped_push_holds_a_side_the_other_side_left_on_its_hardware(
    db_session, world, mode, held
) -> None:
    """the grouped push (and reprovisioning) never
    asked where the other side was left: side b pushed to the box side a now points at
    was replaced by side a's push, and a failure after undid side a alone. The plan
    refuses it, before either side is written."""
    from app.services.vpn_key_exchange import OTHER_SIDE_LEFT_HERE
    from app.services.vpn_orchestration import side_identity

    log: list[str] = []
    a, b = world.gateways
    tunnel = _tunnel(world)
    if held == "a":  # side b was pushed to the box side a points at now
        tunnel.config_b = {"pushed_to": [side_identity(world.ctrls[0])]}
    else:  # side a was pushed to the box side b points at now
        tunnel.config_a = {"pushed_to": [side_identity(world.ctrls[1])]}
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Gateway(log, "b")})

    assert await svc._push_to_gateways(tunnel) is False

    assert log == []
    assert OTHER_SIDE_LEFT_HERE in (tunnel.error_message or "")


async def test_a_grouped_push_asks_where_the_other_side_was_left_right_before_it_writes(
    db_session, world, mode, monkeypatch
) -> None:
    """what the plan read can change before a side is
    written (another request's write of the other side lands meanwhile): asked again
    right before each push, a side the other side was left on since is not written."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    log: list[str] = []
    a, b = world.gateways
    tunnel = _tunnel(world)
    asked: list[str] = []

    async def _left_since_the_plan(self: Any, tun: Any, side: str, identity: Any) -> bool:
        asked.append(side)
        return len(asked) > 2  # the plan asks once per side

    monkeypatch.setattr(VPNOrchestrationService, "other_side_left_on", _left_since_the_plan)
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Gateway(log, "b")})

    assert await svc._push_to_gateways(tunnel) is False

    assert len(asked) == 3
    assert f"push {asked[2]}" not in log


async def test_an_openvpn_side_whose_create_was_answered_with_an_unusable_id_is_not_removed(
    db_session, world, mode
) -> None:
    """OPNsense answered the instance's create with
    an id that cannot name it; the client refuses such an answer, the push failed with
    its outcome unknown and no id recorded, and once the operator discarded it the
    removal looked for the instance by its description. The answer says so, and the
    removal removes nothing."""
    from app.adapters.base import OUTCOME_UNKNOWN, UNUSABLE_ID

    log: list[str] = []
    a, b = world.gateways

    class _AnswersAnUnusableId(_Gateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            self.log.append(f"push {self.name}")
            failed = AdapterResult.fail(
                "OPNsenseUnusableIdError; the answer was lost, so the tunnel may be on this "
                "OPNsense: check it",
                error_code=OUTCOME_UNKNOWN,
            )
            failed.data = {UNUSABLE_ID: True}
            return failed

    tunnel = _tunnel(world)
    tunnel.config_a = {"vpn_type": "openvpn", "peer": "b"}
    tunnel.config_b = {"vpn_type": "openvpn", "peer": "a"}
    svc = _service(db_session, {a.id: _AnswersAnUnusableId(log, "a"), b.id: _Gateway(log, "b")})
    assert await svc._push_to_gateways(tunnel) is False
    # The operator checks the side and discards what is not settled.
    await db_session.execute(
        update(AdapterPendingChange)
        .where(
            AdapterPendingChange.target_id == str(tunnel.id),
            AdapterPendingChange.status.notin_(("applied", "failed", "discarded")),
        )
        .values(status="discarded")
        .execution_options(synchronize_session=False)
    )
    await db_session.commit()
    log.clear()

    assert await svc._remove_from_gateways(tunnel) is False

    assert "remove a" not in log
    assert "recorded an id that cannot name the instance" in (tunnel.error_message or "")


async def test_an_applied_answer_is_stored_without_its_secrets(db_session, world, mode) -> None:
    """a successful answer was stored as it came,
    and a controller that echoes what it was sent (a WireGuard create answering with
    its privkey) left the key in the change's row. Its ids and texts stay."""
    log: list[str] = []

    async def _echoes() -> AdapterResult:
        return AdapterResult.ok(
            data={
                "uuid": "u1",
                "server": {"uuid": "s1", "privkey": "kZ1secret", "pubkey": PUBLIC_KEY},
                "psk": "shared-secret",
                "task": "UPID:pve:000A1B2C:0012D3E4:6767ABCD:qmstart:100:root@pam:",
            },
            message="WireGuard tunnel configured",
        )

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_keyed(world, "a", 0, log, perform=_echoes)], force=True, actor_id=None
    )

    assert outcome.members[0].status == "applied"
    (row,) = await _rows(db_session)
    stored = row.applied_response
    assert "kZ1secret" not in repr(stored) and "shared-secret" not in repr(stored)
    assert stored["data"]["uuid"] == "u1" and stored["data"]["server"]["uuid"] == "s1"
    assert stored["data"]["server"]["pubkey"] == PUBLIC_KEY
    assert stored["data"]["task"].startswith("UPID:pve:")


async def test_what_was_applied_is_undone_last_first(db_session, world, mode) -> None:
    """the undo ran in the order the members
    were applied, so a member made after another (a VLAN interface on its VLAN) still
    stood when the earlier one's undo ran."""
    import dataclasses

    log: list[str] = []

    async def _refused() -> AdapterResult:
        log.append("apply 2")
        return AdapterResult.fail("device 2 said no")

    third = dataclasses.replace(
        _member(world, 1, log), key="dev2", target_id="t2", payload={"i": 2}, perform=_refused
    )
    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_member(world, 0, log), _member(world, 1, log), third], force=True, actor_id=None
    )

    assert [entry for entry in log if not entry.startswith("preflight")] == [
        "apply 0",
        "apply 1",
        "apply 2",
        "undo 1 obj-1",
        "undo 0 obj-0",
    ]
    assert {m.key: m.status for m in outcome.members} == {
        "dev0": "compensated",
        "dev1": "compensated",
        "dev2": "failed",
    }


@pytest.mark.parametrize(
    ("sent", "quoted"),
    [
        pytest.param(
            "kZ1sharedKEYvalue+/abc=", "saved; psk kZ1sharedKEYvalue+/abc= taken", id="long"
        ),
        pytest.param("x7q", "saved x7q", id="short"),
    ],
)
async def test_an_answer_never_keeps_a_secret_the_change_sent(
    db_session, world, mode, sent, quoted
) -> None:
    """a secret's name redacted the value
    where the name stood, and a device that quoted it in a text ("saved <key>") had it
    stored with the change. Every secret the change's payload sent is masked wherever
    an answer quotes it, applied or kept unknown; a short one takes its whole text."""
    from app.adapters.base import OUTCOME_UNKNOWN, OUTCOME_UNKNOWN_ANSWER

    log: list[str] = []

    async def _quotes() -> AdapterResult:
        return AdapterResult.ok(data={"uuid": "u1", "note": quoted}, message=quoted)

    async def _quotes_unsettled() -> AdapterResult:
        lost = AdapterResult.fail(f"lost; it said {quoted}", error_code=OUTCOME_UNKNOWN)
        lost.data = {"uuid": "u2", "note": sent}
        return lost

    staging = AdapterStagingService(db_session)
    for perform in (_quotes, _quotes_unsettled):
        await staging.apply_group_now(
            [
                _keyed(
                    world,
                    perform.__name__,
                    0,
                    log,
                    perform=perform,
                    payload={"config": {"psk": sent, "name": "s2s"}},
                )
            ],
            force=True,
            actor_id=None,
        )

    rows = {row.target_id: row for row in await _rows(db_session)}
    assert set(rows) == {"t-_quotes", "t-_quotes_unsettled"}
    assert all(sent not in repr(row.applied_response) for row in rows.values())
    assert rows["t-_quotes"].applied_response["data"]["uuid"] == "u1"
    kept = rows["t-_quotes_unsettled"].applied_response
    assert OUTCOME_UNKNOWN_ANSWER in (kept or {}), kept
    assert kept[OUTCOME_UNKNOWN_ANSWER]["data"]["uuid"] == "u2"


async def test_an_answer_never_keeps_a_secret_the_applier_opened(db_session, world, mode) -> None:
    """a tunnel's private key is stored sealed
    and opened only for the push; the member's payload holds it sealed, so the mask of
    its answer did not know the key the gateway was sent. What the applier opens
    (``note_sent_secret``) is masked too."""
    from app.core.redaction import note_sent_secret

    key = "aGVsbG9Xb3JsZFByaXZhdGVLZXlCYXNlNjQrLz0x"
    log: list[str] = []

    async def _opens_and_quotes() -> AdapterResult:
        note_sent_secret(key)
        return AdapterResult.ok(data={"uuid": "u1", "note": f"took {key}"})

    staging = AdapterStagingService(db_session)
    await staging.apply_group_now(
        [_keyed(world, "open", 0, log, perform=_opens_and_quotes, payload={"private_key": "v1:s"})],
        force=True,
        actor_id=None,
    )

    (row,) = await _rows(db_session)
    assert key not in repr(row.applied_response)
    assert row.applied_response["data"]["uuid"] == "u1"


async def test_members_sharing_a_key_are_refused_before_anything_is_staged(
    db_session, world, mode
) -> None:
    """two members under one key, the first undo marked
    both undone and the second's unknown undo was not reported."""
    from fastapi import HTTPException

    log: list[str] = []
    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session).apply_group_now(
            [_keyed(world, "a", 0, log), _keyed(world, "a", 1, log), _keyed(world, "b", 0, log)],
            force=True,
            actor_id=None,
        )

    assert refused.value.status_code == 400
    assert "repeated: a" in str(refused.value.detail)
    assert log == []
    assert await _rows(db_session) == []


async def test_a_group_whose_last_step_was_lost_is_finished_by_the_sweep(
    db_session, world, mode, monkeypatch
) -> None:
    """every member applied and the last step was not
    recorded; the request answered applied and the sweep called the group interrupted.
    The sweep finishes a group whose members all applied."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    real = svc._record_group_step

    async def _lost_end(group_id, step, actor_id, **kwargs: Any) -> str:
        if step == "finished":
            return "unrecorded"
        return await real(group_id, step, actor_id, **kwargs)

    async def _rows_unread(*_a: Any, **_k: Any) -> bool:
        return True

    monkeypatch.setattr(svc, "_record_group_step", _lost_end)
    monkeypatch.setattr(svc, "_finish_if_all_applied", _rows_unread)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )
    assert outcome.applied

    await _age(db_session, outcome.group_id, 20)
    await svc._recover_stale_groups()

    group = await _group(db_session, outcome.group_id)
    assert group.phase == "finished"
    assert group.detail.startswith("every member applied (2 applied)")


@pytest.mark.parametrize("lost", ["taken", "unrecorded"])
async def test_a_group_whose_members_all_applied_is_finished_whatever_closed_it(
    db_session, world, mode, monkeypatch, lost
) -> None:
    """the sweep closed the group as
    interrupted while its last member was still applying, or the last step was refused;
    the request answered applied, and a distribution retry would repeat the writes. The
    rows say every member applied: the group is finished and the answer stands."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    real = svc._record_group_step

    async def _closed_first(group_id, step, actor_id, **kwargs: Any) -> str:
        if step == "finished":
            await db_session.execute(
                update(AdapterChangeGroup)
                .where(AdapterChangeGroup.id == group_id)
                .values(phase="interrupted", detail="its request stopped while applying")
            )
            await db_session.commit()
            if lost == "unrecorded":
                return "unrecorded"
        return await real(group_id, step, actor_id, **kwargs)

    monkeypatch.setattr(svc, "_record_group_step", _closed_first)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )

    assert outcome.applied
    group = await _group(db_session, outcome.group_id)
    assert group.phase == "finished"
    assert group.detail == "every member applied (2 applied); its request recorded that late"


async def test_a_group_closed_while_a_member_is_unresolved_is_not_reported_applied(
    db_session, world, mode, monkeypatch
) -> None:
    """The sweep closed the group and moved the member still applying to
    reconciliation: the answer is not applied, the group stays interrupted."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)

    async def _sweep_closes_it(group_id) -> None:
        await db_session.execute(
            update(AdapterChangeGroup)
            .where(AdapterChangeGroup.id == group_id)
            .values(phase="interrupted", detail="its request stopped while applying")
        )
        await db_session.execute(
            update(AdapterPendingChange)
            .where(
                AdapterPendingChange.group_id == group_id,
                AdapterPendingChange.target_id == "t-b",
            )
            .values(status="reconciliation_required")
        )
        await db_session.commit()

    _step_hook(monkeypatch, svc, "finished", _sweep_closes_it)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )

    assert outcome.applied is False
    assert outcome.taken_over == "taken"
    assert (await _group(db_session, outcome.group_id)).phase == "interrupted"


async def test_a_late_answer_never_writes_applied_over_a_decision(db_session, world, mode) -> None:
    """a member's write stalled, recovery moved its row
    and an operator discarded it; the device then answered, and the row was written
    applied over the operator's decision. It asks for a check again."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)

    async def _decided_meanwhile() -> AdapterResult:
        log.append("apply b")
        await db_session.execute(
            update(AdapterPendingChange)
            .where(AdapterPendingChange.target_id == "t-b")
            .values(status="discarded")
        )
        await db_session.commit()
        return AdapterResult.ok({"id": "obj-b"})

    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_decided_meanwhile)],
        force=True,
        actor_id=None,
    )

    assert outcome.applied is False
    assert [(m.key, m.status) for m in outcome.members] == [
        ("a", "applied"),
        ("b", "reconciliation_required"),
    ]
    rows = await _group_rows(db_session, outcome.group_id)
    assert rows["t-b group"] == "reconciliation_required"
    assert log == ["apply a", "apply b"]  # nothing undone: b's outcome is a check


async def test_a_failed_commit_keeps_the_answer_on_a_row_decided_meanwhile(
    db_session, world, mode, monkeypatch: pytest.MonkeyPatch
) -> None:
    """the commit recording an applied write
    failed, the row was decided meanwhile, and the recovery matched nothing: the
    device's answer (what the write made) was lost."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    real_commit, real_rollback = db_session.commit, db_session.rollback
    armed = {"on": True}

    async def _lost_commit() -> None:
        held = [
            o.__dict__
            for o in list(db_session.sync_session.identity_map.values())
            if isinstance(o, AdapterPendingChange)
        ]
        if armed["on"] and any(
            o.get("target_id") == "t-b" and o.get("status") == "applied" for o in held
        ):
            armed["on"] = False
            await real_rollback()
            await db_session.execute(
                update(AdapterPendingChange)
                .where(AdapterPendingChange.target_id == "t-b")
                .values(status="discarded", applied_response=None)
            )
            await real_commit()
            raise OperationalError("COMMIT", {}, ConnectionResetError("database went away"))
        await real_commit()

    monkeypatch.setattr(db_session, "commit", _lost_commit)

    with suppress(Exception):  # how the group reports it is not this test
        await svc.apply_group_now(
            [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
        )

    assert armed["on"] is False
    row = (
        await db_session.execute(
            select(AdapterPendingChange)
            .where(AdapterPendingChange.target_id == "t-b")
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert row.status == "discarded"
    assert "obj-b" in str(row.applied_response)


async def test_the_sweep_finishes_an_interrupted_group_whose_members_all_applied(
    db_session, world, mode
) -> None:
    """the request could not record the group's end
    after the sweep had called it interrupted; its rows all say applied."""
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )
    await db_session.execute(
        update(AdapterChangeGroup)
        .where(AdapterChangeGroup.id == outcome.group_id)
        .values(phase="interrupted", detail="its request stopped while applying")
    )
    await db_session.commit()

    await svc._recover_stale_groups()

    group = await _group(db_session, outcome.group_id)
    assert group.phase == "finished"
    assert group.detail.startswith("every member applied after its request stopped")


async def test_the_sweep_keeps_an_interrupted_group_with_a_member_to_check(
    db_session, world, mode
) -> None:
    log: list[str] = []
    svc = AdapterStagingService(db_session)
    outcome = await svc.apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log)], force=True, actor_id=None
    )
    await db_session.execute(
        update(AdapterChangeGroup)
        .where(AdapterChangeGroup.id == outcome.group_id)
        .values(phase="interrupted")
    )
    await db_session.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.target_id == "t-b")
        .values(status="reconciliation_required")
    )
    await db_session.commit()

    await svc._recover_stale_groups()

    assert (await _group(db_session, outcome.group_id)).phase == "interrupted"


async def test_a_renewal_that_cannot_reach_the_database_closes_the_unsent_member(
    db_session, world, mode
) -> None:
    """the claim's renewal right before a
    send failed on the database; nothing was sent and the group reported the member
    failed, but its row was left applying, for the sweep to mark reconciliation-
    required. A row no sweep took over is closed as failed."""
    from app.services import adapter_staging as staging

    log: list[str] = []

    class _Unreachable:
        def __init__(self, real: Any) -> None:
            self._real = real

        async def execute(self, *_a: Any, **_k: Any) -> Any:
            raise OperationalError("SELECT", {}, ConnectionResetError("database went away"))

        async def commit(self) -> None:
            raise OperationalError("COMMIT", {}, ConnectionResetError("database went away"))

        async def rollback(self) -> None:
            await self._real.rollback()

    async def _the_database_goes_away() -> AdapterResult:
        claimed = staging._CLAIMED.get()
        assert claimed is not None
        staging._CLAIMED.set((_Unreachable(claimed[0]), *claimed[1:]))
        await staging.claim_renewed()
        log.append("apply b")
        return AdapterResult.ok()

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [_keyed(world, "a", 0, log), _keyed(world, "b", 1, log, perform=_the_database_goes_away)],
        force=True,
        actor_id=None,
    )

    assert "apply b" not in log
    assert "undo a" in log
    rows = await _group_rows(db_session, outcome.group_id)
    assert rows["t-b group"] == "failed"
    assert "applying" not in rows.values()


@pytest.mark.parametrize(("operation", "written"), [("create", False), ("delete", True)])
async def test_a_hidden_value_in_a_groups_change_is_not_written(
    db_session, world, mode, operation, written
) -> None:
    """E1071, review: a tunnel's template that an earlier version saved with ``***`` as its
    key was pushed to both gateways, and the tunnel's key was then ``***``. A removal sends
    no values."""
    log: list[str] = []
    change = {"operation": operation, "payload": {"config": {"psk": "***", "name": "s2s"}}}
    members = [_keyed(world, "a", 0, log, **change), _keyed(world, "b", 1, log, **change)]
    staging = AdapterStagingService(db_session)

    if written:
        assert (await staging.apply_group_now(members, force=True, actor_id=None)).applied
        assert log == ["apply a", "apply b"]
        return
    with pytest.raises(HTTPException) as refused:
        await staging.apply_group_now(members, force=True, actor_id=None)

    assert refused.value.status_code == 422
    assert "config.psk was sent as the sign for a hidden value" in refused.value.detail
    assert log == [] and await _rows(db_session) == []
