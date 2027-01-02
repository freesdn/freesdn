# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The switch, PoE and access point pages: what is sent is what was asked, and what is
answered is what happened (E376 to E380, E388, E459 to E472, E571, E590, E1181 to E1187).

The endpoints run against real rows in PostgreSQL; the controller is a fake adapter that
records what it is handed and keeps its ports as an Omada controller does. For a vendor
without a method the real UniFi adapter answers, never connected.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import event as sa_event
from sqlalchemy import select, update

import app.core.runtime_flags as rf
from app.adapters import io_policy
from app.adapters.base import OUTCOME_UNKNOWN, AdapterResult, BaseAdapter
from app.adapters.exceptions import (
    AdapterError,
    AdapterOutcomeUnknownError,
    outcome_unknown_cause,
)
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.unifi.adapter import UniFiAdapter
from app.api.v1.endpoints import access_points as aps
from app.api.v1.endpoints import poe
from app.api.v1.endpoints import switches as sw
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device, DeviceClient, DevicePort, PortStatus
from app.models.staging import AdapterPendingChange
from app.modules.network.models import LinkAggregationGroup, Network, PortProfile
from app.services import adapter_factory, controller_sync, device_writes
from tests.services.test_writes_reach_the_devices_own_site import _Sites

SWITCH_MAC = "AA-BB-CC-00-00-01"


#: A port as the controller keeps it: what a write can set, and what a name left out of
#: a write falls back to.
_BLANK: dict[str, Any] = {
    "name": "",
    "disable": False,
    "nativeNetworkId": "net-one",
    "networkTagsSetting": 1,
    "tagNetworkIds": [],
    "poe": 1,
    "spanningTreeEnable": False,
    "loopbackDetectEnable": False,
    "portIsolationEnable": False,
    "lldpMedEnable": False,
    "flowControlEnable": False,
    "dot1x": 1,
    "linkSpeed": 0,
    "duplex": 0,
    "voiceNetworkEnable": False,
    "voiceNetworkId": None,
    "bandWidthCtrlType": 0,
    "bandCtrl": None,
}

#: The words of ``change_switch_port`` and what the controller calls them.
_WORDS: dict[str, Callable[[Any], dict[str, Any]]] = {
    "name": lambda v: {"name": v},
    "enabled": lambda v: {"disable": not v},
    "native_network_id": lambda v: {"nativeNetworkId": v},
    "tagged_network_ids": lambda v: (
        {"networkTagsSetting": 0, "tagNetworkIds": []}
        if v == "all"
        else {"networkTagsSetting": 2 if v else 1, "tagNetworkIds": v}
    ),
    "poe_enabled": lambda v: {"poe": int(v)},
    "spanning_tree": lambda v: {"spanningTreeEnable": v},
    "loopback_detection": lambda v: {"loopbackDetectEnable": v},
    "port_isolation": lambda v: {"portIsolationEnable": v},
    "lldp_med": lambda v: {"lldpMedEnable": v},
    "flow_control": lambda v: {"flowControlEnable": v},
    "dot1x": lambda v: {"dot1x": v},
    "link_speed": lambda v: {"linkSpeed": v},
    "duplex": lambda v: {"duplex": v},
    "voice_network_id": lambda v: {"voiceNetworkEnable": bool(v), "voiceNetworkId": v},
    "rate_limit": lambda v: {"bandWidthCtrlType": int(bool(v)), "bandCtrl": v},
    "storm_control": lambda _off: {},
}
#: What a port has no field for on 5.15: its profile says it.
_VLAN_WORDS = {"native_network_id", "tagged_network_ids", "voice_network_id"}


class _Switch:
    """A switch behind an Omada controller, with that controller's manners: a port is one
    flat object, a write replaces the whole of it, and a name it does not know is dropped
    and answered with "Success"."""

    def __init__(self, port_vlans: bool = True) -> None:
        self.sent: list[tuple[str, int, dict[str, Any]]] = []
        self.batches: list[list[int]] = []
        self.answers: dict[str, AdapterResult] = {}
        self.clients: list[dict[str, Any]] = []
        self.port_vlans = port_vlans
        self.on_device = {n: {**_BLANK, "name": f"Port{n}"} for n in (1, 2, 3, 4)}

    async def __aenter__(self) -> _Switch:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    def _take(self, name: str, port: int, config: dict[str, Any]) -> AdapterResult:
        self.sent.append((name, port, config))
        return self.answers.get(f"{name}:{port}") or self.answers.get(name) or AdapterResult.ok({})

    def _patch(self, port: int, body: dict[str, Any]) -> AdapterResult:
        if known := {k: v for k, v in body.items() if k in _BLANK}:
            self.on_device[port] = {**_BLANK, **known}
        return AdapterResult.ok({}, message="Success.")

    async def change_switch_port(
        self, _device_mac: str, port: int, change: dict[str, Any]
    ) -> AdapterResult:
        answer = self._take("change", port, change)
        if not answer.success:
            return answer
        if not change or change.keys() - _WORDS.keys():
            return AdapterResult.fail(f"not a change: {change}", error_code="CONFLICT")
        if not self.port_vlans and _VLAN_WORDS & change.keys():
            return AdapterResult.fail(
                "On this controller version a switch port has no VLANs of its own",
                error_code="CONFLICT",
            )
        body = dict(self.on_device[port])
        for word, value in change.items():
            body |= _WORDS[word](value)
        if body["spanningTreeEnable"] and body["loopbackDetectEnable"]:
            return AdapterResult.fail(
                "Spanning tree and loopback detection cannot both be on", error_code="CONFLICT"
            )
        return self._patch(port, body)

    async def change_switch_ports(
        self, mac: str, changes: dict[int, dict[str, Any]], _seen: Any = None
    ) -> dict[int, AdapterResult]:
        """Many ports of the switch as one write, with a result for each."""
        self.batches.append(list(changes))
        done: dict[int, AdapterResult] = {}
        for port, change in changes.items():
            try:
                done[port] = await self.change_switch_port(mac, port, change)
            except AdapterError as exc:
                done[port] = AdapterResult.fail(str(exc), error_code="PORT_UPDATE_FAILED")
        return done

    # The two writes the pages used before E571, as the adapter sends them on.
    async def configure_switch_port(self, _mac: str, port: int, config: Any) -> AdapterResult:
        self._take("configure", port, config)
        return self._patch(port, config)

    async def update_switch_port_overrides(self, _mac: str, port: int, cfg: Any) -> AdapterResult:
        self._take("overrides", port, cfg)
        return self._patch(port, {"profileOverrides": cfg})

    async def set_switch_port_isolation(self, _mac: str, port: int, on: Any) -> AdapterResult:
        return self._take("isolation", port, {"on": on})

    async def set_switch_port_lldp(self, _mac: str, port: int, on: Any) -> AdapterResult:
        return self._take("lldp", port, {"on": on})

    async def set_switch_port_loopback_detect(self, _mac: str, port: int, on: Any) -> Any:
        return self._take("loopback", port, {"on": on})

    async def set_switch_port_speed_duplex(
        self, _mac: str, port: int, speed: str, duplex: str
    ) -> AdapterResult:
        return self._take("speed", port, {"speed": speed, "duplex": duplex})

    async def set_switch_port_flow_control(self, _mac: str, port: int, on: Any) -> AdapterResult:
        return self._take("flow", port, {"on": on})

    async def set_switch_port_bandwidth(self, _mac: str, port: int, cfg: Any) -> AdapterResult:
        return self._take("bandwidth", port, cfg)

    async def set_switch_port_storm_control(self, _mac: str, port: int, cfg: Any) -> AdapterResult:
        return self._take("storm", port, cfg)

    # The adapter's own: what a request says of a limit, in the words of a port change.
    port_rate_limit = staticmethod(OmadaAdapter.port_rate_limit)
    port_storm_control = staticmethod(OmadaAdapter.port_storm_control)

    async def port_without_poe(self, _mac: str, port: int) -> AdapterResult | None:
        return self.answers.get(f"poe:{port}")

    async def get_clients(self) -> list[dict[str, Any]]:
        return self.clients


class _OfflineUniFi(UniFiAdapter):
    """The real UniFi adapter without a controller behind it."""

    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None


@pytest.fixture
def mode(monkeypatch: pytest.MonkeyPatch) -> dict[str, bool]:
    state = {"read_only": False}
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: state["read_only"])
    return state


@pytest_asyncio.fixture
async def world(db_session: Any, mode: dict[str, bool], monkeypatch: pytest.MonkeyPatch) -> Any:
    org = Organization(name="switch pages", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="omada", host="192.0.2.30", port=443
    )
    db_session.add(ctrl)
    await db_session.flush()
    device = Device(
        name="sw",
        site_id=site.id,
        controller_id=ctrl.id,
        device_type="switch",
        mac_address=SWITCH_MAC,
        status="online",
        device_metadata={"poe_budget_watts": 240},
    )
    db_session.add(device)
    await db_session.flush()
    ports = [
        DevicePort(
            device_id=device.id,
            port_number=n,
            is_enabled=True,
            is_poe_enabled=n == 1,
            vlan_id=1,
            port_metadata={
                "poe_supported": n < 3,
                "native_vlan": 1,
                "tagged_vlans": [],
                "tagged_network_ids": [],
                "tagged_mode": "none",
                "vlan_mode": "access",
            },
        )
        for n in (1, 2, 3)
    ]
    db_session.add_all(ports)
    for vlan, network in ((10, "net-ten"), (20, "net-twenty")):
        db_session.add(
            Network(
                name=f"v{vlan}",
                vlan_id=vlan,
                external_id=network,
                site_id=site.id,
                controller_id=ctrl.id,
            )
        )
    await db_session.commit()
    adapter: Any = _Switch()
    w = SimpleNamespace(
        site=site,
        ctrl=ctrl,
        device=device,
        ports=ports,
        adapter=adapter,
        mode=mode,
        user=CurrentUser(
            user=User(id=uuid4(), organization_id=org.id, role="org_admin", email="a@example.test"),
            permissions=["*"],
            scoped=False,
        ),
    )

    async def _adapter_of(_device: Any) -> Any:
        return w.adapter

    monkeypatch.setattr(sw, "_get_adapter_for_device", _adapter_of)
    monkeypatch.setattr(aps, "_get_adapter_for_device", _adapter_of)
    monkeypatch.setattr(poe, "_get_adapter_for_device", _adapter_of)
    return w


#: Native VLAN 10 and tagged VLAN 20, as the switch is told.
_TEN_AND_TWENTY = {"native_network_id": "net-ten", "tagged_network_ids": ["net-twenty"]}


async def _patch(db_session: Any, w: Any, port: int, **body: Any) -> Any:
    return await sw.update_switch_port(
        str(w.device.id), port, sw.PortUpdateIn(**body), session=db_session, _user=w.user
    )


# ── E376: a field that is not in the request is not written ──────────────────


@pytest.mark.parametrize(
    ("body", "sent"),
    [
        ({"name": "uplink"}, {"name": "uplink"}),
        ({"enabled": False}, {"enabled": False}),
        ({"vlan_config": {"native_vlan": 10}}, {"native_network_id": "net-ten"}),
        ({"vlan_config": {"tagged_vlans": [20]}}, {"tagged_network_ids": ["net-twenty"]}),
        ({"poe_config": {"enabled": False}}, {"poe_enabled": False}),
        ({"stp_config": {"enabled": False}}, {"spanning_tree": False}),
        ({"flow_control": True}, {"flow_control": True}),
        ({"speed": "1G", "duplex": "full"}, {"link_speed": 3, "duplex": 2}),
        ({"speed": "2.5G"}, {"link_speed": 4}),
        ({"speed": "10G"}, {"link_speed": 5}),
        ({"speed": "5G"}, {"link_speed": 6}),
        ({"speed": "100Mbps"}, {"link_speed": 2}),
        ({"speed": "auto", "duplex": "auto"}, {"link_speed": 0, "duplex": 0}),
        ({"port_isolation": True}, {"port_isolation": True}),
        ({"rate_limit": {"ingress_rate": 640}}, {"rate_limit": {"ingress_kbps": 640}}),
    ],
)
async def test_a_port_change_sends_only_the_fields_of_the_request(
    db_session: Any, world: Any, body: dict[str, Any], sent: dict[str, Any]
) -> None:
    """E376: the models' defaults went to the switch with each change, so a new name for a
    port also set its native VLAN to 1, its PoE on and its spanning tree mode. E571: in
    the words of the adapters, and speed and duplex as the numbers they are."""
    await _patch(db_session, world, 1, **body, changed_fields=list(body))
    await _patch(db_session, world, 1, **body)  # a script's request, with these fields alone

    assert world.adapter.sent == [("change", 1, sent)] * 2


async def test_one_save_of_the_port_window_is_one_write(db_session: Any, world: Any) -> None:
    """E1859: it was up to six requests, and a page closed in between left the port with a
    part of them."""
    body = {
        "name": "uplink",
        "enabled": False,
        "flow_control": True,
        "vlan_config": {"native_vlan": 10},
        "poe_config": {"enabled": False},
        "port_isolation": True,
        "rate_limit": {"bandwidth_ctrl_type": 0, "confirm_switch_off": True},
        "storm_control": {
            "broadcast_enabled": False,
            "multicast_enabled": False,
            "unknown_unicast_enabled": False,
            "confirm_switch_off": True,
        },
    }
    out = await _patch(db_session, world, 1, **body, changed_fields=list(body))

    change = {
        "name": "uplink",
        "enabled": False,
        "flow_control": True,
        "poe_enabled": False,
        "port_isolation": True,
        "rate_limit": None,
        "storm_control": None,
        "native_network_id": "net-ten",
    }
    assert world.adapter.sent == [("change", 1, change)]
    assert out.enabled is False
    assert world.ports[0].status == PortStatus.DISABLED

    await _patch(db_session, world, 1, enabled=True, changed_fields=["enabled"])
    # On, and nobody has seen a link on it yet.
    assert world.ports[0].is_enabled is True and world.ports[0].status == PortStatus.UNKNOWN


async def test_poe_off_for_a_port_that_has_none_is_refused(db_session: Any, world: Any) -> None:
    """E1859: the port window offers "Off" where the port's PoE is not known. The answer was
    200, and nothing was sent. The whole save is refused, with the reason."""
    world.adapter.answers["poe:3"] = AdapterResult.fail(
        "Port 3 has no PoE. Nothing was sent.", error_code="CONFLICT"
    )
    asked = {"name": "door", "poe_config": {"enabled": False}}

    with pytest.raises(HTTPException) as refused:
        await _patch(db_session, world, 3, **asked, changed_fields=list(asked))
    assert (refused.value.status_code, refused.value.detail) == (
        409,
        "Port 3 has no PoE. Nothing was sent.",
    )
    assert world.adapter.sent == [] and world.ports[2].name != "door"

    # A form that sends every setting along has its "off" for such a port too.
    await _patch(db_session, world, 3, **asked)
    assert world.adapter.sent == [("change", 3, {"name": "door"})]


async def test_a_limit_nobody_confirmed_or_gave_stops_the_whole_save(
    db_session: Any, world: Any
) -> None:
    """E1859: with a name in the same request, that is not written either."""
    off = {"broadcast_enabled": False, "multicast_enabled": False, "unknown_unicast_enabled": False}
    for limit, status in (
        ({"rate_limit": {"bandwidth_ctrl_type": 0}}, 409),
        ({"storm_control": off}, 409),
        ({"rate_limit": {"bandwidth_ctrl_type": 1}}, 400),
        ({"rate_limit": {"bandwidth_ctrl_type": 2, "ingress_rate": 640}}, 400),
        ({"storm_control": {**off, "broadcast_enabled": True}}, 501),
        ({"storm_control": {"broadcast_enabled": False, "confirm_switch_off": True}}, 501),
    ):
        with pytest.raises(HTTPException) as refused:
            await _patch(db_session, world, 1, name="desk", **limit)
        assert refused.value.status_code == status, limit
        assert "Nothing was sent" in refused.value.detail
    assert world.adapter.sent == [] and world.ports[0].name != "desk"


@pytest.mark.parametrize("body", [{}, {"vlan_config": {}, "poe_config": {}, "stp_config": {}}])
async def test_a_port_change_without_a_field_sends_nothing(
    db_session: Any, world: Any, body: dict[str, Any]
) -> None:
    """E376: an empty change wrote the defaults."""
    out = await _patch(db_session, world, 1, **body)

    assert world.adapter.sent == []
    assert out.port_index == 1 and world.ports[0].vlan_id == 1


def _dialog(name: str, **fields: Any) -> dict[str, Any]:
    """All the port dialog sends with a save, for a port without PoE. Spanning tree on and
    flow control off are what its form starts with, whatever the port has."""
    return {
        "name": name,
        "enabled": True,
        "vlan_config": {"mode": "access", "native_vlan": 1, "tagged_vlans": []},
        "poe_config": {"enabled": False, "mode": "auto", "power_limit": 30},
        "stp_config": {"enabled": True, "mode": "rstp", "bpdu_filter": False, "bpdu_guard": False},
        "flow_control": False,
        "mtu": 1500,
        "security_config": {"enabled": False},
        **fields,
    }


async def test_the_port_dialogs_whole_save_sends_what_changed(db_session: Any, world: Any) -> None:
    """E459: the dialog sends all its fields. What the switch took is on record at once, and
    access takes a trunk's VLANs off. E571: in one write, without the PoE of a port that
    has none, and only what the caller names, that always."""
    port = world.ports[2]
    vlans = {"mode": "trunk", "native_vlan": 10, "tagged_vlans": [20]}
    whole = _dialog("ap", vlan_config=vlans)
    fields = [name for name in whole if name not in ("mtu", "poe_config")]
    out = await _patch(db_session, world, 3, **whole, changed_fields=fields)
    whole["name"] = "ap 2"
    await _patch(db_session, world, 3, **whole, changed_fields=["name", "vlan_config"])
    access = {"mode": "access", "native_vlan": 10, "tagged_vlans": [20]}
    await _patch(db_session, world, 3, vlan_config=access)

    first = {
        "name": "ap",
        "enabled": True,
        "spanning_tree": True,
        "flow_control": False,
        "native_network_id": "net-ten",
        "tagged_network_ids": ["net-twenty"],
    }
    assert world.adapter.sent == [
        ("change", 3, first),
        ("change", 3, {"name": "ap 2", **_TEN_AND_TWENTY}),
        ("change", 3, {"native_network_id": "net-ten", "tagged_network_ids": []}),
    ]
    assert (out.vlan_config.mode, out.vlan_config.native_vlan) == ("trunk", 10)
    assert out.vlan_config.tagged_vlans == [20]
    await db_session.refresh(port)
    assert port.vlan_id == 10 and port.port_metadata["stp_enabled"] is True
    assert (port.port_metadata["vlan_mode"], port.port_metadata["tagged_vlans"]) == ("access", [])


_RELOAD = "This page was loaded before the update. Reload it and try again."


async def test_a_page_from_before_the_upgrade_writes_nothing(db_session: Any, world: Any) -> None:
    """E571: it sends its whole form with every save, with values as old as the browser tab:
    a new name put a port on again that was shut on purpose, and gave it back the VLANs and
    the PoE of that day. The matrix sends both VLAN fields of each port it writes."""
    whole = _dialog("ap", vlan_config={"mode": "access", "native_vlan": 20, "tagged_vlans": []})
    oldest = {name: whole[name] for name in ("enabled", "vlan_config", "poe_config", "stp_config")}
    row = sw.VlanPortAssignment(port_index=1, native_vlan=10, tagged_vlans=[20])
    new_row = sw.VlanPortAssignment(port_index=2, native_vlan=10, changed_fields=["native_vlan"])
    requests = [
        _patch(db_session, world, 1, **whole),
        _patch(db_session, world, 1, **oldest),
        _matrix(db_session, world, new_row, row),
    ]

    for request in requests:
        with pytest.raises(HTTPException) as refused:
            await request
        assert (refused.value.status_code, refused.value.detail) == (409, _RELOAD)
    assert world.adapter.sent == []

    await _patch(db_session, world, 1, **whole, changed_fields=["name"])
    assert world.adapter.sent == [("change", 1, {"name": "ap"})]


@pytest.mark.parametrize(
    ("model", "body"),
    [
        (sw.PortUpdateIn, {"name": None, "changed_fields": ["name"]}),
        (sw.PortUpdateIn, {"enabled": True, "changed_fields": ["enabled", "stp_config"]}),
        (sw.VlanPortAssignment, {"port_index": 1, "changed_fields": ["tagged_vlans"]}),
    ],
)
def test_a_field_that_is_named_and_not_sent_is_refused(model: Any, body: dict[str, Any]) -> None:
    """E571: it would be answered as written, and a tagged list left out is an empty one."""
    with pytest.raises(ValueError, match="which was not sent"):
        model(**body)


async def test_a_vlan_is_put_back_after_a_write_that_failed_half_way(
    db_session: Any, world: Any
) -> None:
    """E459: the old VLANs were still on record, so putting them back was "nothing changed":
    200, and nothing was sent. Until the next sync the port is marked."""
    uplink = {"mode": "trunk", "native_vlan": 10, "tagged_vlans": [20]}
    for port in (1, 2):
        await _patch(db_session, world, port, vlan_config=uplink)
    lost = AdapterResult.fail("did not keep: tagNetworkIds", error_code="PORT_UPDATE_FAILED")
    world.adapter.answers = {"change:1": lost, "change:2": lost}
    with pytest.raises(AdapterError):
        await _patch(db_session, world, 1, vlan_config={"native_vlan": 20, "tagged_vlans": [10]})
    with pytest.raises(AdapterError):
        await _matrix(db_session, world, {"port_index": 2, "native_vlan": 20})
    world.adapter.answers = {}
    world.adapter.sent.clear()
    await db_session.rollback()
    for port in world.ports:
        await db_session.refresh(port)
    assert [sw._port_to_out(p).uncertain for p in world.ports] == [True, True, False]

    await _patch(db_session, world, 1, vlan_config=uplink, changed_fields=["vlan_config"])
    await _matrix(db_session, world, {"port_index": 2, "native_vlan": 10, "tagged_vlans": [20]})

    assert world.adapter.sent == [("change", 1, _TEN_AND_TWENTY), ("change", 2, _TEN_AND_TWENTY)]


async def test_a_refused_write_leaves_the_record_as_it_is(db_session: Any, world: Any) -> None:
    """E459: nothing went out, so there is nothing to doubt."""
    world.adapter.answers["change"] = AdapterResult.fail("port is in a LAG", error_code="CONFLICT")

    with pytest.raises(HTTPException):
        await _patch(db_session, world, 1, name="ap")
    with pytest.raises(HTTPException):
        await _matrix(db_session, world, {"port_index": 1, "native_vlan": 10})

    assert sw._port_to_out(world.ports[0]).uncertain is False


async def test_spanning_tree_goes_on_when_loopback_detection_goes_off_with_it(
    db_session: Any, world: Any
) -> None:
    """E571: a switch does not take both, the adapter asks for both in one change, and no
    request could carry the two."""
    profile = await _profile(db_session, world, stp_enabled=True)
    for port in (1, 2):
        await _patch(db_session, world, port, loopback_detection=True)
    stp = {"stp_config": {"enabled": True}}
    for request in (
        _patch(db_session, world, 1, **stp),
        _apply(db_session, world, profile, world.ports[1]),
    ):
        with pytest.raises(HTTPException) as refused:
            await request
        assert refused.value.status_code == 409 and "both" in str(refused.value.detail)

    both = ["stp_config", "loopback_detection"]
    await _patch(db_session, world, 1, **stp, loopback_detection=False, changed_fields=both)
    await _apply(db_session, world, profile, world.ports[1], loopback_detection=False)

    for port in (1, 2):
        on = world.adapter.on_device[port]
        assert (on["spanningTreeEnable"], on["loopbackDetectEnable"]) == (True, False)
        kept = world.ports[port - 1].port_metadata
        assert (kept["stp_enabled"], kept["loopback_detect_enabled"]) == (True, False)


async def test_what_a_request_names_as_changed_is_written(db_session: Any, world: Any) -> None:
    """E571: also when it is what the form starts with, or what FreeSDN has on record."""
    fields = ["stp_config", "flow_control", "enabled"]
    await _patch(db_session, world, 3, **_dialog("ap"), changed_fields=fields)

    change = {"enabled": True, "spanning_tree": True, "flow_control": False}
    assert world.adapter.sent == [("change", 3, change)]
    with pytest.raises(ValueError, match="changed_fields"):
        await _patch(db_session, world, 3, name="ap", changed_fields=["nme"])


@pytest.mark.parametrize(
    ("route", "off", "sent"),
    [
        (sw.set_port_flow_control, {"enabled": False}, ("flow", 2, {"on": False})),
        (
            sw.set_port_bandwidth,
            {"bandwidth_ctrl_type": 0},
            ("bandwidth", 2, {"bandWidthCtrlType": 0}),
        ),
        (
            sw.set_port_storm_control,
            dict.fromkeys(
                ("broadcast_enabled", "multicast_enabled", "unknown_unicast_enabled"), False
            ),
            (
                "storm",
                2,
                {"broadcastEnable": False, "multicastEnable": False, "unknownUnicastEnable": False},
            ),
        ),
    ],
    ids=["flow control", "rate limit", "storm control"],
)
async def test_a_limit_is_switched_off_only_when_the_request_says_so(
    db_session: Any, world: Any, route: Any, off: dict[str, Any], sent: Any
) -> None:
    """E571: the page from before the upgrade sends these three after each save of a port,
    so a new name would also take the port's rate limit and storm control off."""
    model = getattr(sw, inspect.signature(route).parameters["data"].annotation)
    args = {"session": db_session, "_user": world.user}

    with pytest.raises(HTTPException) as refused:
        await route(str(world.device.id), 2, model(**off), **args)
    assert refused.value.status_code == 409 and "confirm_switch_off" in refused.value.detail
    assert world.adapter.sent == []

    await route(str(world.device.id), 2, model(**off, confirm_switch_off=True), **args)
    assert world.adapter.sent == [sent]


#: The routes that write one setting of a port: the fake's name of the write, a request.
_ONE_SETTING: dict[str, tuple[Any, dict[str, Any]]] = {
    "isolation": (sw.set_port_isolation, {"enabled": True}),
    "lldp": (sw.set_port_lldp, {"enabled": True}),
    "loopback": (sw.set_port_loopback_detect, {"enabled": True}),
    "flow": (sw.set_port_flow_control, {"enabled": True}),
    "speed": (sw.set_port_speed_duplex, {"speed": "3G"}),
    "bandwidth": (sw.set_port_bandwidth, {"egress_rate": 512}),
    "storm": (sw.set_port_storm_control, {"broadcast_enabled": True}),
}


async def _one_setting(db_session: Any, w: Any, name: str) -> Any:
    route, body = _ONE_SETTING[name]
    model = getattr(sw, inspect.signature(route).parameters["data"].annotation)
    return await route(str(w.device.id), 2, model(**body), session=db_session, _user=w.user)


@pytest.mark.parametrize("name", _ONE_SETTING)
@pytest.mark.parametrize(
    ("code", "status"),
    [("CONFLICT", 409), ("INVALID_CONFIG", 400), ("NOT_SUPPORTED", 501)],
)
async def test_one_setting_the_switch_refuses_is_an_error_with_its_reason(
    db_session: Any, world: Any, name: str, code: str, status: int
) -> None:
    """E590: a 200 with "success: false", mostly without a reason, and the page said saved."""
    world.adapter.answers[name] = AdapterResult.fail("port 2 is in a LAG", error_code=code)

    with pytest.raises(HTTPException) as refused:
        await _one_setting(db_session, world, name)

    assert refused.value.status_code == status
    assert "port 2 is in a LAG" in str(refused.value.detail)

    del world.adapter.answers[name]
    assert (await _one_setting(db_session, world, name))["success"] is True


@pytest.mark.parametrize("name", _ONE_SETTING)
async def test_one_setting_the_switch_did_not_keep_is_an_error(
    db_session: Any, world: Any, name: str
) -> None:
    """E590: answered 502 with the adapter's words, not 200."""
    world.adapter.answers[name] = AdapterResult.fail(
        "the controller did not keep it", error_code="PORT_UPDATE_FAILED"
    )

    with pytest.raises(AdapterError, match="did not keep it"):
        await _one_setting(db_session, world, name)


@pytest.mark.parametrize("name", _ONE_SETTING)
async def test_one_setting_marks_the_port_it_failed_on_half_way(
    db_session: Any, world: Any, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E459: as the port dialog does. A refusal that sent nothing leaves no mark; a write
    without a known end, or a connection lost during it, does."""
    port = world.ports[1]

    async def marked() -> list[bool]:
        with pytest.raises((AdapterError, HTTPException)):
            await _one_setting(db_session, world, name)
        await db_session.rollback()
        for row in (world.device, *world.ports):
            await db_session.refresh(row)
        found = [sw._port_to_out(p).uncertain for p in world.ports]
        port.port_metadata = {**port.port_metadata, "uncertain": False}
        await db_session.commit()
        return found

    def lost(*_args: Any) -> AdapterResult:
        raise OSError("the connection was lost")

    world.adapter.answers[name] = AdapterResult.fail("in a LAG", error_code="CONFLICT")
    refused = await marked()
    world.adapter.answers[name] = AdapterResult.fail("no answer", error_code="OUTCOME_UNKNOWN")
    unknown = await marked()
    monkeypatch.setattr(world.adapter, "_take", lost)
    broken = await marked()

    assert refused == [False, False, False]
    assert unknown == broken == [False, True, False]


@pytest.mark.parametrize("name", _ONE_SETTING)
async def test_one_setting_on_a_vendor_without_it_says_so(
    db_session: Any, world: Any, name: str
) -> None:
    """E590: a UniFi switch answered 502 "Controller error"; nothing was wrong with it."""
    world.adapter = _OfflineUniFi(host="192.0.2.31", username="u", password="p")

    with pytest.raises(HTTPException) as refused:
        await _one_setting(db_session, world, name)

    assert refused.value.status_code == 501
    assert "Make the change on the controller" in refused.value.detail


async def test_a_port_change_the_switch_refused_is_not_recorded(
    db_session: Any, world: Any
) -> None:
    """E459: nothing of it stays in FreeSDN's record."""
    world.adapter.answers["change:3"] = AdapterResult.fail("port is busy")

    with pytest.raises(AdapterError, match="port is busy"):
        await _patch(db_session, world, 3, vlan_config={"native_vlan": 10, "tagged_vlans": [20]})

    await db_session.rollback()
    await db_session.refresh(world.ports[2])
    assert world.ports[2].vlan_id == 1
    assert world.ports[2].port_metadata["tagged_vlans"] == []


async def test_a_rate_or_storm_limit_sends_only_its_own_fields(db_session: Any, world: Any) -> None:
    """E376: a request for one direction switched the limit's type to "off" with it."""
    args = {"session": db_session, "_user": world.user}
    ident = str(world.device.id)

    await sw.set_port_bandwidth(ident, 2, sw.BandwidthControlIn(egress_rate=512), **args)
    nothing = await sw.set_port_bandwidth(ident, 2, sw.BandwidthControlIn(), **args)
    storm = await sw.set_port_storm_control(ident, 2, sw.StormControlIn(), **args)

    assert world.adapter.sent == [("bandwidth", 2, {"bandCtrl": {"egressRate": 512}})]
    assert "nothing was sent" in nothing["message"] and "nothing was sent" in storm["message"]


# ── E377: a profile is written to the switch, or refused ─────────────────────


async def _profile(db_session: Any, w: Any, **values: Any) -> PortProfile:
    profile = PortProfile(name="desk", site_id=w.site.id, **values)
    db_session.add(profile)
    await db_session.commit()
    return profile


async def _apply(
    db_session: Any, w: Any, profile: PortProfile, *ports: DevicePort, **more: Any
) -> Any:
    ids = [str(p.id) for p in ports]
    return await sw.apply_profile(
        str(w.device.id),
        sw.ApplyProfileIn(profile_id=str(profile.id), port_ids=ids, **more),
        session=db_session,
        _user=w.user,
    )


async def test_apply_profile_writes_the_ports_on_the_switch(db_session: Any, world: Any) -> None:
    """E377: only FreeSDN's record changed, and the page said "applied"."""
    profile = await _profile(
        db_session, world, native_vlan=10, tagged_vlans=[20], poe_enabled=False, stp_enabled=True
    )

    out = await _apply(
        db_session, world, profile, world.ports[0], world.ports[2], confirm_switch_off=True
    )

    vlans = {
        "native_network_id": "net-ten",
        "tagged_network_ids": ["net-twenty"],
        "spanning_tree": True,
    }
    assert world.adapter.sent == [
        ("change", 1, {**vlans, "poe_enabled": False}),
        ("change", 3, vlans),  # no PoE on this port, so none is written
    ]
    assert out == {"success": True, "ports_updated": 2}
    assert [p.vlan_id for p in world.ports] == [10, 1, 10]
    assert world.ports[0].is_poe_enabled is False
    await db_session.refresh(world.ports[0])
    saved = world.ports[0].port_metadata
    assert (saved["tagged_vlans"], saved["vlan_mode"]) == ([20], "trunk")
    assert saved["stp_enabled"] is True


async def test_a_profile_does_not_switch_poe_or_spanning_tree_off_unasked(
    db_session: Any, world: Any
) -> None:
    """E377: the profile dialog starts with both off and always stores them, so a "VLAN 20"
    profile made for its VLAN took the power off access points and phones and the loop
    protection off the switch."""
    profile = await _profile(
        db_session, world, native_vlan=20, poe_enabled=False, stp_enabled=False
    )

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, world, profile, *world.ports)

    assert refused.value.status_code == 409
    assert "PoE off on port 1, 2 and spanning tree off on port 1, 2, 3" in refused.value.detail
    assert world.adapter.sent == []
    for port in world.ports:
        await db_session.refresh(port)
    assert [p.vlan_id for p in world.ports] == [1, 1, 1]
    assert world.ports[0].is_poe_enabled is True

    out = await _apply(db_session, world, profile, world.ports[0], confirm_switch_off=True)

    assert out["success"] is True
    assert world.adapter.sent == [
        (
            "change",
            1,
            {"native_network_id": "net-twenty", "spanning_tree": False, "poe_enabled": False},
        ),
    ]


async def test_a_profile_without_a_say_in_poe_and_spanning_tree_leaves_them(
    db_session: Any, world: Any
) -> None:
    """E377: null is "leave as it is", and a PoE off is no question on ports without PoE."""
    vlan_only = await _profile(db_session, world, native_vlan=20)
    no_poe = await _profile(db_session, world, native_vlan=10, poe_enabled=False)

    await _apply(db_session, world, vlan_only, world.ports[0])
    await _apply(db_session, world, no_poe, world.ports[2])

    assert world.adapter.sent == [
        ("change", 1, {"native_network_id": "net-twenty"}),
        ("change", 3, {"native_network_id": "net-ten"}),
    ]


async def test_a_profile_of_poe_alone_has_nothing_for_a_port_without_it(
    db_session: Any, world: Any
) -> None:
    """E377: it was answered as applied to that port."""
    profile = await _profile(db_session, world, poe_enabled=True)

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, world, profile, world.ports[2])
    out = await _apply(db_session, world, profile, world.ports[1], world.ports[2])

    assert refused.value.status_code == 422 and "no setting" in refused.value.detail
    assert out["ports_updated"] == 1
    assert world.adapter.sent == [("change", 2, {"poe_enabled": True})]


@pytest.mark.parametrize(
    ("values", "ids"),
    [
        ({"tagged_vlans": [20]}, {"native_network_id": "net-unknown"}),
        ({"native_vlan": 10}, {"tagged_network_ids": ["net-twenty", "net-unknown"]}),
        ({"native_vlan": 10}, {"voice_network_id": "net-unknown"}),
    ],
)
async def test_a_profile_with_a_network_freesdn_does_not_know_is_refused(
    db_session: Any, world: Any, values: dict[str, Any], ids: dict[str, Any]
) -> None:
    """E384: an imported profile was applied without that network and reported done."""
    profile = await _profile(db_session, world, profile_metadata=ids, **values)

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, world, profile, world.ports[0])

    assert refused.value.status_code == 422 and "Run a sync first" in refused.value.detail
    assert world.adapter.sent == []


async def test_apply_profile_in_read_only_mode_changes_nothing(db_session: Any, world: Any) -> None:
    """E377: read-only mode was not asked, and the record changed."""
    profile = await _profile(db_session, world, native_vlan=10)
    world.mode["read_only"] = True

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, world, profile, world.ports[0])

    assert refused.value.status_code == 403
    assert world.adapter.sent == [] and world.ports[0].vlan_id == 1


@pytest.mark.parametrize(
    ("values", "status", "words"),
    [
        ({"native_vlan": 30}, 422, "no network for VLAN 30"),
        ({"native_vlan": 10, "voice_vlan": 30}, 422, "no network for VLAN 30"),
        ({"tagged_vlans": None}, 422, "no setting"),
    ],
)
async def test_a_profile_that_cannot_be_written_whole_is_refused(
    db_session: Any, world: Any, values: dict[str, Any], status: int, words: str
) -> None:
    """E377: refused before anything is sent, not half applied."""
    profile = await _profile(db_session, world, **values)

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, world, profile, world.ports[0])

    assert refused.value.status_code == status and words in str(refused.value.detail)
    assert world.adapter.sent == []


async def test_a_profiles_voice_vlan_is_written_as_its_network(db_session: Any, world: Any) -> None:
    """E377: every profile with a voice VLAN was refused. A profile without one says nothing
    about it, so what the port has stays."""
    phones = await _profile(db_session, world, native_vlan=10, voice_vlan=20)
    desk = await _profile(db_session, world, native_vlan=20)

    await _apply(db_session, world, phones, world.ports[0])
    await _apply(db_session, world, desk, world.ports[0])

    both = {"native_network_id": "net-ten", "voice_network_id": "net-twenty"}
    assert world.adapter.sent == [
        ("change", 1, both),
        ("change", 1, {"native_network_id": "net-twenty"}),
    ]
    assert world.adapter.on_device[1]["voiceNetworkId"] == "net-twenty"
    await db_session.refresh(world.ports[0])
    saved = world.ports[0].port_metadata
    assert (saved["voice_vlan_enabled"], saved["voice_vlan_id"]) == (True, "net-twenty")


async def test_a_voice_vlan_the_firmware_has_no_field_for_is_refused_with_the_reason(
    db_session: Any, world: Any
) -> None:
    """E377: on Omada 5.15 a port's VLANs come from the controller's own profile."""
    world.adapter = _Switch(port_vlans=False)
    profile = await _profile(db_session, world, voice_vlan=20, stp_enabled=True)

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, world, profile, world.ports[0])

    assert refused.value.status_code == 409
    assert "no VLANs of its own" in str(refused.value.detail)
    assert world.adapter.on_device[1]["spanningTreeEnable"] is False
    await db_session.refresh(world.ports[0])
    assert "voice_vlan_id" not in world.ports[0].port_metadata


async def test_an_imported_profile_that_allows_all_vlans_is_applied_as_that(
    db_session: Any, world: Any
) -> None:
    """E384: it has no list, so it was applied with an empty one, or with its native VLAN
    alone, and answered as applied. It is known by its setting, not by its name."""
    imported = {"external_id": "prof-1", "native_vlan": 10, "stp_enabled": True}
    everything = await _profile(
        db_session, world, **imported, profile_metadata={"tagged_mode": "all"}
    )
    none = await _profile(
        db_session,
        world,
        **{**imported, "external_id": "prof-2"},
        tagged_vlans=[],
        profile_metadata={"tagged_mode": "none"},
    )

    await _apply(db_session, world, everything, world.ports[0])
    await _apply(db_session, world, none, world.ports[1])

    common = {"native_network_id": "net-ten", "spanning_tree": True}
    assert world.adapter.sent == [
        ("change", 1, {**common, "tagged_network_ids": "all"}),
        ("change", 2, {**common, "tagged_network_ids": []}),
    ]
    assert sw._tagged_mode(world.ports[0]) == "all"


@pytest.mark.parametrize(
    "known",
    [
        {"tagged_vlans": [], "profile_metadata": {"name": "All"}},  # imported by an older FreeSDN
        {"tagged_vlans": None, "profile_metadata": {"tagged_mode": None}},
    ],
)
async def test_an_imported_profile_with_unknown_tagged_vlans_is_refused(
    db_session: Any, world: Any, known: dict[str, Any]
) -> None:
    """E384: a guess takes a trunk's VLANs off, or leaves them out and says applied."""
    profile = await _profile(db_session, world, external_id="prof-1", native_vlan=10, **known)

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, world, profile, world.ports[0])

    assert refused.value.status_code == 422 and "Run a sync first" in refused.value.detail
    assert world.adapter.sent == []


@pytest.mark.parametrize("values", [{"native_vlan": 10}, {"voice_vlan": 99}])
async def test_a_vendor_without_profile_writes_is_refused(
    db_session: Any, world: Any, values: dict[str, int]
) -> None:
    """E377: the UniFi adapter has no such write, whether or not it has the VLAN."""
    world.adapter = _OfflineUniFi(host="192.0.2.31", username="u", password="p")
    profile = await _profile(db_session, world, **values)

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, world, profile, world.ports[0])

    assert refused.value.status_code == 501
    assert world.ports[0].vlan_id == 1


async def test_a_profile_that_stops_half_way_says_how_far_it_got(
    db_session: Any, world: Any
) -> None:
    """E377: what reached the switch is recorded, and the answer names it."""
    world.adapter.answers["change:2"] = AdapterResult.fail("port is busy")
    profile = await _profile(db_session, world, native_vlan=10, poe_enabled=True)

    with pytest.raises(HTTPException) as failed:
        await _apply(db_session, world, profile, world.ports[0], world.ports[1])

    assert failed.value.status_code == 502
    assert "written to port 1, and port 2 failed: port is busy" in str(failed.value.detail)
    for port in world.ports[:2]:
        await db_session.refresh(port)
    assert [p.vlan_id for p in world.ports[:2]] == [10, 1]


# ── E378: the VLAN matrix ────────────────────────────────────────────────────


async def _matrix(db_session: Any, w: Any, *assignments: Any) -> Any:
    """The matrix as today's page sends it: each row names what it changes."""
    rows = [
        {"changed_fields": [name for name in row if name != "port_index"], **row}
        if isinstance(row, dict)
        else row
        for row in assignments
    ]
    return await sw.bulk_vlan_port_assignment(
        str(w.device.id),
        sw.BulkVlanAssignmentIn(assignments=rows),
        session=db_session,
        _user=w.user,
    )


async def test_the_vlan_matrix_sends_the_controllers_network_ids(
    db_session: Any, world: Any
) -> None:
    """E378: VLAN numbers went out under names the controller does not read, an empty list
    of tagged VLANs was dropped, and a list left out was sent as empty."""
    out = await _matrix(
        db_session,
        world,
        {"port_index": 1, "native_vlan": 10, "tagged_vlans": [20]},
        {"port_index": 2, "tagged_vlans": []},
        {"port_index": 3, "native_vlan": 20},
    )

    assert world.adapter.sent == [
        ("change", 1, {"native_network_id": "net-ten", "tagged_network_ids": ["net-twenty"]}),
        ("change", 2, {"tagged_network_ids": []}),
        ("change", 3, {"native_network_id": "net-twenty"}),
    ]
    assert out["succeeded"] == 3


async def test_the_vlan_matrix_refuses_a_vlan_the_controller_does_not_have(
    db_session: Any, world: Any
) -> None:
    """E378: known before anything is sent."""
    with pytest.raises(HTTPException) as refused:
        await _matrix(
            db_session,
            world,
            {"port_index": 1, "native_vlan": 10},
            {"port_index": 2, "native_vlan": 99},
        )

    assert refused.value.status_code == 422 and "VLAN 99" in str(refused.value.detail)
    assert world.adapter.sent == []


async def test_the_vlan_matrix_answers_read_only_mode(db_session: Any, world: Any) -> None:
    """E378: the refusal was one port's error inside a 200, and the page said updated."""
    world.mode["read_only"] = True

    with pytest.raises(HTTPException) as refused:
        await _matrix(db_session, world, {"port_index": 1, "native_vlan": 10})

    assert refused.value.status_code == 403 and world.adapter.sent == []


async def test_the_vlan_matrix_is_an_error_when_no_port_was_written(
    db_session: Any, world: Any
) -> None:
    """E378: a 200 with every port failed; one port written is still a 200 with the rest
    named, now with the controller's words."""
    world.adapter.answers["change:2"] = AdapterResult.fail("port is a LAG member")

    with pytest.raises(AdapterError, match="LAG member"):  # answered 502
        await _matrix(db_session, world, {"port_index": 2, "native_vlan": 10})
    out = await _matrix(
        db_session,
        world,
        {"port_index": 1, "native_vlan": 10},
        {"port_index": 2, "native_vlan": 10},
    )

    assert (out["succeeded"], out["failed"]) == (1, 1)
    assert "LAG member" in out["results"][1]["error"]
    assert out["success"] is False  # "true" with a port that has the old VLAN


@pytest.mark.parametrize("failure", ["result", "exception"])
async def test_the_vlan_matrix_records_each_port_the_switch_took(
    db_session: Any, world: Any, failure: str
) -> None:
    """E378: the page sends a port's whole state from FreeSDN's record, which kept the old
    VLANs: a second edit before the next sync put them back on the switch."""
    if failure == "result":
        world.adapter.answers["change:1"] = AdapterResult.fail("port is busy")
    else:
        take = world.adapter._take

        def _fails(name: str, port: int, config: dict[str, Any]) -> AdapterResult:
            if port == 1:
                raise AdapterError("connection lost")
            return take(name, port, config)

        world.adapter._take = _fails

    out = await _matrix(
        db_session,
        world,
        {"port_index": 1, "native_vlan": 10, "tagged_vlans": [20]},
        {"port_index": 2, "native_vlan": 10, "tagged_vlans": [20]},
    )

    assert [(r["port"], r["success"]) for r in out["results"]] == [(1, False), (2, True)]
    await db_session.rollback()  # what is not committed is not saved
    for port in world.ports[:2]:
        await db_session.refresh(port)
    shown = [sw._port_to_out(p).vlan_config for p in world.ports[:2]]
    assert [(v.mode, v.native_vlan, v.tagged_vlans) for v in shown if v] == [
        ("access", 1, []),
        ("trunk", 10, [20]),
    ]


async def _trunks_with_more(db_session: Any, w: Any) -> None:
    """Ports with other tagged VLANs than FreeSDN can list, as a sync leaves them: one that
    allows all, one with an id without its VLAN, and one it learned nothing about."""
    every: dict[str, Any] = {"tagged_mode": "all", "tagged_vlans": [], "tagged_network_ids": []}
    ids = ["net-twenty", "net-x"]
    half = {"tagged_mode": "list", "tagged_vlans": [20], "tagged_network_ids": ids}
    for port, known in zip(w.ports, (every, half, {**every, "tagged_mode": None}), strict=True):
        port.port_metadata = {**port.port_metadata, **known}
    await db_session.commit()


async def test_a_native_vlan_edit_keeps_the_trunk_freesdn_does_not_know(
    db_session: Any, world: Any
) -> None:
    """E378: the page sent the tagged list it was shown too, and the one of such a trunk is
    empty or short: a new native VLAN took all other VLANs off the port."""
    await _trunks_with_more(db_session, world)
    shown = {"native_vlan": 10, "tagged_vlans": [], "changed_fields": ["native_vlan"]}

    await _matrix(db_session, world, *({"port_index": n, **shown} for n in (1, 2, 3)))
    await _patch(db_session, world, 1, vlan_config={"native_vlan": 20})

    assert world.adapter.sent == [
        *(("change", n, {"native_network_id": "net-ten"}) for n in (1, 2, 3)),
        ("change", 1, {"native_network_id": "net-twenty"}),
    ]


@pytest.mark.parametrize(
    ("port", "why"),
    [
        (1, "carries all VLANs tagged"),
        (2, "does not know all tagged VLANs"),
        (3, "does not know all tagged VLANs"),
    ],
)
async def test_a_tagged_edit_of_a_trunk_freesdn_does_not_know_is_refused(
    db_session: Any, world: Any, port: int, why: str
) -> None:
    """E378, E571: a port that allows all was on record as an access port without tagged
    VLANs, unless its profile was called "All", and one VLAN more took off all others."""
    await _trunks_with_more(db_session, world)
    known = DevicePort(
        device_id=world.device.id, port_number=4, port_metadata={"tagged_mode": "none"}
    )
    db_session.add(known)
    await db_session.commit()
    rows = [{"port_index": n, "tagged_vlans": [10, 20]} for n in (port, 4)]

    out = await _matrix(db_session, world, *rows)
    asked = [
        _matrix(db_session, world, rows[0]),
        _patch(db_session, world, port, vlan_config={"tagged_vlans": [20]}),
        _patch(db_session, world, port, vlan_config={"tagged_vlans": []}),
    ]
    answers = [next(r["error"] for r in out["results"] if not r["success"])]
    for request in asked:
        with pytest.raises(HTTPException) as refused:
            await request
        assert refused.value.status_code == 409
        answers.append(refused.value.detail)

    assert all(why in answer and "Nothing was sent" in answer for answer in answers)
    change = {"tagged_network_ids": ["net-ten", "net-twenty"]}
    assert world.adapter.sent == [("change", 4, change)]  # the other port of the request


async def test_a_matrix_that_lost_the_controller_says_that(db_session: Any, world: Any) -> None:
    """E378: with another port refused before, that one's reason was the answer, as a 502."""

    class _Lost(_Switch):
        async def change_switch_port(self, _mac: str, port: int, change: Any) -> AdapterResult:
            raise AdapterError("the connection was lost")

    world.adapter = _Lost()
    world.ports[0].port_metadata = {"vlan_mode": "trunk"}  # its tagged VLANs are not known
    await db_session.commit()
    rows = [{"port_index": n, "tagged_vlans": [20]} for n in (1, 2)]

    with pytest.raises(AdapterError, match="^the connection was lost$"):  # a 502
        await _matrix(db_session, world, *rows)


async def test_a_port_carries_all_vlans_when_that_is_asked(db_session: Any, world: Any) -> None:
    """E571: "all" could neither be seen nor sent. Access takes all of them off again, which
    is asked for and no edit of a list; and that is no trunk any more."""
    await _patch(db_session, world, 1, vlan_config={"mode": "trunk", "tagged_vlans": "all"})
    await _matrix(db_session, world, {"port_index": 2, "tagged_vlans": "all"})

    shown = [sw._port_to_out(p).vlan_config for p in world.ports]
    assert [(v.mode, v.tagged_vlans, v.tagged_mode) for v in shown if v] == [
        ("trunk", [], "all"),
        ("trunk", [], "all"),
        ("access", [], "none"),
    ]
    await _patch(db_session, world, 1, vlan_config={"mode": "access"})
    with pytest.raises(HTTPException) as refused:
        await _patch(db_session, world, 1, vlan_config={"mode": "trunk"})

    assert refused.value.status_code == 422 and "a list of them" in refused.value.detail
    assert world.adapter.sent == [
        ("change", 1, {"tagged_network_ids": "all"}),
        ("change", 2, {"tagged_network_ids": "all"}),
        ("change", 1, {"tagged_network_ids": []}),
    ]
    after = sw._port_to_out(world.ports[0]).vlan_config
    assert after is not None and (after.mode, after.tagged_mode) == ("access", "none")


async def test_a_sync_takes_a_ports_mode_from_what_it_tags(db_session: Any, world: Any) -> None:
    """E378: an access port whose profile is called "All" was a trunk again after the next
    sync, and its VLANs could not be edited. The sync also takes back the doubt of a write
    that failed."""

    class _Ports(_Switch):
        async def get_ports(self, _mac: str) -> list[dict[str, Any]]:
            named_all = {"profile_name": "All", "vlan_mode": "trunk", "tagged_vlans": []}
            return [
                {"port_number": n, "native_vlan": 10, **named_all, "tagged_mode": mode}
                for n, mode in ((1, "none"), (2, "all"), (3, None))
            ]

    world.adapter = _Ports()
    world.ports[0].port_metadata = {**world.ports[0].port_metadata, "uncertain": True}
    await controller_sync._sync_switch_ports(
        db_session, world.adapter, world.ctrl, {SWITCH_MAC: world.device}
    )
    await db_session.commit()

    out = [sw._port_to_out(p) for p in world.ports]
    shown = [p.vlan_config for p in out]
    assert [(v.mode, v.tagged_mode) for v in shown[:2] if v] == [
        ("access", "none"),
        ("trunk", "all"),
    ]
    assert shown[2] is not None and shown[2].tagged_mode is None
    assert out[0].uncertain is False
    await _matrix(db_session, world, {"port_index": 1, "tagged_vlans": [20]})
    assert world.adapter.sent == [("change", 1, {"tagged_network_ids": ["net-twenty"]})]


@pytest.mark.parametrize(
    "row", [{"native_vlan": None}, {}, {"native_vlan": None, "tagged_vlans": []}]
)
async def test_a_matrix_row_without_a_vlan_is_not_done(
    db_session: Any, world: Any, row: dict[str, Any]
) -> None:
    """E378: an empty change went to the switch and counted as done."""
    with pytest.raises(HTTPException) as refused:
        await _matrix(db_session, world, {"port_index": 1, **row})

    assert refused.value.status_code == 409 and world.adapter.sent == []


async def test_a_vlan_is_found_when_the_switch_is_mapped_to_another_site(
    db_session: Any, world: Any
) -> None:
    """E378: a sync keeps the networks under the controller's site, and a site mapping can
    put the switch in another one: every VLAN write was "run a sync first". A network
    read from another site of the controller is not the switch's."""
    other = Site(name="b", slug=uuid4().hex, organization_id=world.site.organization_id)
    db_session.add(other)
    await db_session.flush()
    world.device.site_id = other.id
    world.device.device_metadata = {"_omada_site_id": "omada-b"}
    for vlan, network, read_from in (
        (10, "net-ten-a", "omada-a"),
        (40, "net-forty", "omada-a"),
        (50, "net-fifty", "omada-b"),
    ):
        db_session.add(
            Network(
                name=network,
                vlan_id=vlan,
                external_id=network,
                site_id=world.site.id,
                controller_id=world.ctrl.id,
                network_metadata={"_omada_site_id": read_from},
            )
        )
    await db_session.commit()

    await _matrix(db_session, world, {"port_index": 1, "native_vlan": 50})
    # Of 10 there is one of the other site, and one from before the sync kept the site.
    for vlan in (40, 10):
        with pytest.raises(HTTPException) as refused:
            await _matrix(db_session, world, {"port_index": 1, "native_vlan": vlan})
        assert refused.value.status_code == 422 and "run a sync" in refused.value.detail

    assert world.adapter.sent == [("change", 1, {"native_network_id": "net-fifty"})]


@pytest.mark.parametrize("known_from", ["a device", "the site mapping", "nothing"])
async def test_a_network_that_can_be_another_sites_is_not_written(
    db_session: Any, world: Any, known_from: str
) -> None:
    """E378: a record from before the sync kept a network's site can be of another site of
    the controller, and its id went to this switch. With one site there is no doubt."""
    world.device.device_metadata = {"_omada_site_id": "omada-a"}
    if known_from == "a device":
        db_session.add(
            Device(
                name="ap",
                site_id=world.site.id,
                controller_id=world.ctrl.id,
                device_type="access_point",
                mac_address="AA-BB-CC-00-00-02",
                device_metadata={"_omada_site_id": "omada-b"},
            )
        )
    elif known_from == "the site mapping":
        world.ctrl.site_mappings = {"omada-b": str(world.site.id)}
    await db_session.commit()

    if known_from == "nothing":
        await _matrix(db_session, world, {"port_index": 1, "native_vlan": 10})
        assert world.adapter.sent == [("change", 1, {"native_network_id": "net-ten"})]
        return
    with pytest.raises(HTTPException) as refused:
        await _matrix(db_session, world, {"port_index": 1, "native_vlan": 10})
    assert refused.value.status_code == 422 and world.adapter.sent == []


async def _oui(db_session: Any, w: Any, vlan: int, dry_run: bool = False, **more: int) -> Any:
    """``more``: other makers, by the first digits of their addresses, and their VLAN."""
    makers = {"02005E": vlan, **{prefix.lstrip("_"): v for prefix, v in more.items()}}
    mappings = [sw.OUIVlanMappingIn(oui_prefix=p, vlan_id=v) for p, v in makers.items()]
    return await sw.apply_oui_vlan_assignment(
        str(w.device.id),
        sw.OUIVlanApplyIn(mappings=mappings, dry_run=dry_run),
        session=db_session,
        _user=w.user,
    )


async def _cli(db_session: Any, w: Any, *ports: int, **config: Any) -> Any:
    return await sw.apply_cli_profile(
        str(w.device.id),
        sw.CLIProfileIn(name="desk", port_indices=list(ports), config=config),
        session=db_session,
        _user=w.user,
    )


async def test_a_vendor_without_vlan_writes_says_so_before_it_asks_for_a_sync(
    db_session: Any, world: Any
) -> None:
    """E378: a VLAN not on record was "run a sync first" on UniFi, where it cannot help."""

    class _UniFi(_OfflineUniFi):
        async def get_clients(self) -> Any:
            return [{"mac": "02:00:5E:00:00:07", "switch_mac": SWITCH_MAC, "switch_port": 3}]

    world.adapter = _UniFi(host="192.0.2.31", username="u", password="p")
    profile = await _profile(db_session, world, native_vlan=99)
    asked = [
        _matrix(db_session, world, {"port_index": 1, "native_vlan": 99}),
        _oui(db_session, world, 99),
        _patch(db_session, world, 1, vlan_config={"native_vlan": 99}),
        _apply(db_session, world, profile, world.ports[0]),
        _cli(db_session, world, 1, spanningTreeEnable=True),
        _poe(db_session, world, 1, poe_enabled=False),
    ]

    answers = []
    for request in asked:
        with pytest.raises(HTTPException) as refused:
            await request
        answers.append((refused.value.status_code, "Nothing was sent" in refused.value.detail))
    assert answers == [(501, True)] * 6


async def test_the_oui_mapping_finds_the_switch_whatever_its_mac_looks_like(
    db_session: Any, world: Any
) -> None:
    """E378: the client's switch address was compared as text, so with other separators no
    client matched and the answer was "done" with no change."""
    world.adapter.clients = [
        {"mac": "02:00:5E:00:00:07", "switch_mac": "aa:bb:cc:00:00:01", "switch_port": 3},
        {"mac": "02:00:5E:00:00:08", "switch_mac": "aa:bb:cc:00:00:99", "switch_port": 2},
    ]

    out = await _oui(db_session, world, 20)

    assert world.adapter.sent == [("change", 3, {"native_network_id": "net-twenty"})]
    assert out["applied"] == 1
    await db_session.rollback()
    await db_session.refresh(world.ports[2])
    assert world.ports[2].vlan_id == 20  # the matrix would have put the old one back


async def test_two_clients_of_one_port_with_different_vlans_are_not_guessed(
    db_session: Any, world: Any
) -> None:
    """E378: behind a small switch the last client of the list won, and all of them were
    listed as changed."""
    camera = {"mac": "02:00:5E:00:00:07", "name": "camera", "switch_mac": SWITCH_MAC}
    phone = {"mac": "02:00:AA:00:00:08", "name": "phone", "switch_mac": SWITCH_MAC}
    world.adapter.clients = [
        {**camera, "switch_port": 1},
        {**phone, "switch_port": 1},
        {**phone, "switch_port": 2},
        {**camera, "switch_port": 3},
    ]
    world.adapter.answers["change:3"] = AdapterResult.fail("port is in a LAG")

    planned = await _oui(db_session, world, 10, dry_run=True, _0200AA=20)
    out = await _oui(db_session, world, 10, _0200AA=20)
    world.adapter.clients = world.adapter.clients[:2]
    with pytest.raises(HTTPException) as nothing:
        await _oui(db_session, world, 10, _0200AA=20)

    assert [port for _name, port, _change in world.adapter.sent] == [2, 3]
    assert [c["port"] for c in planned["changes"]] == [2, 3]
    assert [(c["port"], c["name"]) for c in out["changes"]] == [(2, "phone")]
    assert (out["success"], out["applied"]) == (False, 1)
    refused = [r["error"] for r in (*planned["results"], *out["results"]) if r["port"] == 1]
    assert len(refused) == 2 and nothing.value.status_code == 409
    for error in (*refused, str(nothing.value.detail)):
        assert "camera (02:00:5E:00:00:07, VLAN 10)" in error
        assert "phone (02:00:AA:00:00:08, VLAN 20)" in error


# ── E571: a port change that reaches the switch ──────────────────────────────


def _clients(*ports: int) -> list[dict[str, Any]]:
    """A client of the mapped maker on each port, as the controller lists them."""
    return [
        {"mac": f"02:00:5E:00:01:{i:02X}", "switch_mac": SWITCH_MAC, "switch_port": port}
        for i, port in enumerate(ports)
    ]


async def test_what_a_page_changes_is_changed_on_the_switch(db_session: Any, world: Any) -> None:
    """E571: every page wrote in a form no controller reads. It answered "Success", nothing
    changed, and the change was shown and stored as done. The rest of a port stays."""
    adapter = world.adapter
    adapter.clients = _clients(1, 1)

    def on(port: int, *names: str) -> tuple[Any, ...]:
        return tuple(adapter.on_device[port][name] for name in names)

    first = {"name": "uplink", "enabled": False, "speed": "1G", "duplex": "full"}
    await _patch(db_session, world, 2, **first, changed_fields=list(first))
    assert on(2, "name", "disable", "linkSpeed", "poe") == ("uplink", True, 3, 1)
    await _matrix(db_session, world, {"port_index": 2, "native_vlan": 10, "tagged_vlans": [20]})
    assert on(2, "nativeNetworkId", "networkTagsSetting") == ("net-ten", 2)
    assert on(2, "tagNetworkIds", "name", "disable") == (["net-twenty"], "uplink", True)
    await _poe(db_session, world, 2, poe_enabled=False)
    await _poe_bulk(db_session, world, 1, poe_enabled=False)
    assert on(2, "poe", "nativeNetworkId") == (0, "net-ten") and on(1, "poe") == (0,)
    await _cli(db_session, world, 1, 2, lldpMedEnable=True, portIsolationEnable=True)
    for port in (1, 2):
        assert on(port, "lldpMedEnable", "portIsolationEnable") == (True, True)
    await _oui(db_session, world, 20)
    assert on(1, "nativeNetworkId", "poe") == ("net-twenty", 0)
    profile = await _profile(db_session, world, native_vlan=10, poe_enabled=True, stp_enabled=True)
    await _apply(db_session, world, profile, world.ports[0])
    assert on(1, "nativeNetworkId", "poe", "spanningTreeEnable") == ("net-ten", 1, True)
    assert on(3, *_BLANK) == tuple({**_BLANK, "name": "Port3"}.values())
    # One write for each port of a request, two clients behind one port included.
    assert [port for _name, port, _change in adapter.sent] == [2, 2, 2, 1, 1, 2, 1, 1]


@pytest.mark.parametrize(
    ("asked", "words"),
    [
        ({"mtu": 9000}, "MTU"),
        ({"mtu": 1500}, "MTU"),
        ({"stp_config": {"mode": "mstp"}}, "spanning tree mode"),
        ({"stp_config": {"guard": "root"}}, "spanning tree guard"),
        ({"stp_config": {"bpdu_filter": True, "bpdu_guard": True}}, "BPDU filter or BPDU guard"),
        ({"security_config": {"enabled": True, "mac_limit": 3}}, "MAC limit"),
        (
            {"security_config": {"enabled": True, "violation_action": "shutdown"}},
            "violation action",
        ),
    ],
)
async def test_a_port_setting_without_a_write_is_refused(
    db_session: Any, world: Any, asked: dict[str, Any], words: str
) -> None:
    """E571: a port of the controller has no such field, and it was shown as saved."""
    with pytest.raises(HTTPException) as refused:
        await _patch(db_session, world, 3, name="ap", **asked)

    assert refused.value.status_code == 501 and f"the {words} of" in refused.value.detail
    assert world.adapter.sent == []
    await db_session.refresh(world.ports[2])
    assert world.ports[2].name is None


async def test_a_port_setting_that_is_only_sent_back_is_no_change(
    db_session: Any, world: Any
) -> None:
    """E571: a port whose record has such a setting can still be saved, with what was
    shown or with what the dialog starts with."""
    kept = {"stp_enabled": True, "stpMode": "mstp", "bpduGuard": True}
    world.ports[2].port_metadata = {**world.ports[2].port_metadata, **kept}
    await db_session.commit()
    shown = {"enabled": True, "mode": "mstp", "bpdu_guard": True}

    await _patch(db_session, world, 3, stp_config=shown)
    await _patch(db_session, world, 3, stp_config=_dialog("ap")["stp_config"])

    assert world.adapter.sent == [("change", 3, {"spanning_tree": True})] * 2


@pytest.mark.parametrize(
    ("security", "dot1x"),
    [
        ({"dot1x_enabled": True}, 2),
        ({"dot1x_enabled": True, "dot1x_mode": "force_auth"}, 1),
        ({"dot1x_enabled": True, "dot1x_mode": "force_unauth"}, 0),
        ({"dot1x_enabled": True, "dot1x_mode": "disable"}, 1),
        ({"dot1x_enabled": False}, 1),
    ],
)
async def test_802_1x_is_written_as_the_controller_counts_it(
    db_session: Any, world: Any, security: dict[str, Any], dot1x: int
) -> None:
    """E571: "off" went out as 0, which is a port that lets nobody through, and "auto" as
    the number of a port open to all."""
    asked = {"security_config": {"enabled": True, **security}}
    await _patch(db_session, world, 1, **asked, changed_fields=["security_config"])

    assert world.adapter.sent == [("change", 1, {"dot1x": dot1x})]


@pytest.mark.parametrize("asked", [{"speed": "3G"}, {"speed": "fast"}, {"duplex": "both"}])
async def test_a_speed_no_port_has_is_refused(
    db_session: Any, world: Any, asked: dict[str, Any]
) -> None:
    """E571: the text went out where the controller takes a number."""
    with pytest.raises(HTTPException) as refused:
        await _patch(db_session, world, 1, **asked)

    assert refused.value.status_code == 422 and world.adapter.sent == []


async def test_a_controller_without_vlans_on_its_ports_says_so(db_session: Any, world: Any) -> None:
    """E571: Omada 5.15 has them in the port's profile only. Its adapter's reason is the
    page's answer, and nothing of the request was written or recorded."""
    world.adapter = _Switch(port_vlans=False)
    world.adapter.clients = _clients(1, 2)
    untouched = {n: dict(port) for n, port in world.adapter.on_device.items()}
    profile = await _profile(db_session, world, native_vlan=10, poe_enabled=True)
    ports = list(world.ports)
    rows = [{"port_index": n, "native_vlan": 10} for n in (1, 2, 3)]

    for request in (
        _matrix(db_session, world, *rows),
        _oui(db_session, world, 10),
        _apply(db_session, world, profile, *ports),
        _patch(db_session, world, 1, name="ap", vlan_config={"native_vlan": 10}),
    ):
        with pytest.raises(HTTPException) as refused:
            await request
        assert refused.value.status_code == 409
        assert "no VLANs of its own" in str(refused.value.detail)

    assert world.adapter.on_device == untouched
    await db_session.rollback()
    for port in ports:
        await db_session.refresh(port)
    assert [(p.vlan_id, p.name) for p in ports] == [(1, None)] * 3
    await db_session.refresh(world.device)
    await _patch(db_session, world, 1, name="ap")  # its other settings are written
    assert world.adapter.on_device[1]["name"] == "ap"


async def test_a_batch_with_a_failed_port_is_not_a_success(db_session: Any, world: Any) -> None:
    """E571: the OUI mapping always answered "success", a CLI profile with one port of
    many. Both say now which port failed and why, as the VLAN matrix does."""
    world.adapter.answers["change:2"] = AdapterResult.fail("port is a LAG member")
    world.adapter.clients = _clients(1, 2)

    mapped = await _oui(db_session, world, 20)
    profile = await _cli(db_session, world, 1, 2, flowControlEnable=True)

    for out in (mapped, profile):
        assert out["success"] is False
        assert [(r["port"], r["success"]) for r in out["results"]] == [(1, True), (2, False)]
        assert "LAG member" in out["results"][1]["error"]
    assert (mapped["applied"], profile["succeeded"], profile["failed"]) == (1, 1, 1)
    assert (await _cli(db_session, world, 1, flowControlEnable=True))["success"] is True


@pytest.mark.parametrize(
    "config", [{"spaningTreeEnable": True}, {"nativeNetworkId": "x"}, {"flowControlEnable": 1}, {}]
)
async def test_a_cli_profile_with_a_name_nobody_reads_is_refused(
    db_session: Any, world: Any, config: dict[str, Any]
) -> None:
    """E571: the controller drops it and answers "Success"."""
    with pytest.raises(HTTPException) as refused:
        await _cli(db_session, world, 1, **config)

    assert refused.value.status_code == 422 and world.adapter.sent == []
    assert all(name in refused.value.detail for name in config)


# ── E379: "not supported" is not data ────────────────────────────────────────


@pytest.fixture
def unifi(world: Any) -> Any:
    world.adapter = _OfflineUniFi(host="192.0.2.31", username="u", password="p")
    return world


@pytest.mark.parametrize(
    "read",
    [
        sw.get_stp_config,
        sw.get_acl_rules,
        sw.get_igmp_config,
        sw.get_static_routes,
        sw.get_dhcp_config,
        sw.get_dhcp_snooping_config,
        sw.get_qos_config,
        sw.get_switch_poe_schedules,
    ],
    ids=lambda f: f.__name__,
)
async def test_a_switch_read_the_vendor_lacks_is_501(
    db_session: Any, unifi: Any, read: Callable[..., Awaitable[Any]]
) -> None:
    """E379: the adapter's "not supported" result was answered as the data, so the page
    failed on it."""
    with pytest.raises(HTTPException) as refused:
        await read(str(unifi.device.id), session=db_session, _user=unifi.user)

    assert refused.value.status_code == 501


@pytest.mark.parametrize(
    "read",
    [
        aps.get_ap_clients,
        aps.get_ap_radios,
        aps.get_ap_ssid_overrides,
        aps.get_ap_lan_port,
        aps.get_ap_rf_scan,
    ],
    ids=lambda f: f.__name__,
)
async def test_an_access_point_read_the_vendor_lacks_is_501(
    db_session: Any, unifi: Any, read: Callable[..., Awaitable[Any]]
) -> None:
    """E379: these were 500s."""
    unifi.device.device_type = "access_point"
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await read(str(unifi.device.id), session=db_session, _user=unifi.user)

    assert refused.value.status_code == 501


async def test_pages_with_stored_data_show_it_when_the_vendor_has_no_read(
    db_session: Any, unifi: Any
) -> None:
    """E379: a UniFi access point's page and a switch's client list failed although
    FreeSDN has what they show."""
    db_session.add(
        DeviceClient(
            device_id=unifi.device.id,
            mac_address="02:00:00:00:00:44",
            is_online=True,
            hostname="pc",
        )
    )
    await db_session.commit()
    clients = await sw.get_switch_clients(
        str(unifi.device.id), session=db_session, _user=unifi.user
    )

    unifi.device.device_type = "access_point"
    unifi.device.device_metadata = {"radios": [{"band": "5GHz", "channel": 36}]}
    await db_session.commit()
    ap = await aps.get_access_point(str(unifi.device.id), session=db_session, _user=unifi.user)

    assert [c["hostname"] for c in clients] == ["pc"]
    assert [(r.band, r.channel) for r in ap.radios] == [("5GHz", 36)]


# ── E461: a failed read of an access point is not an empty one ───────────────


class _ApReads(_Switch):
    """The access point reads of a controller; each answers ``answers[name]`` or raises
    it, as the Omada adapter does for a read that failed."""

    def __init__(self, connect: Exception | None = None, **reads: Any) -> None:
        super().__init__()
        self.connect, self.reads = connect, reads

    async def __aenter__(self) -> _ApReads:
        if self.connect:
            raise self.connect
        return self

    def _read(self, name: str) -> Any:
        if isinstance(self.reads.get(name), Exception):
            raise self.reads[name]
        return self.reads.get(name)

    async def get_ap_detail(self, _mac: str) -> Any:
        return self._read("detail")

    async def get_ap_ssid_overrides(self, _mac: str) -> Any:
        return self._read("ssids")

    async def get_ap_clients(self, _mac: str) -> Any:
        return self._read("clients")


async def _ap_page(db_session: Any, w: Any, adapter: Any) -> Any:
    w.adapter = adapter
    w.device.device_type = "access_point"
    await db_session.commit()
    return await aps.get_access_point(str(w.device.id), session=db_session, _user=w.user)


@pytest.mark.parametrize(
    "adapter",
    [
        _ApReads(connect=AdapterError("no route to the controller")),
        _ApReads(detail=AdapterError("General error.")),
        _ApReads(detail={"clients": 3}, ssids=AdapterError("General error.")),
    ],
    ids=["no connection", "the detail fails", "the SSIDs fail"],
)
async def test_an_access_point_that_could_not_be_read_is_an_error(
    db_session: Any, world: Any, adapter: Any
) -> None:
    """E461: the page's read answered 200 with no SSIDs, no clients and a CPU and memory
    use of 0, and that answer was kept as the last good one of the controller."""
    with pytest.raises(HTTPException) as failed:
        await _ap_page(db_session, world, adapter)

    assert failed.value.status_code == 502


async def test_an_access_point_that_cannot_be_asked_shows_the_record(
    db_session: Any, world: Any
) -> None:
    """E461, kept as it was: a firmware without a read answers with nothing, and an access
    point without a controller has no one to ask."""
    world.device.cpu_usage_percent = 12.0
    unserved = await _ap_page(db_session, world, _ApReads(detail={}, ssids=[]))
    world.device.controller_id = None
    await db_session.commit()
    db_session.expire(world.device, ["controller"])
    alone = await _ap_page(db_session, world, _ApReads(connect=AdapterError("not to be asked")))

    assert [ap.cpu_usage for ap in (unserved, alone)] == [12.0, 12.0]


async def test_an_access_points_clients_are_shown_as_the_adapter_gives_them(
    db_session: Any, world: Any
) -> None:
    """E461: the rows the Omada adapter gives now (its normalized client, with the signal
    in dBm), and a read that failed."""
    row = {
        "mac_address": "02:00:5E:00:00:21",
        "name": "phone",
        "ip_address": "192.0.2.90",
        "ssid": "office",
        "band": "5GHz",
        "signal": -61,
        "rssi": -61,
        "vlan_id": 30,
        "download": 0,
        "upload": 7,
    }
    await _ap_page(db_session, world, _ApReads(detail={}, ssids=[]))
    args = {"session": db_session, "_user": world.user}

    world.adapter = _ApReads(clients=[row])
    [client] = await aps.get_ap_clients(str(world.device.id), **args)
    world.adapter = _ApReads(clients=AdapterError("General error."))
    with pytest.raises(HTTPException) as failed:
        await aps.get_ap_clients(str(world.device.id), **args)

    shown = client.model_dump(exclude_none=True)
    assert shown == {k: v for k, v in row.items() if k != "rssi"}
    assert failed.value.status_code == 502


# ── E380: PoE keys in both spellings ─────────────────────────────────────────


async def test_a_poe_port_that_is_off_stays_on_the_poe_page(db_session: Any, world: Any) -> None:
    """E380: the sync writes ``poe_supported``, the PoE page read ``poeSupported``: a port
    switched off left the page and could not be switched on there. The budget was 0 for
    the same reason."""
    args = {"session": db_session, "_user": world.user}

    ports = await poe.get_poe_device_ports(str(world.device.id), **args)
    summary = await poe.get_poe_switch(str(world.device.id), **args)
    listed = await poe.list_poe_switches(site_id=None, **args)

    assert [p.port_index for p in ports] == [1, 2]
    assert (summary.power_budget, summary.disabled_poe_ports) == (240, 1)
    assert [(s.power_budget, s.total_poe_ports) for s in listed] == [(240, 2)]


async def test_the_port_lists_read_only_what_they_show(db_session: Any, world: Any) -> None:
    """E1896: with 1,000 devices and 12,000 ports the PoE page took three seconds: both
    lists read every port and its device whole, with all their JSON. So did the switch list,
    in two and a half."""
    args = {"session": db_session, "_user": world.user}
    ident = str(world.device.id)
    of_one = await poe.get_poe_device_ports(ident, **args), await poe.get_poe_switch(ident, **args)
    db_session.expunge_all()
    whole: list[str] = []
    sa_event.listen(
        db_session.sync_session,
        "loaded_as_persistent",
        lambda _session, row: whole.append(type(row).__name__),
    )

    listed = (
        await poe.list_poe_ports(None, None, None, None, **args),
        await poe.list_poe_switches(None, **args),
    )
    of_poe, whole[:] = set(whole), []
    switches = await sw.list_switches(None, None, None, 1, 200, **args)

    assert listed == (of_one[0], [of_one[1]])
    assert [row.total_ports for row in switches.items] == [len(world.ports)]
    assert (of_poe, "DevicePort" in whole) == (set(), False)


# ── E388: access point rename ────────────────────────────────────────────────


class _Aps(_Switch):
    async def update_ap_name(self, _mac: str, name: str) -> AdapterResult:
        return self._take("name", 0, {"name": name})


async def _rename(db_session: Any, w: Any) -> Any:
    w.device.device_type = "access_point"
    await db_session.commit()
    return await aps.update_ap_name(
        str(w.device.id), aps.APNameUpdateIn(name="lobby"), session=db_session, _user=w.user
    )


async def test_an_access_point_rename_is_staged_and_sent(db_session: Any, world: Any) -> None:
    """E388: it went to the vendor's client past the staging ledger."""
    world.adapter = _Aps()

    out = await _rename(db_session, world)

    assert world.adapter.sent == [("name", 0, {"name": "lobby"})]
    assert (out["success"], out["controller_synced"], world.device.name) == (True, True, "lobby")
    row = (
        await db_session.execute(
            select(AdapterPendingChange).where(AdapterPendingChange.feature == "direct.ap.name")
        )
    ).scalar_one()
    assert row.status == "applied"


@pytest.mark.parametrize(
    ("adapter", "read_only", "status"),
    [
        (_Aps(), True, 403),
        (_OfflineUniFi(host="192.0.2.31", username="u", password="p"), False, 501),
    ],
    ids=["read-only mode", "a vendor without it"],
)
async def test_a_rename_that_was_not_sent_is_not_saved(
    db_session: Any, world: Any, adapter: Any, read_only: bool, status: int
) -> None:
    """E388: with nothing sent the answer was "synced" and the name was saved."""
    world.adapter, world.mode["read_only"] = adapter, read_only

    with pytest.raises(HTTPException) as refused:
        await _rename(db_session, world)

    assert refused.value.status_code == status
    await db_session.refresh(world.device)
    assert world.device.name == "sw"


# ── E460, E468: PoE writes ───────────────────────────────────────────────────


async def test_a_poe_mode_of_the_poe_page_does_not_break_the_port_list(
    db_session: Any, world: Any
) -> None:
    """E460: the PoE page saved "poe+", which the port list does not know: a 500 for the
    whole switch."""
    world.ports[0].port_metadata = {**world.ports[0].port_metadata, "poeMode": "poe+"}
    await db_session.commit()

    ports = await sw.list_switch_ports(
        str(world.device.id),
        status=None,
        vlan_id=None,
        poe_enabled=None,
        session=db_session,
        _user=world.user,
    )

    assert [p.poe_config.mode for p in ports if p.poe_config] == ["auto", "auto"]


async def _poe(db_session: Any, w: Any, port: int, **body: Any) -> Any:
    return await poe.update_poe_port(
        str(w.ports[port - 1].id), poe.PoEPortUpdateIn(**body), session=db_session, _user=w.user
    )


async def _poe_bulk(db_session: Any, w: Any, *ports: int, **body: Any) -> Any:
    ids = [str(w.ports[n - 1].id) for n in ports]
    return await poe.bulk_update_poe(
        poe.PoEBulkUpdateIn(port_ids=ids, **body), session=db_session, _user=w.user
    )


@pytest.mark.parametrize(
    ("asked", "words"),
    [
        ({"poe_mode": "poe+"}, "PoE mode"),
        ({"power_limit": 15.4}, "PoE power limit"),
        ({"priority": 1}, "PoE priority"),
    ],
)
async def test_a_poe_setting_without_a_write_is_refused(
    db_session: Any, world: Any, asked: dict[str, Any], words: str
) -> None:
    """E460: they went out under names the controller does not read, or not at all, and
    were shown as saved."""
    requests = [_poe(db_session, world, 1, poe_enabled=False, **asked)]
    if "priority" not in asked:
        requests.append(_poe_bulk(db_session, world, 1, 2, poe_enabled=False, **asked))
    if "power_limit" in asked:
        requests.append(_patch(db_session, world, 1, poe_config=asked))

    for request in requests:
        with pytest.raises(HTTPException) as refused:
            await request
        assert refused.value.status_code == 501 and words in refused.value.detail

    assert world.adapter.sent == []
    await db_session.refresh(world.ports[0])
    assert world.ports[0].is_poe_enabled is True
    assert not {"poeMode", "poePowerLimit", "poePriority"} & world.ports[0].port_metadata.keys()


async def test_the_poe_dialogs_switch_the_port_and_send_nothing_else(
    db_session: Any, world: Any
) -> None:
    """E460: both dialogs send the mode, the limit and the priority they were shown with
    every save; that is no change of them."""
    await _poe(db_session, world, 1, poe_enabled=False, poe_mode="auto", power_limit=30, priority=3)
    await _patch(db_session, world, 2, poe_config={"enabled": True, "mode": "auto"})

    assert world.adapter.sent == [
        ("change", 1, {"poe_enabled": False}),
        ("change", 2, {"poe_enabled": True}),
    ]
    assert "poeMode" not in world.ports[0].port_metadata


async def test_a_bulk_poe_change_counts_the_ports_the_switch_took(
    db_session: Any, world: Any
) -> None:
    """E468: with one port refused, the ports switched before it were neither counted nor
    recorded, so the page showed power on a port that has none. The ports after it were not
    asked at all, and no answer said why."""
    world.adapter.answers["change:2"] = AdapterResult.fail("port is busy")
    for port in world.ports:
        port.is_poe_enabled = True
    await db_session.commit()

    out = await _poe_bulk(db_session, world, 3, 2, 1, poe_enabled=False)

    assert (out["success"], out["ports_updated"]) == (False, 2)
    assert out["warnings"] == ["Device sw, port 2: port is busy"]
    ports = [(r["port"], r["success"], r.get("error")) for r in out["results"]]
    assert ports == [(1, True, None), (2, False, "port is busy"), (3, True, None)]
    assert out["results"][1]["port_id"] == str(world.ports[1].id)
    await db_session.rollback()
    for port in world.ports:
        await db_session.refresh(port)
    assert [p.is_poe_enabled for p in world.ports] == [False, True, False]


async def test_a_bulk_poe_change_names_each_port_of_a_switch_it_cannot_write(
    db_session: Any, unifi: Any
) -> None:
    """E468: with the reason, which the answer did not have."""
    out = await _poe_bulk(db_session, unifi, 1, 2, poe_enabled=False)

    assert (out["success"], out["ports_updated"]) == (False, 0)
    assert [r["port"] for r in out["results"]] == [1, 2]
    assert all("cannot write the PoE of a port" in r["error"] for r in out["results"])


async def test_a_bulk_poe_change_in_read_only_mode_is_refused(db_session: Any, world: Any) -> None:
    """E468: a 200 with a warning, and the page took it as done."""
    world.mode["read_only"] = True

    with pytest.raises(HTTPException) as refused:
        await _poe_bulk(db_session, world, 1, 2, poe_enabled=False)

    assert refused.value.status_code == 403 and world.adapter.sent == []


# ── E462: refresh ────────────────────────────────────────────────────────────


class _Reads(_Switch):
    """A controller whose reads give ``answer``, or raise it."""

    def __init__(self, answer: Any, connect: Exception | None = None, **reads: Any) -> None:
        super().__init__()
        self.answer, self.connect, self.reads = answer, connect, reads

    async def __aenter__(self) -> _Reads:
        if self.connect:
            raise self.connect
        return self

    def _read(self, name: str) -> Any:
        answer = self.reads.get(name, self.answer)
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def get_switch_detail(self, _mac: str) -> Any:
        return self._read("detail")

    async def get_clients(self) -> Any:
        return self._read("clients")

    async def get_switch_mac_table(self, _mac: str) -> Any:
        return self._read("macs")


async def _refresh(db_session: Any, w: Any) -> Any:
    return await sw.refresh_switch(str(w.device.id), session=db_session, _user=w.user)


@pytest.mark.parametrize(
    ("adapter", "error", "status"),
    [
        (_Reads(AdapterError("no route to the controller")), AdapterError, None),
        (_Reads(None, connect=AdapterError("login refused")), AdapterError, None),
        (_Reads(None, connect=RuntimeError("socket closed")), HTTPException, 502),
        (_Reads([]), HTTPException, 502),  # Omada's adapter after a failed read
        (_OfflineUniFi(host="192.0.2.31", username="u", password="p"), Exception, None),
    ],
    ids=["reads fail", "login fails", "connection fails", "reads come back empty", "unifi"],
)
async def test_a_refresh_that_read_nothing_is_not_a_success(
    db_session: Any,
    world: Any,
    monkeypatch: pytest.MonkeyPatch,
    adapter: Any,
    error: type[Exception],
    status: int | None,
) -> None:
    """E462: every read failed and the answer was "success"."""
    if isinstance(adapter, UniFiAdapter):

        async def _no_route(*_args: Any, **_kwargs: Any) -> Any:
            raise AdapterError("no route to the controller")

        monkeypatch.setattr(adapter._api, "_request", _no_route)
    world.adapter = adapter

    with pytest.raises(error) as failed:
        await _refresh(db_session, world)

    if status:
        assert getattr(failed.value, "status_code", None) == status


async def test_a_refresh_with_one_answer_keeps_it(db_session: Any, world: Any) -> None:
    """E462: a part that could be read is still used, and a switch without a client that
    says so is an answer."""
    world.adapter = _Reads(AdapterError("busy"), detail={"cpu_usage": 7})
    part = await _refresh(db_session, world)
    world.adapter = _Reads(AdapterError("busy"), clients=AdapterResult.ok([]))
    quiet = await _refresh(db_session, world)

    assert part["success"] is quiet["success"] is True
    assert world.device.device_metadata["cpu_usage"] == 7


# ── E464, E469, E472: what the pages show ────────────────────────────────────


@pytest.mark.parametrize(
    ("known", "shown"),
    [
        ({"needUpgrade": True}, True),
        ({"needUpgrade": False}, False),
        ({"firmware": {"needs_upgrade": True}}, True),
        ({}, False),
    ],
)
async def test_the_pages_show_that_newer_firmware_is_there(
    db_session: Any, world: Any, known: dict[str, Any], shown: bool
) -> None:
    """E464: they read a name nothing writes, so no update was ever offered."""
    world.device.device_metadata = known
    await db_session.commit()
    args = {"session": db_session, "_user": world.user}

    listed = await sw.list_switches(
        site_id=None, status=None, vendor=None, page=1, per_page=50, **args
    )
    detail = await sw.get_switch(str(world.device.id), **args)
    ap = aps._device_to_summary(world.device)

    assert [s.update_available for s in listed.items] == [shown]
    assert (detail.update_available, ap.update_available) == (shown, shown)


def test_a_port_nothing_was_read_about_has_no_vlans() -> None:
    """E469: it was shown as an access port in VLAN 1."""
    port = DevicePort(id=uuid4(), port_number=4, is_enabled=True, is_poe_enabled=False)
    trunk = DevicePort(
        id=uuid4(),
        port_number=5,
        is_enabled=True,
        is_poe_enabled=False,
        port_metadata={"vlan_mode": "trunk"},
    )

    assert sw._port_to_out(port).vlan_config is None
    shown = sw._port_to_out(trunk).vlan_config
    assert shown is not None and shown.mode == "trunk"


async def test_a_radios_width_is_the_one_in_megahertz_or_unknown(
    db_session: Any, world: Any
) -> None:
    """E472: Omada's ``channelWidth`` is a code: the list made MHz of it with a table of
    its own, the detail passed it on, and the page read it with another table. E469: a
    channel that could not be read was 0, the page's "Auto"."""

    class _Ap(_Switch):
        async def get_ap_detail(self, _mac: str) -> dict[str, Any]:
            return {"radios": await self.get_ap_radios(_mac)}

        async def get_ap_ssid_overrides(self, _mac: str) -> list[dict[str, Any]]:
            return []

        async def get_ap_radios(self, _mac: str) -> list[dict[str, Any]]:
            bands = ("2g", "5g", "6g")
            return [{"band": b, "channel": 0, "channelWidth": "6"} for b in bands]

    world.adapter = _Ap()
    world.device.device_type = "access_point"
    code = {"channel": "0", "channelWidth": "6"}
    world.device.device_metadata = {
        "radioSetting2g": code,
        "radioSetting5g": code,
        "radioSetting6g": {"channelWidth": "6"},
        "wp2g": {"actualChannel": "6 / 2437MHz", "bandWidth": "20MHz"},
        "wp5g": {"actualChannel": "N/A", "bandWidth": "160MHz"},
    }
    await db_session.commit()
    args = {"session": db_session, "_user": world.user}

    listed = aps._device_to_summary(world.device)
    detail = await aps.get_access_point(str(world.device.id), **args)
    radios = await aps.get_ap_radios(str(world.device.id), **args)

    assert [(r.channel, r.channel_width) for r in listed.radios] == [
        (6, 20),
        (None, 160),
        (None, None),
    ]
    for shown in (detail.radios, radios):
        assert [(r.channel, r.channel_width) for r in shown] == [(0, 20), (0, 160), (0, None)]


@pytest.mark.parametrize(
    ("code", "width"),
    [
        *(("1", None), ("2", 20), ("3", 40), ("4", None), ("5", 80)),
        *(("6", None), ("7", 160), ("8", None), ("9", 240), ("10", 320)),
    ],
)
async def test_a_radios_width_is_read_with_the_table_it_is_written_with(
    db_session: Any, world: Any, monkeypatch: pytest.MonkeyPatch, code: str, width: int | None
) -> None:
    """E472: without a measured width the pages show what the radio is set to, the list as
    the detail. 4, 6 and 8 let the access point choose, and say no width. The channel goes
    by its frequency on both: the number beside it is a place in the controller's list."""
    radio = {"channelWidth": code, "channel": "9", "freq": 5745, "txPower": 20}
    found = {"mac": SWITCH_MAC, "status": 1, "radioSetting5g": radio}
    adapter: Any = OmadaAdapter(host="192.0.2.30", username="u", password="p")
    adapter.set_active_site("site-1")
    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(adapter._client, "get_ap", AsyncMock(return_value=found))
    monkeypatch.setattr(adapter, "get_ap_ssid_overrides", AsyncMock(return_value=[]))
    world.adapter = adapter
    world.device.device_type = "access_point"
    world.device.device_metadata = {"radioSetting5g": radio}
    await db_session.commit()
    args = {"session": db_session, "_user": world.user}

    listed = (await aps.list_access_points(None, None, 1, 50, **args)).items[0].radios
    detail = (await aps.get_access_point(str(world.device.id), **args)).radios
    radios = await aps.get_ap_radios(str(world.device.id), **args)

    for shown in (listed, detail, radios):
        assert [(r.channel, r.channel_width) for r in shown] == [(149, width)]


def test_the_fake_switch_does_not_stand_for_a_vendor() -> None:
    """The fake's port writes exist on the Omada adapter under the same names."""
    from app.adapters.omada.adapter import OmadaAdapter

    for name in (
        "set_switch_port_flow_control",
        "set_switch_port_bandwidth",
        "set_switch_port_storm_control",
        "update_ap_name",
    ):
        method = getattr(OmadaAdapter, name, None)
        assert method is not None and method is not getattr(BaseAdapter, name, None), name


def test_the_omada_adapter_has_the_port_write_of_the_pages() -> None:
    """E571: without it every page answers 501."""
    from app.adapters.omada.adapter import OmadaAdapter

    write = OmadaAdapter.change_switch_port
    assert list(inspect.signature(write).parameters) == ["self", "device_mac", "port", "change"]


@pytest.mark.parametrize("path", ["profile", "makers", "cli", "poe", "poe bulk"])
async def test_every_write_marks_the_port_it_failed_on_half_way(
    db_session: Any, world: Any, path: str
) -> None:
    """E459: the record then shows the port as it was, and the switch can have a part of
    the change. A refusal that sent nothing leaves no mark."""
    profile = await _profile(db_session, world, native_vlan=10)
    port = world.ports[0]
    world.adapter.clients = [
        {"mac": "02:00:5E:00:00:07", "switch_mac": SWITCH_MAC, "switch_port": 1}
    ]

    async def write() -> None:
        try:
            await {
                "profile": lambda: _apply(db_session, world, profile, port),
                "makers": lambda: _oui(db_session, world, 10),
                "cli": lambda: _cli(db_session, world, 1, lldpMedEnable=True),
                "poe": lambda: _poe(db_session, world, 1, poe_enabled=True),
                "poe bulk": lambda: _poe_bulk(db_session, world, 1, poe_enabled=True),
            }[path]()
        except (AdapterError, HTTPException):
            await db_session.rollback()
        for row in (world.device, port, profile):
            await db_session.refresh(row)

    world.adapter.answers["change"] = AdapterResult.fail("in a LAG", error_code="CONFLICT")
    await write()
    refused = sw._port_to_out(port).uncertain
    world.adapter.answers["change"] = AdapterResult.fail("no answer", error_code="OUTCOME_UNKNOWN")
    await write()

    assert (refused, sw._port_to_out(port).uncertain) == (False, True)
    assert len(world.adapter.sent) == 2


async def test_a_spanning_tree_the_controller_did_not_say_is_not_off(
    db_session: Any, world: Any
) -> None:
    """E376: the sync stored "off" for it, the page showed that, and a save wrote it."""

    class _Ports(_Switch):
        async def get_ports(self, _mac: str) -> list[dict[str, Any]]:
            rows = ({"port": 1}, {"port": 2, "spanningTreeEnable": False})
            return [OmadaAdapter._normalize_port(row).model_dump() for row in rows]

    world.adapter = _Ports()
    await controller_sync._sync_switch_ports(
        db_session, world.adapter, world.ctrl, {SWITCH_MAC: world.device}
    )
    await db_session.commit()
    profile = await _profile(db_session, world, native_vlan=10, stp_enabled=None)

    shown = [sw._port_to_out(port).stp_config for port in world.ports[:2]]
    await _apply(db_session, world, profile, world.ports[0])

    assert shown[0] is None and shown[1] is not None and shown[1].enabled is False
    assert world.adapter.sent == [("change", 1, {"native_network_id": "net-ten"})]


# ── Many ports, and a write that failed ──────────────────────────────────────


@pytest.mark.parametrize("path", ["profile", "matrix", "makers", "cli", "poe bulk"])
async def test_the_ports_of_a_switch_are_one_write_with_one_row(
    db_session: Any, world: Any, path: str
) -> None:
    """E571: each port was a write of its own, with four requests where a controller takes
    one a second, and 48 ports were still under way when the request was given up."""
    profile = await _profile(db_session, world, native_vlan=10)
    first, second = world.ports[:2]
    world.adapter.clients = [
        {"mac": f"02:00:5E:00:00:0{n}", "switch_mac": SWITCH_MAC, "switch_port": n} for n in (1, 2)
    ]
    rows = [{"port_index": n, "native_vlan": 10} for n in (1, 2)]

    await {
        "profile": lambda: _apply(db_session, world, profile, first, second),
        "matrix": lambda: _matrix(db_session, world, *rows),
        "makers": lambda: _oui(db_session, world, 10),
        "cli": lambda: _cli(db_session, world, 1, 2, lldpMedEnable=True),
        "poe bulk": lambda: _poe_bulk(db_session, world, 1, 2, poe_enabled=False),
    }[path]()

    assert world.adapter.batches == [[1, 2]]
    [row] = (await db_session.scalars(select(AdapterPendingChange))).all()
    assert row.status == "applied"
    assert [group["ports"] for group in row.payload["changes"]] == [[1, 2]]


async def test_a_mapping_with_nothing_to_write_says_so(db_session: Any, world: Any) -> None:
    """E571: with no client of a mapped maker, or only ports whose clients are not agreed
    on, the switch got a change of no port, and the page an error."""
    assert (await _oui(db_session, world, 10))["applied"] == 0

    world.adapter.clients = [
        {"mac": f"02:00:{maker}:00:00:07", "switch_mac": SWITCH_MAC, "switch_port": 1}
        for maker in ("5E", "AA")
    ]
    with pytest.raises(HTTPException) as refused:
        await _oui(db_session, world, 10, _0200AA=20)

    assert refused.value.status_code == 409 and "different VLANs" in refused.value.detail
    assert world.adapter.batches == []
    assert (await db_session.scalars(select(AdapterPendingChange))).all() == []


@pytest.mark.parametrize("path", ["profile", "matrix", "makers", "cli"])
async def test_a_port_that_may_have_been_written_is_the_answer(
    db_session: Any, world: Any, path: str
) -> None:
    """E571: the answer was that of the last port, which was not sent: it read as if
    nothing had been written, though the first one may have been."""
    world.adapter.answers = {
        "change:1": AdapterResult.fail("no answer", error_code="OUTCOME_UNKNOWN"),
        "change:2": AdapterResult.fail("not its turn", error_code="NOT_SENT"),
    }
    world.adapter.clients = _clients(1, 2)
    profile = await _profile(db_session, world, native_vlan=10)
    rows = [{"port_index": n, "native_vlan": 10} for n in (1, 2)]

    with pytest.raises(AdapterOutcomeUnknownError):
        await {
            "profile": lambda: _apply(db_session, world, profile, *world.ports[:2]),
            "matrix": lambda: _matrix(db_session, world, *rows),
            "makers": lambda: _oui(db_session, world, 10),
            "cli": lambda: _cli(db_session, world, 1, 2, lldpMedEnable=True),
        }[path]()

    for port in world.ports[:2]:
        await db_session.refresh(port)
    # Only the first can have something else now than the record says.
    assert [bool(p.port_metadata.get("uncertain")) for p in world.ports[:2]] == [True, False]


async def test_a_row_says_what_became_of_each_port(db_session: Any, world: Any) -> None:
    """E571: the row of a partly written switch said that its outcome was unknown, whatever
    the reasons were, and a port that was not sent looked like one that was refused."""
    world.adapter.answers = {
        "change:1": AdapterResult.fail(
            "controller_error", error_code="PORT_UPDATE_FAILED", message="Port 1 is part of a LAG"
        ),
        "change:2": AdapterResult.fail("no answer", error_code="OUTCOME_UNKNOWN"),
        "change:3": AdapterResult.fail("not its turn", error_code="NOT_SENT"),
    }

    out = await _poe_bulk(db_session, world, 1, 2, 3, poe_enabled=False)

    assert [r["error"] for r in out["results"]] == [
        "controller_error",  # the controller's own words are for the row
        "no answer",
        "not its turn",
    ]
    [row] = (await db_session.scalars(select(AdapterPendingChange))).all()
    assert row.status == "reconciliation_required"
    assert row.applied_response["outcome_unknown"]["data"]["ports"] == {
        "1": "failed",
        "2": "unknown",
        "3": "not_sent",
    }
    assert row.failure_reason == (
        "port 1 failed: Port 1 is part of a LAG; port 2 unknown: no answer; "
        "port 3 not sent: not its turn"
    )


async def test_a_switch_without_time_left_is_not_begun(db_session: Any, world: Any) -> None:
    """E571: the switches of a bulk PoE change have the time of one request together."""
    with io_policy.time_limit(5):
        out = await _poe_bulk(db_session, world, 1, 2, poe_enabled=False)

    assert world.adapter.sent == [] and (out["success"], out["ports_updated"]) == (False, 0)
    assert all("The time for one request was over" in r["error"] for r in out["results"])


def test_the_pages_that_write_ports_have_a_time_limit() -> None:
    """E571: 48 ports take longer than nginx waits for an answer, and a controller that
    hangs far longer: the device work of these requests ends before that."""
    timed = {
        (method, route.path)
        for router in (sw.router, poe.router)
        for route in router.routes
        for method in route.methods
        if any(d.dependency is device_writes.limit_page_writes for d in route.dependencies)
    }
    assert timed == {
        ("PATCH", "/{switch_id}/ports/{port_index}"),
        ("POST", "/{switch_id}/ports/{port_index}/bounce"),
        ("POST", "/{switch_id}/apply-profile"),
        ("PUT", "/{switch_id}/vlans/port-assignments"),
        ("POST", "/{switch_id}/oui-vlan/apply"),
        ("POST", "/{switch_id}/cli-profile/apply"),
        ("PATCH", "/ports/{port_id}"),
        ("POST", "/ports/bulk"),
    }
    app = FastAPI()

    @app.get("/left", dependencies=[Depends(device_writes.limit_page_writes)])
    async def left() -> float | None:
        return io_policy.time_left()

    # A last logout, of three seconds at most, comes after it.
    assert 45 < TestClient(app).get("/left").json() <= 52


async def test_the_site_a_device_was_found_in_is_stored(db_session: Any, world: Any) -> None:
    """E629: with the write that looked for it."""
    world.ctrl.config = {"username": "u", "password": "p"}
    adapter: Any = adapter_factory.build_adapter_for_controller(world.ctrl, world.device)

    await adapter.on_site_found(world.device.mac_address.replace("-", ":"), "site-2")
    await db_session.commit()
    await db_session.refresh(world.device)

    assert world.device.device_metadata == {"poe_budget_watts": 240, "_omada_site_id": "site-2"}


@pytest.fixture
def moved_ap(world: Any, monkeypatch: pytest.MonkeyPatch) -> _Sites:
    """The device is an access point, and in another site of the controller by now."""
    world.ctrl.config = {"username": "u", "password": "p"}
    world.device.device_type = "access_point"
    world.device.device_metadata = {"_omada_site_id": "site-1"}
    controller = _Sites(site_1=[], site_2=[SWITCH_MAC])

    async def build(device: Any) -> Any:
        adapter = adapter_factory.build_adapter_for_controller(device.controller, device)
        adapter._client = controller
        return adapter

    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(aps, "_get_adapter_for_device", build)
    return controller


async def test_the_site_is_stored_beside_what_a_sync_wrote(
    db_session: Any, world: Any, moved_ap: _Sites
) -> None:
    """E629: the whole metadata went back as the request had read it."""
    await db_session.commit()
    read = moved_ap.get_sites

    async def meanwhile() -> Any:
        await db_session.execute(
            update(Device)
            .where(Device.id == world.device.id)
            .values(device_metadata={"_omada_site_id": "site-1", "uptimeLong": 77})
            .execution_options(synchronize_session=False)
        )
        return await read()

    moved_ap.get_sites = meanwhile  # type: ignore[method-assign]

    await aps.update_ap_name(
        str(world.device.id),
        aps.APNameUpdateIn(name="hall"),
        session=db_session,
        _user=world.user,
    )
    await db_session.commit()
    await db_session.refresh(world.device)

    assert world.device.device_metadata == {"_omada_site_id": "site-2", "uptimeLong": 77}


class _Gone(_Switch):
    """A controller that goes away: every write raises, with the reason."""

    error: Exception = AdapterError("no route to the controller")

    def _take(self, *_args: Any) -> AdapterResult:
        raise self.error

    def __getattr__(self, name: str) -> Any:
        async def lost(*_args: Any, **_more: Any) -> AdapterResult:
            raise self.error

        if name.startswith("_"):
            raise AttributeError(name)
        return lost


#: The writes of the access point page.
_AP_WRITES: dict[str, tuple[Any, dict[str, Any]]] = {
    "radio": (aps.update_ap_radio, {"band": "5g", "data": aps.RadioUpdateIn(channel=36)}),
    "ssid": (
        aps.update_ap_ssid_overrides,
        {"overrides": [aps.SSIDOverrideIn(ssid_id="a", enabled=False)]},
    ),
    "lan port": (aps.update_ap_lan_port, {"data": aps.LanPortUpdateIn(poe_enable=True)}),
    "mesh": (aps.update_ap_mesh, {"data": aps.MeshUpdateIn(enabled=True)}),
    "led": (aps.update_ap_led, {"data": aps.LEDUpdateIn(setting=1)}),
    "location": (
        aps.update_ap_location,
        {"data": aps.LocationUpdateIn(latitude=1.0, longitude=2.0)},
    ),
    "name": (aps.update_ap_name, {"data": aps.APNameUpdateIn(name="hall")}),
    "reboot": (aps.reboot_ap, {"confirm": True}),
    "locate": (aps.locate_ap, {"duration": 30}),
    "adopt": (aps.adopt_ap, {}),
}


async def _ap_write(db_session: Any, w: Any, name: str) -> Any:
    route, body = _AP_WRITES[name]
    return await route(str(w.device.id), **body, session=db_session, _user=w.user)


async def _cycle(db_session: Any, w: Any, page: str) -> Any:
    args = {"session": db_session, "_user": w.user}
    if page == "PoE":
        return await poe.cycle_poe_port(str(w.ports[0].id), **args)
    return await sw.cycle_port_poe(str(w.device.id), 1, **args)


@pytest.mark.parametrize(
    "name", [*_ONE_SETTING, "port", "PoE", "cycle", "PoE cycle", *(f"AP {n}" for n in _AP_WRITES)]
)
@pytest.mark.parametrize("unknown", [False, True], ids=["failed", "outcome unknown"])
async def test_a_write_that_raised_is_answered_with_its_reason(
    db_session: Any, world: Any, monkeypatch: pytest.MonkeyPatch, name: str, unknown: bool
) -> None:
    """E590: these routes said "Controller error" and kept the reason to the log. A write
    whose outcome is not known is still answered as one."""
    world.adapter = _Gone()
    if unknown:
        lost = AdapterOutcomeUnknownError("no route to the controller")
        monkeypatch.setattr(_Gone, "error", lost)
    if name.startswith("AP "):
        world.device.device_type = "access_point"
        await db_session.commit()

    with pytest.raises((HTTPException, AdapterError)) as failed:
        if name.startswith("AP "):
            await _ap_write(db_session, world, name[3:])
        elif name in _ONE_SETTING:
            await _one_setting(db_session, world, name)
        elif name == "port":
            await _patch(db_session, world, 1, name="desk")
        elif name == "PoE":
            await _poe(db_session, world, 1, poe_enabled=False)
        else:
            await _cycle(db_session, world, "PoE" if name == "PoE cycle" else "switch")

    assert getattr(failed.value, "status_code", 502) == 502
    said = getattr(failed.value, "detail", None) or str(failed.value)
    assert "no route to the controller" in said
    assert (outcome_unknown_cause(failed.value) is not None) is unknown


@pytest.mark.parametrize("name", _AP_WRITES)
async def test_an_access_point_write_that_was_refused_says_why(
    db_session: Any, world: Any, name: str
) -> None:
    """E590: "Radio update failed", also when the controller had said what was wrong."""

    class _Refuses(_Gone):
        def __getattr__(self, method: str) -> Any:
            if method.startswith("_"):
                raise AttributeError(method)
            return AsyncMock(
                return_value=AdapterResult.fail("this radio has no such channel", "CONFLICT")
            )

    world.adapter = _Refuses()
    world.device.device_type = "access_point"
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await _ap_write(db_session, world, name)

    assert refused.value.status_code == 409
    assert "this radio has no such channel" in str(refused.value.detail)


@pytest.mark.parametrize("page", ["switch", "PoE"])
async def test_a_poe_cycle_that_failed_marks_the_port(
    db_session: Any, world: Any, page: str
) -> None:
    """E459: the port can be off now, and the page showed it as before. A refusal that
    sent nothing leaves no mark."""
    port = world.ports[0]

    async def marked(answer: Any) -> bool:
        world.adapter.cycle_poe_port = answer
        port.port_metadata = {**port.port_metadata, "uncertain": False}
        await db_session.commit()
        with pytest.raises((HTTPException, AdapterError)):
            await _cycle(db_session, world, page)
        await db_session.rollback()
        for row in (world.device, port):
            await db_session.refresh(row)
        return sw._port_to_out(port).uncertain

    no_poe = AdapterResult.fail("Port 1 has no PoE. Nothing was sent.", "CONFLICT")
    lost = AdapterResult.fail("switched off and not on again", "OUTCOME_UNKNOWN")
    assert await marked(AsyncMock(return_value=no_poe)) is False
    assert await marked(AsyncMock(return_value=lost)) is True
    assert await marked(AsyncMock(side_effect=OSError("the connection was lost"))) is True


async def test_a_cycled_port_that_left_its_profile_says_so(db_session: Any, world: Any) -> None:
    """E571: where the controller does not let the port follow its profile again."""
    own = AdapterResult.ok({"own_settings": True}, message="Port 1 has its own settings now")
    world.adapter.cycle_poe_port = AsyncMock(return_value=own)
    assert "Port 1 has its own settings now" in (await _cycle(db_session, world, "switch")).message

    world.adapter.cycle_poe_port = AsyncMock(return_value=AdapterResult.ok({}))
    assert (await _cycle(db_session, world, "switch")).message == "PoE cycled on port 1"


# ── A value nobody read is not shown as one ──────────────────────────────────


async def test_what_a_switch_did_not_say_is_not_shown_as_a_value(
    db_session: Any, world: Any
) -> None:
    """E639, E643: flow control "off", a native VLAN 1, an MTU of 1500 and "rstp" without a
    guard were FreeSDN's own words."""
    port = world.ports[2]
    port.vlan_id = None
    port.port_metadata = {"tagged_mode": "all", "stp_enabled": True}
    await db_session.commit()

    shown = await sw.get_switch_port(str(world.device.id), 3, session=db_session, _user=world.user)
    assert (shown.flow_control, shown.mtu) == (None, None)
    assert (shown.vlan_config.mode, shown.vlan_config.native_vlan) == ("trunk", None)
    stp = shown.stp_config
    assert (stp.enabled, stp.mode, stp.bpdu_guard, stp.bpdu_filter) == (True, None, None, None)

    said = {"stp_enabled": True, "stpMode": "mstp", "bpduGuard": False, "bpduFilter": True}
    port.port_metadata = {**said, "native_vlan": 7, "flow_control_enabled": False, "mtu": 9000}
    shown = sw._port_to_out(port)
    stp = shown.stp_config
    assert (shown.flow_control, shown.mtu, shown.vlan_config.native_vlan) == (False, 9000, 7)
    assert (stp.mode, stp.bpdu_guard, stp.bpdu_filter) == ("mstp", False, True)


async def test_a_value_that_is_not_known_changes_nothing_when_it_comes_back(
    db_session: Any, world: Any
) -> None:
    """E639: the dialog sends back what it was shown."""
    port = world.ports[2]
    port.vlan_id = None
    port.port_metadata = {"tagged_mode": "all", "stp_enabled": True}
    await db_session.commit()
    shown = sw._port_to_out(port).model_dump()
    back = {k: shown[k] for k in ("flow_control", "mtu", "vlan_config", "stp_config")}

    fields = ["name", "vlan_config", "stp_config"]
    body = {"name": "uplink", **back}
    with pytest.raises(ValueError, match="changed_fields"):
        await _patch(db_session, world, 3, **body, changed_fields=["flow_control"])
    body["vlan_config"] = {"mode": "trunk", "native_vlan": None}
    await _patch(db_session, world, 3, **body, changed_fields=fields)

    assert world.adapter.sent == [("change", 3, {"name": "uplink", "spanning_tree": True})]


async def test_a_profile_says_what_it_tags(db_session: Any, world: Any) -> None:
    """E640: a profile for all VLANs has no list, as one FreeSDN knows nothing of."""

    async def shown(metadata: Any, tagged: list[int] | None) -> str | None:
        profile = await _profile(db_session, world, tagged_vlans=tagged)
        profile.profile_metadata = metadata
        await db_session.commit()
        listed = await sw.list_profiles(None, session=db_session, _user=world.user)
        return next(p.tagged_mode for p in listed if p.id == str(profile.id))

    assert await shown({"tagged_mode": "all"}, None) == "all"
    assert await shown({"tagged_mode": "none"}, []) == "none"
    assert await shown({"tagged_mode": "list"}, [20]) == "list"
    assert await shown({"tagged_mode": "list"}, None) == "list"  # some have no VLAN here
    assert await shown({"tagged_mode": None}, None) is None
    assert await shown(None, [20]) is None  # made in FreeSDN: the list says it
    assert await shown({"tagged_mode": "all"}, [20]) == "list"  # given one since the sync


async def test_a_poe_switch_says_what_was_read_of_it(db_session: Any, world: Any) -> None:
    """E643: a draw of 0 W, a limit of 30 W and the mode "auto" for a port that said none
    of them, and a budget of 0 W for a switch that did not tell its own."""
    args = {"session": db_session, "_user": world.user}
    ident = str(world.device.id)

    async def summary() -> tuple[Any, ...]:
        [row] = await poe.list_poe_switches(None, **args)
        assert row == await poe.get_poe_switch(ident, **args)
        return row.power_budget, row.power_used, row.power_available, row.power_percentage

    async def of_ports(**fields: Any) -> None:
        for port, draw in zip(world.ports[:2], fields["draws"], strict=True):
            port.is_poe_enabled = True
            port.poe_power_watts = draw or None  # as the sync stores a 0
            port.port_metadata = {"poe_supported": True, "poe_power": draw}
        world.device.device_metadata = {"poe_budget_watts": fields["budget"]}
        await db_session.commit()

    await of_ports(draws=(None, None), budget=None)
    assert await summary() == (None, None, None, None)
    ports = await poe.get_poe_device_ports(ident, **args)
    assert [(p.power_draw, p.power_limit, p.poe_mode) for p in ports] == [(None, None, None)] * 2

    await of_ports(draws=(None, None), budget=100)
    assert await summary() == (100, None, None, None)
    await of_ports(draws=(12.5, None), budget=100)  # the sum of what was read
    assert await summary() == (100, 12.5, 87.5, 12.5)
    await of_ports(draws=(0.0, 0.0), budget=100)  # a 0 that was read is one
    assert await summary() == (100, 0, 100, 0)
    ports = await poe.get_poe_device_ports(ident, **args)
    assert [p.power_draw for p in ports] == [0, 0]


async def test_an_access_point_says_what_was_read_of_it(db_session: Any, world: Any) -> None:
    """E643: 0 clients, 0 % and an uptime of 0 for an access point nothing was read of."""

    class _Ap(_Switch):
        live: dict[str, Any] = {}

        async def get_ap_detail(self, _mac: str) -> dict[str, Any]:
            return self.live

        async def get_ap_ssid_overrides(self, _mac: str) -> list[dict[str, Any]]:
            return []

    world.adapter = _Ap()
    device = world.device
    device.device_type = "access_point"
    device.device_metadata = {"radioSetting5g": {"channelWidth": "5"}, "radios": []}
    await db_session.commit()
    args = {"session": db_session, "_user": world.user}

    async def shown() -> list[tuple[Any, ...]]:
        listed = (await aps.list_access_points(None, None, 1, 50, **args)).items[0]
        detail = await aps.get_access_point(str(device.id), **args)
        return [(r.clients, r.uptime, r.cpu_usage, r.memory_usage) for r in (listed, detail)]

    assert await shown() == [(None, None, None, None)] * 2
    assert aps._device_to_summary(device).radios[0].clients is None

    device.device_metadata = {"clientNum": 0, "clientNum5g": 0, **device.device_metadata}
    device.uptime_seconds, device.cpu_usage_percent, device.memory_usage_percent = 0, 0.0, 0.0
    await db_session.commit()
    assert await shown() == [(0, 0, 0, 0)] * 2
    assert aps._device_to_summary(device).radios[0].clients == 0

    world.adapter.live = {"clients": 0, "uptime": 5, "cpu_usage": 0, "memory_usage": 40}
    device.device_metadata = {**device.device_metadata, "clientNum": 9}
    await db_session.commit()
    assert (await shown())[1] == (0, 5, 0, 40)  # the live 0, not the 9 of the last sync


# ── E1181 to E1187: what the switch page shows is what there is ──────────────


async def _shown_lags(db_session: Any, w: Any) -> list[int]:
    lags = await sw.list_lags(str(w.device.id), session=db_session, _user=w.user)
    return sorted(lag.lag_id for lag in lags)


async def test_a_deleted_lag_leaves_the_page(db_session: Any, world: Any) -> None:
    """E1181: the switch had deleted it, and it stayed on the page for good. One the
    switch did not delete, or may not have, stays."""

    class _Lags(_Switch):
        async def delete_switch_lag(self, _mac: str, lag_id: int) -> AdapterResult:
            return self._take("lag", lag_id, {})

    world.adapter = _Lags()
    for number in (1, 2):
        db_session.add(
            LinkAggregationGroup(device_id=world.device.id, lag_id=number, name=f"lag{number}")
        )
    await db_session.commit()

    async def _delete(number: int) -> Any:
        return await sw.delete_lag(
            str(world.device.id), number, session=db_session, _user=world.user
        )

    for code in ("CONFLICT", OUTCOME_UNKNOWN):
        world.adapter.answers["lag"] = AdapterResult.fail("no", error_code=code)
        with pytest.raises((AdapterError, HTTPException)):
            await _delete(1)
        assert await _shown_lags(db_session, world) == [1, 2]

    world.adapter.answers.clear()
    assert (await _delete(1)).success is True
    assert await _shown_lags(db_session, world) == [2]


async def _change_profile(db_session: Any, w: Any, profile: PortProfile, **changes: Any) -> Any:
    return await sw.update_profile(
        str(profile.id), sw.SwitchPortProfileUpdate(**changes), session=db_session, _user=w.user
    )


async def test_an_imported_profile_is_changed_on_its_controller(
    db_session: Any, world: Any
) -> None:
    """E1182: the change was saved and answered as done, and the next sync undid it; a
    deleted one came back."""
    imported = await _profile(
        db_session, world, external_id="prof-1", controller_id=world.ctrl.id, native_vlan=10
    )
    own = await _profile(db_session, world, controller_id=world.ctrl.id, native_vlan=10)

    async def _delete(profile: PortProfile) -> Any:
        return await sw.delete_profile(str(profile.id), session=db_session, _user=world.user)

    for attempt in (
        _change_profile(db_session, world, imported, native_vlan=20),
        _delete(imported),
    ):
        with pytest.raises(HTTPException) as refused:
            await attempt
        assert refused.value.status_code == 409
        assert refused.value.detail == (
            "This port profile belongs to its controller, and every sync reads it from there "
            "again. Nothing was changed; change or delete it on the controller."
        )
    await db_session.refresh(imported)
    assert (imported.native_vlan, imported.deleted_at) == (10, None)

    assert (await _change_profile(db_session, world, own, native_vlan=20)).native_vlan == 20
    assert (await _delete(own))["success"] is True


@pytest.mark.parametrize("why", ["mapping", "sync off", "disabled", "deleted"])
async def test_an_imported_profile_that_no_sync_reads_can_be_deleted(
    db_session: Any, world: Any, why: str
) -> None:
    """Review of E1182: with its site's mapping gone, or its controller deleted or not synced
    any more, no sync removed the profile, and DELETE answered 409 for good."""
    second = Site(name="s2", slug=uuid4().hex, organization_id=world.site.organization_id)
    db_session.add(second)
    await db_session.flush()
    both = {"o1": str(world.site.id), "o2": str(second.id)}
    world.ctrl.site_mappings = both
    ids = {"external_id": "prof-1", "controller_id": world.ctrl.id}
    profile = await _profile(db_session, world, **ids)
    profile.site_id = second.id
    first = await _profile(db_session, world, **{**ids, "external_id": "prof-2"})
    await db_session.commit()

    async def _delete(row: PortProfile) -> Any:
        return await sw.delete_profile(str(row.id), session=db_session, _user=world.user)

    with pytest.raises(HTTPException) as refused:
        await _delete(profile)
    assert refused.value.status_code == 409

    if why == "mapping":
        world.ctrl.site_mappings = {"o1": both["o1"]}
    elif why == "sync off":
        world.ctrl.sync_enabled = False
    elif why == "disabled":
        world.ctrl.is_active = False
    else:
        world.ctrl.deleted_at = datetime.now(UTC)
    await db_session.commit()

    assert (await _delete(profile))["success"] is True
    await db_session.refresh(profile)
    assert profile.deleted_at is not None
    if why == "mapping":  # the other site is still read
        with pytest.raises(HTTPException) as refused:
            await _delete(first)
        assert refused.value.status_code == 409


async def _using(db_session: Any, w: Any) -> dict[str, int]:
    listed = await sw.list_profiles(None, session=db_session, _user=w.user)
    return {profile.name: profile.ports_using for profile in listed}


async def test_a_profiles_ports_are_counted_as_they_are(db_session: Any, world: Any) -> None:
    """E1185: "ports using" was the number of ports of the last time it was applied: 1
    after a third port, and still that when a port had got another profile."""
    desk = await _profile(db_session, world, native_vlan=10)
    cams = await _profile(db_session, world, native_vlan=20)
    cams.name = "cams"
    await db_session.commit()
    first, second, third = world.ports

    await _apply(db_session, world, desk, first, second)
    await _apply(db_session, world, desk, third)
    assert await _using(db_session, world) == {"desk": 3, "cams": 0}

    await _apply(db_session, world, cams, first)
    assert await _using(db_session, world) == {"desk": 2, "cams": 1}

    await _patch(db_session, world, 2, name="printer")
    assert await _using(db_session, world) == {"desk": 2, "cams": 1}
    await _patch(db_session, world, 2, vlan_config={"native_vlan": 20})  # not the profile's
    assert await _using(db_session, world) == {"desk": 1, "cams": 1}

    changed = await _change_profile(db_session, world, desk, description="desks")
    assert changed.ports_using == 1


async def test_an_imported_profiles_ports_are_those_its_controller_names(
    db_session: Any, world: Any
) -> None:
    """E1185: 0 for each of them. A sync does not lose what FreeSDN wrote to a port, which
    overrides the profile the controller names there."""

    class _Ports(_Switch):
        async def get_ports(self, _mac: str) -> list[dict[str, Any]]:
            return [
                {"port_number": n, "native_vlan": 10, "profile_id": "prof-1"} for n in (1, 2, 3)
            ]

    world.adapter = _Ports()
    desk = await _profile(db_session, world, native_vlan=20)
    imported = await _profile(
        db_session, world, external_id="prof-1", controller_id=world.ctrl.id, native_vlan=10
    )
    imported.name = "All"
    await _apply(db_session, world, desk, world.ports[0])

    await controller_sync._sync_switch_ports(
        db_session, world.adapter, world.ctrl, {SWITCH_MAC: world.device}
    )
    await db_session.commit()

    assert await _using(db_session, world) == {"desk": 1, "All": 2}


async def test_a_profile_applied_before_the_upgrade_is_not_shown_as_unused(
    db_session: Any, world: Any
) -> None:
    """E1258: until 27.01.0-beta.4 only the number was stored, not the ports, so after the
    upgrade each profile had 0 ports. The number stands in until it is applied again."""
    desk = await _profile(db_session, world, native_vlan=10)
    desk.ports_using = 4
    await db_session.commit()
    assert await _using(db_session, world) == {"desk": 4}

    await _apply(db_session, world, desk, world.ports[0])
    assert await _using(db_session, world) == {"desk": 1}
    await _patch(db_session, world, 1, vlan_config={"native_vlan": 20})
    assert await _using(db_session, world) == {"desk": 0}


class _ReadPorts(_Switch):
    """A switch whose three ports a sync reads as ``now`` has them."""

    def __init__(self) -> None:
        super().__init__()
        self.now: dict[int, dict[str, Any]] = {
            n: {"port_number": n, "profile_id": "prof-1"} for n in (1, 2, 3)
        }

    async def get_ports(self, _mac: str) -> list[dict[str, Any]]:
        return list(self.now.values())


async def _sync_ports(db_session: Any, w: Any) -> dict[str, int]:
    await controller_sync._sync_switch_ports(
        db_session, w.adapter, w.ctrl, {SWITCH_MAC: w.device}
    )
    await db_session.commit()
    return await _using(db_session, w)


@pytest.mark.parametrize(
    ("tagged", "read"),
    [([], {"tagged_mode": "list"}), ([10], {"tagged_mode": "none"}), (None, {})],
    ids=["none, as an empty list", "the native one alone", "not in the profile"],
)
async def test_a_sync_keeps_the_mark_of_what_was_written(
    db_session: Any, world: Any, tagged: list[int] | None, read: dict[str, Any]
) -> None:
    """E1258: the controller has another way to say what FreeSDN wrote to the port."""
    world.adapter = _ReadPorts()
    await _sync_ports(db_session, world)
    desk = await _profile(db_session, world, native_vlan=10, tagged_vlans=tagged)
    await _apply(db_session, world, desk, world.ports[0])

    world.adapter.now[1] |= {"native_network_id": "net-ten", "tagged_network_ids": [], **read}

    assert await _sync_ports(db_session, world) == {"desk": 1}


_UNREAD = {"native_network_id": None, "tagged_mode": None, "stp_enabled": None}


@pytest.mark.parametrize(
    ("there", "still"),
    [
        ({}, 2),
        ({"name": "printer", "status": "down", "poe_enabled": True}, 2),
        ({**_UNREAD, "tagged_network_ids": []}, 2),
        ({"native_network_id": "net-twenty"}, 1),
        ({"tagged_network_ids": ["net-twenty", "net-ten"]}, 2),  # the native one says nothing
        ({"tagged_network_ids": ["net-twenty", "net-thirty"]}, 1),
        ({"tagged_mode": "all", "tagged_network_ids": []}, 1),
        ({"stp_enabled": False}, 1),
        ({"profile_id": "prof-2"}, 1),
    ],
    ids=[
        "nothing",
        "other settings",
        "not read",
        "native",
        "native in the list",
        "tagged",
        "all",
        "stp",
        "profile",
    ],
)
async def test_a_port_changed_on_the_controller_has_the_profile_no_more(
    db_session: Any, world: Any, there: dict[str, Any], still: int
) -> None:
    """E1258: a sync kept the mark of the profile on a port that somebody had given other
    VLANs, or another profile, on the controller since."""
    world.adapter = _ReadPorts()
    await _sync_ports(db_session, world)
    desk = await _profile(db_session, world, native_vlan=10, tagged_vlans=[20], stp_enabled=True)
    await _apply(db_session, world, desk, *world.ports[:2])
    for n in (1, 2):
        world.adapter.now[n] |= {**_TEN_AND_TWENTY, "tagged_mode": "list", "stp_enabled": True}
    assert await _sync_ports(db_session, world) == {"desk": 2}

    world.adapter.now[1] |= there

    assert await _sync_ports(db_session, world) == {"desk": still}
    assert await _sync_ports(db_session, world) == {"desk": still}


async def test_the_clients_of_a_switch_are_those_online(db_session: Any, world: Any) -> None:
    """E1183: every client the switch ever had was counted as connected. The controller's
    own number stands in only for a switch without a client record."""
    world.device.device_metadata = {"client_count": 7}
    await db_session.commit()

    async def _shown() -> tuple[int, int]:
        listed = await sw.list_switches(
            None, None, None, page=1, per_page=50, session=db_session, _user=world.user
        )
        one = await sw.get_switch(str(world.device.id), session=db_session, _user=world.user)
        return listed.items[0].connected_clients, one.connected_clients

    assert await _shown() == (7, 7)

    here, gone = (
        DeviceClient(device_id=world.device.id, mac_address=f"02:00:00:00:00:0{n}", is_online=on)
        for n, on in ((1, True), (2, False))
    )
    db_session.add_all([here, gone])
    await db_session.commit()
    assert await _shown() == (1, 1)

    world.adapter = _Reads(AdapterError("busy"), detail={"client_count": 7})
    assert (await _refresh(db_session, world))["connected_clients"] == 1

    here.is_online = False
    await db_session.commit()
    assert await _shown() == (0, 0)


async def test_a_profiles_site_and_controller_can_be_taken_off(db_session: Any, world: Any) -> None:
    """E1187: answered 200 and changed nothing. The profile stays in the list, where one
    without a site is found by who made it."""
    maker = User(
        id=world.user.id,
        email=f"{uuid4().hex}@example.test",
        username=uuid4().hex,
        hashed_password="x",
        organization_id=world.user.organization_id,
        role="org_admin",
    )
    db_session.add(maker)
    profile = await _profile(db_session, world, controller_id=world.ctrl.id)

    out = await _change_profile(db_session, world, profile, site_id=None, controller_id=None)

    assert (out.site_id, out.controller_id) == (None, None)
    assert await _using(db_session, world) == {"desk": 0}


async def test_a_profile_is_not_put_on_a_deleted_controller(db_session: Any, world: Any) -> None:
    """E1187: it was taken, and the profile was in no list from then on."""
    profile = await _profile(db_session, world)
    world.ctrl.deleted_at = datetime.now(UTC)
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await _change_profile(db_session, world, profile, controller_id=str(world.ctrl.id))

    assert (refused.value.status_code, refused.value.detail) == (404, "Controller not found")


@pytest.mark.parametrize("name", ["", "  "])
def test_an_access_point_is_not_renamed_to_nothing(name: str) -> None:
    """E1187: the empty name went to the controller."""
    with pytest.raises(ValidationError, match="needs a name"):
        aps.APNameUpdateIn(name=name)
    assert aps.APNameUpdateIn(name=" lobby ").name == "lobby"
