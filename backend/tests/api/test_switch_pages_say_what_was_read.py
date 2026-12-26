# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The switch pages show what was read of this switch, and say so when nothing was (E855,
E856, E860, E863, E864, E1521, E1522).

The routes run against real rows in PostgreSQL; the controller is a fake adapter that
answers as Omada's does, or the real UniFi adapter, never connected.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterConnectionError
from app.adapters.omada.exceptions import OmadaApiError, OmadaUnsupportedEndpointError
from app.api.v1.endpoints import access_points as aps
from app.api.v1.endpoints import devices
from app.api.v1.endpoints import switches as sw
from app.models.devices import DeviceClient
from tests.api.test_switch_writes_are_honest import (  # noqa: F401 (fixtures)
    _Switch,
    mode,
    unifi,
    world,
)

#: The same switch as FreeSDN has it, and as a controller spells it.
_FREESDN, _OMADA = "AA:BB:CC:00:00:01", "AA-BB-CC-00-00-01"
_OTHER = "AA-BB-CC-00-00-02"


class _Reads(_Switch):
    """A controller whose reads answer ``answers[name]``, or raise it."""

    def __init__(self, **answers: Any) -> None:
        super().__init__()
        self.reads = answers

    def _read(self, name: str) -> Any:
        if isinstance(self.reads[name], Exception):
            raise self.reads[name]
        return self.reads[name]

    async def get_events(self, limit: int) -> Any:
        return self._read("log")[:limit]

    async def get_alerts(self, limit: int) -> Any:
        return self._read("log")[:limit]

    async def get_switch_clients(self, _mac: str) -> Any:
        return self._read("clients")

    async def get_switch_stp_config(self) -> Any:
        return self._read("setting")

    async def get_switch_igmp_config(self, _mac: str) -> Any:
        return self._read("setting")

    async def get_static_routes(self) -> Any:
        return self._read("setting")

    async def get_switch_mac_table(self, _mac: str) -> Any:
        return self._read("setting")

    async def get_switch_acl_rules(self, _mac: str) -> Any:
        return self._read("setting")

    async def get_ap_clients(self, _mac: str) -> Any:
        return self._read("setting")

    async def get_ap_rf_scan(self, _mac: str) -> Any:
        return self._read("setting")

    async def create_port_profile(self, _config: Any) -> Any:
        return self._read("setting")

    async def update_port_profile(self, _id: str, _config: Any) -> Any:
        return self._read("setting")

    async def delete_port_profile(self, _id: str) -> Any:
        return self._read("setting")


async def _ask(db_session: Any, w: Any, route: Callable[..., Any], **more: Any) -> Any:
    return await route(str(w.device.id), session=db_session, _user=w.user, **more)


def _row(message: str, mac: str | None) -> dict[str, Any]:
    return {"message": message, "device_mac": mac, "client_mac": "02-00-00-00-00-44"}


# ── E855: a switch's events and alerts are its own ───────────────────────────


@pytest.mark.parametrize("route", [sw.get_device_events, sw.get_device_alerts])
async def test_a_switch_has_its_own_events_in_any_spelling(
    db_session: Any,
    world: Any,  # noqa: F811
    route: Any,
) -> None:
    """E855: Omada spells a MAC with dashes, FreeSDN with colons: none matched, and the
    events of the whole site were shown as this switch's."""
    world.device.mac_address = _FREESDN
    await db_session.commit()
    world.adapter = _Reads(log=[_row("other", _OTHER), _row("own", _OMADA), _row("site", None)])

    shown = await _ask(db_session, world, route, limit=100)

    assert [row["message"] for row in shown] == ["own"]


@pytest.mark.parametrize("route", [sw.get_device_events, sw.get_device_alerts])
async def test_a_row_that_names_the_switch_only_in_its_text_counts(
    db_session: Any,
    world: Any,  # noqa: F811
    route: Any,
) -> None:
    """Whether each firmware sends the device beside the text is not known: without this a
    switch of one that does not would never have an event."""
    world.device.mac_address = _FREESDN
    await db_session.commit()
    own, other = f"[switch:{_OMADA}] was connected.", f"[switch:{_OTHER}] was connected."
    of_the_other = _row(f"{own} Seen by another device.", _OTHER)
    world.adapter = _Reads(log=[_row(other, None), _row(own, None), of_the_other])

    shown = await _ask(db_session, world, route, limit=100)

    assert [row["message"] for row in shown] == [own]


async def test_a_mac_that_is_none_matches_no_text(db_session: Any, world: Any) -> None:  # noqa: F811
    """A stored value that is no whole address was found inside any text."""
    world.device.mac_address = "02"
    await db_session.commit()
    world.adapter = _Reads(log=[_row(f"[switch:{_OTHER}] was connected in 2026.", None)])

    assert await _ask(db_session, world, sw.get_device_events, limit=100) == []


@pytest.mark.parametrize("route", [sw.get_device_events, sw.get_device_alerts])
async def test_a_switch_without_events_has_none(
    db_session: Any,
    world: Any,  # noqa: F811
    route: Any,
) -> None:
    """E855: a switch that nothing happened to showed what happened to the others, with the
    MAC addresses of their clients."""
    world.adapter = _Reads(log=[_row("other", _OTHER), _row("site", None)])

    assert await _ask(db_session, world, route, limit=100) == []


@pytest.mark.parametrize("route", [sw.get_device_events, sw.get_device_alerts])
async def test_a_quiet_switch_is_found_behind_a_busy_one(
    db_session: Any,
    world: Any,  # noqa: F811
    route: Any,
) -> None:
    """E855: the controller's log is the whole site's, so the rows asked for are counted
    once the others are out of it."""
    own = [_row(f"own {n}", _OMADA) for n in range(3)]
    world.adapter = _Reads(log=[_row("other", _OTHER)] * 5 + own)

    shown = await _ask(db_session, world, route, limit=2)

    assert [row["message"] for row in shown] == ["own 0", "own 1"]


# ── E856: a switch's clients ─────────────────────────────────────────────────


async def _with_a_stored_client(db_session: Any, w: Any) -> None:
    db_session.add(
        DeviceClient(
            device_id=w.device.id,
            mac_address="02:00:00:00:00:44",
            is_online=True,
            hostname="pc",
            tx_bytes=7_000_000,
            rx_bytes=1_000_000,
        )
    )
    await db_session.commit()


async def test_clients_that_could_not_be_read_are_not_those_of_the_last_sync(
    db_session: Any,
    world: Any,  # noqa: F811
) -> None:
    """E856: the failure was swallowed, and the page showed the stored rows as the clients
    that are connected now."""
    await _with_a_stored_client(db_session, world)
    world.adapter = _Reads(clients=OmadaApiError("General error."))

    with pytest.raises(HTTPException) as failed:
        await _ask(db_session, world, sw.get_switch_clients)

    assert failed.value.status_code == 502


async def test_a_switch_nobody_is_connected_to_has_no_clients(
    db_session: Any,
    world: Any,  # noqa: F811
) -> None:
    """E856: the controller lists none, which is an answer."""
    await _with_a_stored_client(db_session, world)
    world.adapter = _Reads(clients=[])

    assert await _ask(db_session, world, sw.get_switch_clients) == []


@pytest.mark.parametrize("without", ["the read", "a controller"])
async def test_the_bytes_of_a_stored_client_are_no_rate(
    db_session: Any,
    unifi: Any,  # noqa: F811
    without: str,
) -> None:
    """E856: 8 MB since the client connected were shown as an activity of 8 MB a second."""
    await _with_a_stored_client(db_session, unifi)
    switch = str(unifi.device.id)
    if without == "a controller":
        unifi.device.controller_id = None
        await db_session.commit()
        db_session.expire_all()

    [client] = await sw.get_switch_clients(switch, session=db_session, _user=unifi.user)

    assert (client["hostname"], client["activity"]) == ("pc", None)


@pytest.mark.parametrize("kind", ["unifi", "gone_vendor"])
@pytest.mark.parametrize("controller", ["offline", "busy"])
async def test_stored_clients_do_not_wait_for_a_controller_without_this_read(
    db_session: Any,
    unifi: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    controller: str,
    kind: str,
) -> None:
    """Review of E856: UniFi has no read of a switch's clients, but was connected to before it
    was asked. While it was offline the page got an error, and not the stored rows."""
    await _with_a_stored_client(db_session, unifi)
    unifi.ctrl.controller_type = kind
    await db_session.commit()

    async def _refuses(*_args: Any) -> Any:
        if controller == "busy":  # its turn is not to be had
            raise HTTPException(503, detail="The device is busy")
        raise AdapterConnectionError("no answer")

    if controller == "busy":
        monkeypatch.setattr(sw, "_get_adapter_for_device", _refuses)
    else:
        monkeypatch.setattr(type(unifi.adapter), "connect", _refuses)

    [client] = await _ask(db_session, unifi, sw.get_switch_clients)

    assert client["hostname"] == "pc"


# ── E863: what the firmware does not serve, and what failed ──────────────────


@pytest.mark.parametrize(
    "route",
    [
        sw.get_stp_config,
        sw.get_igmp_config,
        sw.get_static_routes,
        sw.get_mac_table,
    ],
    ids=lambda f: f.__name__,
)
@pytest.mark.parametrize(
    ("failure", "status"),
    [(NotImplementedError("no such read"), 501), (OmadaApiError("General error."), 502)],
    ids=["not served", "failed"],
)
async def test_a_setting_that_was_not_read_says_why(
    db_session: Any,
    world: Any,  # noqa: F811
    route: Any,
    failure: Exception,
    status: int,
) -> None:
    """E863: "this controller does not serve it" and "the read failed" are two answers."""
    world.adapter = _Reads(setting=failure)

    with pytest.raises(HTTPException) as refused:
        await _ask(db_session, world, route)

    assert refused.value.status_code == status


# ── E1522: what this vendor or firmware does not have is a 501 ───────────────


@pytest.mark.parametrize(
    "route",
    [
        sw.get_acl_rules,
        sw.get_mac_table,
        sw.get_switch_clients,
        aps.get_ap_clients,
        aps.get_ap_rf_scan,
    ],
    ids=lambda f: f.__name__,
)
@pytest.mark.parametrize(
    ("failure", "status"),
    [
        (NotImplementedError("no such read"), 501),
        (OmadaUnsupportedEndpointError("Unsupported request path."), 501),
        (OmadaApiError("General error."), 502),
    ],
    ids=["not served", "not on this firmware", "failed"],
)
async def test_a_read_this_firmware_lacks_is_no_failed_controller(
    db_session: Any,
    world: Any,  # noqa: F811
    route: Any,
    failure: Exception,
    status: int,
) -> None:
    """E1522: they were "Controller error", as if it had not answered."""
    if route in (aps.get_ap_clients, aps.get_ap_rf_scan):
        world.device.device_type = "access_point"
        await db_session.commit()
    world.adapter = _Reads(setting=failure, clients=failure)

    with pytest.raises(HTTPException) as refused:
        await _ask(db_session, world, route)

    assert refused.value.status_code == status


@pytest.mark.parametrize(
    ("route", "more"),
    [
        (sw.update_dhcp_snooping_config, {"config": {"enabled": True}}),
        (sw.update_stp_config, {"config": {"enabled": True}}),
        (sw.update_igmp_config, {"config": {"enabled": True}}),
        (sw.update_qos_config, {"config": {"enabled": True}}),
        (sw.create_acl_rule, {"config": {"name": "r"}}),
        (sw.update_acl_rule, {"config": {"name": "r"}, "rule_id": "r1"}),
        (sw.delete_acl_rule, {"rule_id": "r1"}),
        (sw.create_switch_poe_schedule, {"config": {"name": "s"}}),
        (sw.update_switch_poe_schedule, {"config": {"name": "s"}, "schedule_id": "s1"}),
        (sw.delete_switch_poe_schedule, {"schedule_id": "s1"}),
    ],
    ids=lambda v: getattr(v, "__name__", ""),
)
async def test_a_write_the_vendor_lacks_is_refused(
    db_session: Any,
    unifi: Any,  # noqa: F811
    route: Any,
    more: dict[str, Any],
) -> None:
    """E1522: answered 200 with "success": false, which a caller that goes by the status
    takes for done."""
    with pytest.raises(HTTPException) as refused:
        await _ask(db_session, unifi, route, **more)

    assert refused.value.status_code == 501


@pytest.mark.parametrize(
    ("route", "more"),
    [
        (sw.create_port_profile, {"config": {"name": "p"}}),
        (sw.update_port_profile, {"config": {"name": "p"}, "profile_id": "p1"}),
        (sw.delete_port_profile, {"profile_id": "p1"}),
    ],
    ids=["create", "update", "delete"],
)
@pytest.mark.parametrize(("code", "status"), [("NOT_SUPPORTED", 501), ("API_ERROR", 502)])
async def test_a_port_profile_the_vendor_cannot_write_is_no_failed_controller(
    db_session: Any,
    world: Any,  # noqa: F811
    route: Any,
    more: dict[str, Any],
    code: str,
    status: int,
) -> None:
    """E1522: a 502 for both."""
    world.adapter = _Reads(setting=AdapterResult.fail("No.", error_code=code, message="No."))

    with pytest.raises(HTTPException) as refused:
        await _ask(db_session, world, route, **more)

    assert refused.value.status_code == status


# ── E1521: a reading nobody has is not 0 ─────────────────────────────────────


async def _readings(db_session: Any, w: Any) -> list[tuple[Any, ...]]:
    names = ("uptime", "cpu_usage", "memory_usage", "poe_budget", "poe_used")
    args: dict[str, Any] = {"session": db_session, "_user": w.user}
    await db_session.commit()
    listed = await sw.list_switches(None, None, None, page=1, per_page=50, **args)
    one = await sw.get_switch(str(w.device.id), **args)
    return [tuple(getattr(row, name) for name in names) for row in (*listed.items, one)]


async def test_a_reading_the_switch_did_not_give_is_none(
    db_session: Any,
    world: Any,  # noqa: F811
) -> None:
    """E1521: a switch whose load nobody read was shown with 0 % CPU, and one that says
    nothing of its PoE as one that gives 0 W of 0."""
    world.device.device_metadata = {}
    assert await _readings(db_session, world) == [(None,) * 5] * 2

    world.device.uptime_seconds = 0
    world.device.cpu_usage_percent = world.device.memory_usage_percent = 0.0
    world.device.device_metadata = {"poe_budget_watts": 240}
    first, second, _ = world.ports
    first.poe_power_watts = 4.5
    assert await _readings(db_session, world) == [(0, 0.0, 0.0, 240, 4.5)] * 2

    # The sync leaves the column empty for a port that gives nothing.
    first.poe_power_watts = None
    first.port_metadata = {**first.port_metadata, "poe_power": 0.0}
    assert (await _readings(db_session, world))[1][4] == 0.0


# ── E864: how many ports a VLAN has ──────────────────────────────────────────


async def _counts(db_session: Any, w: Any) -> dict[int, tuple[Any, Any]]:
    rows = await _ask(db_session, w, sw.get_switch_vlans)
    return {row["vlan_id"]: (row["untagged_ports"], row["tagged_ports"]) for row in rows}


async def test_a_port_that_tags_all_vlans_is_counted_in_each(
    db_session: Any,
    world: Any,  # noqa: F811
) -> None:
    """E864: such a port has no list, and was counted in none."""
    uplink, access, _ = world.ports
    uplink.vlan_id = 10
    uplink.port_metadata = {"native_vlan": 10, "tagged_vlans": [], "tagged_mode": "all"}
    access.port_metadata = {"native_vlan": 1, "tagged_vlans": [20], "tagged_mode": "list"}
    await db_session.commit()

    assert await _counts(db_session, world) == {10: (1, 0), 20: (0, 2)}


@pytest.mark.parametrize("ports", ["without VLANs", "none"])
async def test_ports_that_say_nothing_of_vlans_are_not_counted(
    db_session: Any,
    world: Any,  # noqa: F811
    ports: str,
) -> None:
    """E864: UniFi's port read has no VLANs, and each VLAN was on 0 ports."""
    for port in world.ports:
        port.vlan_id, port.port_metadata = None, {"port": port.port_number}
        if ports == "none":
            await db_session.delete(port)
    await db_session.commit()

    assert await _counts(db_session, world) == {10: (None, None), 20: (None, None)}


# ── E860: why a page switches something off ──────────────────────────────────


async def test_the_pages_get_the_reason_under_the_name_they_ask_for(
    db_session: Any,
    world: Any,  # noqa: F811
) -> None:
    """E860: the page looks for "port.poe_control" among the restrictions, which were always
    empty."""

    async def _of(**device: Any) -> dict[str, Any]:
        for name, value in device.items():
            setattr(world.device, name, value)
        await db_session.commit()
        return await devices.get_device_capabilities(world.device.id, world.user, db_session)

    as_switch = await _of()
    assert (as_switch["can_poe_control"], as_switch["profile_restrictions"]) == (True, {})

    switched_off = await _of(capabilities={"can_poe_control": False})
    assert list(switched_off["profile_restrictions"]) == ["port.poe_control"]
    assert "switched off" in switched_off["profile_restrictions"]["port.poe_control"]

    as_ap = await _of(capabilities={}, device_type="access_point")
    assert set(as_ap["profile_restrictions"]) == {
        "port.poe_control",
        "port.admin_control",
        "port.vlan_config",
    }
    assert "through the controller" in as_ap["profile_restrictions"]["port.poe_control"]
    assert as_ap["restricted_capabilities"] == 3

    alone = await _of(controller_id=None)
    assert "of this type" in alone["profile_restrictions"]["port.admin_control"]
