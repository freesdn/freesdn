# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E629: a write reaches the device in the controller's own site it belongs to.

An Omada controller can have several sites. The PoE page and its schedules, the access
point page and the device actions never said which one, and the adapter took the first:
the device was not found there, or a port of another switch was written."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.adapters.omada.adapter import OmadaAdapter
from app.api.v1.endpoints import access_points, devices, poe, switches
from app.core.device_slot import device_slots
from app.models.core import Controller
from app.models.devices import Device
from app.services import device_live_read, device_writes
from app.services.adapter_factory import build_adapter_for_controller, choose_site_to_adopt
from app.services.device_control import DeviceControlService
from app.services.ztp import SITE_ASSIGNED, AdoptionOrchestrator
from app.tasks import bulk_operations
from app.tasks import poe as poe_tasks


def _device(own_site: str | None) -> Device:
    ctrl = Controller(
        id=uuid4(),
        name="c",
        controller_type="omada",
        host="192.0.2.1",
        port=443,
        site_id=uuid4(),
        config={"username": "u", "password": "p"},
    )
    device = Device(
        id=uuid4(),
        name="d",
        device_type="switch",
        site_id=ctrl.site_id,
        controller_id=ctrl.id,
        mac_address="AA:BB:CC:00:00:01",
        device_metadata={"_omada_site_id": own_site} if own_site else {},
    )
    device.controller = ctrl
    return device


def _page(module: Any) -> Any:
    async def build(device: Device, _monkeypatch: Any) -> str | None:
        return (await module._get_adapter_for_device(device)).get_active_site_id()

    return build


async def _action(device: Device, _monkeypatch: Any) -> str | None:
    service = DeviceControlService(MagicMock())
    service.get_controller = AsyncMock(return_value=device.controller)  # type: ignore[method-assign]
    return (await service.get_adapter_for_device(device)).get_active_site_id()


async def _bulk(device: Device, _monkeypatch: Any) -> str | None:
    return bulk_operations._adapter_for_device(device).get_active_site_id()


async def _schedule(device: Device, monkeypatch: Any) -> str | None:
    """Up to the write of the ports: the adapter that is handed them."""
    used: list[OmadaAdapter] = []

    async def write(_db: Any, _device: Any, adapter: Any, changes: Any, **_more: Any) -> Any:
        used.append(adapter)
        return dict.fromkeys(changes, AdapterResult.ok({}))

    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(OmadaAdapter, "change_switch_port", AsyncMock(), raising=False)
    monkeypatch.setattr(device_slots, "acquire", AsyncMock(return_value=object()))
    monkeypatch.setattr(device_slots, "arelease", AsyncMock())
    monkeypatch.setattr(device_writes, "write_switch_ports", write)
    schedule = SimpleNamespace(id=uuid4(), name="night", port_numbers=[1])
    await poe_tasks._apply_schedule_to_device(None, schedule, device, poe_enabled=True)
    return used[0].get_active_site_id()


CALLERS = [
    pytest.param(_page(poe), id="PoE page"),
    pytest.param(_schedule, id="PoE schedule"),
    pytest.param(_page(access_points), id="access point page"),
    pytest.param(_action, id="device action"),
    pytest.param(_page(switches), id="switch page"),
    pytest.param(_page(devices), id="device page"),
    pytest.param(_bulk, id="bulk operation"),
]


@pytest.mark.parametrize("active_site", CALLERS)
async def test_a_write_goes_to_the_site_of_its_device(
    monkeypatch: pytest.MonkeyPatch, active_site: Any
) -> None:
    monkeypatch.setattr(device_live_read, "take_device_turn", AsyncMock())

    assert await active_site(_device("site-2"), monkeypatch) == "site-2"
    # From before the sync kept it: it is looked for when something is written to it.
    assert await active_site(_device(None), monkeypatch) is None


async def test_a_refusal_because_of_the_site_is_not_an_unknown_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E629: FreeSDN refuses a device in another site's part of the controller, and sends
    nothing. The batch answered that its outcome is unknown."""
    device = _device("site-1")
    device.controller.site_mappings = {"site-1": str(device.site_id), "site-2": str(uuid4())}
    adapter, controller = _omada(device, site_1=[], site_2=[MAC])
    rows = MagicMock()
    rows.scalars.return_value.all.return_value = [device]

    async def write(_s: Any, one: Device, *_more: Any) -> AdapterResult:
        return await adapter.reboot_device(one.mac_address)

    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(devices, "_get_adapter_for_device", AsyncMock(return_value=adapter))
    monkeypatch.setattr(devices, "_batch_device_write", write)
    monkeypatch.setattr(devices, "is_unscoped_superuser", lambda _user: True)

    answer = await devices._batch_action(
        [device.id],
        "reboot_device",
        MagicMock(id=uuid4()),
        SimpleNamespace(execute=AsyncMock(return_value=rows)),  # type: ignore[arg-type]
        permission="device:admin",
    )

    assert controller.written == []
    assert [r["outcome"] for r in answer["results"]] == ["rejected"]


async def test_a_batch_goes_to_the_site_of_each_device(monkeypatch: pytest.MonkeyPatch) -> None:
    """One login for the controller's devices, and each in its own site."""
    first, second = _device("site-1"), _device("site-2")
    second.controller, second.controller_id = first.controller, first.controller_id
    sites: list[tuple[str, str | None]] = []
    adapter = OmadaAdapter(host="192.0.2.1", username="u", password="p")
    adapter.set_active_site("site-1")  # as it is built for the first of them

    async def write(_s: Any, device: Device, *_more: Any) -> AdapterResult:
        sites.append((device.device_metadata["_omada_site_id"], adapter.get_active_site_id()))
        return AdapterResult.ok({})

    rows = MagicMock()
    rows.scalars.return_value.all.return_value = [first, second]
    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(devices, "_get_adapter_for_device", AsyncMock(return_value=adapter))
    monkeypatch.setattr(devices, "_batch_device_write", write)
    monkeypatch.setattr(devices, "is_unscoped_superuser", lambda _user: True)

    await devices._batch_action(
        [first.id, second.id],
        "reboot_device",
        MagicMock(id=uuid4()),
        SimpleNamespace(execute=AsyncMock(return_value=rows)),  # type: ignore[arg-type]
        permission="device:admin",
    )

    assert sites == [("site-1", "site-1"), ("site-2", "site-2")]


MAC = "AA:BB:CC:00:00:01"


class _Sites:
    """The client of a controller with two sites: what each lists, and what was written."""

    def __init__(self, **devices: list[str]) -> None:
        self.devices = {site.replace("_", "-"): macs for site, macs in devices.items()}
        #: The sites that list their devices as waiting to be adopted.
        self.pending: tuple[str, ...] = ()
        self.asked: list[str] = []
        self.written: list[tuple[str, str, str]] = []

    async def get_sites(self) -> list[dict[str, Any]]:
        self.asked.append("sites")
        return [{"siteId": site, "name": site} for site in self.devices]

    async def get_devices(self, site_id: str) -> list[dict[str, Any]]:
        self.asked.append(site_id)
        status = {"statusCategory": 2 if site_id in self.pending else 1}
        macs = self.devices[site_id]
        return [{"mac": mac.replace(":", "-"), "type": "ap", **status} for mac in macs]

    async def change_switch_port(self, site: str, mac: str, port: int, _change: Any) -> Any:
        self.written.append(("change_switch_port", site, mac))
        return {"port": port}

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)

        async def write(site: str, mac: str, *_more: Any, **_named: Any) -> dict[str, Any]:
            self.written.append((name, site, mac))
            return {}

        return write


def _omada(device: Device, **sites: list[str]) -> tuple[OmadaAdapter, _Sites]:
    adapter: Any = build_adapter_for_controller(device.controller, device)
    adapter._client = _Sites(**sites)
    return adapter, adapter._client


async def test_a_device_moved_to_another_site_is_found_there_once() -> None:
    """E629: a device moved to another site on the controller was written to in the one it
    was stored with, until a discovery. It is looked for in the others, and its site is
    kept: in a new dict, as a change inside the stored one is not saved."""
    device = _device("site-1")
    stored = device.device_metadata
    adapter, controller = _omada(device, site_1=["AA:BB:CC:00:00:99"], site_2=[MAC])

    assert (await adapter.update_ap_name(MAC, "hall")).success
    assert (await adapter.set_device_led(MAC, 1)).success

    assert [site for _name, site, _mac in controller.written] == ["site-2", "site-2"]
    assert controller.asked[:3] == ["site-1", "sites", "site-2"]
    assert controller.asked.count("sites") == 1 and adapter.get_active_site_id() == "site-2"
    assert device.device_metadata == {"_omada_site_id": "site-2"}
    assert device.device_metadata is not stored and stored == {"_omada_site_id": "site-1"}


#: Every write that names a device, but those that asked for its site before.
_WRITES: dict[str, Any] = {
    "port": lambda a: a.change_switch_port(MAC, 1, {"poe_enabled": False}),
    "LAG": lambda a: a.delete_switch_lag(MAC, 1),
    "WAN": lambda a: a.set_gateway_wan_connect(MAC, 1, False),
    "gateway PoE": lambda a: a.set_gateway_port_poe(MAC, 1, False),
    "AP port": lambda a: a.configure_ap_lan_port(MAC, {}),
    "AP radio": lambda a: a.update_ap_radio(MAC, "5g", {}),
    "AP SSIDs": lambda a: a.update_ap_ssid_override(MAC, []),
    "AP name": lambda a: a.update_ap_name(MAC, "hall"),
    "AP location": lambda a: a.set_ap_location(MAC, 1.0, 2.0),
    "adopt": lambda a: a.adopt_device(MAC),
    "forget": lambda a: a.forget_device(MAC),
    "IGMP": lambda a: a.update_switch_igmp_config(MAC, {}),
    "ACL create": lambda a: a.create_switch_acl_rule(MAC, {}),
    "ACL update": lambda a: a.update_switch_acl_rule(MAC, "r", {}),
    "ACL delete": lambda a: a.delete_switch_acl_rule(MAC, "r"),
    "cable test": lambda a: a.run_cable_test(MAC, 1),
    "ping": lambda a: a.run_ping(MAC, "192.0.2.9"),
    "traceroute": lambda a: a.run_traceroute(MAC, "192.0.2.9"),
}


@pytest.mark.parametrize("name", _WRITES)
async def test_a_write_never_guesses_the_site_of_a_device(name: str) -> None:
    """E629: a device stored without its site was written to in the controller's first one."""
    write = _WRITES[name]
    device = _device(None)
    adapter, controller = _omada(device, site_1=[], site_2=[])

    refused = await write(adapter)

    assert controller.written == [] and refused.error_code == "CONFLICT"
    assert "does not know in which site" in refused.error and "Nothing was sent" in refused.error

    # The controller's only site is no guess.
    adapter, controller = _omada(device, site_1=[])
    assert (await write(adapter)).success
    assert [site for _name, site, _mac in controller.written] == ["site-1"]


async def test_a_device_stored_without_its_site_is_looked_for() -> None:
    """E629: and the site it is in is kept."""
    device = _device(None)
    adapter, controller = _omada(device, site_1=[], site_2=[MAC])

    assert (await adapter.change_switch_port(MAC, 1, {"poe_enabled": False})).success

    assert controller.written == [("change_switch_port", "site-2", MAC)]
    assert device.device_metadata == {"_omada_site_id": "site-2"}


async def test_the_networks_of_another_site_are_not_written_to_a_moved_switch() -> None:
    """E629: the ids of a change were looked up for the site the switch was stored with. It
    is refused once, and the next request looks them up for the new one."""
    device = _device("site-1")
    change = {"native_network_id": "net-of-site-1"}
    adapter, controller = _omada(device, site_1=[], site_2=[MAC])

    refused = await adapter.change_switch_port(MAC, 1, change)

    assert refused.error_code == "CONFLICT" and "try again" in refused.error
    assert controller.written == []
    assert device.device_metadata == {"_omada_site_id": "site-2"}
    adapter, controller = _omada(device, site_1=[], site_2=[MAC])
    assert (await adapter.change_switch_port(MAC, 1, change)).success
    assert controller.written == [("change_switch_port", "site-2", MAC)]


async def test_a_batch_keeps_the_site_of_its_own_device_only() -> None:
    """E629: one adapter writes to many devices of a controller, and is built for the first."""
    device = _device("site-1")
    other = "AA:BB:CC:00:00:02"
    adapter, controller = _omada(device, site_1=[MAC], site_2=[other])

    assert (await adapter.update_ap_name(other, "hall")).success
    assert (await adapter.update_ap_name(MAC, "desk")).success

    assert [site for _name, site, _mac in controller.written] == ["site-2", "site-1"]
    assert device.device_metadata == {"_omada_site_id": "site-1"}


async def test_a_site_that_was_set_for_a_user_is_not_left() -> None:
    """E629: who may use one site of a controller names the MACs of a batch reboot. A device
    of another site is not found for them, as before."""
    adapter: Any = OmadaAdapter(host="192.0.2.1", username="u", password="p")
    adapter._client = controller = _Sites(site_1=[], site_2=[MAC])
    adapter.set_active_site("site-1")

    [rebooted] = await adapter.batch_reboot([MAC])

    assert rebooted.error_code == "NOT_FOUND"
    assert controller.written == [] and "site-2" not in controller.asked


#: These look the device up themselves.
_ACTIONS: dict[str, Any] = {
    "reboot": lambda a: a.reboot_device(MAC),
    "locate": lambda a: a.locate_device(MAC),
    "LED": lambda a: a.set_device_led(MAC, 1),
    "firmware": lambda a: a.upgrade_firmware(MAC),
}


@pytest.mark.parametrize("name", [*_WRITES, *_ACTIONS])
async def test_a_device_in_another_sites_part_of_the_controller_is_refused(name: str) -> None:
    """E629: somebody moved a device to a site of the controller that is another FreeSDN
    site's. The search for it led whoever may use only the first one there."""
    device = _device("site-1")
    device.controller.site_mappings = {"site-1": str(device.site_id), "site-2": str(uuid4())}
    adapter, controller = _omada(device, site_1=[], site_2=[MAC])

    for _again in range(2):
        refused = await {**_WRITES, **_ACTIONS}[name](adapter)
        assert refused.error_code == "CONFLICT"
        assert "belongs to another site in FreeSDN. Nothing was sent" in refused.error

    assert controller.written == []
    assert device.device_metadata == {"_omada_site_id": "site-1"}


def _mapped_anew(device: Device) -> None:
    """site-1, which the device was read from, is another FreeSDN site's since, and site-2
    is this one's. No sync ran yet."""
    device.controller.site_mappings = {"site-1": str(uuid4()), "site-2": str(device.site_id)}


@pytest.mark.parametrize("listed", [True, False])
@pytest.mark.parametrize("name", [*_WRITES, *_ACTIONS])
async def test_a_device_of_a_site_that_is_mapped_elsewhere_now_waits_for_a_sync(
    name: str, listed: bool
) -> None:
    """E1618: the device was written to in the site it was read from, whoever that one
    belongs to now. So was one that the controller did not list there."""
    if name in _ACTIONS and not listed:
        return  # these write to nothing that is not listed
    device = _device("site-1")
    _mapped_anew(device)
    adapter, controller = _omada(device, site_1=[MAC] if listed else [], site_2=[])

    for _again in range(2):
        refused = await {**_WRITES, **_ACTIONS}[name](adapter)
        assert refused.error_code == "CONFLICT"
        assert "belongs to another site in FreeSDN now. Nothing was sent" in refused.error
        assert "Run a sync" in refused.error

    assert controller.written == []


@pytest.mark.parametrize("named", [{}, {"site-2": str(uuid4())}, {"site-1": "branch"}])
async def test_a_device_whose_sites_mapping_was_taken_away_waits_for_a_sync(
    named: dict[str, str],
) -> None:
    """Review of 2026-12-29: the next sync puts it in the controller's own site. Until then
    whoever may use the site it was in before still restarted it."""
    device = _device("site-1")
    device.site_id, device.controller.site_mappings = uuid4(), named
    adapter, controller = _omada(device, site_1=[MAC], site_2=[])

    refused = await adapter.reboot_device(MAC)

    assert refused.error_code == "CONFLICT" and "Run a sync" in refused.error
    assert controller.written == []


@pytest.mark.parametrize("why", ["a rule put it there", "not mapped", "names no site"])
async def test_a_device_that_no_sync_would_move_is_not_refused(why: str) -> None:
    """E1618: it would wait for good."""
    device = _device("site-1")
    _mapped_anew(device)
    here = {"site-2": str(device.site_id)}
    if why == "a rule put it there":
        device.discovery_data = {SITE_ASSIGNED: True}
    else:
        named = {} if why == "not mapped" else {"site-1": "branch"}
        device.controller.site_mappings = {**here, **named}
    adapter, controller = _omada(device, site_1=[MAC], site_2=[])

    assert (await adapter.update_ap_name(MAC, "hall")).success
    assert controller.written == [("update_ap", "site-1", MAC)]


async def test_an_adoption_goes_where_the_mapping_of_now_says() -> None:
    """E1618: an adoption names its site by the mapping, and not by the record."""
    device, said = _device("site-1"), uuid4()
    device.controller.site_mappings = {"site-1": str(said), "site-2": str(device.site_id)}
    adapter, controller = _omada(device, site_1=[MAC], site_2=[MAC])
    controller.pending = ("site-1", "site-2")
    choose_site_to_adopt(adapter, device.controller, device, said)

    assert (await adapter.adopt_device(MAC)).success
    assert controller.written == [("adopt_device", "site-1", MAC)]


async def test_each_device_of_a_batch_is_looked_at_for_itself(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1618: a batch has one login, which knew the mapping of its first device only."""
    first, second = _device("site-2"), _device("site-1")
    second.mac_address, second.site_id = "AA:BB:CC:00:00:02", first.site_id
    second.controller, second.controller_id = first.controller, first.controller_id
    _mapped_anew(first)
    adapter, controller = _omada(first, site_1=[second.mac_address], site_2=[MAC])
    rows = MagicMock()
    rows.scalars.return_value.all.return_value = [first, second]

    async def write(_s: Any, one: Device, *_more: Any) -> AdapterResult:
        return await adapter.reboot_device(one.mac_address)

    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(devices, "_get_adapter_for_device", AsyncMock(return_value=adapter))
    monkeypatch.setattr(devices, "_batch_device_write", write)
    monkeypatch.setattr(devices, "is_unscoped_superuser", lambda _user: True)

    answer = await devices._batch_action(
        [first.id, second.id],
        "reboot_device",
        MagicMock(id=uuid4()),
        SimpleNamespace(execute=AsyncMock(return_value=rows)),  # type: ignore[arg-type]
        permission="device:admin",
    )

    assert controller.written == [("reboot_device", "site-2", MAC)]
    assert [r["outcome"] for r in answer["results"]] == ["accepted", "rejected"]


async def test_a_site_of_the_same_freesdn_site_is_not_refused() -> None:
    """E629: two sites of the controller can be one FreeSDN site, and one that is not mapped
    is the site of the controller."""
    device = _device("site-1")
    for mappings in (
        {"site-1": str(device.site_id), "site-2": str(device.site_id)},
        {"site-1": str(device.site_id), "site-3": str(uuid4())},
    ):
        device.controller.site_mappings = mappings
        device.device_metadata = {"_omada_site_id": "site-1"}
        adapter, controller = _omada(device, site_1=[], site_2=[MAC])

        assert (await adapter.update_ap_name(MAC, "hall")).success
        assert controller.written == [("update_ap", "site-2", MAC)]


async def test_a_batch_does_not_leave_the_site_of_its_device() -> None:
    """E629: nor does a device that is not the one the adapter was built for."""
    device, other = _device("site-1"), "AA:BB:CC:00:00:02"
    device.controller.site_mappings = {"site-1": str(device.site_id), "site-2": str(uuid4())}
    adapter, controller = _omada(device, site_1=[MAC], site_2=[other])

    refused = await adapter.update_ap_name(other, "hall")

    assert refused.error_code == "CONFLICT" and controller.written == []


async def test_a_device_that_waits_in_several_sites_is_not_written_to_in_one() -> None:
    """E629: a device that waits to be adopted can be listed by several sites. The first of
    them was taken for its own."""
    device = _device(None)
    adapter, controller = _omada(device, site_1=[MAC], site_2=[MAC])
    controller.pending = ("site-1",)
    assert (await adapter.update_ap_name(MAC, "hall")).success
    assert [site for _name, site, _mac in controller.written] == ["site-2"]

    device = _device(None)
    adapter, controller = _omada(device, site_1=[MAC], site_2=[MAC])
    controller.pending = ("site-1", "site-2")
    refused = await adapter.adopt_device(MAC)
    assert refused.error_code == "NO_SITE" and "nothing was sent" in refused.error
    assert "Several sites of this controller list this device" in refused.error
    assert "Adopt it on the controller itself, in the site you want, or map" in refused.error
    assert controller.written == [] and device.device_metadata == {}


async def _to_adopt(
    device: Device, rule: dict[str, Any] | None = None, **sites: list[str]
) -> tuple[Any, _Sites]:
    """The adapter that an adoption gets, by hand or by a ``rule``; the device waits in each
    site that lists it. The sync read the VLANs of the first site."""
    ztp: Any = AdoptionOrchestrator()
    ztp._cached_controller = device.controller
    its_rule = SimpleNamespace(**{"target_site_id": None, "match_site_id": None, **(rule or {})})
    session = SimpleNamespace(
        scalars=AsyncMock(return_value=["site-1"]), get=AsyncMock(return_value=its_rule)
    )
    job = SimpleNamespace(
        triggered_by="manual" if rule is None else "auto_rule", rule_id=rule and uuid4()
    )
    adapter = await ztp._get_adapter(device, session, adopts=job)
    adapter._client = controller = _Sites(**sites)
    controller.pending = tuple(controller.devices)
    return adapter, controller


_ONE, _TWO, _BOTH = {"site_1": [MAC], "site_2": []}, {"site_1": [], "site_2": [MAC]}, None


@pytest.mark.parametrize(
    ("mapped", "here", "listed", "into"),
    [
        pytest.param({"site-1": "A", "site-2": "B"}, "B", _BOTH, "site-2", id="put into B"),
        pytest.param({"site-1": "A", "site-2": "B"}, "B", _ONE, "site-2", id="B does not list it"),
        pytest.param({"site-1": "A"}, "A", _BOTH, "site-1", id="the mapped one first"),
        pytest.param({"site-1": "A"}, "A", _TWO, "site-2", id="only one that is not mapped"),
        pytest.param({"site-1": "A", "site-2": "A"}, "A", _TWO, "site-2", id="one of two"),
        pytest.param({"site-1": "A", "site-2": "A"}, "A", _BOTH, None, id="two of two"),
        pytest.param({"site-1": "A"}, "B", _ONE, None, id="B is none of them"),
        pytest.param({}, "A", _TWO, "site-2", id="no mapping, one lists it"),
        pytest.param({}, "A", _BOTH, None, id="no mapping, both list it"),
    ],
)
async def test_a_waiting_device_is_adopted_into_its_site_in_freesdn(
    mapped: dict[str, str], here: str, listed: dict[str, list[str]] | None, into: str | None
) -> None:
    """Review of the merged sync round, points 2 and 5: several sites can list a device that
    waits, and the discovery stored the one it read last. A device that a rule had put into
    B was adopted into the site that is A. One that a single site lists was refused when no
    site was stored with it. E671: without a mapping it went to the site whose VLANs the sync
    had read, which is one of several that nobody had named."""
    device = _device("site-1")
    sites = {"A": device.controller.site_id, "B": uuid4()}
    device.site_id = sites[here]
    device.controller.site_mappings = {up: str(sites[name]) for up, name in mapped.items()}
    adapter, controller = await _to_adopt(device, **(listed or {"site_1": [MAC], "site_2": [MAC]}))

    result = await adapter.adopt_device(MAC)

    if into is None:
        assert (result.error_code, controller.written) == ("NO_SITE", [])
        assert device.device_metadata == {"_omada_site_id": "site-1"}
    else:
        assert controller.written == [("adopt_device", into, MAC)], result.error
        assert device.device_metadata == {"_omada_site_id": into}  # where it is asked for next


@pytest.mark.parametrize(
    ("mapped", "listed", "unread"),
    [
        pytest.param([], _ONE, "site-2", id="one of two"),
        pytest.param(["site-1"], _TWO, "site-1", id="the one that is named"),
    ],
)
async def test_a_site_that_cannot_be_read_may_list_the_device_too(
    monkeypatch: pytest.MonkeyPatch, mapped: list[str], listed: dict[str, list[str]], unread: str
) -> None:
    """The one that does list it is then not known to be the only one. E671: the site that
    the mapping names counted as one that does not list it."""
    device = _device("site-1")
    device.controller.site_mappings = {up: str(device.site_id) for up in mapped}
    adapter, controller = await _to_adopt(device, **listed)
    read = controller.get_devices

    async def get_devices(site_id: str) -> list[dict[str, Any]]:
        if site_id == unread:
            raise RuntimeError("busy")
        return await read(site_id)

    monkeypatch.setattr(controller, "get_devices", get_devices)

    assert not (await adapter.adopt_device(MAC)).success
    assert controller.written == []


_TWO_SITES = {"site-1": "A", "site-2": "B"}
_CHOOSE = "Adopt it by hand from its page"
_MAP = "map exactly one of its sites"


@pytest.mark.parametrize(
    ("mapped", "rule", "listed", "into"),
    [
        pytest.param(_TWO_SITES, "A", _BOTH, "site-1", id="the rule is for A"),
        pytest.param(_TWO_SITES, None, _BOTH, _CHOOSE, id="nothing says which"),
        pytest.param(_TWO_SITES, None, _ONE, "site-1", id="only A lists it"),
        pytest.param({"site-1": "A"}, None, _BOTH, "site-1", id="the only mapped one"),
        pytest.param({"site-1": "B"}, None, _BOTH, _CHOOSE, id="the only mapped one is not its"),
        pytest.param({"site-1": "A"}, None, _TWO, "site-2", id="only one that is not mapped"),
        pytest.param({"site-1": "A", "site-2": "A"}, None, _BOTH, _MAP, id="both are A"),
        pytest.param({}, None, _TWO, "site-2", id="no mapping, one lists it"),
        pytest.param({}, "A", _BOTH, _MAP, id="no mapping, both list it"),
    ],
)
async def test_a_rule_adopts_only_where_the_site_is_said(
    mapped: dict[str, str], rule: str | None, listed: dict[str, list[str]] | None, into: str
) -> None:
    """E671: the device is in A here because the discovery read that site first. A rule that
    names no site adopted it there, or wherever the last site read had moved it."""
    device = _device("site-1")
    sites = {"A": device.controller.site_id, "B": uuid4()}
    device.controller.site_mappings = {up: str(sites[name]) for up, name in mapped.items()}
    adapter, controller = await _to_adopt(
        device,
        {"match_site_id": sites[rule] if rule else None},
        **(listed or {"site_1": [MAC], "site_2": [MAC]}),
    )

    result = await adapter.adopt_device(MAC)

    if into in (_CHOOSE, _MAP):
        assert (result.error_code, controller.written) == ("NO_SITE", [])
        assert into in result.error and "nothing was sent" in result.error
    else:
        assert controller.written == [("adopt_device", into, MAC)], result.error


@pytest.mark.parametrize("sites", [_ONE, {"site_1": [MAC]}], ids=["one of two", "the only one"])
async def test_a_waiting_device_is_adopted_where_it_is_known(sites: dict[str, list[str]]) -> None:
    """E629: in the only site that lists it, or that the controller has."""
    adapter, controller = await _to_adopt(_device("site-1"), **sites)

    assert (await adapter.adopt_device(MAC)).success
    assert (await adapter.set_device_led(MAC, 1)).success

    assert [site for _name, site, _mac in controller.written] == ["site-1", "site-1"]
