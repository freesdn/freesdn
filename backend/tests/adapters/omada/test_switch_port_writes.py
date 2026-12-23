# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E571: a change to a switch port, as an Omada controller takes it.

FreeSDN sent ``{"profileOverrides": {...}}``, ``{"enable": x}`` and
``{"poe": {"enable": x}}``. No controller version knows them: it drops an unknown key,
answers "Success", and the page showed a change that was never made.

The fake controller below follows the request classes of 5.15.24.18, 6.2.14.11 and
6.3.0.111: one flat object, replaced whole; an unknown key is dropped; ``poe`` is 0 or 1;
a setting left out while the port has settings of its own is lost."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.apply_context import counting_device_writes
from app.adapters.omada import adapter as adapter_mod
from app.adapters.omada import client as client_mod
from app.adapters.omada.adapter import OmadaAdapter
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    SITE,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install

MAC = "02-00-00-00-02-00"
PORT = f"/sites/{SITE}/switches/{MAC}/ports/7"

# What a port has of its own once it no longer follows its profile.
OWN = {
    "poe": 1,
    "flowControlEnable": False,
    "eeeEnable": False,
    "bandWidthCtrlType": 0,
    "dot1x": 1,
    "portIsolationEnable": False,
    "lldpMedEnable": True,
    "topoNotifyEnable": False,
    "loopbackDetectEnable": False,
    "loopbackDetectVlanBasedEnable": False,
    "spanningTreeEnable": True,
    "spanningTreeSetting": {"priority": 128, "edgePort": True, "bpduProtect": True},
    "dhcpL2RelaySettings": {"enable": False},
}
VLANS = {
    "nativeNetworkId": "net-office",
    "networkTagsSetting": 2,
    "tagNetworkIds": ["net-cams", "net-voip"],
    "untagNetworkIds": ["net-office"],
    "voiceNetworkEnable": False,
    "voiceDscpEnable": False,
}
PROFILE = {"id": "prof-1", "name": "desk", **OWN, "poe": 2, **VLANS, "vlanConfigEnable": True}
ALWAYS = {
    "name": "desk 7",
    "disable": False,
    "profileId": "prof-1",
    "operation": "SWITCHING",
    "linkSpeed": 0,
    "duplex": 0,
    "portAlertEnable": True,
}
ON_6 = {"tagIds": ["label-1"], "dot1pPriority": 0, "trustMode": 1}
READ_ONLY_FIELDS = {"id": "port-id-7", "port": 7, "supportPoe": True, "profileName": "desk"}
NEVER_LEFT_OUT = ("name", "profileId", "disable")


class FakeSwitch(FakeLanController):
    """One switch port of a 6.3 controller."""

    vlans_on_a_port = True

    def __init__(self) -> None:
        super().__init__()
        self.profiles = {"prof-1": copy.deepcopy(PROFILE)}
        self.port: dict[str, Any] = {
            **READ_ONLY_FIELDS,
            **ALWAYS,
            **copy.deepcopy(OWN),
            "profileOverrideEnable": False,
        }
        if self.vlans_on_a_port:
            self.port |= {**ON_6, **copy.deepcopy(VLANS), "profileVlanOverrideEnable": False}
        self.sent: list[dict[str, Any]] = []
        self.drops: tuple[str, ...] = ()
        self.answer: httpx.Response | None = None
        self.reads_after_a_write_fail = False

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == PORT:
            if self.sent and self.reads_after_a_write_fail:
                return _err(-1, "General error.")
            return _ok(copy.deepcopy(self.port))
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path != PORT:
            return super().write(method, path, body)
        assert method == "PATCH"
        self.sent.append(copy.deepcopy(body))
        if self.answer is not None:
            return self.answer
        if "poe" in body and (type(body["poe"]) is not int or body["poe"] not in (0, 1)):
            return _err(-1001, "PortSetting parameter [poe] should be 0 or 1")
        known = {*ALWAYS, *OWN, "bandCtrl", "stormCtrl", "profileOverrideEnable"}
        if self.vlans_on_a_port:
            known |= {*ON_6, *VLANS, "profileVlanOverrideEnable", "voiceNetworkId", "voiceDscp"}
        new = {k: v for k, v in copy.deepcopy(body).items() if k in known - set(self.drops)}
        for key in (*NEVER_LEFT_OUT, *self.drops):
            new.setdefault(key, self.port.get(key))
        profile = self.profiles[new["profileId"]]
        # A port that follows its profile shows the profile's settings.
        if not new.get("profileOverrideEnable"):
            new |= {k: copy.deepcopy(profile[k]) for k in OWN if k != "poe"}
            new["poe"] = self.port["poe"] if profile["poe"] == 2 else profile["poe"]
        if self.vlans_on_a_port and not new.get("profileVlanOverrideEnable"):
            new |= {k: copy.deepcopy(profile[k]) for k in VLANS}
        new["operation"] = str(new.get("operation", "switching")).upper()
        self.port = {**READ_ONLY_FIELDS, **new}
        return _ok(None)


class FakeSwitch515(FakeSwitch):
    """The same port on 5.15: its VLANs are its profile's."""

    vlans_on_a_port = False


@pytest.fixture(autouse=True)
def _no_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_PORT_READ_BACK_WAITS", (0, 0), raising=False)
    monkeypatch.setattr(adapter_mod, "_POE_ON_RETRY_WAITS", (0, 0))


@pytest.fixture()
def switch(monkeypatch: pytest.MonkeyPatch) -> FakeSwitch:
    ctrl = FakeSwitch()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def switch515(monkeypatch: pytest.MonkeyPatch) -> FakeSwitch515:
    ctrl = FakeSwitch515()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def _change(change: dict[str, Any]) -> Any:
    return await (await _adapter()).change_switch_port("02:00:00:00:02:00", 7, change)


def _changed(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    return {k: after.get(k) for k in before | after if before.get(k) != after.get(k)}


@pytest.mark.parametrize(
    ("call", "becomes"),
    [
        (lambda a: a.set_port_enabled(MAC, 7, False), {"disable": True}),
        (lambda a: a.set_port_poe(MAC, 7, False), {"poe": 0}),
        (lambda a: a.set_switch_port_stp(MAC, 7, False), {"spanningTreeEnable": False}),
        (lambda a: a.set_switch_port_isolation(MAC, 7, True), {"portIsolationEnable": True}),
        (lambda a: a.set_switch_port_flow_control(MAC, 7, True), {"flowControlEnable": True}),
        (
            lambda a: a.set_switch_port_speed_duplex(MAC, 7, "1G", "full"),
            {"linkSpeed": 3, "duplex": 2},
        ),
        (lambda a: a.change_switch_port(MAC, 7, {"eee": True}), {"eeeEnable": True}),
        (lambda a: a.change_switch_port(MAC, 7, {"dot1x": 2}), {"dot1x": 2}),
        (lambda a: a.change_switch_port(MAC, 7, {"name": "uplink"}), {"name": "uplink"}),
    ],
)
async def test_each_port_write_changes_the_port_and_nothing_else(switch, call, becomes) -> None:
    """E571: every one of these answered success and changed nothing. Now the port has the
    change, and all it had before: what the profile gave it goes along when the port
    stops following it."""
    before = copy.deepcopy(switch.port)

    result = await call(await _adapter())

    assert result.success, result.error
    assert len(switch.sent) == 1
    after = _changed(before, switch.port)
    assert after.pop("profileOverrideEnable", True) is True
    # The page fills in what a spanning tree setting has no value for.
    after.pop("spanningTreeSetting", None)
    assert after == becomes
    setting = switch.port["spanningTreeSetting"]
    assert setting.items() >= OWN["spanningTreeSetting"].items()


async def test_lldp_off_takes_what_hangs_on_it_along(switch) -> None:
    """E571: the topology notice is only for a port with LLDP-MED on."""
    result = await (await _adapter()).set_switch_port_lldp(MAC, 7, False)

    assert result.success, result.error
    [body] = switch.sent
    assert body["lldpMedEnable"] is False and "topoNotifyEnable" not in body


async def test_the_whole_port_is_sent_flat(switch) -> None:
    """E571: the body the controller's page sends for PoE off on a port that follows its
    profile: no nesting, no ``enable``, and every setting in force."""
    assert (await _change({"poe_enabled": False})).success

    [body] = switch.sent
    assert body["profileOverrideEnable"] is True and body["profileVlanOverrideEnable"] is False
    assert body["poe"] == 0 and body["disable"] is False
    assert not {"profileOverrides", "enable"} & set(body)
    assert set(OWN) <= set(body) and set(ON_6) <= set(body)
    assert body["operation"] == "switching"
    assert not set(READ_ONLY_FIELDS) & set(body)


async def test_a_name_alone_leaves_the_port_with_its_profile(switch) -> None:
    """E571: only a setting the profile has makes the port stop following it."""
    assert (await _change({"name": "uplink", "enabled": False})).success

    [body] = switch.sent
    assert body["profileOverrideEnable"] is False and body["profileVlanOverrideEnable"] is False
    assert not {"poe", "spanningTreeEnable", "dot1x"} & set(body)
    assert switch.port["disable"] is True and switch.port["name"] == "uplink"


async def test_a_port_that_is_already_so_is_not_written(switch) -> None:
    """E571: nothing to change, nothing sent, and no port taken off its profile."""
    before = copy.deepcopy(switch.port)

    result = await _change(
        {"poe_enabled": True, "spanning_tree": True, "tagged_network_ids": ["net-voip", "net-cams"]}
    )

    assert result.success and switch.sent == [] and switch.port == before


async def test_vlans_of_a_port(switch) -> None:
    """E571: the VLAN form sent ``nativeNetworkId`` inside ``profileOverrides``. The native
    network goes among the untagged ones and never among the tagged ones, as the page
    sends it; the one before leaves, or the port would go on sending its traffic."""
    result = await _change({"native_network_id": "net-cams"})

    assert result.success, result.error
    [body] = switch.sent
    assert body["profileVlanOverrideEnable"] is True and body["profileOverrideEnable"] is False
    assert body["nativeNetworkId"] == "net-cams" and body["networkTagsSetting"] == 2
    assert body["tagNetworkIds"] == ["net-voip"] and body["untagNetworkIds"] == ["net-cams"]


@pytest.mark.parametrize(
    ("tagged", "setting", "lists"),
    [
        ("all", 0, None),
        ([], 1, None),
        (["net-guests", "net-office"], 2, ["net-guests"]),
    ],
)
async def test_tagged_networks_of_a_port(switch, tagged, setting, lists) -> None:
    """E571: every network, none, or a list; the lists go only with the last."""
    result = await _change({"tagged_network_ids": tagged})

    assert result.success, result.error
    [body] = switch.sent
    assert body["networkTagsSetting"] == setting and body.get("tagNetworkIds") == lists
    assert ("untagNetworkIds" in body) is (lists is not None)
    assert body["nativeNetworkId"] == "net-office"


async def test_the_voice_network_of_a_port(switch) -> None:
    """E571: on with its network, and off without one."""
    assert (await _change({"voice_network_id": "net-voip"})).success
    assert switch.port["voiceNetworkEnable"] and switch.port["voiceNetworkId"] == "net-voip"

    assert (await _change({"voice_network_id": None})).success
    assert switch.port["voiceNetworkEnable"] is False
    assert "voiceNetworkId" not in switch.sent[-1]


async def test_vlans_on_5_15_are_the_profiles(switch515) -> None:
    """E571: a 5.15 port has no VLAN field: it would drop it and answer "Success"."""
    for change in (
        {"native_network_id": "net-cams"},
        {"tagged_network_ids": []},
        {"name": "x", "voice_network_id": None},
    ):
        result = await _change(change)
        assert not result.success and result.error_code == "CONFLICT"
        assert "come from its port profile" in result.error and "Nothing was sent" in result.error
    assert switch515.sent == []


async def test_a_port_on_5_15(switch515) -> None:
    """E571: the 5.15 body has no VLAN part, and a speed needs settings of the port's own."""
    assert (await _change({"name": "uplink"})).success
    assert set(switch515.sent[0]) <= {*NEVER_LEFT_OUT, "profileOverrideEnable", "portAlertEnable"}

    assert (await _change({"link_speed": 3, "duplex": 2})).success
    body = switch515.sent[1]
    assert body["profileOverrideEnable"] is True and set(OWN) <= set(body)
    assert not {*VLANS, "profileVlanOverrideEnable", "tagIds"} & set(body)
    assert switch515.port["linkSpeed"] == 3 and switch515.port["name"] == "uplink"


async def test_a_change_the_controller_drops_is_a_failure(switch) -> None:
    """E571: "Success" to a key it dropped is what made all of this look done."""
    switch.drops = ("flowControlEnable",)

    result = await _change({"flow_control": True, "name": "uplink"})

    assert not result.success and result.error_code == "OUTCOME_UNKNOWN"
    assert "did not keep: flowControlEnable" in result.error
    assert len(switch.sent) == 1


async def test_a_port_that_cannot_be_read_back_is_not_a_success(switch) -> None:
    """E571: the write was taken; whether it holds is not known."""
    switch.reads_after_a_write_fail = True

    with counting_device_writes() as sent:
        result = await _change({"poe_enabled": False})

    assert not result.success and "could not be read back" in result.error
    assert sent.took_any()


async def test_a_setting_the_switch_does_not_have_is_no_failure(switch) -> None:
    """E571: the profile names EEE, this switch has none and shows none. A PoE change is
    not a failure for that; a change of EEE itself is."""
    switch.drops = ("eeeEnable",)
    switch.port["eeeEnable"] = None

    assert (await _change({"poe_enabled": False})).success
    assert (await _change({"eee": False})).success

    result = await _change({"eee": True})
    assert not result.success and "did not keep: eeeEnable" in result.error


@pytest.mark.parametrize(
    ("port", "word"),
    [
        ({"operation": "AGGREGATING"}, "part of a LAG"),
        ({"operation": "MIRRORING"}, "a mirror port"),
        ({"configStack": True}, "a stack port"),
        ({"configMlagPeerLink": True}, "M-LAG"),
        ({"profileId": None}, "did not answer all settings"),
    ],
)
async def test_a_port_that_cannot_be_sent_whole_is_left_alone(switch, port, word) -> None:
    """E571: the object is replaced whole; a LAG member sent without its LAG may leave it."""
    switch.port |= port

    result = await _change({"name": "uplink"})

    assert not result.success and result.error_code == "CONFLICT"
    assert word in result.error and "Nothing was sent" in result.error
    assert switch.sent == []


@pytest.mark.parametrize(
    "change",
    [
        {},
        {"poe": {"enable": False}},
        {"profileOverrides": {"poe": 0}},
        {"poe_enabled": True, "vlan": 5},
        {"poe_enabled": 0},
        {"enabled": None},
        {"dot1x": 3},
        {"dot1x": True},
        {"link_speed": 3},
        {"link_speed": 0, "duplex": 2},
        {"name": " uplink"},
        {"name": 'say "hi"'},
        {"native_network_id": None},
        {"tagged_network_ids": "net-cams"},
        {"rate_limit": {"ingress_kbps": 10}},
        {"rate_limit": {"both": 100}},
        {"storm_control": {"broadcast": 100}},
        {"loopback_detection": True},
    ],
)
async def test_a_change_that_cannot_be_made_is_refused(switch, change) -> None:
    """E571: refused, with the reason, and never dropped without a word."""
    result = await _change(change)

    assert not result.success and result.error_code == "CONFLICT"
    assert "Nothing was sent" in result.error and switch.sent == []


async def test_spanning_tree_and_loopback_detection_are_one_choice(switch) -> None:
    """E571: the controller has one choice for the two; a change that names both is clear."""
    assert (await _change({"loopback_detection": True, "spanning_tree": False})).success
    assert switch.port["loopbackDetectEnable"] and not switch.port["spanningTreeEnable"]

    refused = await _change({"spanning_tree": True})
    assert not refused.success and "Switch loopback detection off" in refused.error
    assert "in the same change" in refused.error

    assert (await _change({"spanning_tree": True, "loopback_detection": False})).success
    assert switch.port["spanningTreeEnable"] and not switch.port["loopbackDetectEnable"]


async def test_a_port_without_poe(switch) -> None:
    """E571: PoE on is refused there; PoE off is so already."""
    switch.port |= {"supportPoe": False, "poe": None}

    refused = await _change({"poe_enabled": True})
    assert not refused.success and "cannot supply PoE" in refused.error
    assert (await _change({"poe_enabled": False})).success
    assert switch.sent == []


async def test_the_rate_limit_of_a_port(switch) -> None:
    """E571: the route's kbps become the controller's fields, a direction left alone stays."""
    adapter = await _adapter()
    on = {"bandWidthCtrlType": 1, "bandCtrl": {"ingressRate": 5000, "egressRate": 2000}}
    assert (await adapter.set_switch_port_bandwidth(MAC, 7, on)).success
    band = {"ingressLimit": 5000, "ingressUnit": 1, "egressLimit": 2000, "egressUnit": 1}
    assert switch.sent[-1]["bandWidthCtrlType"] == 1
    assert switch.sent[-1]["bandCtrl"] == {**band, "ingressEnable": True, "egressEnable": True}

    only = {"bandWidthCtrlType": 1, "bandCtrl": {"egressRate": 3000}}
    assert (await adapter.set_switch_port_bandwidth(MAC, 7, only)).success
    assert switch.port["bandCtrl"]["ingressLimit"] == 5000
    assert switch.port["bandCtrl"]["egressLimit"] == 3000

    assert (await adapter.set_switch_port_bandwidth(MAC, 7, {"bandWidthCtrlType": 0})).success
    assert switch.port["bandWidthCtrlType"] == 0 and "bandCtrl" not in switch.sent[-1]


async def test_storm_control_can_only_be_switched_off(switch) -> None:
    """E571: the route takes packets per second, which an Omada switch does not have."""
    adapter = await _adapter()
    storm = {"rateMode": 0, "broadcastEnable": True, "broadcast": 10, "action": 0}
    switch.port |= {"profileOverrideEnable": True, "bandWidthCtrlType": 2, "stormCtrl": storm}
    on = {"broadcastEnable": True, "multicastEnable": False, "unknownUnicastEnable": False}

    refused = await adapter.set_switch_port_storm_control(MAC, 7, {**on, "broadcastRate": 500})
    assert not refused.success and "packets" in refused.error and switch.sent == []
    limited = await _change({"rate_limit": {"ingress_kbps": 1000}})
    assert not limited.success and "storm control on" in limited.error and switch.sent == []

    # Another setting of the port takes the storm control along.
    assert (await _change({"flow_control": True})).success
    assert switch.port["bandWidthCtrlType"] == 2
    assert switch.port["stormCtrl"].items() >= storm.items()

    off = await adapter.set_switch_port_storm_control(MAC, 7, {**on, "broadcastEnable": False})
    assert off.success and switch.port["bandWidthCtrlType"] == 0


async def test_another_profile_for_a_port(switch) -> None:
    """E571: the port gets the profile, and its settings when it follows it."""
    switch.profiles["prof-2"] = {**copy.deepcopy(PROFILE), "id": "prof-2", "dot1x": 2, "poe": 0}

    result = await _change({"profile_id": "prof-2"})

    assert result.success, result.error
    assert switch.sent[0]["profileOverrideEnable"] is False
    assert switch.port["profileId"] == "prof-2"
    assert switch.port["dot1x"] == 2 and switch.port["poe"] == 0


async def test_a_profile_without_vlans_needs_them_from_the_change(switch) -> None:
    """E571: 6.x has profiles without VLANs; a port that follows one has to have its own."""
    bare = {k: v for k, v in PROFILE.items() if k not in VLANS}
    switch.profiles["prof-2"] = {**copy.deepcopy(bare), "id": "prof-2", "vlanConfigEnable": False}

    refused = await _change({"profile_id": "prof-2"})
    assert not refused.success and "no VLANs" in refused.error and switch.sent == []

    result = await _change(
        {
            "profile_id": "prof-2",
            "native_network_id": "net-office",
            "tagged_network_ids": ["net-cams"],
        }
    )
    assert result.success, result.error
    assert switch.port["profileVlanOverrideEnable"] is True
    assert switch.port["tagNetworkIds"] == ["net-cams"]


async def test_a_poe_cycle_really_cycles(switch) -> None:
    """E571: a cycle answered success and the camera on the port never restarted."""
    result = await (await _adapter()).cycle_poe_port(MAC, 7, duration=0)

    assert result.success, result.error
    assert [body["poe"] for body in switch.sent[:2]] == [0, 1]
    assert switch.port["poe"] == 1


@pytest.mark.parametrize("profile_poe", [1, 2])
async def test_a_poe_cycle_leaves_a_port_with_its_profile(switch, profile_poe) -> None:
    """E571: a cycle took the port off its port profile for good. 2 leaves the PoE to the
    port: it has to be on before the port goes back."""
    switch.profiles["prof-1"]["poe"] = profile_poe
    before = copy.deepcopy(switch.port)

    result = await (await _adapter()).cycle_poe_port(MAC, 7, duration=0)

    assert result.success, result.error
    assert "own" not in result.message
    assert _changed(before, switch.port) == {}
    assert [body.get("poe") for body in switch.sent] == {1: [0, None], 2: [0, 1, None]}[profile_poe]


@pytest.mark.parametrize(
    ("said", "port", "changes"),
    [
        ("changed meanwhile", {"flowControlEnable": True}, {}),
        ("another profile meanwhile", {"profileId": "prof-2"}, {}),
        ("the controller keeps it so", {}, {"stays": True}),
        ("the controller refuses it", {}, {"refuses": True}),
        ("its profile has the PoE off", {}, {"profile_poe": 0}),
    ],
)
async def test_a_port_that_cannot_go_back_has_its_power_and_says_so(
    switch, monkeypatch, said, port, changes
) -> None:
    """E571: a port somebody changed during the cycle is left as it is, and so is one the
    controller does not let back; both have power, and the answer says what they are now."""
    switch.profiles["prof-2"] = {**copy.deepcopy(PROFILE), "id": "prof-2", "poe": 1}
    switch.profiles["prof-1"]["poe"] = changes.get("profile_poe", 1)
    write, route = switch.write, switch.route

    def read(path: str, params: httpx.QueryParams) -> httpx.Response:
        answer = route(path, params)
        if path == PORT and len(switch.sent) == 1:
            switch.port |= port  # once the read back has seen the port without power
        return answer

    def controller(method: str, path: str, body: Any) -> httpx.Response:
        if switch.sent and body["profileOverrideEnable"] is False:
            if changes.get("refuses"):
                switch.sent.append(body)
                return _err(-39000, "Not now.")
            if changes.get("stays"):
                switch.sent.append(body)
                return _ok(None)
        return write(method, path, body)

    monkeypatch.setattr(switch, "write", controller)
    monkeypatch.setattr(switch, "route", read)

    result = await (await _adapter()).cycle_poe_port(MAC, 7, duration=0)

    assert result.success, (said, result.error)
    assert switch.port["poe"] == 1 and switch.port["profileOverrideEnable"] is True
    assert switch.port.items() >= port.items()
    assert "Port 7: it has settings of its own now" in result.message


async def test_a_port_with_settings_of_its_own_keeps_them_through_a_cycle(switch) -> None:
    """E571: it never followed its profile: nothing to go back to, and nothing to say."""
    switch.port |= {"profileOverrideEnable": True, "flowControlEnable": True}
    before = copy.deepcopy(switch.port)

    result = await (await _adapter()).cycle_poe_port(MAC, 7, duration=0)

    assert result.success and "own" not in result.message
    after = _changed(before, switch.port)
    after.pop("spanningTreeSetting", None)
    assert after == {}


@pytest.mark.parametrize("port", [{"supportPoe": False}, {"supportPoe": None}])
async def test_a_port_without_poe_is_not_cycled(switch, port) -> None:
    """E571: the answer was "was switched off and could not be switched on again" for a
    port that has no PoE at all."""
    switch.port |= {**port, "poe": None}

    result = await (await _adapter()).cycle_poe_port(MAC, 7, duration=0)

    assert not result.success and result.error_code == "CONFLICT"
    assert result.error == "Port 7 has no PoE. Nothing was sent."
    assert switch.sent == []


async def test_a_cycle_whose_switch_off_was_not_kept_leaves_the_port_on(switch) -> None:
    """E571: the switch-off was taken but not kept: the port is switched on all the same."""
    switch.drops = ("poe",)

    result = await (await _adapter()).cycle_poe_port(MAC, 7, duration=0)

    assert not result.success and "may not have restarted" in result.error
    assert switch.port["poe"] == 1


async def test_a_disabled_port_is_shown_as_disabled() -> None:
    """E571: the controller's word is ``disable``; read as ``enable``, every port was on."""
    raw = {"port": 7, "name": "desk 7", "poe": 1}

    assert OmadaAdapter._normalize_port({**raw, "disable": True}).enabled is False
    assert OmadaAdapter._normalize_port({**raw, "disable": False}).enabled is True


def test_no_other_place_writes_a_port() -> None:
    """E571: every wrong form was sent by a writer of its own; there is one now."""
    import inspect

    source = inspect.getsource(client_mod)
    assert source.count('/ports/{port_id}", json_data=') == 1
    assert '{"profileOverrides":' not in source


async def test_a_port_read_without_its_operation_is_not_a_failed_write(switch) -> None:
    """E571: "switching" was sent and compared with what the row did not say, so a change
    the controller had kept was answered as one it had not."""
    route = switch.route

    def without(path: str, params: httpx.QueryParams) -> httpx.Response:
        answer = route(path, params)
        if path != PORT:
            return answer
        return _ok({k: v for k, v in answer.json()["result"].items() if k != "operation"})

    switch.route = without

    result = await _change({"flow_control": True})

    assert result.success, result.message
    assert switch.port["flowControlEnable"] is True
