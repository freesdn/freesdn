# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1070, E1127: a change of one Omada setting keeps the others of the same object.

Each of these writes sent the caller's fields alone, and Omada 6.3 replaces what it is sent
(lab 6.3.0.111): what the change did not name went back to its default. No recording holds
these paths, so the controller here is a fake that replaces whole.
"""

from __future__ import annotations

import copy
import inspect
from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaNotFoundError,
    OmadaNotReadBackError,
    OmadaRefusedError,
)

#: Writes of one settings object.
OBJECTS = [
    "update_switch_stp_config",
    "update_switch_igmp_config",
    "update_qos_config",
    "update_dhcp_snooping_config",
    "update_voice_vlan_config",
    "update_surveillance_vlan_config",
    "update_dhcp_relay_config",
    "update_switch_storm_control",
    "update_switch_jumbo_frame",
    "update_switch_arp_inspection",
    "update_port_dot1x_config",
    "update_port_mac_auth_config",
    "update_hotspot_config",
    "update_captive_portal_config",
    "update_wids_wips_config",
    "update_regulatory_domain",
    "update_dfs_config",
    "update_channel_pilot_schedule",
    "update_sms_gateway_config",
    "update_ipsec_config",
    "update_openvpn_config",
    "update_l2tp_config",
    "update_pptp_config",
    "update_sslvpn_config",
    "update_dmz_config",
    "update_ospf_config",
    "update_rip_config",
    "update_vrrp_config",
    "update_bgp_config",
    "update_controller_notification_settings",
    "update_controller_maintenance_window",
    "update_cloud_access",
    "update_site_notifications_subscription",
]
#: Writes of one row of a list. A PoE schedule takes only the keys it has, so its own test
#: has it: test_poe_schedule_writes_on_6_3.py (E1419).
ROWS = [
    "update_switch_acl_rule",
    "update_ldap_profile",
    "update_hotspot_operator",
    "update_free_auth_policy",
    "update_ipsec_policy",
    "update_openvpn_user",
    "update_l2tp_user",
    "update_pptp_user",
    "update_sslvpn_user",
    "update_gre_tunnel",
    "update_one_to_one_nat",
    "update_static_ipv6_route",
    "update_app_filter_rule",
    "update_controller_admin",
    # E1127
    "update_walled_garden_entry",
    "update_voucher_template",
    "update_firmware_upgrade_schedule",
]
STORED = {"id": "row-1", "enabled": True, "interval": 30, "timers": {"hello": 10, "dead": 40}}
OTHER = {"id": "row-2", "enabled": False}


class _Controller:
    """One object, or one list of rows; a write replaces what it names."""

    def __init__(self, *, rows: bool) -> None:
        self.rows = rows
        self.stored: list[dict[str, Any]] = [copy.deepcopy(OTHER), copy.deepcopy(STORED)]
        self.sent: list[tuple[str, str, Any]] = []
        self.drops: set[str] = set()

    async def request(self, method: str, path: str, *, json_data: Any = None, **_kw: Any) -> Any:
        if method == "GET":
            return copy.deepcopy({"data": self.stored} if self.rows else self.stored[1])
        self.sent.append((method, path, copy.deepcopy(json_data)))
        self.stored[1] = {k: v for k, v in json_data.items() if k not in self.drops}
        return {}


def _client(*, rows: bool) -> tuple[OmadaApiClient, _Controller]:
    controller = _Controller(rows=rows)
    client = OmadaApiClient.__new__(OmadaApiClient)
    client.config = SimpleNamespace(cache_ttl_config=0, is_cloud=False)  # type: ignore[assignment]
    client._invalidate_on_write = lambda: None  # type: ignore[method-assign]
    client._request = controller.request  # type: ignore[method-assign,assignment]
    return client, controller


async def _change(client: OmadaApiClient, name: str, config: dict[str, Any], row: str) -> Any:
    write = getattr(client, name)
    *ids, _config = inspect.signature(write).parameters
    return await write(*[f"id-{n}" for n in range(len(ids) - 1)], *([row] if ids else []), config)


@pytest.mark.parametrize("name", [*OBJECTS, *ROWS])
async def test_a_change_of_one_field_keeps_the_others(name: str) -> None:
    """E1070, E1127."""
    client, controller = _client(rows=name in ROWS)

    await _change(client, name, {"timers": {"hello": 5}}, "row-1")

    changed = {**STORED, "timers": {"hello": 5, "dead": 40}}
    ((_method, path, body),) = controller.sent
    assert body == changed and controller.stored == [OTHER, changed]
    assert path.endswith("/row-1") or name in OBJECTS


async def test_a_row_that_is_not_there_is_not_written() -> None:
    client, controller = _client(rows=True)

    with pytest.raises(OmadaNotFoundError, match="VPN user row-9 is not on the controller"):
        await _change(client, "update_openvpn_user", {"enabled": False}, "row-9")
    assert controller.sent == []


async def test_a_field_the_controller_drops_is_a_failure() -> None:
    """It was answered "Success" and shown as applied."""
    client, controller = _client(rows=False)
    controller.drops.add("areas")

    with pytest.raises(OmadaApiError, match="did not keep: areas"):
        await _change(client, "update_ospf_config", {"areas": []}, "")


async def test_the_id_the_controller_gives_an_entry_is_not_a_failure() -> None:
    client, controller = _client(rows=False)
    neighbor = {"ip": "192.0.2.1", "remoteAs": 65001}
    write = controller.request

    async def gives_an_id(method: str, path: str, **kw: Any) -> Any:
        answer = await write(method, path, **kw)
        if method == "GET" and "neighbors" in answer:
            answer["neighbors"] = [{**n, "id": "n-1"} for n in answer["neighbors"]]
        return answer

    client._request = gives_an_id  # type: ignore[method-assign,assignment]

    await _change(client, "update_bgp_config", {"neighbors": [neighbor]}, "")

    assert controller.stored[1]["neighbors"] == [neighbor]


async def test_a_key_the_controller_hides_is_never_written_back_as_asterisks() -> None:
    client, controller = _client(rows=True)
    controller.stored[1]["preSharedKey"] = "******"

    with pytest.raises(OmadaRefusedError, match="preSharedKey of the IPsec policy only masked"):
        await _change(client, "update_ipsec_policy", {"enabled": False}, "row-1")
    assert controller.sent == []

    async def hides_the_key(method: str, path: str, **kw: Any) -> Any:
        answer = await write(method, path, **kw)
        if method == "GET":
            answer["data"][1]["preSharedKey"] = "******"
        return answer

    write, client._request = controller.request, hides_the_key  # type: ignore[method-assign,assignment]
    await _change(client, "update_ipsec_policy", {"preSharedKey": "test-key-1"}, "row-1")

    assert controller.stored[1] == {**STORED, "preSharedKey": "test-key-1"}


@pytest.mark.parametrize(
    ("name", "stored", "change", "where"),
    [
        (
            "update_bgp_config",
            {"asn": 65001, "neighbors": [{"ip": "192.0.2.1"}, {"password": "******"}]},
            {"asn": 65002},
            "neighbors[1].password",
        ),
        (
            "update_vrrp_config",
            {"groups": [{"vrid": 1, "authKey": "********"}]},
            {"enabled": False},
            "groups[0].authKey",
        ),
        (
            "update_hotspot_operator",
            {"id": "row-1", "users": [{"name": "a", "psk": "******"}]},
            {"name": "guests"},
            "users[0].psk",
        ),
        (
            "update_ospf_config",
            {"auth": {"type": 1, "md5": {"id": 1, "text": "***"}}},
            {"auth": {"type": 2, "md5": {"id": 2}}},
            "auth.md5.text",
        ),
    ],
    ids=["bgp", "vrrp", "row", "beside-a-named-one"],
)
async def test_a_hidden_key_further_in_is_not_written_back_either(
    name: str, stored: dict[str, Any], change: dict[str, Any], where: str
) -> None:
    """E1070, review: only the top of the object was searched, so a new AS number sent the
    asterisks as the neighbour's password."""
    client, controller = _client(rows=name in ROWS)
    controller.stored[1] = copy.deepcopy(stored)

    with pytest.raises(OmadaRefusedError) as refused:
        await _change(client, name, change, "row-1")

    assert f"shows {where} of the" in str(refused.value) and controller.sent == []


async def test_a_list_the_change_names_replaces_the_hidden_one() -> None:
    client, controller = _client(rows=False)
    controller.stored[1] = {"asn": 65001, "neighbors": [{"password": "******"}]}
    neighbors = [{"password": "test-key-1"}]

    await _change(client, "update_bgp_config", {"neighbors": neighbors}, "")

    assert controller.stored[1] == {"asn": 65001, "neighbors": neighbors}


@pytest.mark.parametrize("sign", ["********", "***redacted***"])
async def test_a_list_sent_back_with_a_hidden_key_in_it_is_refused(sign: str) -> None:
    """E1070, second review: a page edits one neighbour and sends the list back as it was
    read. The asterisks became the other one's password, and the read after showed them
    masked, so the change counted as made."""
    client, controller = _client(rows=False)
    controller.stored[1] = {"asn": 65001, "neighbors": [{"password": sign}, {"ip": "192.0.2.1"}]}
    neighbors = [{"password": sign}, {"ip": "192.0.2.9"}]

    with pytest.raises(OmadaRefusedError, match=r"shows neighbors\[0\].password of the BGP"):
        await _change(client, "update_bgp_config", {"neighbors": neighbors}, "")
    assert controller.sent == []


@pytest.mark.parametrize(
    ("name", "stored", "change", "where"),
    [
        (
            "update_ssid",
            {"name": "office", "pskSetting": {"versionPsk": 2, "securityKey": "******"}},
            {"name": "renamed"},
            "pskSetting.securityKey",
        ),
        (
            "update_ssid_advanced",
            {"name": "office", "pskSetting": {"versionPsk": 2, "securityKey": "******"}},
            {"apIsolation": True},
            "pskSetting.securityKey",
        ),
        (
            "update_wlan_group_advanced",
            {"mesh": True, "meshKey": "******"},
            {"mesh": False},
            "meshKey",
        ),
        (
            "update_snmp_config",
            {"contact": "", "privacyPassword": "********"},
            {"contact": "ops"},
            "privacyPassword",
        ),
    ],
)
async def test_the_other_whole_writes_ask_for_a_hidden_key_too(
    name: str, stored: dict[str, Any], change: dict[str, Any], where: str
) -> None:
    """E1070, second review: these writes merge on their own, and only the shared one asked."""
    client, controller = _client(rows=False)
    controller.stored[1] = copy.deepcopy(stored)
    client._controller_version = "6.3.0.111"
    client._endpoint_unsupported = lambda _endpoint: False  # type: ignore[method-assign]

    async def row(*_ids: str) -> Any:
        return copy.deepcopy(controller.stored[1])

    client._ssid_row = row  # type: ignore[method-assign]
    ids = {"update_ssid": ["site", "ssid"], "update_ssid_advanced": ["site", "group", "ssid"]}
    args = ids.get(name, ["site", "group"] if name == "update_wlan_group_advanced" else ["site"])
    extra = {"wlan_id": "group"} if name == "update_ssid" else {}

    with pytest.raises(OmadaRefusedError, match=f"shows {where} of the"):
        await getattr(client, name)(*args, change, **extra)
    assert controller.sent == []


@pytest.mark.parametrize("name", ["update_snmp_config", "update_controller_smtp_config"])
async def test_the_sign_further_in_keeps_the_stored_secret(name: str) -> None:
    """E255, review: FreeSDN's own sign was dropped only at the top of these settings;
    further in, it was sent as the password."""
    client, controller = _client(rows=False)
    settings = {"contact": "", "account": {"user": "a", "password": "test-key-1"}}
    controller.stored[1] = {"mailServer": settings} if "smtp" in name else settings
    client._endpoint_unsupported = lambda _endpoint: False  # type: ignore[method-assign]

    async def section(_name: str, **_kw: Any) -> Any:
        return copy.deepcopy(controller.stored[1]["mailServer"])

    client._controller_section = section  # type: ignore[method-assign]
    change = {"account": {"user": "b", "password": "***redacted***"}}

    await getattr(client, name)(*([] if "smtp" in name else ["site"]), change)

    kept = {"contact": "", "account": {"user": "b", "password": "test-key-1"}}
    assert controller.stored[1] == ({"mailServer": kept} if "smtp" in name else kept)


async def test_an_administrators_hash_is_not_sent_as_the_password() -> None:
    """E1070, review: a new e-mail address sent the hash the controller shows as the
    password."""
    client, controller = _client(rows=True)
    account = {"id": "row-1", "name": "ops", "email": "a@example.net"}
    shown = {**account, "password": "$2a$10$abc", "passwordHash": "$2a$10$abc"}
    controller.stored[1] = dict(shown)

    await _change(client, "update_controller_admin", {"email": "b@example.net"}, "row-1")
    controller.stored[1] = dict(shown)
    await _change(client, "update_controller_admin", {"password": "test-key-1"}, "row-1")

    assert [body for _method, _path, body in controller.sent] == [
        {**account, "email": "b@example.net"},
        {**account, "password": "test-key-1"},
    ]


async def test_a_row_after_the_first_page_is_found() -> None:
    """E1636: ``/users`` gives ten rows when no page is named, so the eleventh administrator
    was "not on the controller"."""
    client, controller = _client(rows=True)
    others = [{"id": f"u{n}", "name": f"ops{n}", "email": "a@example.net"} for n in range(12)]

    async def request(method: str, path: str, **kw: Any) -> Any:
        if method != "GET":
            controller.sent.append((method, path, kw["json_data"]))
            others[11].update(kw["json_data"])
            return {}
        params = kw.get("params") or {}
        size = int(params.get("currentPageSize") or 10)
        start = (int(params.get("currentPage") or 1) - 1) * size
        page = copy.deepcopy(others[start : start + size])
        return {"totalRows": len(others), "currentPage": start // size + 1, "data": page}

    client._request = request  # type: ignore[method-assign]
    await client.update_controller_admin("u11", {"email": "b@example.net"})
    [(_method, path, body)] = controller.sent
    assert path.endswith("/users/u11")
    assert body == {"id": "u11", "name": "ops11", "email": "b@example.net"}


def _reads_back(client: OmadaApiClient, controller: _Controller, after: dict[str, Any]) -> None:
    """The controller keeps what it is sent and shows ``after`` from then on."""
    write = controller.request

    async def request(method: str, path: str, **kw: Any) -> Any:
        if method == "GET" and controller.sent:
            return copy.deepcopy(after)
        return await write(method, path, **kw)

    client._request = request  # type: ignore[method-assign,assignment]


@pytest.mark.parametrize(
    ("sent", "after"),
    [
        ({"preSharedKey": "test-key-1"}, {}),
        ({"apiKey": "test-key-1"}, {"apiKey": ""}),
        ({"peers": [{"ip": "192.0.2.1", "authKey": "k-1"}]}, {"peers": [{"ip": "192.0.2.1"}]}),
        ({"peers": [{"password": "test-key-1"}]}, {"peers": [{"password": "$2a$10$abc"}]}),
        ({"timers": {"hello": 30}}, {"timers": {"hello": "30"}}),
        ({"interval": "30"}, {"interval": 30}),
        ({"macs": ["aa:bb:cc:00:11:22"]}, {"macs": ["AA-BB-CC-00-11-22"]}),
    ],
    ids=[
        "key-left-out",
        "key-shown-empty",
        "key-further-in-left-out",
        "password-further-in-as-a-hash",
        "number-as-text",
        "text-as-number",
        "mac-spelling",
    ],
)
async def test_what_the_controller_only_spells_otherwise_was_kept(
    sent: dict[str, Any], after: dict[str, Any]
) -> None:
    """E1070, review: such a change was in force and ended as one that has to be checked,
    with a 502."""
    client, controller = _client(rows=False)
    _reads_back(client, controller, after)

    await _change(client, "update_ipsec_config", sent, "")

    assert len(controller.sent) == 1


@pytest.mark.parametrize(
    ("sent", "after", "lost"),
    [
        ({"preSharedKey": "test-key-1"}, {"preSharedKey": "test-key-0"}, "preSharedKey"),
        ({"macs": ["aa:bb:cc:00:11:22"]}, {"macs": ["AA-BB-CC-00-11-23"]}, "macs"),
        ({"on": True}, {"on": "True"}, "on"),
        ({"servers": ["192.0.2.1", "192.0.2.2"]}, {"servers": ["192.0.2.2"]}, "servers"),
        ({"interval": 30}, {}, "interval"),
        # A secret's word in the name, and no secret (second review).
        ({"passwordMinLength": 12}, {"passwordMinLength": 8}, "passwordMinLength"),
        ({"passwordRules": {"length": 12}}, {"passwordRules": {"length": 8}}, "passwordRules"),
        ({"communityList": ["a", "b"]}, {"communityList": ["a"]}, "communityList"),
    ],
    ids=[
        "old-key",
        "another-mac",
        "a-switch-as-text",
        "one-of-two",
        "left-out",
        "shortest-password",
        "password-rules",
        "one-community-of-two",
    ],
)
async def test_another_value_is_still_not_kept(
    sent: dict[str, Any], after: dict[str, Any], lost: str
) -> None:
    client, controller = _client(rows=False)
    _reads_back(client, controller, after)

    with pytest.raises(OmadaApiError, match=f"did not keep: {lost}$") as failed:
        await _change(client, "update_ipsec_config", sent, "")
    assert not isinstance(failed.value, OmadaNotReadBackError)


async def test_a_list_in_another_order_is_not_called_refused() -> None:
    """E1070, review: FreeSDN cannot tell for each setting whether its order counts."""
    client, controller = _client(rows=False)
    sent = [{"ip": "192.0.2.1"}, {"ip": "192.0.2.2"}]
    _reads_back(client, controller, {"servers": [{**row, "id": "s"} for row in reversed(sent)]})

    with pytest.raises(OmadaNotReadBackError, match="servers back in another order") as unsure:
        await _change(client, "update_ipsec_config", {"servers": sent}, "")
    assert "could not be confirmed" in str(unsure.value)


@pytest.mark.parametrize("nothing", [{}, {"data": None}, {"data": []}])
async def test_a_setting_nobody_has_set_yet_can_be_set(nothing: dict[str, Any]) -> None:
    """E1070, review: the controller reads it as nothing, and the write was stopped as one
    whose settings could not be read."""
    client, controller = _client(rows=False)
    controller.stored[1] = nothing

    await _change(client, "update_ospf_config", {"routerId": "192.0.2.1"}, "")

    assert [body for _method, _path, body in controller.sent] == [{"routerId": "192.0.2.1"}]


async def test_a_list_where_an_object_belongs_is_not_written_over() -> None:
    client, controller = _client(rows=False)
    controller.stored[1] = {"data": [{"id": "a"}]}

    with pytest.raises(OmadaRefusedError, match="could not be read; nothing was sent"):
        await _change(client, "update_ospf_config", {"routerId": "192.0.2.1"}, "")
    assert controller.sent == []
