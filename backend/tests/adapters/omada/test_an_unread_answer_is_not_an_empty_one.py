# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Omada reads and writes that took a failure, or a spelling, for an answer.

SORT E242 (the VLAN list), E247 (a request without a site), E250 (one WLAN group that
could not be read), E251 and E471 (an access point's clients), E254 (a PoE cycle whose
second half failed), E255 (the hidden SNMP community sent back), E256 (the DHCP settings
page on 6.3) and E461 (a switch's and an access point's settings)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.adapters.apply_context import count_device_write
from app.adapters.omada import adapter as adapter_mod
from app.adapters.omada import client as client_mod
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaPartialListError,
    OmadaTimeoutError,
    OmadaUnsettledWriteError,
    OmadaValidationError,
)
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    NETWORK_ROWS,
    SITE,
    WIRED_ROW,
    WIRELESS_ROW,
    FakeOmadaController,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
    _page,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import (
    SNMP,
    FakeSettingsController,
    _install,
)
from tests.adapters.omada.test_ssids_on_6_3 import GROUP, WLANS, FakeSsidController

OTHER = "wg-fake-2"


class _TwoGroups(FakeSsidController):
    """Two WLAN groups; the second one's SSIDs can fail to be read."""

    def __init__(self) -> None:
        super().__init__()
        self.ssids = {"ssid-a": {"id": "ssid-a", "name": "office"}}
        self.others = [{"id": "ssid-b", "name": "guests"}]
        self.answer: httpx.Response | None = None

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == WLANS:
            return _ok(_page([{"id": GROUP, "name": "A"}, {"id": OTHER, "name": "B"}], params))
        if path == f"{WLANS}/{OTHER}/ssids":
            return self.answer or _ok(_page(self.others, params))
        return super().route(path, params)


@pytest.fixture()
def groups(monkeypatch: pytest.MonkeyPatch) -> _TwoGroups:
    ctrl = _TwoGroups()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_the_ssid_list_is_whole_or_not_at_all(groups) -> None:
    """E250: a WLAN group that could not be read was left out, and the sync removed its
    SSIDs from FreeSDN as gone from the controller. Answered as an empty list, the failure
    was no failure to anyone; now it is one, with the SSIDs of the groups that were read."""
    adapter = await _adapter()
    groups.answer = _err(-1, "General error.")

    with pytest.raises(OmadaApiError) as failure:
        await adapter.get_ssids()

    assert [s["name"] for s in failure.value.rows] == ["office"]
    assert failure.value.rows[0]["wlan_group_id"] == GROUP
    assert "1 of 2 WLAN groups" in str(failure.value) and "B: " in str(failure.value)

    groups.answer = None
    assert [s["name"] for s in await adapter.get_ssids()] == ["office", "guests"]


async def test_a_copy_of_an_access_point_is_not_kept_without_its_ssids(groups, monkeypatch) -> None:
    """E250: the running configuration of an access point was kept, and compared, with no
    SSIDs at all when their list could not be read."""
    adapter = await _adapter()

    async def _device(_mac: str) -> Any:
        return SimpleNamespace(
            device_type="access_point", name="ap", model="EAP", firmware_version="1"
        )

    monkeypatch.setattr(adapter, "get_device_info", _device)
    groups.answer = _err(-1, "General error.")
    with pytest.raises(OmadaApiError):
        await adapter.get_running_config("02-00-00-00-01-00")

    groups.answer = None
    assert len((await adapter.get_running_config("02-00-00-00-01-00"))["ssids"]) == 2


async def test_a_group_whose_ssids_are_not_served_is_told_apart(groups) -> None:
    """A group the firmware serves no SSID list for has SSIDs all the same, only not told:
    left out silently, the sync removed them from FreeSDN. It is no failed read either."""
    adapter = await _adapter()
    groups.answer = _err(-1600, "Unsupported request path.")

    with pytest.raises(OmadaPartialListError) as partial:
        await adapter.get_ssids()

    assert [s["name"] for s in partial.value.rows] == ["office"]
    assert (partial.value.not_served, partial.value.read_failed) == (("B",), False)


async def test_an_ssid_in_a_group_that_was_not_read_is_not_absent(groups) -> None:
    """E250: the delete answered "SSID already absent" and FreeSDN dropped its record,
    with the SSID still on air."""
    adapter = await _adapter()
    groups.answer = _err(-1, "General error.")

    result = await adapter.delete_ssid("ssid-b")

    assert not result.success
    assert [call for call in groups.sent if call[0] == "DELETE"] == []


async def test_an_ssid_no_group_has_is_already_absent(groups) -> None:
    """Kept as it was: every group was read and none has it."""
    adapter = await _adapter()

    result = await adapter.delete_ssid("ssid-gone")

    assert result.success and result.message == "SSID already absent"


@pytest.fixture()
def reads(monkeypatch: pytest.MonkeyPatch) -> FakeOmadaController:
    ctrl = FakeOmadaController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.mark.parametrize("mac", ["02:00:00:00:01:00", "02-00-00-00-01-00"])
async def test_an_access_points_clients_are_found_in_either_spelling(reads, mac: str) -> None:
    """E251: the adapter asks with colons and 6.3 lists apMac with dashes, so an access
    point never had a client. A wired client has no apMac at all."""
    adapter = await _adapter()

    clients = await adapter.get_ap_clients(mac)

    assert [c["mac_address"] for c in clients] == [WIRELESS_ROW["mac"]]


async def test_an_access_points_client_has_its_band_and_its_signal(reads) -> None:
    """E471: the controller's own row was passed on, which names the radio by a number, so
    the page showed no band. Its signal is the rssi in dBm; Omada's own is a percentage."""
    [client] = await (await _adapter()).get_ap_clients("02:00:00:00:01:00")

    assert (client["band"], client["signal"]) == ("5GHz", WIRELESS_ROW["rssi"])
    assert (client["name"], client["ssid"]) == (WIRELESS_ROW["name"], WIRELESS_ROW["ssid"])


#: The reads of one switch or access point that answered a failure as "none", each with
#: what it still answers on a firmware that does not serve it.
_DEVICE_READS = {
    "get_ap_detail": {},
    "get_ap_lan_port": {},
    "get_ap_radios": [],
    "get_ap_ssid_overrides": [],
}
#: And those that say that this firmware does not serve them (E863, E1522, E1523). The sync
#: removes a LAG that is not in the list (E1181).
_SITE_READS = ("get_switch_stp_config", "get_static_routes")
_SWITCH_READS = (
    "get_switch_igmp_config",
    "get_switch_lag_groups",
    "get_switch_acl_rules",
    "get_ap_rf_scan",
    "get_ap_clients",
)


async def test_a_failed_read_of_a_device_is_not_an_empty_answer(reads, monkeypatch) -> None:
    """E461: a switch whose rules could not be read had "no ACL rules", an access point
    none of its clients, and a CPU and memory use of 0. E856, E863: a switch had no clients,
    no MAC table and its site no static routes."""
    adapter = await _adapter()
    monkeypatch.setattr(reads, "route", lambda _path, _params: _err(-1, "General error."))

    answered = []
    more = ("get_switch_clients", "get_switch_mac_table")
    for name in (*_DEVICE_READS, *more, *_SWITCH_READS, *_SITE_READS):
        site_wide = name in _SITE_READS
        try:
            await getattr(adapter, name)(*([] if site_wide else ["02:00:00:00:02:00"]))
        except OmadaApiError:
            continue
        answered.append(name)

    assert answered == []


async def test_the_clients_failure_is_the_served_lists_own(reads, monkeypatch) -> None:
    """E461: the client list has older paths to fall back to. That the last of them is not
    served by this firmware does not make the failure of the real one "not supported"."""
    adapter = await _adapter()

    def _older_paths_are_gone(path: str, _params: httpx.QueryParams) -> httpx.Response:
        if path == f"/sites/{SITE}/clients":
            return _err(-1, "General error.")
        return _err(-1600, "Unsupported request path.")

    monkeypatch.setattr(reads, "route", _older_paths_are_gone)
    with pytest.raises(OmadaApiError, match="General error"):
        await adapter.get_ap_clients("02:00:00:00:01:00")

    monkeypatch.setattr(reads, "route", lambda *_a: _err(-1600, "Unsupported request path."))
    with pytest.raises(NotImplementedError):  # E1522: it was "nobody is connected"
        await adapter.get_ap_clients("02:00:00:00:01:00")


async def test_what_a_firmware_does_not_serve_is_still_empty(reads) -> None:
    """E461, kept as it was: an older version has no such list, and the pages and the sync
    that live without it go on."""
    adapter = await _adapter()

    for name, empty in _DEVICE_READS.items():
        assert await getattr(adapter, name)("02:00:00:00:02:00") == empty, name


@pytest.mark.parametrize("name", [*_SITE_READS, *_SWITCH_READS])
async def test_a_setting_a_firmware_does_not_serve_is_not_an_empty_one(
    reads, monkeypatch, name: str
) -> None:
    """E863: the page showed a card without a single value, or "no routes". E1522, E1523:
    or a switch without rules or addresses, a scan that found nothing, an access point
    without clients."""
    adapter = await _adapter()
    monkeypatch.setattr(reads, "route", lambda *_a: _err(-1600, "Unsupported request path."))

    with pytest.raises(NotImplementedError):
        await getattr(adapter, name)(*([] if name in _SITE_READS else ["02:00:00:00:02:00"]))


async def test_lags_without_a_list_are_not_no_lags(reads, monkeypatch) -> None:
    """E1181: an answer without the list was read as "none", and the sync goes by that."""
    adapter, switch = await _adapter(), "02:00:00:00:02:00"
    monkeypatch.setattr(reads, "route", lambda _path, _params: _ok({"errorCode": 0}))
    with pytest.raises(OmadaApiError, match="without the switch's list of LAGs"):
        await adapter.get_switch_lag_groups(switch)

    adapter = await _adapter()  # without what the first one keeps
    monkeypatch.setattr(reads, "route", lambda _path, _params: _ok([]))
    assert await adapter.get_switch_lag_groups(switch) == []


async def test_a_part_of_a_switchs_lags_is_not_all_of_them(reads, monkeypatch) -> None:
    """Review of E1181: the sync removes a LAG that is not in the list, and a list that
    says it is longer was taken for the whole of it."""
    answer: dict[str, Any] = {"totalRows": 2, "data": [{"lagId": 1}]}
    monkeypatch.setattr(reads, "route", lambda _path, _params: _ok(answer))
    with pytest.raises(OmadaApiError, match="could not be read whole"):
        await (await _adapter()).get_switch_lag_groups("02:00:00:00:02:00")

    answer["data"] = [{"lagId": 1}, {"lagId": 2}]
    lags = await (await _adapter()).get_switch_lag_groups("02:00:00:00:02:00")
    assert [lag["lagId"] for lag in lags] == [1, 2]


def _profile_lists(reads: Any, monkeypatch: Any, paged: httpx.Response, short: Any = None) -> None:
    """A controller with these answers for its profiles and for the short list of them."""
    route = reads.route

    def _route(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path.endswith("/setting/lan/profiles"):
            return paged
        if path.endswith("/setting/lan/profileSummary") and short is not None:
            return _ok(short)
        return route(path, params)

    monkeypatch.setattr(reads, "route", _route)


@pytest.mark.parametrize("code", [-1600, -1001])
async def test_a_part_of_the_short_list_is_not_every_port_profile(
    reads, monkeypatch, code: int
) -> None:
    """Review of E1182: the same for the short list, which a controller without the paged
    one is read by."""
    short: dict[str, Any] = {"totalRows": 2, "data": [{"id": "p1", "name": "All"}]}
    _profile_lists(reads, monkeypatch, _err(code, "Not served."), short)
    with pytest.raises(OmadaApiError, match="could not be read whole"):
        await (await _adapter()).get_port_profiles()

    short["data"] = [{"id": "p1", "name": "All"}, {"id": "p2", "name": "cams"}]
    profiles = await (await _adapter()).get_port_profiles()
    assert [profile["name"] for profile in profiles] == ["All", "cams"]


async def test_port_profiles_that_come_without_a_count_are_all_of_them(reads, monkeypatch) -> None:
    """Review of E1182: a controller that gives the list in one piece names no page and no
    count. That was refused, and its profiles failed at every sync."""
    _profile_lists(reads, monkeypatch, _ok({"data": [{"id": "p1", "name": "All"}]}))

    profiles = await (await _adapter()).get_port_profiles()

    assert [profile["name"] for profile in profiles] == ["All"]


@pytest.mark.parametrize("rows", [None, []], ids=["no list", "no profile"])
async def test_port_profiles_without_a_list_are_not_no_profiles(
    reads, monkeypatch, rows: list[Any] | None
) -> None:
    """E1182: the same for the port profiles, and each site has the controller's own. The
    short list was read in place of one that failed, and it has no VLANs."""
    adapter = await _adapter()
    asked: list[str] = []
    route = reads.route

    def _route(path: str, params: httpx.QueryParams) -> httpx.Response:
        asked.append(path.rsplit("/", 1)[-1])
        if path.endswith("/setting/lan/profiles"):
            return _ok({"currentPage": 1} if rows is None else _page(rows, params))
        if path.endswith("/setting/lan/profileSummary"):
            return _ok({"data": [{"id": "p1", "name": "All", "type": 0}]})
        return route(path, params)

    monkeypatch.setattr(reads, "route", _route)
    with pytest.raises(OmadaApiError):
        await adapter.get_port_profiles()
    assert "profiles" in asked and "profileSummary" not in asked


async def test_a_mac_table_is_made_of_the_clients_where_there_is_none(reads, monkeypatch) -> None:
    """E863: a firmware without the table is answered from the client list; when nobody is on
    this switch it says that it has no table (E1523), and one whose table could not be read
    that it was not."""
    adapter = await _adapter()
    switch, table = "02:00:00:00:02:00", {"answer": _err(-1600, "Unsupported request path.")}
    clients = [{**WIRED_ROW, "switchMac": "02-00-00-00-02-00", "port": 7}]
    route = reads.route

    def _route(path: str, params: httpx.QueryParams) -> httpx.Response:
        if "macTable" in path or "mac-table" in path:
            return table["answer"]
        if path == f"/sites/{SITE}/clients":
            return _ok(_page(clients, params))
        return route(path, params)

    monkeypatch.setattr(reads, "route", _route)
    assert [row["port"] for row in await adapter.get_switch_mac_table(switch)] == [7]

    async def _of_an_empty_switch() -> list[dict[str, Any]]:
        clients.clear()
        reader = await _adapter()  # without what the first one keeps for 15 s
        return await reader.get_switch_mac_table(switch)

    with pytest.raises(NotImplementedError):
        await _of_an_empty_switch()
    table["answer"] = _err(-1, "General error.")
    with pytest.raises(OmadaApiError, match="General error"):
        await _of_an_empty_switch()


_NOT_SERVED = _err(-1600, "Unsupported request path.")


def _page_of_the_controller() -> httpx.Response:
    return httpx.Response(
        200, text="<!DOCTYPE html><html>Omada</html>", headers={"content-type": "text/html"}
    )


def _a_wired_client_without_its_switch(
    reads: FakeOmadaController, monkeypatch: pytest.MonkeyPatch, table: Any
) -> None:
    """The client list is read, but says of nobody on which switch they are; ``table`` makes
    the answer for the MAC table."""
    row = {key: value for key, value in WIRED_ROW.items() if key != "switchMac"}
    route = reads.route

    def _route(path: str, params: httpx.QueryParams) -> httpx.Response:
        if "macTable" in path or "mac-table" in path:
            return table()
        if path == f"/sites/{SITE}/clients":
            return _ok(_page([row], params))
        return route(path, params)

    monkeypatch.setattr(reads, "route", _route)


async def test_a_mac_table_that_was_not_read_does_not_say_that_nobody_is_connected(
    reads, monkeypatch
) -> None:
    """Review of E856: Omada often lists a wired client without its switch, which is then in
    the MAC table alone. That this one could not be read was noted in the log only."""
    adapter = await _adapter()
    _a_wired_client_without_its_switch(reads, monkeypatch, lambda: _err(-1, "General error."))

    with pytest.raises(OmadaApiError, match="General error"):
        await adapter.get_switch_clients("02:00:00:00:02:00")


@pytest.mark.parametrize(
    "table", [lambda: _NOT_SERVED, _page_of_the_controller], ids=["-1600", "its page"]
)
async def test_a_firmware_without_a_mac_table_still_lists_nobody(
    reads, monkeypatch, table: Any
) -> None:
    """Review of E863: some versions answer a path they do not have with their web page. Where
    the controller says that the session is logged in, that is no failed read. The table
    itself is one this firmware does not have, not an empty one (E1523)."""
    adapter = await _adapter()
    _a_wired_client_without_its_switch(reads, monkeypatch, table)

    assert await adapter.get_switch_clients("02:00:00:00:02:00") == []
    with pytest.raises(NotImplementedError):
        await adapter.get_switch_mac_table("02:00:00:00:02:00")


@pytest.mark.parametrize("why", ["session not known", "no page"])
async def test_any_other_answer_that_is_no_json_is_a_failed_read(
    reads, monkeypatch, why: str
) -> None:
    """Review of E863: a login page looks the same, and an answer that was cut short says
    nothing of the path."""
    adapter = await _adapter()
    page = _page_of_the_controller if why != "no page" else lambda: httpx.Response(200, text="{")
    _a_wired_client_without_its_switch(reads, monkeypatch, page)
    if why == "session not known":

        async def _cannot_say() -> None:
            return None

        monkeypatch.setattr(adapter._client, "_local_session_alive", _cannot_say)

    with pytest.raises(OmadaApiError, match="non-JSON"):
        await adapter.get_switch_mac_table("02:00:00:00:02:00")


async def test_the_vlan_list_is_whole_or_not_at_all(reads, monkeypatch) -> None:
    """E242: the sync removes the VLANs that are not in the list. A failed read was
    answered as an empty list, and one that stopped early as the whole of it."""
    adapter = await _adapter()
    assert [v["name"] for v in await adapter.get_vlans()] == [n["name"] for n in NETWORK_ROWS]

    def _short(_path: str, params: httpx.QueryParams) -> httpx.Response:
        if "currentPage" not in params:  # as an OC300 on 6.3 answers it
            return _err(-1001, "Invalid request parameters.")
        rows = [] if params["currentPage"] != "1" else NETWORK_ROWS[:1]
        return _ok({"totalRows": 3, "currentPage": int(params["currentPage"]), "data": rows})

    for route in (_short, lambda _path, _params: _err(-1, "General error.")):
        adapter = await _adapter()
        monkeypatch.setattr(reads, "route", route)
        with pytest.raises(OmadaApiError):
            await adapter.get_vlans()


async def test_a_vlan_is_not_created_without_knowing_those_there_are(reads, monkeypatch) -> None:
    """Kept as it was for the caller: a create that cannot be made answers a result."""
    adapter = await _adapter()
    monkeypatch.setattr(reads, "route", lambda _path, _params: _err(-1, "General error."))

    result = await adapter.create_vlan(77, "cams")

    assert not result.success and result.error_code == "VLAN_CREATE_FAILED"


async def test_a_refused_write_names_the_switch_that_counts() -> None:
    """E450: the refusal told to set OMADA_READ_ONLY=false, which nothing reads."""
    client = client_mod.OmadaApiClient.__new__(client_mod.OmadaApiClient)

    with pytest.raises(OmadaApiError) as refused:
        await client._request("POST", "/cmd/devices/02-00-00-00-01-00/reboot")

    assert "OMADA_READ_ONLY" not in str(refused.value)
    assert "Settings" in str(refused.value) and "ADAPTER_READ_ONLY" in str(refused.value)


async def test_the_dhcp_settings_are_read_the_way_6_3_lists_networks(reads) -> None:
    """E256: read without a page, 6.3 answers -1001; the page showed no DHCP settings."""
    adapter = await _adapter()

    config = await adapter.get_dhcp_config()

    assert config["data"] == NETWORK_ROWS and config["totalRows"] == len(NETWORK_ROWS)


async def test_a_controller_that_lists_networks_unpaged_answers_as_before(reads) -> None:
    reads.wants_unpaged_networks = True
    adapter = await _adapter()

    assert await adapter.get_dhcp_config() == {"data": NETWORK_ROWS}


async def test_dhcp_settings_that_could_not_be_read_are_an_error(reads, monkeypatch) -> None:
    """E256: the failure was answered as an empty object, the same as "none set"."""
    adapter = await _adapter()
    monkeypatch.setattr(reads, "route", lambda _path, _params: _err(-1, "General error."))

    with pytest.raises(OmadaApiError):
        await adapter.get_dhcp_config()


@pytest.mark.parametrize("site", ["", None])
async def test_a_request_without_a_site_is_not_sent(reads, site: Any) -> None:
    """E247: 6.3 answers ``/sites//...`` with -1600, and FreeSDN remembered the endpoint
    as missing on this controller, for every site, until its restart."""
    client = (await _adapter())._client
    sent = len(reads.requests)

    with pytest.raises(OmadaValidationError):
        await client.get_snmp_config(site)

    assert len(reads.requests) == sent
    assert client_mod._UNSUPPORTED_ENDPOINTS == {}


async def test_a_hidden_community_sent_back_keeps_the_stored_one(monkeypatch) -> None:
    """E255: FreeSDN shows ``***redacted***`` in place of the community. A form that sent
    the settings back made that text the community, and monitoring lost the switches."""
    ctrl = FakeSettingsController()
    ctrl.snmp |= {"communityString": "fake-community", "privacyPassword": "fake-privacy"}
    _install(monkeypatch, ctrl)
    client = (await _adapter())._client

    await client.update_snmp_config(
        SITE,
        {
            "communityString": "***redacted***",
            "privacyPassword": "***redacted***",
            "contact": "noc",
        },
    )

    [(method, path, body)] = ctrl.writes
    assert (method, path) == ("PUT", SNMP)
    assert body["communityString"] == "fake-community"
    assert body["privacyPassword"] == "fake-privacy"
    assert body["contact"] == "noc"


class _Port:
    """A switch port whose next writes fail as told; what it was told, and its power."""

    def __init__(self, *failures: Exception | None) -> None:
        self.failures = list(failures)
        self.on = True
        self.writes: list[bool] = []

    async def read_switch_ports(self, _site: str, _mac: str, ports: list[int]) -> Any:
        return SimpleNamespace(rows={n: {"port": n, "supportPoe": True, "poe": 1} for n in ports})

    async def settings_from_profile(self, _site: str, _seen: Any, _port: int) -> None:
        return None

    async def change_switch_port(
        self, _site: str, _mac: str, _port: int, change: dict[str, Any]
    ) -> dict[str, Any]:
        async def send() -> dict[str, Any]:
            self.writes.append(change["poe_enabled"])
            failure = self.failures.pop(0) if self.failures else None
            if failure is not None:
                raise failure
            self.on = change["poe_enabled"]
            return {"poe": int(self.on)}

        return await count_device_write(send())


async def _cycle(monkeypatch: pytest.MonkeyPatch, port: _Port) -> Any:
    monkeypatch.setattr(adapter_mod, "_POE_ON_RETRY_WAITS", (0, 0), raising=False)
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    adapter._client = port  # type: ignore[assignment]
    return await adapter.cycle_poe_port("02:00:00:00:02:00", 7, duration=0)


async def test_a_poe_cycle_switches_on_again_after_a_failed_write(monkeypatch) -> None:
    """E254: one failed write after the pause left the device on the port without power."""
    port = _Port(None, OmadaApiError("busy"), OmadaApiError("busy"))

    result = await _cycle(monkeypatch, port)

    assert result.success and port.on
    assert port.writes == [False, True, True, True]


async def test_a_poe_cycle_that_ends_without_power_says_so(monkeypatch) -> None:
    """E254: the error was the controller's alone; nothing said the port is off now."""
    port = _Port(None, *[OmadaApiError("busy")] * 9)

    result = await _cycle(monkeypatch, port)

    assert not result.success and not port.on
    assert "Port 7 was switched off" in result.error and "switch it on" in result.error
    # The reply shows ``error``; the controller's own text stays in ``message``.
    assert "busy" not in result.error and result.message == "busy"


def _timed_out() -> OmadaTimeoutError:
    """What the client raises for a write whose answer never came."""
    error = OmadaTimeoutError("no answer")
    error.__cause__ = httpx.ReadTimeout("no answer")
    return error


@pytest.mark.parametrize("lost", [OmadaUnsettledWriteError("General error."), _timed_out()])
async def test_a_poe_cycle_whose_first_answer_was_lost_goes_on(monkeypatch, lost) -> None:
    """E254: the controller may have switched the port off before its answer was lost. The
    cycle ended there, with a plain error, and what hangs on the port had no power."""
    port = _Port(lost)

    result = await _cycle(monkeypatch, port)

    assert port.writes == [False, True] and port.on
    # Not known to have restarted: no success, and no word that the port is off.
    assert not result.success and result.error_code == "OUTCOME_UNKNOWN"
    assert "Port 7 has PoE power" in result.error and "may not have restarted" in result.error


async def test_a_poe_cycle_with_no_answer_at_all_says_the_port_may_be_off(monkeypatch) -> None:
    """E254: neither the switch-off nor any switch-on was answered."""
    port = _Port(*[_timed_out() for _ in range(9)])

    result = await _cycle(monkeypatch, port)

    assert port.writes == [False, True, True, True]
    assert not result.success
    assert "Port 7 may have been switched off" in result.error
    assert "switch it on" in result.error


async def test_a_poe_cycle_refused_at_the_start_changes_nothing(monkeypatch) -> None:
    """Kept as it was: the port was never switched off, so nothing follows."""
    port = _Port(OmadaApiError("refused"))

    result = await _cycle(monkeypatch, port)

    assert not result.success and "switched off" not in (result.error or "")
    assert port.writes == [False]
