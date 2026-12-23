# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Omada writes, replayed from recordings of a REAL lab controller.

Each scenario is a whole write lifecycle on the controller: create, read back,
update, read back, delete, read back. The calls are the adapter entry points the
network routes and the switch routes use, inside the apply window that
``AdapterStagingService.apply_change`` opens (the Omada client refuses a write
outside it while read-only mode is on). Replay checks every request body against
the one the controller accepted (tests/fixtures_harness), so a payload change
fails here, and the read-backs assert what the controller did with it.

RECORD ONLY AGAINST A DISPOSABLE LAB CONTROLLER. Recording writes to the
controller, so on top of FREESDN_RECORD_FIXTURES=1, FREESDN_CASSETTE_DIR (off-repo)
and FREESDN_RECORD_HOST/PORT/USERNAME/PASSWORD it needs FREESDN_RECORD_WRITES set
to the same host: an explicit "this controller may be changed". The controller-DB
fallback of the read cassettes is never used here, so a connected production
controller cannot become the target. Every object is named ``fsdn-cassette*``
(never containing the lab login, which the recorder scrubs), uses VLAN 3999 and is
removed again; a leftover from an interrupted recording is removed first.

Absent cassettes skip (public CI). The same lifecycles run against a fake 6.3
controller in tests/adapters/omada/test_lan_writes_on_6_3.py.

Each scenario runs once per lab controller (SORT bug 115): ``v63`` replays lab
Omada 1058 (6.3.0.111, cassettes in ``omada/``), ``v62`` the disposable 1059
(6.2.14.11, ``omada62/``) and ``v5`` the disposable 1060 (5.15.24.18, ``omada5/``).
6.2.14.11 already serves 6.3's paths for every write here (none answered -1600), so
the older form (``_write_older_form``) is reached only on 5.x. ~/rec_omada.sh picks
the case from the controller it records.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.omada import client as omada_client
from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaNotFoundError,
    OmadaProOnlyError,
)
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import REDACTED, use_cassette

VLAN_TAG = 3999
VLAN_NAME = "fsdn-cassette-vlan"
VLAN_RENAMED = "fsdn-cassette-vlan-2"
PROFILE_NAME = "fsdn-cassette-profile"
# What a profile row holds that the controller sets itself (6.3: a copy of a stored
# profile without these is accepted as a new one).
PROFILE_OWN_KEYS = ("id", "site", "resource", "flag", "prohibitModify", "type")


#: The cassette folder of each lab controller (see the module docstring).
_FOLDERS = {"v5": "omada5", "v62": "omada62", "v63": "omada"}
_current = {"folder": "omada"}


@pytest.fixture(autouse=True, params=sorted(_FOLDERS))
def _lab_controller(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    _current["folder"] = _FOLDERS[request.param]
    if os.environ.get("FREESDN_RECORD_FIXTURES") != "1":
        # The client's 60 requests a minute spare a real controller; a replay has none.
        async def at_once(self: object, timeout: float | None = None) -> bool:
            return True

        monkeypatch.setattr(omada_client.TokenBucketRateLimiter, "acquire", at_once)
    yield
    _current["folder"] = "omada"


def _cassette(name: str) -> str:
    return f"{_current['folder']}/{name}"


def _on_5() -> bool:
    """The lab's 5.15.24.18 (VM 1060)."""
    return _current["folder"] == _FOLDERS["v5"]


def _before_6_3() -> bool:
    return _current["folder"] in ("omada5", "omada62")


async def _adapter() -> Any:
    return await cassette_adapter(
        "omada",
        host="https://omada.invalid",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
        mode="local",
    )


async def _network(adapter: Any, site: str, network_id: str) -> dict[str, Any] | None:
    return await adapter._client.get_network_for_write(site, network_id)


async def _vlan_ids(adapter: Any) -> list[str]:
    """The cassette's own VLAN; the tag held by any other network stops the recording."""
    rows = [v for v in await adapter.get_vlans() if v.get("vlan_id") == VLAN_TAG]
    others = [v for v in rows if not str(v.get("name", "")).startswith("fsdn-cassette")]
    assert not others, f"VLAN {VLAN_TAG} belongs to another network on this controller"
    return [str(v["id"]) for v in rows]


async def test_vlan_lifecycle_on_a_real_controller() -> None:
    """Create as the network route does, change two settings, rename, delete.

    6.3 refused FreeSDN's create (the tag as vlanId, no purpose) and its partial
    update, and a PATCH that leaves a field out resets it (lab, 2026-12-15).
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_vlan_lifecycle"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            site = await adapter._ensure_site_id()
            for leftover in await _vlan_ids(adapter):
                assert (await adapter.delete_vlan(leftover)).success

            created = await adapter.create_vlan(
                VLAN_TAG, VLAN_NAME, description="FreeSDN cassette (safe to delete)"
            )
            assert created.success, created.message
            [network_id] = await _vlan_ids(adapter)
            row = await _network(adapter, site, network_id)
            assert row is not None
            assert (row["name"], row["vlan"], row["purpose"]) == (VLAN_NAME, VLAN_TAG, "vlan")
            assert row["fastLeaveEnable"] is False

            changed = await adapter.update_vlan(
                network_id, {"igmpSnoopEnable": True, "fastLeaveEnable": True}
            )
            assert changed.success, changed.message
            row = await _network(adapter, site, network_id)
            assert row is not None
            assert (row["igmpSnoopEnable"], row["fastLeaveEnable"]) == (True, True)

            renamed = await adapter.update_vlan(network_id, {"name": VLAN_RENAMED})
            assert renamed.success, renamed.message
            row = await _network(adapter, site, network_id)
            assert row is not None
            assert row["name"] == VLAN_RENAMED
            # The rename sent the network whole: the settings above survived it.
            assert (row["igmpSnoopEnable"], row["fastLeaveEnable"]) == (True, True)

            deleted = await adapter.delete_vlan(network_id)
            assert deleted.success, deleted.message
            assert await _vlan_ids(adapter) == []


async def test_port_profile_lifecycle_on_a_real_controller() -> None:
    """Create, change one setting, delete, at 6.3's ``setting/lan/profiles``.

    FreeSDN wrote profiles at ``profileOverrides``, which 6.3 answers -1600 to every
    method; a partial profile update is refused (lab, 2026-12-15).
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_port_profile_lifecycle"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            site = await adapter._ensure_site_id()

            async def ours() -> list[dict[str, Any]]:
                rows = await adapter._client.get_port_profiles(site)
                return [r for r in rows if r.get("name") == PROFILE_NAME]

            for leftover in await ours():
                assert (await adapter.delete_port_profile(leftover["id"])).success

            stored = {r.get("name"): r for r in await adapter._client.get_port_profiles(site)}
            body = {k: v for k, v in stored["All"].items() if k not in PROFILE_OWN_KEYS}
            body["name"] = PROFILE_NAME
            created = await adapter.create_port_profile(body)
            assert created.success, created.message
            [profile] = await ours()
            assert profile["lldpMedEnable"] is True

            updated = await adapter.update_port_profile(profile["id"], {"lldpMedEnable": False})
            assert updated.success, updated.message
            row = await adapter._client.get_port_profile(site, profile["id"], fresh=True)
            assert row["lldpMedEnable"] is False
            assert row["name"] == PROFILE_NAME
            assert row["spanningTreeSetting"] == profile["spanningTreeSetting"]

            deleted = await adapter.delete_port_profile(profile["id"])
            assert deleted.success, deleted.message
            assert await ours() == []


async def test_dot1x_settings_write_on_a_real_controller() -> None:
    """The 802.1X settings write at 6.3's ``setting/dot1x``, with 802.1X off.

    FreeSDN wrote ``setting/lan/dot1x`` (-1600 on 6.3); 6.3 takes the settings only whole.
    With 802.1X off it answers "Success." to a change and keeps nothing (lab, 2026-12-15),
    so the write reads back and reports the change as not kept. A field the controller's
    802.1X does not have is refused before anything is written. Turning 802.1X on needs a
    RADIUS profile whose server runs (the lab's only profile is the built-in server, not
    started: -34032), so the lab keeps it off and nothing here changes it.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_dot1x_settings"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            site = await adapter._ensure_site_id()
            before = await adapter._client.get_dot1x_config(site, fresh=True)
            assert before["enable"] is False, "the lab keeps 802.1X off"

            refused = await adapter.update_dot1x_config({"radius_host": "192.0.2.10"})
            assert not refused.success and "radius_host" in refused.error

            ignored = await adapter.update_dot1x_config({"vlanAssign": not before["vlanAssign"]})
            assert not ignored.success
            assert "vlanAssign" in ignored.error and "only while 802.1X is on" in ignored.error
            assert await adapter._client.get_dot1x_config(site, fresh=True) == before


SNMP_CONTACT = "fsdn-cassette-noc"
REMOTE_LOG_PORT = 515


async def test_snmp_and_remote_logging_writes_on_a_real_controller() -> None:
    """SNMP at 6.3's ``setting/snmp`` and remote logging in the site settings' ``remoteLog``.

    FreeSDN read and wrote ``setting/monitoring/snmp`` and ``.../syslog`` (-1600 on 6.3).
    6.3 takes both only whole (SNMP by PUT, remote logging by PATCH of ``setting`` with
    the section alone). One harmless value each (the SNMP contact; the remote log port,
    remote logging staying off) is changed, read back and put back as it was.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_snmp_remote_log"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            snmp = await client.get_snmp_config(site, fresh=True)
            # 6.2 has no contact or location (6.3 added them): a contact is refused
            # before anything is sent, and the SNMPv3 auth mode (inert with v3 off) is
            # the harmless value instead.
            key, value, home = (
                ("authMode", 2, 1) if _before_6_3() else ("contact", SNMP_CONTACT, "")
            )
            if _before_6_3():
                with pytest.raises(OmadaApiError, match="no contact"):
                    await client.update_snmp_config(site, {"contact": SNMP_CONTACT})
            # 5.15 reads no auth mode either while v3 is off: it has no harmless value to
            # change, so only the refusal above and remote logging are recorded there.
            if not _on_5() and snmp[key] == value:  # left by an interrupted recording
                await client.update_snmp_config(site, {key: home})
                snmp = await client.get_snmp_config(site, fresh=True)
            log = await client._remote_log(site, fresh=True)
            assert log["enable"] is False, "the lab keeps remote logging off"
            if log["port"] == REMOTE_LOG_PORT:
                await client.update_syslog_config(site, {"port": 514})
                log = await client._remote_log(site, fresh=True)

            if not _on_5():
                await client.update_snmp_config(site, {key: value})
                changed = await client.get_snmp_config(site, fresh=True)
                assert changed == {**snmp, key: value}
                await client.update_snmp_config(site, {key: snmp[key]})
                assert await client.get_snmp_config(site, fresh=True) == snmp

            await client.update_syslog_config(site, {"port": REMOTE_LOG_PORT})
            assert await client._remote_log(site, fresh=True) == {**log, "port": REMOTE_LOG_PORT}
            await client.update_syslog_config(site, {"port": log["port"]})
            assert await client._remote_log(site, fresh=True) == log


NTP_SERVER = "pool.ntp.org"
RENAME_SUFFIX = "-fsdn"
VOUCHER_STAMP = "lab-recording"


async def test_site_time_write_on_a_real_controller() -> None:
    """The site's NTP in the ``site`` section of 6.3's site settings.

    FreeSDN wrote ``setting/time`` (-1600 on 6.3). 6.3 takes the section only whole, by
    PATCH of ``setting`` (a partial one: -1001 "Parameter [region] is null"). NTP is
    turned on with one server, given by name and stored as ``{"address": name}``, read
    back with the rest of the section unchanged, and put back as it was.
    """
    require_lab_write_target()
    server = [{"address": NTP_SERVER}]
    with use_cassette(_cassette("write_site_time"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            before = await client._site_section(site, fresh=True)
            if before["ntpServers"] == server:  # left by an interrupted recording
                await client.update_site_time_config(site, {"ntpEnable": False, "ntpServers": []})
                before = await client._site_section(site, fresh=True)
            ntp = {"ntpEnable": before["ntpEnable"], "ntpServers": before["ntpServers"]}

            await client.update_site_time_config(
                site, {"ntpEnable": True, "ntpServers": [NTP_SERVER]}
            )
            changed = await client._site_section(site, fresh=True)
            assert changed == {**before, "ntpEnable": True, "ntpServers": server}
            await client.update_site_time_config(site, ntp)
            assert await client._site_section(site, fresh=True) == before


async def test_mail_server_write_on_a_real_controller() -> None:
    """The ``mailServer`` section of 6.3's controller settings (``controller/setting``).

    FreeSDN wrote ``setting/system/email`` (-1600 on 6.3). 6.3 takes the section only
    whole, by PATCH (a partial one: -1001 "smtpEnable should not be null"). With mail
    off, one flag (``sslEnable``) is changed, read back and put back as it was.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_mail_server"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            before = await client._controller_section("mailServer", fresh=True)
            assert before["smtpEnable"] is False, "the lab keeps mail off"
            assert "password" not in before, "no mail login on the lab"

            if _on_5():
                # 5.15 answers "Success" and drops it while mail is off; it is not
                # reported as done.
                with pytest.raises(OmadaApiError, match="did not keep: sslEnable"):
                    await client.update_controller_smtp_config({"sslEnable": True})
                assert await client._controller_section("mailServer", fresh=True) == before
                return
            await client.update_controller_smtp_config({"sslEnable": not before["sslEnable"]})
            changed = await client._controller_section("mailServer", fresh=True)
            assert changed == {**before, "sslEnable": not before["sslEnable"]}
            await client.update_controller_smtp_config({"sslEnable": before["sslEnable"]})
            assert await client._controller_section("mailServer", fresh=True) == before


async def test_general_settings_write_on_a_real_controller() -> None:
    """The ``general`` section of 6.3's controller settings (``controller/setting``).

    FreeSDN wrote ``setting/global`` (-1600 on 6.3). 6.3 takes the section only whole, by
    PATCH (a partial one: -1 "General error"). The lab controller's name is changed, read
    back and put back as it was.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_general_settings"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            before = await client._controller_section("general", fresh=True)
            if before["name"].endswith(RENAME_SUFFIX):  # left by an interrupted recording
                name = before["name"].removesuffix(RENAME_SUFFIX)
                await client.update_controller_global_settings({"name": name})
                before = await client._controller_section("general", fresh=True)
            renamed = before["name"] + RENAME_SUFFIX

            await client.update_controller_global_settings({"name": renamed})
            changed = await client._controller_section("general", fresh=True)
            assert changed == {**before, "name": renamed}
            await client.update_controller_global_settings({"name": before["name"]})
            assert await client._controller_section("general", fresh=True) == before


async def test_vouchers_write_on_a_real_controller(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hotspot vouchers on 6.3: a voucher group (``hotspot/sites/{site}/voucherGroups``).

    FreeSDN posted its own field names to ``sites/{site}/hotspot/vouchers`` (-1600 on
    6.3). Two vouchers with a speed and a data limit are made, read, one is deleted, and
    the group is removed; the lab ends as it began.
    """
    require_lab_write_target()
    monkeypatch.setattr(omada_client, "_voucher_stamp", lambda: VOUCHER_STAMP, raising=False)
    name = f"FreeSDN {VOUCHER_STAMP}"
    with use_cassette(_cassette("write_vouchers"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            groups = f"/hotspot/sites/{site}/voucherGroups"

            async def ours() -> list[dict[str, Any]]:
                rows = await client._paginated_request("GET", groups, max_pages=1, cache_ttl=0)
                return [g for g in rows if g.get("name") == name]

            for left in await ours():  # left by an interrupted recording
                await client._request("DELETE", f"{groups}/{left['id']}")
            before = len(await client.get_vouchers(site))

            made = await client.create_vouchers(
                site,
                {
                    "quantity": 2,
                    "duration_hours": 2,
                    "speed_limit_down": 2048,
                    "data_limit_mb": 100,
                },
            )
            assert made["count"] == 2
            vouchers = await client.get_vouchers(site)
            assert len(vouchers) == before + 2
            await client.delete_voucher(site, vouchers[0]["id"])
            assert len(await client.get_vouchers(site)) == before + 1

            await client._request("DELETE", f"{groups}/{made['id']}")
            client._invalidate_on_write()
            assert await ours() == []
            assert len(await client.get_vouchers(site)) == before


async def test_ssid_write_on_a_real_controller() -> None:
    """An SSID on 6.3: created with FreeSDN's request (an open SSID on VLAN 100), renamed
    and hidden, then deleted. The lab has no access points, so nothing is on the air.

    6.3 refused FreeSDN's create (fields it needs unset) and every partial update; the
    VLAN and the SSID's id were not in the form 6.3 uses.
    """
    require_lab_write_target()
    name = "fsdn-lab-recording"
    with use_cassette(_cassette("write_ssid"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            wlan = (await client.get_wlan_groups(site))[0]["id"]

            async def ours() -> list[dict[str, Any]]:
                rows = await client._paginated_request(
                    "GET", f"/sites/{site}/setting/wlans/{wlan}/ssids", cache_ttl=0
                )
                return [s for s in rows if s.get("name") in (name, name + "-2")]

            for left in await ours():  # left by an interrupted recording
                await client.delete_ssid(site, left["id"], wlan_id=wlan)

            made = await client.create_ssid(
                site,
                {
                    "name": name,
                    "security": 0,
                    "band": 3,
                    "broadcast": True,
                    "vlanEnable": True,
                    "vlanId": 100,
                },
                wlan_id=wlan,
            )
            (row,) = await ours()
            assert row["id"] == made["id"]
            assert row["vlanSetting"]["customConfig"]["vlanId"] == 100

            await client.update_ssid(
                site,
                made["id"],
                {"name": name + "-2", "broadcast": False, "enable": True},
                wlan_id=wlan,
            )
            (row,) = await ours()
            assert (row["name"], row["broadcast"]) == (name + "-2", False)

            await client.delete_ssid(site, made["id"], wlan_id=wlan)
            assert await ours() == []


async def test_reboot_schedule_write_on_a_real_controller() -> None:
    """Reboot schedules on 6.3 (``setting/service/rebootSchedules``).

    FreeSDN wrote ``setting/rebootSchedule`` (-1600 on 6.3). A daily schedule, turned off
    and with no devices, is made, changed and deleted; the lab ends as it began.
    """
    require_lab_write_target()
    name = "FreeSDN lab reboot"
    occurrence = {"timingType": 1, "hour": 3, "minute": 0, "dayOfWeek": 0, "dayOfMonth": 1}
    occurrence["monthOfYear"] = 1
    with use_cassette(_cassette("write_reboot_schedule"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()

            async def ours() -> list[dict[str, Any]]:
                rows = await client.list_reboot_schedules(site)
                return [s for s in rows if s.get("name") == name]

            for left in await ours():  # left by an interrupted recording
                await client.delete_reboot_schedule(site, left["id"])
            before = len(await client.list_reboot_schedules(site))

            made = await client.create_reboot_schedule(
                site, {"name": name, "status": False, "type": 1, "occurrence": occurrence}
            )
            await client.update_reboot_schedule(
                site, made["id"], {"type": 1, "occurrence": {**occurrence, "hour": 4}}
            )
            (row,) = await ours()
            assert row["occurrence"]["hour"] == 4 and row["status"] is False

            await client.delete_reboot_schedule(site, made["id"])
            assert await ours() == []
            assert len(await client.list_reboot_schedules(site)) == before


async def test_poe_schedule_row_on_a_real_controller() -> None:
    """A 6.3 PoE schedule row as the controller keeps it (SORT E71).

    FreeSDN's PoE schedule writes still use ``setting/lan/poeSchedule`` (-1600 on 6.3),
    so the schedule is made the way 6.3's web form makes it: POST
    ``setting/port-schedules`` (answers null; found by name), removed by a DELETE at
    ``/{scheduleType}/{id}``. With no switch in the lab the controller takes only a PoE
    reboot schedule with no ports, turned off. The recording settles what the reader
    took from the form: ``status`` a bool, ``scheduleType`` and ``poeScheduleType`` on
    the row, ``portsMap`` an object, ``occurrence`` kept as sent. Ports on a real
    switch stay unproven until one is adopted.
    """
    require_lab_write_target()
    name = "fsdn-cassette-poe"
    occurrence = {"timingType": 1, "hour": 3, "minute": 0, "dayOfWeek": 0, "dayOfMonth": 1}
    occurrence["monthOfYear"] = 1
    with use_cassette(_cassette("write_poe_schedule"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            path = f"/sites/{site}/setting/port-schedules"

            async def ours() -> list[dict[str, Any]]:
                rows = client._rows_of(await client.raw_call("GET", path, cache_ttl=0))
                return [r for r in rows if r.get("name") == name]

            for left in await ours():  # left by an interrupted recording
                await client.raw_call("DELETE", f"{path}/{left['scheduleType']}/{left['id']}")

            form = {"name": name, "status": False, "scheduleType": 0, "poeScheduleType": 1}
            await client.raw_call(
                "POST", path, body={**form, "occurrence": occurrence, "portsMap": {}}
            )
            (row,) = await ours()
            try:
                assert {key: row.get(key) for key in form} == form
                assert row.get("portsMap") == {} and row.get("occurrence") == occurrence
                # The reader's list is read once, after the write (it is cached).
                (seen,) = [s for s in await adapter.get_poe_schedules() if s["name"] == name]
                assert seen == {
                    "id": row["id"],
                    "name": name,
                    "enabled": False,
                    "ports": [],
                    "days": [],
                    "start_time": None,
                    "end_time": None,
                    "action": "reboot",
                    "ports_by_switch": {},
                    "time_range_id": None,
                    "occurrence": occurrence,
                }
            finally:
                await client.raw_call("DELETE", f"{path}/0/{row['id']}")
            assert await ours() == []


async def test_site_led_write_on_a_real_controller() -> None:
    """The site LED on 6.3 (the ``led`` section of ``setting``).

    FreeSDN read and wrote ``setting/ledSchedule`` (-1600 on 6.3). The LEDs are turned off,
    read back, and turned on again; the lab ends as it began.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_site_led"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            before = await client.get_led_schedule(site)
            assert before == {"enable": True}

            await client.update_led_schedule(site, {"enable": False})
            assert await client.get_led_schedule(site) == {"enable": False}

            await client.update_led_schedule(site, before)
            assert await client.get_led_schedule(site) == before


async def test_group_writes_on_a_real_controller() -> None:
    """IP, MAC and domain groups on 6.3 (``setting/profiles/groups``).

    FreeSDN wrote them to paths 6.3 does not serve with field names no firmware takes.
    Each is made, changed whole and read back, and deleted; the lab ends as it began.
    """
    require_lab_write_target()
    groups = {
        "ip_group": ("ipList", [{"ip": "10.250.99.0", "mask": 24, "description": "rec"}]),
        "mac_group": ("macAddressList", [{"macAddress": "02-AA-BB-CC-DD-02"}]),
        "domain_group": (
            "domainNamePort",
            [{"address": "*.example.org", "port": "443", "description": "rec"}],
        ),
    }
    with use_cassette(_cassette("write_groups"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            for kind, (field, entries) in groups.items():
                lister = {
                    "ip_group": client.get_ip_groups,
                    "mac_group": client.list_mac_groups,
                    "domain_group": client.list_domain_groups,
                }[kind]
                name = f"fsdn-rec-{kind}"
                for left in [g for g in await lister(site) if g.get("name") == name]:
                    await getattr(client, f"delete_{kind}")(site, left["id"])
                before = len(await lister(site))

                made = await getattr(client, f"create_{kind}")(site, {"name": name, field: entries})
                await getattr(client, f"update_{kind}")(site, made["id"], {"name": name + "-2"})
                (row,) = [g for g in await lister(site) if g["id"] == made["id"]]
                assert row["name"] == name + "-2"
                assert len(row[field]) == len(entries)

                await getattr(client, f"delete_{kind}")(site, made["id"])
                assert len(await lister(site)) == before


async def test_rate_limit_writes_on_a_real_controller() -> None:
    """A rate limit profile on 6.3 (``setting/profiles/rateLimits``, limits in Kbps).

    FreeSDN wrote to ``profiles/rateLimit``, which 6.3 answers with -1600. The profile is
    made, changed whole and read back (a limit turned off goes with its value), and
    deleted; the lab ends as it began.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_rate_limits"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-rate-limit"
            for left in await client.list_rate_limit_profiles(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_rate_limit_profile(site, left["id"])
            before = len(await client.list_rate_limit_profiles(site))

            made = await client.create_rate_limit_profile(
                site,
                {"name": name, "downLimitEnable": True, "downLimit": 2048, "upLimitEnable": False},
            )
            await client.update_rate_limit_profile(
                site, made["id"], {"downLimitEnable": False, "upLimitEnable": True, "upLimit": 512}
            )
            (row,) = [
                p for p in await client.list_rate_limit_profiles(site) if p["id"] == made["id"]
            ]
            assert (row["downLimitEnable"], row["upLimitEnable"], row["upLimit"]) == (
                False,
                True,
                512,
            )
            assert "downLimit" not in row

            await client.delete_rate_limit_profile(site, made["id"])
            assert len(await client.list_rate_limit_profiles(site)) == before


#: 6.3 reads a RADIUS secret back in clear and the recorder stores it as REDACTED, so the
#: recording's secrets are that word: the read-back holds what was sent, recorded or
#: replayed.
RADIUS_SECRET = REDACTED


async def test_radius_profile_writes_on_a_real_controller() -> None:
    """A RADIUS profile on 6.3 (setting/radiusProfiles), with accounting.

    FreeSDN wrote authServers of host, port and secret to profiles/radius, which
    6.3 answers with -1600. The profile is made in 6.3's form, changed whole (renamed,
    accounting turned on with its server, then off, which takes its server with it),
    read back after each write, and deleted; the lab ends as it began. The servers are
    documentation addresses nothing answers on.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_radius_profiles"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-radius"
            for left in await client.list_radius_profiles(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_radius_profile(site, left["id"])
            before = len(await client.list_radius_profiles(site))

            async def ours(profile_id: str) -> dict[str, Any]:
                (row,) = [
                    p for p in await client.list_radius_profiles(site) if p["id"] == profile_id
                ]
                return row

            server = {
                "radiusServerIp": "192.0.2.10",
                "radiusPort": 1812,
                "radiusPwd": RADIUS_SECRET,
            }
            made = await client.create_radius_profile(site, {"name": name, "authServer": [server]})
            assert (await ours(made["id"]))["authServer"][0]["radiusServerIp"] == "192.0.2.10"

            accounting = {
                "accountingServerIp": "192.0.2.11",
                "accountingServerPort": 1813,
                "accountingServerPwd": RADIUS_SECRET,
            }
            await client.update_radius_profile(
                site,
                made["id"],
                {
                    "name": name + "-2",
                    "radiusAccountingEnable": True,
                    "acctServer": [accounting],
                    "acctTimeout": 5,
                },
            )
            row = await ours(made["id"])
            assert (row["name"], row["radiusAccountingEnable"], row["acctTimeout"]) == (
                name + "-2",
                True,
                5,
            )
            assert row["acctServer"][0]["accountingServerIp"] == "192.0.2.11"

            await client.update_radius_profile(site, made["id"], {"radiusAccountingEnable": False})
            assert "acctServer" not in await ours(made["id"])

            await client.delete_radius_profile(site, made["id"])
            assert len(await client.list_radius_profiles(site)) == before


#: A WireGuard peer's public key: 32 counting bytes in base64, nobody's key (6.3 checks
#: only its form). Public keys are not masked in a recording, so a replay matches it.
PEER_PUBLIC_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="


async def test_site_mesh_on_a_real_controller() -> None:
    """The site mesh setting on 6.3: one switch changed and back, each sent with all four
    in the ``mesh`` section of the site settings and read back."""
    require_lab_write_target()
    with use_cassette(_cassette("write_site_mesh"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()

            start = await client.get_mesh_detail_config(site)
            await client.update_mesh_detail_config(site, {"fullSector": not start["fullSector"]})
            assert await client.get_mesh_detail_config(site) == start | {
                "fullSector": not start["fullSector"]
            }
            await client.update_mesh_detail_config(site, {"fullSector": start["fullSector"]})
            assert await client.get_mesh_detail_config(site) == start


async def test_url_filter_rules_on_a_real_controller() -> None:
    """URL filter rules on 6.3, on a site with no gateway: made in the web UI's form,
    changed whole from urls to keywords, refused for a name the site has (-33006) and a
    source it does not hold (-33603), deleted, and refused again for the rule gone."""
    require_lab_write_target()
    with use_cassette(_cassette("write_url_filters"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-uf"
            for left in await client.list_url_filter_rules(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_url_filter_rule(site, left["id"])
            before = len(await client.list_url_filter_rules(site))
            networks = await client._paginated_request(
                "GET", f"/sites/{site}/setting/lan/networks", cache_ttl=0
            )
            rule = {
                "name": name,
                "type": "gateway",
                "status": False,
                "policy": 0,
                "sourceType": 0,
                "sourceIds": [networks[0]["id"]],
                "urls": ["example.com"],
            }

            made = await client.create_url_filter_rule(site, rule)
            with pytest.raises(OmadaApiError) as same:
                await client.create_url_filter_rule(site, rule)
            with pytest.raises(OmadaApiError) as gone_source:
                await client.create_url_filter_rule(
                    site, rule | {"name": name + "-b", "sourceIds": ["000000000000000000000000"]}
                )
            assert (same.value.omada_error_code, gone_source.value.omada_error_code) == (
                -33006,
                -33603,
            )
            await client.update_url_filter_rule(
                site, made["id"], {"name": name + "-k", "keywords": ["casino"]}
            )
            row = await client.get_url_filter_rule(site, made["id"])
            assert (row["name"], row["mode"], row["keywords"]) == (name + "-k", 1, ["casino"])
            assert "urls" not in row or not row["urls"]

            await client.delete_url_filter_rule(site, made["id"])
            with pytest.raises(OmadaNotFoundError):
                await client.delete_url_filter_rule(site, made["id"])
            assert len(await client.list_url_filter_rules(site)) == before


async def test_firewall_settings_on_a_real_controller() -> None:
    """The Gateway Firewall page's settings on 6.3, on a site with no gateway.

    6.3 moved attack defense to setting/firewall/attackdefense (whole PUT), IDS/IPS to
    setting/ips (whole PATCH) and UPnP to setting/upnp (PUT); the older paths FreeSDN used
    answer -1600. The ALG stayed but takes its five switches only whole. Each change is
    read back and undone: the SIP ALG on and off, one attack-defense limit up and back,
    UPnP off (on needs a gateway). IDS/IPS answers success for a category change on a site
    with no gateway and keeps nothing, which FreeSDN now reports as a failure.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_firewall_settings"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()

            alg = await client.get_alg_config(site)
            await client.update_alg_config(site, {"sip": not alg["sip"]})
            assert (await client.get_alg_config(site))["sip"] is (not alg["sip"])
            await client.update_alg_config(site, {"sip": alg["sip"]})
            assert (await client.get_alg_config(site))["sip"] is alg["sip"]

            defense = await client.get_attack_defense_config(site)
            limit = defense["tcpConnLimit"]
            await client.update_attack_defense_config(site, {"tcpConnLimit": limit + 1})
            assert (await client.get_attack_defense_config(site))["tcpConnLimit"] == limit + 1
            await client.update_attack_defense_config(site, {"tcpConnLimit": limit})
            assert (await client.get_attack_defense_config(site))["tcpConnLimit"] == limit

            upnp = await client.get_upnp_config(site)
            assert upnp["enable"] is False
            await client.update_upnp_config(site, {"enabled": False})

            ips = await client.get_ids_ips_config(site)
            assert ips["enable"] is False
            await client.update_ids_ips_config(site, {"enable": False})
            fewer = ips["lowCategories"][:2]
            with pytest.raises(OmadaApiError, match="did not keep: lowCategories"):
                await client.update_ids_ips_config(site, {"lowCategories": fewer})
            assert (await client.get_ids_ips_config(site))["lowCategories"] == ips["lowCategories"]


async def test_wireguard_writes_on_a_real_controller() -> None:
    """A WireGuard interface and peer on 6.3 (setting/wireguard, setting/wireguard/peer).

    FreeSDN wrote one WireGuard setting and its peers under setting/vpn/wireguard, which
    6.3 answers with -1600. The interface is made with the controller's own key pair and
    changed whole by PUT; the peer is made on it with an endpoint and changed whole (the
    endpoint dropped, the keepalive changed); the interface is not deleted while it has
    the peer (6.3 would delete the peer with it); then both are deleted and the lab ends
    as it began. The addresses are documentation and lab-only ones nothing answers on.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_wireguard"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-wg"
            for left in await client.list_wireguard_peers(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_wireguard_peer(site, left["id"])
            for left in (await client.get_wireguard_config(site))["interfaces"]:
                if str(left.get("name", "")).startswith(name):
                    await client.delete_wireguard_interface(site, left["id"])
            before = len((await client.get_wireguard_config(site))["interfaces"])

            made = await client.create_wireguard_interface(
                site, {"name": name, "listenPort": 51840, "localIp": "10.99.40.1"}
            )
            assert made["publicKey"]
            await client.update_wireguard_interface(site, made["id"], {"mtu": 1400})
            interfaces = (await client.get_wireguard_config(site))["interfaces"]
            (interface,) = [i for i in interfaces if i["id"] == made["id"]]
            assert (interface["mtu"], interface["listenPort"], interface["enabled"]) == (
                1400,
                51840,
                True,
            )

            peer = await client.create_wireguard_peer(
                site,
                {
                    "name": name + "-peer",
                    "interfaceId": made["id"],
                    "publicKey": PEER_PUBLIC_KEY,
                    "allowedIps": ["10.99.40.2/32"],
                    "endpoint": "192.0.2.60:51820",
                },
            )

            async def ours() -> dict[str, Any]:
                peers = await client.list_wireguard_peers(site)
                (row,) = [p for p in peers if p["id"] == peer["id"]]
                return row

            row = await ours()
            assert (row["endpoint"], row["allowedIps"], row["interfaceName"]) == (
                "192.0.2.60:51820",
                ["10.99.40.2/32"],
                name,
            )

            await client.update_wireguard_peer(
                site, peer["id"], {"endpoint": "", "persistentKeepalive": 30}
            )
            row = await ours()
            assert "endpoint" not in row
            assert row["keepAlive"] == 30

            with pytest.raises(OmadaApiError, match="1 peer"):
                await client.delete_wireguard_interface(site, made["id"])

            await client.delete_wireguard_peer(site, peer["id"])
            await client.delete_wireguard_interface(site, made["id"])
            assert len((await client.get_wireguard_config(site))["interfaces"]) == before


async def test_time_range_writes_on_a_real_controller() -> None:
    """A time range on 6.3 (``setting/profiles/timeranges``).

    FreeSDN wrote to ``profiles/timeRange``, which 6.3 answers with -1600. The range is
    made for weekdays, changed whole to chosen days (its day switches follow) and read
    back, and deleted; the lab ends as it began.
    """
    require_lab_write_target()

    def slot(day: int, start: int, end: int) -> dict[str, int]:
        return {
            "dayType": day,
            "startTimeH": start,
            "startTimeM": 0,
            "endTimeH": end,
            "endTimeM": 30,
        }

    with use_cassette(_cassette("write_time_ranges"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-time-range"
            for left in await client.list_time_ranges(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_time_range(site, left["id"])
            before = len(await client.list_time_ranges(site))

            made = await client.create_time_range(
                site, {"name": name, "dayMode": 1, "timeList": [slot(-1, 8, 17)]}
            )
            await client.update_time_range(
                site, made["id"], {"dayMode": 3, "timeList": [slot(1, 8, 9), slot(3, 13, 14)]}
            )
            (row,) = [r for r in await client.list_time_ranges(site) if r["id"] == made["id"]]
            assert row["dayMode"] == 3
            assert [s["dayType"] for s in row["timeList"]] == [1, 3]
            assert (row["dayMon"], row["dayTue"], row["dayWed"]) == (True, False, True)

            await client.delete_time_range(site, made["id"])
            assert len(await client.list_time_ranges(site)) == before


async def test_oui_profile_writes_on_a_real_controller() -> None:
    """An OUI profile on 6.3 (``setting/profiles/oui-profiles``).

    FreeSDN wrote to ``profiles/groups/oui``, which 6.3 answers with -1. The profile is
    made with a 6- and a 7-digit OUI, changed whole by PUT and read back, and deleted; the
    lab ends as it began.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_oui_profiles"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-oui"
            if _on_5():
                # 5.15 has OUI profiles on Omada Pro only (-44119).
                with pytest.raises(OmadaProOnlyError, match="Omada Pro only"):
                    await client.list_oui_profiles(site)
                with pytest.raises(OmadaProOnlyError, match="Omada Pro only"):
                    await client.create_oui_profile(
                        site, {"name": name, "ouiCombine": [{"oui": "02-AA-BB"}]}
                    )
                return
            for left in await client.list_oui_profiles(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_oui_profile(site, left["id"])
            before = len(await client.list_oui_profiles(site))

            made = await client.create_oui_profile(
                site,
                {
                    "name": name,
                    "ouiCombine": [
                        {"oui": "02-AA-BB", "description": "rec"},
                        {"oui": "02-AA-BC-1"},
                    ],
                },
            )
            await client.update_oui_profile(site, made["id"], {"name": name + "-2"})
            (row,) = [p for p in await client.list_oui_profiles(site) if p["id"] == made["id"]]
            assert row["name"] == name + "-2"
            assert [(e["oui"], e["ouiType"]) for e in row["ouiCombine"]] == [
                ("02-AA-BB", 6),
                ("02-AA-BC-1", 7),
            ]

            await client.delete_oui_profile(site, made["id"])
            assert len(await client.list_oui_profiles(site)) == before


async def test_port_forward_writes_on_a_real_controller() -> None:
    """A port forwarding rule on 6.3 (``setting/transmission/portForwardings``).

    FreeSDN read and wrote ``transmission/portForwarding``, which 6.3 answers with -1600.
    The rule is made on the controller's WAN port, changed whole by PUT (limited to one
    source, then any source again) and read back, and deleted; the lab ends as it began.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_port_forwards"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-port-forward"
            for left in await client.list_port_forwards(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_port_forward(site, left["id"])
            before = len(await client.list_port_forwards(site))
            wan = await client._request("GET", f"/sites/{site}/setting/wan/networks", cache_ttl=0)
            ports = wan["portUuids"][:1]

            made = await client.create_port_forward(
                site,
                {
                    "name": name,
                    "externalPort": "18081",
                    "forwardIp": "10.250.99.10",
                    "forwardPort": 80,
                    "protocol": 1,
                    "interfaceWanPortId": ports,
                },
            )
            await client.update_port_forward(
                site, made["id"], {"from": 1, "limitedAddresses": ["10.9.0.0/16"]}
            )
            row = await client.get_port_forward(site, made["id"])
            assert (row["from"], row["limitedAddresses"]) == (1, ["10.9.0.0/16"])
            await client.update_port_forward(site, made["id"], {"from": 0})
            row = await client.get_port_forward(site, made["id"])
            assert (row["from"], row["forwardPort"], row["protocol"]) == (0, "80", 1)

            await client.delete_port_forward(site, made["id"])
            assert len(await client.list_port_forwards(site)) == before


async def test_static_route_writes_on_a_real_controller() -> None:
    """A static route on 6.3 (``setting/transmission/staticRoutings``).

    FreeSDN read and wrote ``routing/static``, which 6.3 answers with -1600. The route is
    made by next hop, changed whole by PUT to go out of the controller's WAN port and read
    back, and deleted; the lab ends as it began.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_static_routes"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-static-route"
            for left in await client.get_static_routes(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_static_route(site, left["id"])
            before = len(await client.get_static_routes(site))
            wan = await client._request("GET", f"/sites/{site}/setting/wan/networks", cache_ttl=0)

            made = await client.create_static_route(
                site,
                {"name": name, "destinations": ["10.77.0.0/16"], "nextHopIp": "192.0.2.1"},
            )
            to_wan = {"routeType": 1, "interfaceId": wan["portUuids"][0], "metric": 3}
            if _before_6_3() and not _on_5():
                # 6.2.14.11 refuses an interface route (-39031 "Invalid IP address", with
                # or without a next hop; 1059 has no gateway adopted): the refusal leaves
                # the route as it was, and its metric is changed instead. 5.15.24.18 takes
                # it without a next hop.
                with pytest.raises(OmadaApiError, match="Invalid IP address"):
                    await client.update_static_route(site, made["id"], to_wan)
                await client.update_static_route(site, made["id"], {"metric": 3})
                kept = (0, "192.0.2.1", 3)
            else:
                await client.update_static_route(site, made["id"], to_wan)
                kept = (1, "", 3)
            (row,) = [r for r in await client.get_static_routes(site) if r["id"] == made["id"]]
            assert (row["routeType"], row.get("nextHopIp") or "", row["metric"]) == kept

            await client.delete_static_route(site, made["id"])
            assert len(await client.get_static_routes(site)) == before


async def test_gateway_acl_writes_on_a_real_controller() -> None:
    """A gateway ACL on 6.3 (``setting/firewall/acls``, read with ``type=0``).

    FreeSDN read and wrote ``firewall/rules``, which 6.3 answers with -1600. A LAN to LAN
    deny from the site's first network to a new IP group is made, changed whole by PUT to
    a TCP permit and read back, and deleted with its group; the lab ends as it began.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_gateway_acls"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-acl"
            for left in await client.get_firewall_rules(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_firewall_rule(site, left["id"])
            for left in await client.get_ip_groups(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_ip_group(site, left["id"])
            before = len(await client.get_firewall_rules(site))
            networks = await client._paginated_request(
                "GET", f"/sites/{site}/setting/lan/networks", cache_ttl=0
            )
            group = await client.create_ip_group(
                site,
                {
                    "name": name + "-group",
                    "ipList": [{"ip": "10.250.98.0", "mask": 24, "description": "rec"}],
                },
            )

            rule = {
                "name": name,
                "policy": 0,
                "sourceType": 0,
                "sourceIds": [networks[0]["id"]],
                "destinationType": 1,
                "destinationIds": [group["id"]],
                "direction": {"lanToLan": True},
            }
            if _on_5():
                # 5.15 takes only networks in a LAN to LAN rule (-33601): nothing is made,
                # and the rule goes out to the WAN instead.
                with pytest.raises(OmadaApiError, match="takes only networks"):
                    await client.create_firewall_rule(site, rule)
                assert len(await client.get_firewall_rules(site)) == before
                rule["direction"] = {"lanToWan": True}
            made = await client.create_firewall_rule(site, rule)
            await client.update_firewall_rule(site, made["id"], {"policy": 1, "protocols": [6]})
            (row,) = [r for r in await client.get_firewall_rules(site) if r["id"] == made["id"]]
            assert (row["policy"], row["protocols"]) == (1, [6])

            await client.delete_firewall_rule(site, made["id"])
            await client.delete_ip_group(site, group["id"])
            assert len(await client.get_firewall_rules(site)) == before


async def test_dhcp_reservation_writes_on_a_real_controller() -> None:
    """A DHCP reservation on 6.3 (``setting/service/dhcp``).

    FreeSDN read and wrote ``lan/networks/{id}/dhcpReservations``, which 6.3 answers with
    -1600. A reservation is made on the site's first network, read back, and deleted by
    its MAC (a delete by its id answers "Success" and deletes nothing); the lab ends as
    it began.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_dhcp_reservations"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            network = (await client.get_networks_fresh(site))[0]["id"]
            mac = "02-00-00-AA-BB-31"
            for left in await client.get_dhcp_reservations(site, network):
                if left.get("mac") == mac:
                    await client.delete_dhcp_reservation(site, network, left["id"])
            before = len(await client.get_dhcp_reservations(site, network))

            made = await client.create_dhcp_reservation(
                site, network, {"mac": mac, "ip": "192.168.0.231", "description": "fsdn-rec"}
            )
            (row,) = [
                r
                for r in await client.get_dhcp_reservations(site, network)
                if r["id"] == made["id"]
            ]
            assert (row["mac"], row["ip"], row["status"]) == (mac, "192.168.0.231", True)

            await client.delete_dhcp_reservation(site, network, made["id"])
            assert len(await client.get_dhcp_reservations(site, network)) == before


async def test_policy_route_writes_on_a_real_controller() -> None:
    """A policy route on 6.3 (``setting/transmission/policyRoutings``) and its 1:1 NAT list.

    FreeSDN read and wrote ``transmission/policyRouting`` and read 1:1 NAT at
    ``transmission/oneToOneNat``, which 6.3 answers with -1600. A route from the site's
    first network to a new IP group out of the WAN port is made, changed whole by PUT and
    read back, and deleted with its group; the lab ends as it began.
    """
    require_lab_write_target()
    with use_cassette(_cassette("write_policy_routes"), verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            client = adapter._client
            site = await adapter._ensure_site_id()
            name = "fsdn-rec-policy-route"
            assert isinstance(await client.list_one_to_one_nat(site), list)
            for left in await client.list_policy_routes(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_policy_route(site, left["id"])
            for left in await client.get_ip_groups(site):
                if str(left.get("name", "")).startswith(name):
                    await client.delete_ip_group(site, left["id"])
            before = len(await client.list_policy_routes(site))
            network = (await client.get_networks_fresh(site))[0]["id"]
            wan = await client._request("GET", f"/sites/{site}/setting/wan/networks", cache_ttl=0)
            group = await client.create_ip_group(
                site,
                {
                    "name": name + "-group",
                    "ipList": [{"ip": "10.250.97.0", "mask": 24, "description": "rec"}],
                },
            )

            made = await client.create_policy_route(
                site,
                {
                    "name": name,
                    "protocols": [6],
                    "sourceType": 0,
                    "sourceIds": [network],
                    "destinationType": 1,
                    "destinationIds": [group["id"]],
                    "interfaceId": wan["portUuids"][0],
                },
            )
            await client.update_policy_route(site, made["id"], {"status": False, "protocols": [17]})
            (row,) = [r for r in await client.list_policy_routes(site) if r["id"] == made["id"]]
            assert (row["status"], row["protocols"]) == (False, [17])

            await client.delete_policy_route(site, made["id"])
            await client.delete_ip_group(site, group["id"])
            assert len(await client.list_policy_routes(site)) == before
