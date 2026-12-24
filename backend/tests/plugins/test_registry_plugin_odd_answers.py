# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""What the registry's plugins make of an answer that is not whole, or not what it seems.

A part of a list was taken for all of it, a check that could not run for one that found
nothing, the login page of a proxy for a vendor that did as it was asked, and what one API
worker had seen for what there was. The plugins then created things twice, ended alerts whose
condition was still there, or said that all was well.

The stand-ins are those of ``test_registry_plugin_outcomes``. No vendor is contacted.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.plugins.supervision import PluginNotReady
from tests.plugins.test_registry_plugin_outcomes import (
    HTML,
    SYNCS,
    TOKEN,
    URL,
    Appliance,
    _half_duplex,
    _healthy,
    _registry,
    _route,
)

pytestmark = pytest.mark.skipif(
    _registry() is None, reason="registry plugins are not present in this checkout"
)

#: What each needs to file a ticket.
TICKETS: dict[str, dict[str, Any]] = {
    "jira-tickets": {
        "jira_url": URL,
        "jira_email": "noc@example.com",
        "jira_api_token": TOKEN,
        "project_key": "NET",
        "dry_run": False,
    },
    "servicenow-incidents": {
        "instance_url": URL,
        "username": "freesdn",
        "password": TOKEN,
        "dry_run": False,
    },
}
PAGERDUTY = {"routing_key": "k" * 32, "events_url": URL, "dry_run": False}
#: Where each remembers the ticket of alert A1.
REMEMBERED = {
    "jira-tickets": "__jira_issue__A1",
    "servicenow-incidents": "__snow_incident__A1",
}


def _event(name: str, **payload: Any) -> Any:
    return SimpleNamespace(event_type=name, payload=payload)


def _writes(box: Appliance) -> list[Any]:
    return [
        payload
        for method, _url, payload in box.requests
        if method != "get" and (payload or {}).get("method") != "host.get"
    ]


# ── E1172: new-device-watch and its budget of alerts ────────────


def _flagged(box: Appliance) -> int:
    return sum("[" in str(alert["title"]) for alert in box.alerts)


async def _sweep(plugin: Any) -> None:
    plugin.alert_times.clear()  # the next one comes half an hour later
    await plugin.scheduled_audit()


async def test_a_sweep_that_finds_many_raises_one_alert_for_all() -> None:
    """E1172: ten a sweep, until each of 500 devices had its own by the next day."""
    box = Appliance("new-device-watch")
    box.devices = [box.device(n) for n in range(500)]
    plugin = box.worker()
    for _ in range(3):
        await _sweep(plugin)
    [message] = box.firing()
    assert "found 500 devices" in message and "/check" in message
    assert (await _route(plugin, "/recent"))["suppressed_alerts"] == 500


async def test_the_alert_for_all_ends_with_a_sweep_that_alerts_on_each() -> None:
    """E1172: nothing closed it, and while it was open no later burst was told."""
    box = Appliance("new-device-watch")
    box.devices = [box.device(n) for n in range(30)]
    plugin = box.worker()
    await _sweep(plugin)
    assert (len(box.firing()), _flagged(box)) == (1, 0)

    for device in box.devices[:20]:
        device["type"] = "camera"
    box.settings["allowed_types"] = "camera"
    await _sweep(plugin)
    assert len(box.firing()) == _flagged(box) == 10, "each has its own, and the other is closed"

    box.devices += [box.device(n) for n in range(100, 103)]
    await _sweep(plugin)
    assert len(box.firing()) == 13, "those with an alert use no budget"

    box.devices += [box.device(n) for n in range(200, 240)]
    await _sweep(plugin)
    assert len(box.firing()) == 14
    assert "found 40 devices" in box.firing()[-1]


async def test_a_flagged_device_that_is_seen_again_uses_no_budget() -> None:
    """E1172: the same, for the events."""
    box = Appliance("new-device-watch")
    plugin = box.worker()
    for _ in range(12):
        await plugin.on_event(_event("device.discovered", device_id=box.devices[0]["id"]))
    await plugin.on_event(_event("device.discovered", device_id=box.devices[1]["id"]))
    assert _flagged(box) == len(box.alerts) == 2


async def test_learning_uses_no_budget_and_raises_no_alert() -> None:
    """E1172: after ten devices it raised the alert that others were suppressed."""
    box = Appliance("new-device-watch", learning_mode=True)
    box.devices = [box.device(n) for n in range(12)]
    plugin = box.worker()
    for device in box.devices:
        await plugin.on_event(_event("device.discovered", device_id=device["id"]))
    assert box.alerts == []


# ── E1173: a push to Home Assistant by somebody of some sites ───


@pytest.mark.parametrize("sites", [0, 1])  # 0: a read grant does not cover a POST
async def test_a_push_by_somebody_limited_to_sites_is_refused(sites: int) -> None:
    """E1173: it published the totals of those sites over the organization's sensors; with
    none, 0 devices and 100 % availability."""
    box = Appliance("home-assistant-bridge", **SYNCS["home-assistant-bridge"][1])
    box.two_sites()
    box.vendor = _healthy
    plugin = box.worker()

    box.caller = {site["id"] for site in box.sites[:sites]}
    answer = await _route(plugin, "/push", "POST")
    assert answer["ok"] is False and "every site" in answer["error"]
    assert box.requests == []

    box.caller = None
    answer = await _route(plugin, "/push", "POST")
    assert (answer["ok"], answer["devices"]) == (True, 3)
    await plugin.scheduled_push()
    assert (await _route(plugin, "/"))["last_push"]["ok"] is True


# ── E1178: what new-device-watch has seen lately ────────────────


async def test_the_sightings_are_those_at_the_sites_of_the_caller() -> None:
    """E1178: names, addresses and MACs of every site, to every user."""
    box = Appliance("new-device-watch", learning_mode=True)
    box.two_sites()
    plugin = box.worker()
    for device in box.devices:
        await plugin.on_event(_event("device.discovered", device_id=device["id"]))
    assert (await _route(plugin, "/"))["recent_sightings"] == 3
    assert (await _route(plugin, "/recent"))["count"] == 3

    box.caller = {box.site["id"]}
    status, recent = await _route(plugin, "/"), await _route(plugin, "/recent")
    assert status["recent_sightings"] == recent["count"] == 1
    assert [device["name"] for device in recent["devices"]] == ["switch-1"]

    box.may_read_sites = False
    assert (await _route(plugin, "/"))["recent_sightings"] == 0
    assert (await _route(plugin, "/recent"))["devices"] == []


async def test_the_sightings_say_whose_they_are() -> None:
    """E1178: another API worker answered that it had seen none, and no more than that."""
    box = Appliance("new-device-watch", learning_mode=True)
    one, two = box.worker(), box.worker()
    await one.on_event(_event("device.discovered", device_id=box.devices[0]["id"]))
    for path in ("/", "/recent"):
        answer = await _route(two, path)
        assert "API worker that answered" in answer.get("note", "")
        assert "/check" in answer["note"], "where the whole of it is"


# ── E1174: a part of a list ─────────────────────────────────────


def _assets(*serials: str) -> list[dict[str, Any]]:
    return [{"serial": serial, "asset_tag": f"T-{serial}"} for serial in serials]


@pytest.mark.parametrize("ends", ["an empty page", "no total", "never"])
async def test_a_part_of_the_assets_is_not_taken_for_all(ends: str) -> None:
    """E1174: the assets of the missing part were created a second time."""
    box = Appliance("snipe-it-sync", dry_run=False, **SYNCS["snipe-it-sync"][1])

    def vendor(method: str, url: str, payload: Any) -> tuple[int, Any]:
        if method == "post":
            return _healthy(method, url, payload)
        first = url.endswith("offset=0")
        if ends == "no total":
            return 200, {"rows": _assets("SN1")}
        rows = _assets("SN1") if first or ends == "never" else []
        return 200, {"rows": rows, "total": 5000}

    box.vendor = vendor
    plugin = box.worker()
    with pytest.raises(PluginNotReady):
        await plugin.scheduled_sync()
    assert _writes(box) == []
    assert (await _route(plugin, "/"))["last_result"]["ok"] is False
    assert any("Could not read from Snipe-IT" in message for message in box.firing())


async def test_all_pages_of_the_assets_are_read() -> None:
    box = Appliance("snipe-it-sync", dry_run=False, **SYNCS["snipe-it-sync"][1])

    def vendor(method: str, url: str, payload: Any) -> tuple[int, Any]:
        if method == "post":
            return _healthy(method, url, payload)
        return 200, {"rows": _assets("SN1" if url.endswith("offset=0") else "SN2"), "total": 2}

    box.vendor = vendor
    plugin = box.worker()
    await plugin.scheduled_sync()
    assert _writes(box) == []
    assert (await _route(plugin, "/"))["last_result"]["ok"] is True


async def test_a_netbox_list_that_ends_early_is_not_taken_for_all() -> None:
    """E1174: the same, for the devices in NetBox."""
    box = Appliance("netbox-sync", dry_run=False, **SYNCS["netbox-sync"][1])

    def vendor(method: str, url: str, payload: Any) -> tuple[int, Any]:
        if method == "post":
            return _healthy(method, url, payload)
        return 200, {"results": [], "next": f"{url}?offset=250"}

    box.vendor = vendor
    plugin = box.worker()
    with pytest.raises(PluginNotReady, match="ended its list early"):
        await plugin.scheduled_sync()
    assert _writes(box) == []


# ── E1177: the tickets ──────────────────────────────────────────


@pytest.mark.parametrize("body", [HTML, {}, {"result": {}}])
@pytest.mark.parametrize("plugin_id", TICKETS)
async def test_an_answer_without_a_ticket_is_a_failure(plugin_id: str, body: Any) -> None:
    """E1177: nothing was filed, and nothing said so."""
    box = Appliance(plugin_id, **TICKETS[plugin_id])
    box.vendor = lambda *_: (200, body)
    plugin = box.worker()
    with pytest.raises(PluginNotReady):
        await plugin.on_event(_event("alert.fired", alert_id="A1", severity="critical"))
    assert "answered without" in (await _route(plugin, "/"))["last_error"]
    assert REMEMBERED[plugin_id] not in box.settings


@pytest.mark.parametrize("plugin_id", TICKETS)
async def test_a_ticket_is_filed_and_closed(plugin_id: str) -> None:
    box = Appliance(plugin_id, **TICKETS[plugin_id])

    def vendor(method: str, url: str, _payload: Any) -> tuple[int, Any]:
        if url.endswith("/transitions"):
            offered = {"transitions": [{"id": "31", "name": "Done"}]}
            return (200, offered) if method == "get" else (204, HTML)
        return 201, {"key": "NET-1", "result": {"sys_id": "4711", "number": "INC1", "state": "6"}}

    box.vendor = vendor
    plugin = box.worker()
    await plugin.on_event(_event("alert.fired", alert_id="A1", severity="critical"))
    assert box.settings[REMEMBERED[plugin_id]] in ("NET-1", "4711")
    await plugin.on_event(_event("alert.resolved", alert_id="A1"))
    assert REMEMBERED[plugin_id] not in box.settings
    assert (await _route(plugin, "/"))["last_error"] is None


@pytest.mark.parametrize("plugin_id", TICKETS)
async def test_a_ticket_is_not_closed_by_a_login_page(plugin_id: str) -> None:
    """E1177: it was taken for closed and forgotten, and stayed open there."""
    box = Appliance(plugin_id, **TICKETS[plugin_id])
    box.settings[REMEMBERED[plugin_id]] = "NET-1"

    def vendor(method: str, _url: str, _payload: Any) -> tuple[int, Any]:
        if method == "get":
            return 200, {"transitions": [{"id": "31", "name": "Done"}]}
        return 200, HTML

    box.vendor = vendor
    plugin = box.worker()
    await plugin.on_event(_event("alert.resolved", alert_id="A1"))
    assert box.settings[REMEMBERED[plugin_id]] == "NET-1"
    assert "answered without" in (await _route(plugin, "/"))["last_error"]


@pytest.mark.parametrize("state", ["2", None])
async def test_an_incident_that_was_not_resolved_is_not_forgotten(state: str | None) -> None:
    """E1177: a rule of the instance may keep the state, and the answer is 200."""
    plugin_id = "servicenow-incidents"
    box = Appliance(plugin_id, **TICKETS[plugin_id], __snow_incident__A1="4711")
    box.vendor = lambda *_: (200, {"result": {"sys_id": "4711", "state": state}})
    plugin = box.worker()
    await plugin.on_event(_event("alert.resolved", alert_id="A1"))
    status = await _route(plugin, "/")
    assert status["incidents_resolved"] == 0 and "did not resolve it" in status["last_error"]
    assert box.settings["__snow_incident__A1"] == "4711"
    assert "Closing it is left to you" in _writes(box)[-1]["work_notes"]


async def test_an_incident_that_a_person_has_closed_is_done() -> None:
    """Its state is 7, and stays that."""
    plugin_id = "servicenow-incidents"
    box = Appliance(plugin_id, **TICKETS[plugin_id], __snow_incident__A1="4711")
    box.vendor = lambda *_: (200, {"result": {"sys_id": "4711", "state": "7"}})
    await box.worker().on_event(_event("alert.resolved", alert_id="A1"))
    assert "__snow_incident__A1" not in box.settings
    assert len(box.requests) == 1


@pytest.mark.parametrize("login", ["", "noc:hunter2@"])
@pytest.mark.parametrize("plugin_id", [*TICKETS, "pagerduty-incidents"])
async def test_a_login_in_the_address_is_not_shown(plugin_id: str, login: str) -> None:
    """Every user reads the status: the address, and what a request died of."""
    url = f"https://{login}vendor.invalid"
    settings = {**TICKETS, "pagerduty-incidents": PAGERDUTY}[plugin_id]
    box = Appliance(plugin_id, **{k: url if v == URL else v for k, v in settings.items()})

    def vendor(_method: str, asked: str, _payload: Any) -> Any:
        raise httpx.ConnectError(f"cannot reach {asked}")

    box.vendor = vendor
    plugin = box.worker()
    with pytest.raises(PluginNotReady) as failed:
        await plugin.on_event(_event("alert.fired", alert_id="A1", severity="critical"))
    status = await _route(plugin, "/")
    assert "ConnectError" in status["last_error"] and "vendor" not in status["last_error"]
    told = json.dumps([status, str(failed.value), await plugin.async_validate_config()])
    assert "hunter2" not in told
    assert (url in told) is (not login), "an address without a login is shown"


@pytest.mark.parametrize("answer", [(502, {}), (200, HTML), (200, {})])
async def test_transitions_that_were_not_read_are_not_called_missing(answer: Any) -> None:
    """E1177: the comment sent the operator to a workflow that has the transition."""
    box = Appliance("jira-tickets", **TICKETS["jira-tickets"], __jira_issue__A1="NET-1")
    box.vendor = lambda method, *_: answer if method == "get" else (201, {"id": "1"})
    plugin = box.worker()
    await plugin.on_event(_event("alert.resolved", alert_id="A1"))
    [comment] = _writes(box)
    assert "could not be read" in json.dumps(comment)
    assert "is available" not in json.dumps(comment)
    assert (await _route(plugin, "/"))["last_error"]
    assert box.settings["__jira_issue__A1"] == "NET-1"


async def test_a_workflow_without_the_transition_is_told() -> None:
    box = Appliance("jira-tickets", **TICKETS["jira-tickets"], __jira_issue__A1="NET-1")
    box.vendor = lambda method, *_: (
        (200, {"transitions": []}) if method == "get" else (201, {"id": "1"})
    )
    await box.worker().on_event(_event("alert.resolved", alert_id="A1"))
    [comment] = _writes(box)
    assert "transition is available" in json.dumps(comment)


# ── E1175: a check that could not run ───────────────────────────


def _titles(box: Appliance) -> set[str]:
    return {str(alert["title"]) for alert in box.alerts if alert["status"] == "firing"}


@pytest.mark.parametrize("trouble", ["one device", "no ports at all"])
async def test_ports_that_were_not_read_end_no_alert(trouble: str) -> None:
    """E1175: the alert about them was resolved, as if they were in order again."""
    box = Appliance("port-hygiene")
    box.ports = _half_duplex(1)
    plugin = box.worker()
    await plugin.scheduled_scan()
    assert _titles(box) == {"Port hygiene: half_duplex"}

    box.ports = []
    if trouble == "one device":
        box.ports = [{**port, "duplex": "full"} for port in _half_duplex(1)]
        box.unreadable = {box.devices[1]["id"]}
    await plugin.scheduled_scan()
    assert _titles(box) == {"Port hygiene: half_duplex"}
    if trouble == "one device":
        notes = (await _route(plugin, "/findings"))["notes"]
        assert any("1 device(s) could not be read" in note for note in notes)

    box.ports = [{**port, "duplex": "full"} for port in _half_duplex(1)]
    box.unreadable = set()
    await plugin.scheduled_scan()
    assert _titles(box) == set(), "all read, and in order"


async def test_without_a_budget_the_poe_alert_is_left_alone() -> None:
    """E1175: the headroom cannot be checked without it."""
    box = Appliance("port-hygiene", poe_budget_watts=100)
    box.ports = [{**port, "duplex": "full", "poe_power_watts": 95} for port in _half_duplex(1)]
    plugin = box.worker()
    await plugin.scheduled_scan()
    assert _titles(box) == {"Port hygiene: poe_headroom"}
    box.settings["poe_budget_watts"] = 0
    await plugin.scheduled_scan()
    assert _titles(box) == {"Port hygiene: poe_headroom"}
    box.settings["poe_budget_watts"] = 1000
    await plugin.scheduled_scan()
    assert _titles(box) == set()


@pytest.mark.parametrize("check", ["poe", "poe, no expectation", "naming", "site_parity"])
async def test_a_drift_check_that_did_not_run_ends_no_alert(check: str) -> None:
    """E1175: "No longer detected", by a check that had not looked."""
    box = Appliance(
        "config-drift-guard",
        check_poe=check.startswith("poe"),
        poe_expected_ports="switch-1:1",
        check_naming=check == "naming",
        naming_pattern="^core-",
        check_site_parity=check == "site_parity",
    )
    box.ports = [{"port_number": 1, "poe_enabled": False}]
    if check == "site_parity":
        box.sites += [{"id": f"site-{n}", "name": f"Site {n}"} for n in (2, 3)]
        box.devices = [
            {**box.device(n), "site_id": site["id"], "type": kind}
            for n, (site, kind) in enumerate(
                [(site, "switch") for site in box.sites] + [(s, "camera") for s in box.sites[:2]]
            )
        ]
    devices, title = box.devices, {f"Config drift: {check.partition(',')[0]}"}
    plugin = box.worker()
    await plugin.scheduled_scan()
    assert _titles(box) == title

    broken: dict[str, Any] = {
        "poe, no expectation": {"poe_expected_ports": ""},
        "naming": {"naming_pattern": ""},
    }.get(check, {})
    whole = {key: box.settings[key] for key in broken}
    box.settings.update(broken)
    if check == "poe":
        box.unreadable = {devices[0]["id"]}
    if check == "site_parity":
        box.devices = devices[:2]
    await plugin.scheduled_scan()
    assert _titles(box) == title
    notes = (await _route(plugin, "/scan", "POST"))["notes"]
    assert notes, "and the scan says why"
    for path in ("/", "/findings"):
        assert (await _route(box.worker(), path)).get("notes") == notes
    assert "switch-" not in json.dumps(notes), "everybody reads them"

    box.settings.update(whole)
    box.unreadable = set()
    box.ports = [{"port_number": 1, "poe_enabled": True}]
    box.devices = [{**device, "type": "switch"} for device in devices]
    if check == "naming":
        box.devices = [{**device, "name": "core-1"} for device in devices]
    await plugin.scheduled_scan()
    assert _titles(box) == set(), "it ran, and found nothing"


async def test_a_device_that_is_not_there_is_a_finding_of_the_poe_check() -> None:
    """E1175: a renamed switch kept the alert open, and only a scan by hand said why. Somebody
    of one site is told of it as a number: the device may be at another."""
    box = Appliance("config-drift-guard", check_poe=True, poe_expected_ports="switch-1:1,core-9:1")
    box.two_sites()
    box.ports = [{"port_number": 1, "poe_enabled": True}]
    plugin = box.worker()
    await plugin.scheduled_scan()
    assert _titles(box) == {"Config drift: poe"}
    assert "core-9 is not in the inventory" in box.firing()[0]
    listed = await _route(plugin, "/findings")
    assert [f["detail"] for f in listed["findings"]] == ["core-9 is not in the inventory"]

    box.caller = {box.sites[1]["id"]}
    status, listed = await _route(plugin, "/"), await _route(plugin, "/findings")
    assert (status["open_findings"], listed["total"], listed["findings"]) == (1, 1, [])
    scan = await _route(plugin, "/scan", "POST")
    assert scan["findings"] == []
    assert any("2 device(s) of poe_expected_ports" in note for note in scan["notes"])
    told = json.dumps([status, listed, scan])
    assert "core-9" not in told and "switch-1" not in told

    box.caller = None
    box.settings["poe_expected_ports"] = "switch-1:1"
    await plugin.scheduled_scan()
    assert _titles(box) == set()


# ── E1176: a write without a proper answer, and the settings ────


@pytest.mark.parametrize("body", [HTML, {}, {"message": "Please sign in"}])
@pytest.mark.parametrize("plugin_id", SYNCS)
async def test_a_write_that_was_not_confirmed_is_a_failure(plugin_id: str, body: Any) -> None:
    """E1176: it counted as done, and ended the alert that writes fail."""
    method, settings = SYNCS[plugin_id]
    box = Appliance(plugin_id, dry_run=False, **settings)
    refuses = True

    def vendor(verb: str, url: str, payload: Any) -> tuple[int, Any]:
        if verb == "get" or (payload or {}).get("method") == "host.get":
            return _healthy("get", url, None)
        return (400, {}) if refuses else (200, body)

    box.vendor = vendor
    plugin = box.worker()
    await getattr(plugin, method)()
    assert len(box.firing()) == 1

    refuses = False
    await getattr(plugin, method)()
    field = "last_push" if plugin_id == "home-assistant-bridge" else "last_result"
    result = (await _route(plugin, "/"))[field]
    assert result["ok"] is False
    assert not any(result.get(done) for done in ("added", "created", "published"))
    assert len(box.firing()) == 1

    box.vendor = _healthy
    await getattr(plugin, method)()
    assert (await _route(plugin, "/"))[field]["ok"] is True
    assert box.firing() == []


CHECKED = {
    "librenms-sync": {**SYNCS["librenms-sync"][1], "snmp_community": "x"},
    "netbox-sync": SYNCS["netbox-sync"][1],
    "zabbix-sync": {**SYNCS["zabbix-sync"][1], "template_id": "1"},
    "snipe-it-sync": SYNCS["snipe-it-sync"][1],
    **TICKETS,
}


@pytest.mark.parametrize("body", [HTML, {}, {"message": "Please sign in"}])
@pytest.mark.parametrize("plugin_id", CHECKED)
async def test_the_settings_check_does_not_take_a_login_page_for_the_vendor(
    plugin_id: str, body: Any
) -> None:
    """E1176: "Connected", and nothing was ever synced or filed."""
    box = Appliance(plugin_id, **CHECKED[plugin_id])
    box.vendor = lambda *_: (200, body)
    plugin = box.worker()
    problem = await plugin.async_validate_config()
    assert problem and "Connected" not in problem

    box.vendor = lambda *_: (
        200,
        {"devices": [], "results": [], "rows": [], "total": 0, "key": "NET", "result": []},
    )
    assert await plugin.async_validate_config() is None


async def test_a_wrong_zabbix_token_does_not_pass_the_settings_check() -> None:
    """E1176: the check asked for the version, and that needs no login."""
    box = Appliance("zabbix-sync", **CHECKED["zabbix-sync"])
    box.vendor = lambda _method, _url, payload: (
        200,
        {"result": "7.0.0"}
        if payload["method"] == "apiinfo.version"
        else {"error": {"message": "Invalid params.", "data": "Not authorised."}},
    )
    assert "Not authorised" in (await box.worker().async_validate_config() or "")


# ── What a dry run has read, and what is there already ──────────


@pytest.mark.parametrize("plugin_id", ["netbox-sync", "snipe-it-sync", "zabbix-sync"])
async def test_a_dry_run_that_can_read_again_ends_the_alert_about_reading(plugin_id: str) -> None:
    """A dry run raised it, and only a run that writes ended it. Dry is the default."""
    box = Appliance(plugin_id, **SYNCS[plugin_id][1])
    plugin = box.worker()
    try:
        await plugin.scheduled_sync()
    except PluginNotReady:
        pass
    assert len(box.firing()) == 1

    box.vendor = _healthy
    await plugin.scheduled_sync()
    assert box.firing() == []
    assert _writes(box) == []


@pytest.mark.parametrize("before", ["nothing", "a failed read"])
@pytest.mark.parametrize("plugin_id", ["netbox-sync", "snipe-it-sync", "zabbix-sync"])
async def test_a_dry_run_does_not_end_the_alert_about_writing(plugin_id: str, before: str) -> None:
    """After a failed read the failed write was counted on that alert, which still said that
    nothing could be read, and the dry run ended it."""
    box = Appliance(plugin_id, dry_run=False, **SYNCS[plugin_id][1])
    if before == "a failed read":
        try:
            await box.worker().scheduled_sync()
        except PluginNotReady:
            pass
        assert "Could not read" in box.firing()[0]
    box.vendor = lambda method, url, payload: (
        _healthy("get", url, None)
        if method == "get" or payload.get("method") == "host.get"
        else (400, {})
    )
    plugin = box.worker()
    await plugin.scheduled_sync()
    box.settings["dry_run"] = True
    await plugin.scheduled_sync()
    [message] = box.firing()
    assert "2 " in message and "Could not read" not in message


async def test_an_archived_asset_is_not_created_again() -> None:
    """The default list of Snipe-IT leaves the archived assets out."""
    box = Appliance("snipe-it-sync", dry_run=False, **SYNCS["snipe-it-sync"][1])

    def vendor(method: str, url: str, payload: Any) -> tuple[int, Any]:
        if method == "post":
            return _healthy(method, url, payload)
        rows = [{"serial": "SN1", "asset_tag": "OLD-7"}] if "status=Archived" in url else []
        return 200, {"rows": rows, "total": len(rows)}

    box.vendor = vendor
    await box.worker().scheduled_sync()
    assert [asset["serial"] for asset in _writes(box)] == ["SN2"]


@pytest.mark.parametrize("there", [False, True])
@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize(
    ("plugin_id", "field"),
    [("librenms-sync", "ip"), ("zabbix-sync", "ip"), ("snipe-it-sync", "serial")],
)
async def test_the_second_of_two_alike_is_left_out_and_told(
    plugin_id: str, field: str, dry_run: bool, there: bool
) -> None:
    """Two devices of one address are one host, and two of one serial number one asset: they
    were created twice in a run, or the second was left out without a word."""
    box = Appliance(plugin_id, dry_run=dry_run, **SYNCS[plugin_id][1])
    alike = box.devices[1][field] = box.devices[0][field]
    known = {
        "devices": [{"hostname": alike}],
        "result": [{"host": "x", "interfaces": [{"ip": alike}]}],
        "rows": [{"serial": alike}],
        "total": 1,
    }

    def vendor(method: str, url: str, payload: Any) -> tuple[int, Any]:
        writes = method == "post" and (payload or {}).get("method") != "host.get"
        return (200, known) if there and not writes else _healthy(method, url, payload)

    box.vendor = vendor
    plugin = box.worker()
    await plugin.scheduled_sync()
    assert len(_writes(box)) == int(not dry_run and not there)
    result = (await _route(plugin, "/"))["last_result"]
    assert result["skipped_total"] == 1
    [left_out] = result["skipped"]
    assert left_out["device"] == "switch-2" and alike in left_out["reason"]
    assert "no serial" not in str(result["note"])


async def test_the_second_of_one_name_is_told_too() -> None:
    """Zabbix takes a name once."""
    box = Appliance("zabbix-sync", dry_run=False, **SYNCS["zabbix-sync"][1])
    box.devices[1]["name"] = box.devices[0]["name"]
    box.vendor = _healthy
    plugin = box.worker()
    await plugin.scheduled_sync()
    assert len(_writes(box)) == 1
    [left_out] = (await _route(plugin, "/"))["last_result"]["skipped"]
    assert "has this name" in left_out["reason"]


async def test_a_device_that_librenms_has_not_polled_is_not_added_again() -> None:
    """It is there under its address as the hostname, and has no IP yet."""
    box = Appliance("librenms-sync", dry_run=False, **SYNCS["librenms-sync"][1])
    there = [{"hostname": device["ip"], "ip": None} for device in box.devices]
    box.vendor = lambda *_: (200, {"status": "ok", "devices": there})
    await box.worker().scheduled_sync()
    assert _writes(box) == []


# ── E1180: the settings check of netbox-sync ────────────────────


async def test_a_netbox_with_many_sites_passes_the_settings_check() -> None:
    """E1180: it read them one a page and gave up after a hundred pages."""
    box = Appliance("netbox-sync", **SYNCS["netbox-sync"][1])

    def vendor(_method: str, url: str, _payload: Any) -> tuple[int, Any]:
        size, offset = min(box.params["limit"], 100), box.params["offset"]
        page = [{"slug": f"site-{n}"} for n in range(offset, min(offset + size, 150))]
        return 200, {"results": page, "next": url if offset + size < 150 else None}

    box.vendor = vendor
    assert await box.worker().async_validate_config() is None
    assert len(box.requests) == 2


# ── E1179: whose numbers these are, and how old ─────────────────


@pytest.mark.parametrize("plugin_id", [*TICKETS, "pagerduty-incidents"])
async def test_the_counts_say_whose_they_are(plugin_id: str) -> None:
    """E1179: each API worker counts its own, and any of them answers."""
    status = await _route(Appliance(plugin_id).worker(), "/")
    assert "API worker that answered" in status.get("note", "")


async def test_a_preview_says_how_old_its_device_list_is() -> None:
    """E1179: it may be up to an hour old."""
    box = Appliance("librenms-sync", **SYNCS["librenms-sync"][1])
    box.vendor = _healthy
    plugin = box.worker()
    preview = await _route(plugin, "/sync", "POST", apply=False)
    assert preview.get("librenms_list_age_seconds") == 0

    plugin._devices.last_updated -= 1800
    preview = await _route(plugin, "/sync", "POST", apply=False)
    assert preview["librenms_list_age_seconds"] == 1800
    assert len(box.requests) == 1
