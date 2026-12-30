# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A failed Omada read is never an empty one.

The lab Omada 6.3.0.111 (2026-12-12) answered eight of these reads with -1600
"Unsupported request path." and the adapter turned each into ``{}`` or ``[]``, so the
UI said "nothing configured" where the controller had said "no such read". A read
this firmware does not serve is now a 501, any other failure the controller's (502),
and the reads 6.3 moved use its paths: ``setting/dot1x``, ``insight/rogueaps`` and
``/hotspot/sites/{site}/vouchers`` and ``.../operators`` (paged), the time settings
from the site settings, ``setting/service/rebootSchedules`` (paged), events and
alerts with a time window.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.exceptions import (
    OmadaConnectionError,
    OmadaInvalidRequestError,
    OmadaUnsupportedEndpointError,
)
from app.tasks.omada_monitor import _omada_snapshot, _omada_transitions, _read_current

from .test_real_controller_semantics import (
    SITE,
    FakeOmadaController,
    _client,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401 — autouse fixture
    _ok,
    _page,
    fake,  # noqa: F401 — fixture
)

DOT1X = {"enable": False, "authMode": 0, "authType": 0, "macFormat": 0, "vlanAssign": False}
ROGUE = [{"mac": "02-00-00-00-09-01", "ssid": "Neighbour", "channel": 6}]
VOUCHERS = [{"id": "v-fake-1", "code": "000000"}]
OPERATORS = [{"id": "op-fake-1", "name": "frontdesk"}]
TIME = {"timeZone": "UTC", "ntpEnable": False, "ntpServers": [], "dst": {"enable": False}}
# 6.3's site section holds more than time; only the time keys are the answer.
SITE_SECTION = {**TIME, "name": "Default", "key": "Default", "region": "Germany"}
OLDER_TIME = {"timezone": "UTC", "mode": "auto"}
REBOOTS = [{"id": "rs-fake-1", "name": "nightly"}]
# 6.3's controller settings: one object, a section per card.
MAIL = {"smtpEnable": False, "sslEnable": False, "authEnable": False}
CERT = {"enable": False, "cerType": "default"}
GENERAL = {"name": "lab", "timeZone": "UTC", "region": "Germany", "ntpEnable": False}
OLDER_MAIL = {"server": "", "port": 25}
OLDER_CERT = {"installed": False}
OLDER_GLOBAL = {"language": "en"}
EVENTS = [
    {
        "id": "e-fake-1",
        "time": 1,
        "msg": "802.1X client authenticated",
        "clientMac": "02-00-00-00-00-01",
    }
]


class Omada63(FakeOmadaController):
    """The 6.3 answers to the reads this file is about."""

    def __init__(self) -> None:
        super().__init__()
        self.older_firmware = False

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        paged = "currentPage" in params and "currentPageSize" in params
        windowed = "filters.timeStart" in params and "filters.timeEnd" in params
        if self.older_firmware:
            if path == f"/sites/{SITE}/setting/lan/dot1x":
                return _ok(DOT1X)
            if path == f"/sites/{SITE}/insight/rogueAps":
                return _ok({"data": ROGUE})
            if path == f"/sites/{SITE}/hotspot/vouchers":
                return _ok({"data": VOUCHERS})
            if path == f"/sites/{SITE}/setting/hotspot/operators":
                return _ok({"data": OPERATORS})
            if path == f"/sites/{SITE}/setting/time":
                return _ok(OLDER_TIME)
            if path == f"/sites/{SITE}/setting/rebootSchedule":
                return _ok({"data": REBOOTS})
            if path == "/setting/system/email":
                return _ok(OLDER_MAIL)
            if path == "/setting/system/sslCert":
                return _ok(OLDER_CERT)
            if path == "/setting/global":
                return _ok(OLDER_GLOBAL)
            return _err(-1600, "Unsupported request path.")
        if path == f"/sites/{SITE}/setting/dot1x":
            return _ok(DOT1X)
        if path == f"/sites/{SITE}/insight/rogueaps" and paged:
            return _ok(_page(ROGUE, params))
        if path == f"/hotspot/sites/{SITE}/vouchers" and paged:
            return _ok(_page(VOUCHERS, params))
        if path == f"/hotspot/sites/{SITE}/operators" and paged:
            return _ok(_page(OPERATORS, params))
        if path == f"/sites/{SITE}/setting":
            return _ok({"site": SITE_SECTION, "led": {"enable": True}})
        if path == f"/sites/{SITE}/setting/service/rebootSchedules" and paged:
            return _ok(_page(REBOOTS, params))
        if path == "/controller/setting":
            return _ok(
                {"hardware": False, "general": GENERAL, "mailServer": MAIL, "certificate": CERT}
            )
        if path == f"/sites/{SITE}/events":
            if not windowed:
                return _err(-1, "Failed to init query.")
            return _ok(_page(EVENTS, params))
        if path == f"/sites/{SITE}/alerts":
            if not windowed:
                return _err(-1001, "Invalid request parameters.")
            return _ok(_page([], params))
        return super().route(path, params)


@pytest.fixture()
def omada(fake: FakeOmadaController, monkeypatch: pytest.MonkeyPatch) -> Omada63:  # noqa: F811
    ctrl = Omada63()
    monkeypatch.setattr(fake, "handler", ctrl.handler)
    return ctrl


async def _adapter() -> OmadaAdapter:
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    adapter._client = await _client()
    return adapter


# ── the client reads 6.3's paths ────────────────────────────────────────────


async def test_the_reads_6_3_moved_come_from_its_paths(omada) -> None:
    client = await _client()

    assert await client.get_dot1x_config(SITE) == DOT1X
    assert await client.get_rogue_aps(SITE) == ROGUE
    assert await client.get_vouchers(SITE) == VOUCHERS
    assert await client.list_hotspot_operators(SITE) == OPERATORS
    assert await client.get_site_time_config(SITE) == TIME
    assert await client.list_reboot_schedules(SITE) == REBOOTS
    assert await client.get_controller_smtp_config() == MAIL
    assert await client.get_controller_ssl_cert() == CERT
    assert await client.get_controller_global_settings() == GENERAL
    assert await client.get_events(SITE) == EVENTS
    assert await client.get_alerts(SITE) == []


async def test_older_firmware_keeps_its_paths(omada) -> None:
    omada.older_firmware = True
    client = await _client()

    assert await client.get_dot1x_config(SITE) == DOT1X
    assert await client.get_rogue_aps(SITE) == ROGUE
    assert await client.get_vouchers(SITE) == VOUCHERS
    assert await client.list_hotspot_operators(SITE) == OPERATORS
    assert await client.get_site_time_config(SITE) == OLDER_TIME
    assert await client.list_reboot_schedules(SITE) == REBOOTS
    assert await client.get_controller_smtp_config() == OLDER_MAIL
    assert await client.get_controller_ssl_cert() == OLDER_CERT
    assert await client.get_controller_global_settings() == OLDER_GLOBAL


async def test_events_and_alerts_ask_for_the_last_30_days(omada) -> None:
    client = await _client()
    await client.get_events(SITE)
    await client.get_alerts(SITE)

    for request in omada.paths("/events") + omada.paths("/alerts"):
        start = int(request.url.params["filters.timeStart"])
        end = int(request.url.params["filters.timeEnd"])
        assert end - start == 30 * 86_400_000


async def test_the_alert_monitor_is_told_when_a_page_is_not_the_whole_log(
    omada, monkeypatch
) -> None:
    """SORT row 67: the controller's own count goes with the alerts, up to the monitor."""
    client = await _client()
    adapter = OmadaAdapter(host="192.0.2.1", username="u", password="p")
    adapter._client = client
    monkeypatch.setattr(adapter, "_ensure_site_id", AsyncMock(return_value=SITE))
    page = {"data": [{"id": "a1", "msg": "fan"}], "currentPage": 1, "currentSize": 1}

    for total, partial in ((9, True), (1, None)):
        answer = AsyncMock(return_value={**page, "totalRows": total})
        monkeypatch.setattr(client, "_request", answer)
        read = await _read_current(adapter)
        assert [a["id"] for a in read["alerts"]] == ["a1"]
        assert read.get("partial") is partial


async def test_a_form_that_is_there_and_fails_is_the_answer(omada, monkeypatch) -> None:
    """The 6.3 path answered -1001: the read is there and failed (502), so the older
    path's "unsupported" (501) must not be what the caller hears."""
    client = await _client()
    route = omada.route

    def _refuse_paged(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path.endswith("/insight/rogueaps"):
            return _err(-1001, "Invalid request parameters.")
        return route(path, params)

    monkeypatch.setattr(omada, "route", _refuse_paged)

    with pytest.raises(OmadaInvalidRequestError):
        await client.get_rogue_aps(SITE)


async def test_channel_utilization_on_6_3_is_a_read_it_lacks(omada, monkeypatch) -> None:
    """Lab 6.3.0.111 answers -1001 to ``stat/channelUtilization`` with or without paging
    or a time window, as to any ``stat/`` path it does not serve: FreeSDN said
    "Controller communication error" (502) for a read the firmware lacks (live sweep,
    2026-12-17). It is now the 501 of a read this firmware lacks."""
    route = omada.route

    def _stat_unserved(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == f"/sites/{SITE}/stat/channelUtilization":
            return _err(-1001, "Invalid request parameters.")
        return route(path, params)

    monkeypatch.setattr(omada, "route", _stat_unserved)
    client = await _client()

    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.get_channel_utilization(SITE)
    with pytest.raises(NotImplementedError):
        await (await _adapter()).get_channel_utilization()


async def test_a_channel_value_nobody_reported_is_none() -> None:
    """E1633: the page showed 0 % for it, which reads as an idle channel."""
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    rows = [{"mac": "00-00-5E-00-53-01", "channel": 6}, {"mac": "x", "utilization": 0.0}]
    adapter._client.get_channel_utilization = AsyncMock(return_value=rows)

    silent, idle = await adapter.get_channel_utilization()

    said = ("utilization_percent", "interference_percent", "client_count", "tx_utilization")
    assert [silent[key] for key in (*said, "rx_utilization")] == [None] * 5
    assert idle["utilization_percent"] == 0.0


# ── the adapter: 501 for a read this firmware lacks, the error for any other ─


READS: list[tuple[str, str, dict[str, Any]]] = [
    ("get_dot1x_config", "get_dot1x_config", {}),
    ("get_qos_config", "get_qos_config", {}),
    ("get_dhcp_snooping_config", "get_dhcp_snooping_config", {}),
    ("get_rogue_aps", "get_rogue_aps", {}),
    ("get_channel_utilization", "get_channel_utilization", {}),
    ("get_site_radio_settings", "get_site_radio_settings", {}),
    ("get_hotspot_config", "get_hotspot_config", {}),
    ("get_captive_portal_config", "get_captive_portal_config", {}),
    ("get_vouchers", "get_vouchers", {}),
    ("get_events", "get_events", {}),
    ("get_alerts", "get_alerts", {}),
    ("get_dot1x_auth_events", "get_events", {}),
]


@pytest.mark.parametrize(("read", "call", "kwargs"), READS, ids=[r[0] for r in READS])
async def test_a_read_this_firmware_lacks_is_not_an_empty_one(read, call, kwargs) -> None:
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    setattr(
        adapter._client,
        call,
        AsyncMock(side_effect=OmadaUnsupportedEndpointError("Unsupported request path.")),
    )

    with pytest.raises(NotImplementedError):
        await getattr(adapter, read)(**kwargs)


@pytest.mark.parametrize(("read", "call", "kwargs"), READS, ids=[r[0] for r in READS])
async def test_a_read_the_controller_fails_is_its_error(read, call, kwargs) -> None:
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    for failure in (
        OmadaInvalidRequestError("Invalid request parameters."),
        OmadaConnectionError("Request failed", adapter_id="omada"),
    ):
        setattr(adapter._client, call, AsyncMock(side_effect=failure))
        with pytest.raises(type(failure)):
            await getattr(adapter, read)(**kwargs)


async def test_the_adapter_reads_the_6_3_controller(omada) -> None:
    adapter = await _adapter()

    assert (await adapter.get_dot1x_config())["enable"] is False
    assert [r["mac_address"] for r in await adapter.get_rogue_aps()] == [ROGUE[0]["mac"]]
    assert [r["message"] for r in await adapter.get_events()] == [EVENTS[0]["msg"]]
    assert [e["auth_result"] for e in await adapter.get_dot1x_auth_events()] == ["success"]
    with pytest.raises(NotImplementedError):
        await adapter.get_site_radio_settings()


# ── the routes ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "route", ["get_dot1x_config", "get_dot1x_auth_events", "get_radius_servers", "get_dot1x_stats"]
)
async def test_the_dot1x_routes_answer_501_for_a_read_the_firmware_lacks(
    route, monkeypatch
) -> None:
    from fastapi import HTTPException, Response

    from app.api.v1.endpoints import controllers as ep

    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    adapter.connect = AsyncMock()  # type: ignore[method-assign]
    adapter.disconnect = AsyncMock()  # type: ignore[method-assign]
    for name in ("get_dot1x_config", "get_dot1x_auth_events"):
        monkeypatch.setattr(
            adapter, name, AsyncMock(side_effect=NotImplementedError("no such read"))
        )
    controller = type("C", (), {"type": "omada", "id": "c"})()
    monkeypatch.setattr(
        ep, "_get_controller_and_adapter", AsyncMock(return_value=(controller, adapter))
    )
    kwargs: dict[str, Any] = {"controller_id": "c", "session": None, "current_user": None}
    if route in ("get_dot1x_config", "get_radius_servers"):
        kwargs["response"] = Response()
    else:
        kwargs["limit"] = 10

    with pytest.raises(HTTPException) as answered:
        await getattr(ep, route)(**kwargs)

    assert answered.value.status_code == 501


@pytest.mark.parametrize(
    ("route", "read"),
    [
        ("get_dhcp_snooping_config", "get_dhcp_snooping_config"),
        ("get_qos_config", "get_qos_config"),
        ("get_device_events", "get_events"),
        ("get_device_alerts", "get_alerts"),
    ],
)
async def test_the_switch_routes_answer_501_for_a_read_the_firmware_lacks(
    route, read, monkeypatch
) -> None:
    from fastapi import HTTPException

    from app.api.v1.endpoints import switches as ep

    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    adapter.connect = AsyncMock()  # type: ignore[method-assign]
    adapter.disconnect = AsyncMock()  # type: ignore[method-assign]
    monkeypatch.setattr(adapter, read, AsyncMock(side_effect=NotImplementedError("no such read")))
    device = type("D", (), {"mac_address": "02-00-00-00-02-00"})()
    monkeypatch.setattr(ep, "_get_switch", AsyncMock(return_value=device))
    monkeypatch.setattr(ep, "_get_adapter_for_device", AsyncMock(return_value=adapter))
    monkeypatch.setattr(ep, "_org_id", lambda _u: None)
    kwargs: dict[str, Any] = {"switch_id": "s", "session": None, "_user": None}
    if read in ("get_events", "get_alerts"):
        kwargs["limit"] = 10

    with pytest.raises(HTTPException) as answered:
        await getattr(ep, route)(**kwargs)

    assert answered.value.status_code == 501


# ── the alert monitor: an alert log not read is not an empty one ────────────


class _Ctrl:
    id = "c-fake"
    name = "oc-fake"
    host = "omada.invalid"
    organization_id = None


async def test_a_failed_alert_read_is_not_an_empty_alert_log() -> None:
    adapter = AsyncMock()
    adapter.get_alerts = AsyncMock(side_effect=NotImplementedError("no such read"))

    cur = await _read_current(adapter)

    assert cur["alerts"] is None


@pytest.mark.parametrize(
    ("reachable", "cur"),
    [(True, {"alerts": None}), (False, None)],
    ids=["the read failed", "the controller was down"],
)
def test_alerts_already_announced_are_not_announced_again(reachable, cur) -> None:
    alert = {"id": "a1", "category": "system", "message": "fan", "level": "warning"}
    prev = _omada_snapshot(True, {"alerts": [alert]})

    kept = _omada_snapshot(reachable, cur, prev)
    after = _omada_transitions(kept, {"alerts": [alert]}, True, _Ctrl(), None)

    assert kept["alert_ids"] == ["a1"]
    assert [e for e in after if "alert" in str(getattr(e, "event_type", e))] == []


def _known(read: dict[str, Any], now: int | None = None) -> dict[str, Any]:
    """The monitor's state once it has announced every alert on ``read`` (25 a cycle,
    OM-3), as if each had been announced on an earlier cycle."""
    ids = [str(a["id"]) for a in read["alerts"]]
    return _omada_snapshot(True, read, {"alert_ids": ids}, now=now)


def test_an_alert_that_leaves_a_full_page_and_comes_back_is_not_announced_again() -> None:
    """the monitor reads the newest 100 alerts and
    replaced what it knew with that page; an alert pushed off a full page and back on
    was announced again, and each announcement can run an automation. A full page may
    be partial: what it lacks stays known."""
    from app.tasks.omada_monitor import _ALERT_READ_LIMIT

    def page(first: int) -> dict[str, Any]:
        return {
            "alerts": [
                {"id": f"a{n}", "category": "system", "message": "fan", "level": "warning"}
                for n in range(first, first + _ALERT_READ_LIMIT)
            ]
        }

    known = _known(page(0))
    pushed = _omada_snapshot(True, page(1), known)  # a0 off the page, a100 new
    assert "a0" in pushed["alert_ids"] and "a100" in pushed["alert_ids"]

    back = _omada_transitions(pushed, page(0), True, _Ctrl(), None)
    assert [e for e in back if "alert" in str(getattr(e, "event_type", e))] == []


def test_a_page_that_is_not_full_is_the_whole_alert_log() -> None:
    alert = {"id": "a1", "category": "system", "message": "fan", "level": "warning"}
    known = _omada_snapshot(True, {"alerts": [alert, {**alert, "id": "a2"}]})

    after = _omada_snapshot(True, {"alerts": [alert]}, known)

    assert after["alert_ids"] == ["a1"]  # a2 cleared: announced again if it returns


# ─── piece OM turnover past the bound ─────────────


def _alert(n: int, at: int) -> dict[str, Any]:
    return {
        "id": f"a{n}",
        "category": "system",
        "message": "fan",
        "level": "warning",
        "timestamp": at,
    }


def _announced(events: list[Any]) -> list[str]:
    return [e.payload["alert_id"] for e in events if "alert_id" in getattr(e, "payload", {})]


@pytest.mark.parametrize("stamped", [True, False], ids=["with times", "without times"])
def test_an_alert_held_off_the_page_through_many_turns_is_not_announced_again(
    stamped: bool,
) -> None:
    """99 alerts stay active above an
    announced one, and the newest place on the page turns over again and again. Past
    1,000 turns the announced one was forgotten and announced again when it came back;
    the time horizon kept it out only when the controller gave times."""
    from app.tasks.omada_monitor import _ALERT_READ_LIMIT

    def alert(n: int, at: int) -> dict[str, Any]:
        return _alert(n, at) if stamped else {**_alert(n, at), "timestamp": None}

    old = alert(0, 1_000)
    steady = [alert(n, 2_000 + n) for n in range(1, _ALERT_READ_LIMIT)]
    state = _known({"alerts": [*reversed(steady), old]}, now=0)
    ctrl = _Ctrl()
    for turn in range(1_005):
        newest = alert(10_000 + turn, 100_000 + turn)
        page = {"alerts": [newest, *reversed(steady)]}  # old is off the page
        assert _announced(_omada_transitions(state, page, True, ctrl, None)) == [newest["id"]]
        state = _omada_snapshot(True, page, state, now=60 * turn)
    assert "a0" in state["alert_ids"]

    back = {"alerts": [*reversed(steady), old]}  # the newest cleared: old is back
    assert _announced(_omada_transitions(state, back, True, ctrl, None)) == []
    fresh = {"alerts": [alert(99_999, 900_000), *reversed(steady)]}
    assert _announced(_omada_transitions(state, fresh, True, ctrl, None)) == ["a99999"]


@pytest.mark.parametrize(
    ("time_read", "time_of_new"),
    [(5_000, 5_000), (5_000, 4_000), (1_800_000_000_000, 1_800_000_001)],
    ids=["the same time", "an earlier time", "seconds after milliseconds"],
)
def test_a_new_alert_is_announced_whatever_its_time(time_read: int, time_of_new: int) -> None:
    """held back an unknown alert no later
    than the oldest on a full page read before; controller times can repeat, go back,
    change unit or show an alert late, so a new alert was lost."""
    from app.tasks.omada_monitor import _ALERT_READ_LIMIT

    full = [_alert(n, time_read) for n in range(_ALERT_READ_LIMIT)]
    state = _known({"alerts": full})
    late = {"alerts": [_alert(500, time_of_new), *full[:-1]]}

    assert _announced(_omada_transitions(state, late, True, _Ctrl(), None)) == ["a500"]


def test_the_least_recently_seen_alert_is_dropped_first(monkeypatch) -> None:
    from app.tasks import omada_monitor
    from app.tasks.omada_monitor import _ALERT_READ_LIMIT

    monkeypatch.setattr(omada_monitor, "_KNOWN_ALERTS_MAX", _ALERT_READ_LIMIT + 2)
    page = [_alert(n, 1) for n in range(_ALERT_READ_LIMIT)]
    state = _known({"alerts": page}, now=0)
    for turn, n in enumerate((900, 901, 902), start=1):  # a99, a98, a97 leave in turn
        page = [_alert(n, 1), *page[:-1]]
        state = _omada_snapshot(True, {"alerts": page}, state, now=turn)

    assert set(state["alert_ids"]) - {a["id"] for a in page} == {"a97", "a98"}


def test_an_alert_off_the_page_for_a_month_is_forgotten() -> None:
    from app.tasks.omada_monitor import _ALERT_READ_LIMIT, _KNOWN_ALERT_SECONDS

    page = [_alert(n, 1) for n in range(_ALERT_READ_LIMIT)]
    state = _known({"alerts": page}, now=0)
    page = [_alert(900, 1), *page[:-1]]  # a99, last seen at 0, leaves the page
    state = _omada_snapshot(True, {"alerts": page}, state, now=10)

    kept = _omada_snapshot(True, {"alerts": page}, state, now=_KNOWN_ALERT_SECONDS)
    month = _omada_snapshot(True, {"alerts": page}, state, now=_KNOWN_ALERT_SECONDS + 1)
    assert "a99" in kept["alert_ids"]
    assert "a99" not in month["alert_ids"]


def test_an_alert_listed_twice_in_one_read_is_announced_once() -> None:
    """two rows with one new id were two events."""
    known = _omada_snapshot(True, {"alerts": [_alert(1, 1_000)]})
    twice = {"alerts": [_alert(2, 2_000), _alert(2, 2_000), _alert(1, 1_000)]}

    assert _announced(_omada_transitions(known, twice, True, _Ctrl(), None)) == ["a2"]


def test_when_alerts_were_last_seen_survives_a_read_that_failed() -> None:
    from app.tasks.omada_monitor import _ALERT_READ_LIMIT

    full = {"alerts": [_alert(n, 5_000 + n) for n in range(_ALERT_READ_LIMIT)]}
    state = _omada_snapshot(True, full, now=7)
    assert set(state["alert_seen"].values()) == {7}

    assert _omada_snapshot(False, None, state)["alert_seen"] == state["alert_seen"]
    assert _omada_snapshot(True, {"alerts": None}, state)["alert_seen"] == state["alert_seen"]


def test_ids_kept_before_their_times_were_count_as_seen_now() -> None:
    from app.tasks.omada_monitor import _ALERT_READ_LIMIT

    page = [_alert(n, 1) for n in range(1, _ALERT_READ_LIMIT + 1)]
    state = _omada_snapshot(True, {"alerts": page}, {"alert_ids": ["a0"]}, now=50)

    assert state["alert_seen"]["a0"] == 50 and "a0" in state["alert_ids"]


async def test_an_unresolved_site_is_no_alert_log_for_the_monitor(monkeypatch) -> None:
    """with no site resolved the adapter answered an
    empty list, and the monitor took it for an empty alert log: it announced the alerts
    it held and forgot the ones it knew, which came back announced again."""
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    monkeypatch.setattr(adapter, "_ensure_site_id", AsyncMock(return_value=None))
    assert await adapter.get_alerts() == []  # the pages' answer is unchanged
    with pytest.raises(AdapterConnectionError):
        await adapter.get_alerts(strict=True)
    assert (await _read_current(adapter))["alerts"] is None
