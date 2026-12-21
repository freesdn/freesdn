"""Omada 6.3's time ranges (lab 6.3.0.111, 2026-12-15).

6.3 makes one by ``POST setting/profiles/timeranges`` with ``name``, ``dayMode`` (0 every
day, 1 Monday to Friday, 2 the weekend, 3 chosen days), ``timeList`` (slots of
``dayType``, ``startTimeH``, ``startTimeM``, ``endTimeH``, ``endTimeM``) and a switch for
each day, ``dayMon`` to ``daySun``, and answers ``{"profileId": ...}``. It changes one
only whole, by PATCH at ``timeranges/{id}`` (a partial body -1001, a PUT -1600), and
deletes it there. It adds ``ruleId`` to each slot, keeps a slot whose dayType disagrees
with dayMode and switches that disagree with both, and answers "Success" to another key
and drops it. FreeSDN wrote to ``profiles/timeRange``, which 6.3 answers with -1600."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError, OmadaNotFoundError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_profile_reads_on_6_3 import SETTING, FakeProfilesController
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

HOME = f"{SETTING}/profiles/timeranges"
OLDER = f"{SETTING}/profiles/timeRange"
DAYS = ("dayMon", "dayTue", "dayWed", "dayThu", "dayFri", "daySat", "daySun")
SLOT = ("dayType", "startTimeH", "startTimeM", "endTimeH", "endTimeM")


def _slot(day: int, start: int, end: int) -> dict[str, int]:
    return dict(zip(SLOT, (day, start, 0, end, 30), strict=True))


def _days(*on: int) -> dict[str, bool]:
    return {day: number in on for number, day in enumerate(DAYS, start=1)}


class FakeTimeRangeController(FakeProfilesController):
    """A 6.3 controller's time ranges, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.ranges: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True
        self.answers_id = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path == HOME:
            return _ok([copy.deepcopy(r) for r in self.ranges.values()])
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        if self.older:
            return _ok(None) if path.startswith(OLDER) else _err(*UNSUPPORTED)
        if not path.startswith(HOME):
            return super().write(method, path, body)
        if method == "PUT":
            return _err(*UNSUPPORTED)
        if method == "DELETE":
            self.ranges.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        if any(body.get(k) is None for k in ("name", "dayMode", "timeList", *DAYS)):
            return _err(-1001, "must not be null\n")
        rid = path.rsplit("/", 1)[1] if method == "PATCH" else f"tr-{len(self.ranges) + 1}"
        if any(r["name"] == body["name"] and r["id"] != rid for r in self.ranges.values()):
            return _err(-33709, "This profile already exists.")
        row = {k: copy.deepcopy(body[k]) for k in ("name", "dayMode", "timeList", *DAYS)}
        for n, slot in enumerate(row["timeList"]):
            slot["ruleId"] = 1000 + n
            if not self.keeps:
                slot["endTimeH"] = 23
        self.ranges[rid] = {"id": rid, "entryId": 7, "resource": 0, **row}
        if method == "POST" and self.answers_id:
            return _ok({"profileId": rid})
        return _ok(None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeTimeRangeController:
    ctrl = FakeTimeRangeController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeTimeRangeController:
    ctrl = FakeTimeRangeController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _range(**extra: Any) -> dict[str, Any]:
    return {"name": "office", "dayMode": 1, "timeList": [_slot(-1, 8, 17)], **extra}


async def test_a_time_range_is_made_changed_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_time_range(SITE, _range())
    assert made == {"id": "tr-1"}
    assert fake.sent[-1] == ("POST", HOME, {**_range(), **_days(1, 2, 3, 4, 5)})

    await client.update_time_range(
        SITE, "tr-1", {"dayMode": 3, "timeList": [_slot(1, 8, 9), _slot(3, 13, 14)]}
    )
    assert fake.sent[-1] == (
        "PATCH",
        f"{HOME}/tr-1",
        {
            "name": "office",
            "dayMode": 3,
            "timeList": [_slot(1, 8, 9), _slot(3, 13, 14)],
            **_days(1, 3),
        },
    )

    await client.delete_time_range(SITE, "tr-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/tr-1")
    assert fake.ranges == {}


@pytest.mark.parametrize(
    ("mode", "day", "on"),
    [(0, 0, (1, 2, 3, 4, 5, 6, 7)), (1, -1, (1, 2, 3, 4, 5)), (2, -2, (6, 7))],
)
async def test_the_day_switches_follow_the_day_mode(fake, mode, day, on):
    client = (await _adapter())._client

    await client.create_time_range(SITE, _range(dayMode=mode, timeList=[_slot(day, 8, 9)]))

    assert {k: v for k, v in fake.sent[-1][2].items() if k in DAYS} == _days(*on)


async def test_a_change_keeps_what_it_does_not_name(fake):
    client = (await _adapter())._client
    await client.create_time_range(SITE, _range())

    await client.update_time_range(SITE, "tr-1", {"name": "late"})

    assert fake.sent[-1][2] == {**_range(name="late"), **_days(1, 2, 3, 4, 5)}
    assert "ruleId" not in fake.sent[-1][2]["timeList"][0]


async def test_a_rename_keeps_day_switches_made_elsewhere(fake):
    """6.3 keeps day switches at odds with the mode (a range made in its web UI or API):
    a change of the name alone does not rewrite them; a change of the mode does."""
    client = (await _adapter())._client
    fake.ranges["tr-9"] = {
        "id": "tr-9",
        "entryId": 7,
        "resource": 0,
        "name": "odd",
        "dayMode": 1,
        "timeList": [{**_slot(-1, 8, 17), "ruleId": 1000}],
        **_days(1, 2, 3, 4),
    }

    await client.update_time_range(SITE, "tr-9", {"name": "late"})
    assert fake.sent[-1][2] == {**_range(name="late"), **_days(1, 2, 3, 4)}

    await client.update_time_range(SITE, "tr-9", {"dayMon": True})
    assert {k: v for k, v in fake.sent[-1][2].items() if k in DAYS} == _days(1, 2, 3, 4)

    await client.update_time_range(SITE, "tr-9", {"dayMode": 0, "timeList": [_slot(0, 8, 17)]})
    assert {k: v for k, v in fake.sent[-1][2].items() if k in DAYS} == _days(1, 2, 3, 4, 5, 6, 7)


@pytest.mark.parametrize(
    ("config", "why"),
    [
        (_range(daysOfWeek=["Mon"]), "it named daysOfWeek"),
        (_range(dayMode=4), "dayMode is 0"),
        (_range(dayMode=True), "dayMode is 0"),
        (_range(timeList=[]), "at least one slot"),
        (_range(timeList=[{**_slot(-1, 8, 9), "ruleId": 1}]), "names exactly"),
        (_range(timeList=[_slot(0, 8, 9)]), "dayMode 1 takes slots with dayType -1, not 0"),
        (_range(dayMode=3, timeList=[_slot(8, 8, 9)]), "not 8"),
        (_range(timeList=[{**_slot(-1, 8, 9), "endTimeM": "30"}]), "whole numbers"),
        (_range(daySat=True), "daySat did not"),
        (_range(name=""), "needs a name"),
    ],
)
async def test_a_time_range_6_3_would_keep_at_odds_is_refused_first(fake, config, why):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_time_range(SITE, config)
    assert fake.sent == []


async def test_a_change_6_3_cannot_take_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_time_range(SITE, _range())
    sent = len(fake.sent)

    for change, why in (
        ({}, "names what to change"),
        ({"dayMode": 2}, "dayMode 2 takes slots with dayType -2, not -1"),
        ({"timezone": "UTC"}, "it named timezone"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_time_range(SITE, "tr-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_time_range(SITE, "tr-9", {"name": "x"})
    assert len(fake.sent) == sent


async def test_a_slot_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: timeList"):
        await client.create_time_range(SITE, _range())


async def test_a_create_answered_with_no_id_finds_the_range_by_its_name(fake):
    client = (await _adapter())._client
    fake.answers_id = False

    assert await client.create_time_range(SITE, _range()) == {"id": "tr-1"}


async def test_the_next_read_sees_the_new_range(fake):
    client = (await _adapter())._client
    assert await client.list_time_ranges(SITE) == []

    await client.create_time_range(SITE, _range())

    assert [r["name"] for r in await client.list_time_ranges(SITE)] == ["office"]


async def test_a_firmware_without_the_6_3_home_gets_the_callers_body(older):
    client = (await _adapter())._client
    body = {"name": "n", "daysOfWeek": ["Mon"], "startTime": "08:00", "endTime": "09:00"}

    await client.create_time_range(SITE, body)
    await client.update_time_range(SITE, "old-1", {"endTime": "10:00"})
    await client.delete_time_range(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/old-1", {"endTime": "10:00"}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]
