# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A recorder's holidays and disks as the recorder has them.

E454: saving the holidays skipped one the recorder does not have, one that was left out and
a changed type, wrote the rest back and answered success.
E456: a disk in error without a S.M.A.R.T. answer was counted as healthy. And a disk the
recorder gives no id read as disk 0.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

import app.core.runtime_flags as runtime_flags
from app.adapters.hikvision.adapter import HikvisionAdapter

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema"'
HOLIDAYS = (
    f"<HolidayList {NS}>"
    "<holiday><id>1</id><enabled>true</enabled><holidayName>New Year's Day</holidayName>"
    "<holidayMode>date</holidayMode><holidayDate><startMonth>1</startMonth>"
    "<startDay>1</startDay><endMonth>1</endMonth><endDay>2</endDay></holidayDate></holiday>"
    "<holiday><id>2</id><enabled>false</enabled><holidayName>Closed week</holidayName>"
    "<holidayMode>week</holidayMode><holidayWeek><startMonth>8</startMonth></holidayWeek>"
    "</holiday></HolidayList>"
)


@pytest.fixture(autouse=True)
def writes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)


def _recorder(answer: Any) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="192.0.2.9", username="u", password="p", port=80)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    adapter._connected = True
    return adapter


# ── E454 ─────────────────────────────────────────────────────────────────────


@pytest.fixture
def recorder() -> tuple[HikvisionAdapter, list[str]]:
    sent: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT":
            sent.append(request.content.decode())
            return httpx.Response(200, text="")
        return httpx.Response(200, text=HOLIDAYS)

    return _recorder(answer), sent


def _changed(rows: list[dict[str, Any]], hid: int, **fields: Any) -> list[dict[str, Any]]:
    return [{**row, **fields} if row["id"] == hid else row for row in rows]


NEW = {"id": 3, "enabled": True, "name": "Boxing Day", "mode": "date"}


@pytest.mark.parametrize(
    ("change", "named"),
    [
        (lambda rows: [*rows, NEW], '"Boxing Day" (id 3)'),
        (lambda rows: [*rows, {"name": "Boxing Day"}], '"Boxing Day" (without an id)'),
        (lambda rows: [*rows, {**NEW, "id": 0}], '"Boxing Day" (without an id)'),
        (lambda rows: [*rows, rows[0]], '"New Year\'s Day" (id 1)'),
        (lambda rows: rows[1:], '"New Year\'s Day" (id 1)'),
        (lambda rows: _changed(rows, 1, mode="month"), '"New Year\'s Day" (id 1) from date to'),
        (lambda rows: _changed(rows, 2, start_month=9), '"Closed week" (id 2)'),
    ],
    ids=["unknown", "no-id", "id-0", "twice", "left-out", "other-type", "no-dates-to-change"],
)
async def test_a_holiday_the_recorder_cannot_take_is_refused_by_name(
    recorder: tuple[HikvisionAdapter, list[str]], change: Any, named: str
) -> None:
    """Fails on the old write: the rest went out and the answer was success."""
    adapter, sent = recorder
    shown = (await adapter.get_holidays())["holidays"]

    result = await adapter.set_holidays(change(shown), force=True)

    assert (result["success"], result["refused"]) == (False, True)
    assert named in result["error"]
    assert result["error"].endswith("Nothing was changed.")
    assert sent == []


async def test_a_holiday_is_changed_and_the_others_stay_as_they_are(
    recorder: tuple[HikvisionAdapter, list[str]],
) -> None:
    """Only what differs is written: the apostrophe of a name nobody changed stays too."""
    adapter, sent = recorder
    shown = (await adapter.get_holidays())["holidays"]

    result = await adapter.set_holidays(
        _changed(_changed(shown, 2, enabled=True), 1, end_day=3), force=True
    )

    assert result["success"] is True
    (written,) = sent
    assert "<enabled>false</enabled>" not in written
    assert "<endDay>3</endDay>" in written and "<startDay>1</startDay>" in written
    assert "New Year's Day" in written and "Closed week" in written
    assert "<holidayWeek><startMonth>8</startMonth></holidayWeek>" in written


async def test_a_row_that_names_one_field_changes_that_field(
    recorder: tuple[HikvisionAdapter, list[str]],
) -> None:
    adapter, sent = recorder

    result = await adapter.set_holidays([{"id": 1, "name": "January"}, {"id": 2}], force=True)

    assert result["success"] is True
    assert "January" in sent[0] and "<endDay>2</endDay>" in sent[0]


# ── E456, and a disk without an id ───────────────────────────────────────────


def _disk(status: str, smart: str | None, number: str = "<id>1</id>") -> HikvisionAdapter:
    def answer(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        asked.append(path)
        if path == "/ISAPI/ContentMgmt/Storage":
            return httpx.Response(
                200,
                text=f"<storage {NS}><hddList><hdd>{number}<hddName>hdda</hddName>"
                f"<capacity>1000</capacity><freeSpace>0</freeSpace>{status}</hdd></hddList>"
                "</storage>",
            )
        if path.endswith("/SMARTTest/status") and smart is not None:
            return httpx.Response(200, text=f"<S {NS}><status>{smart}</status></S>")
        return httpx.Response(404)

    asked: list[str] = []
    adapter = _recorder(answer)
    adapter.asked = asked  # type: ignore[attr-defined]
    return adapter


@pytest.mark.parametrize(
    ("status", "smart", "healthy", "unhealthy"),
    [
        ("<status>ok</status>", None, 1, 0),
        ("<status>OK</status>", "good", 1, 0),
        ("<status>error</status>", None, 0, 1),
        ("<status>smartFailed</status>", "ok", 0, 1),
        ("<status>ok</status>", "fail", 0, 1),
        ("<status>idle</status>", None, 0, 0),
        ("", None, 0, 0),
        ("", "ok", 1, 0),
    ],
)
async def test_a_disk_is_healthy_when_the_recorder_says_so(
    status: str, smart: str | None, healthy: int, unhealthy: int
) -> None:
    """Fails on the old count for a disk in error, and for one nothing is known of."""
    storage = await _disk(status, smart).get_storage_info()

    assert (storage["healthy_count"], storage["unhealthy_count"]) == (healthy, unhealthy)
    assert storage["disk_count"] == 1


@pytest.mark.parametrize("number", ["", "<id></id>"])
async def test_a_disk_without_an_id_is_not_disk_0(number: str) -> None:
    """Fails on the old read, which gave it id 0 and asked for disk 0's S.M.A.R.T."""
    adapter = _disk("<status>ok</status>", "fail", number)

    (disk,) = (await adapter.get_storage_info())["disks"]

    assert disk["id"] is None
    assert disk["smart_status"] is None
    assert not [path for path in adapter.asked if "SMARTTest" in path]  # type: ignore[attr-defined]
