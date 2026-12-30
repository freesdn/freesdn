# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1419: PoE schedules are made, changed and deleted where they are read.

FreeSDN read them at ``setting/port-schedules`` and wrote them to ``setting/lan/poeSchedule``,
which neither 5.15.24.18 nor 6.3.0.111 has: every write was refused. The stand-in answers as
the lab's 6.3.0.111 did on 2026-12-29 (schedules without a port, taken away again); the form is
that of its class ``PortScheduleVO`` and of its web page."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

HOME = f"/sites/{SITE}/setting/port-schedules"
OLDER = f"/sites/{SITE}/setting/lan/poeSchedule"
RANGES = f"/sites/{SITE}/setting/profiles/timeranges"
SWITCH = "02-00-00-00-02-00"
OTHER = "02-00-00-00-03-00"
KNOWN = {
    "name",
    "status",
    "scheduleType",
    "poeScheduleType",
    "turnOnTime",
    "occurrence",
    "portsMap",
}
NEEDED = {"name", "status", "scheduleType", "portsMap"}
DAILY = {"timingType": 1, "hour": 3, "minute": 0}
RESTART = {
    "name": "Night restart",
    "status": True,
    "poeScheduleType": 1,
    "occurrence": DAILY,
    "portsMap": {SWITCH: [1, 2]},
}
SUPPLY = {
    "name": "Office",
    "status": True,
    "poeScheduleType": 0,
    "turnOnTime": "tr-1",
    "portsMap": {SWITCH: [3], OTHER: [5]},
}


class FakeScheduleController(FakeLanController):
    def __init__(self, *, older: bool = False) -> None:
        super().__init__()
        self.older = older
        self.rows: dict[str, dict[str, Any]] = {}
        self.ranges = ["tr-1", "tr-2"]
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True
        #: The time range is taken away between FreeSDN's look at it and the write.
        self.range_goes = False

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == RANGES:
            answer = _ok([{"id": one, "name": one} for one in self.ranges])
            if self.range_goes:
                self.ranges = []
            return answer
        if path == OLDER and self.older:
            return _ok([copy.deepcopy(row) for row in self.rows.values()])
        if path != HOME:
            return super().route(path, params)
        if self.older:
            return _err(*UNSUPPORTED)
        if any(r["poeScheduleType"] == 1 and "occurrence" not in r for r in self.rows.values()):
            return _err(-1, "General error.")
        return _ok({"data": [copy.deepcopy(row) for row in self.rows.values()]})

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if not path.startswith(OLDER if self.older else HOME):
            return _err(*UNSUPPORTED)
        self.sent.append((method, path, copy.deepcopy(body)))
        if self.older:
            row_id = path.rsplit("/", 1)[1]
            if method == "PATCH":
                self.rows[row_id] |= body
            elif method == "DELETE":
                del self.rows[row_id]
            return _ok(None)
        row_id = "ps-new"
        if method != "POST":
            kind, _, row_id = path.removeprefix(f"{HOME}/").partition("/")
            if method == "PATCH" or kind != "0" or not row_id:
                return _err(*UNSUPPORTED)
            if row_id not in self.rows:
                return _err(-1001, "Invalid request parameters.")
            if method == "DELETE":
                del self.rows[row_id]
                return _ok(None)
        if NEEDED - set(body):
            return _err(-1001, "must not be null")
        if any(r["name"] == body["name"] and i != row_id for i, r in self.rows.items()):
            return _err(-1625, "This name already exists.")
        self.rows.pop(row_id, None)  # and so it stays when the time range is not there
        if body["poeScheduleType"] == 0 and body.get("turnOnTime") not in self.ranges:
            return _err(-33603, "Source or Destination entry does not exist.")
        row = {key: value for key, value in body.items() if key in KNOWN}
        if not self.keeps:
            row["status"] = not row["status"]
        self.rows[row_id] = {"id": row_id, "siteId": SITE, "resource": 0, "nextExecute": 1, **row}
        return _ok(None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeScheduleController:
    ctrl = FakeScheduleController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _stored(fake: FakeScheduleController, **row: Any) -> dict[str, Any]:
    fake.rows["ps-1"] = {"id": "ps-1", "siteId": SITE, "scheduleType": 0, "resource": 0, **row}
    return copy.deepcopy(fake.rows["ps-1"])


@pytest.mark.parametrize("config", [RESTART, SUPPLY], ids=["restart", "supply"])
async def test_a_schedule_is_made_where_it_is_read(fake: Any, config: dict[str, Any]) -> None:
    """E1419: it went to a path that no controller has."""
    adapter = await _adapter()

    made = await adapter.create_poe_schedule(config)

    assert made.success, made.error
    assert made.data == {"id": "ps-new"}
    assert fake.sent == [("POST", HOME, {**config, "scheduleType": 0})]
    [read] = await adapter.get_poe_schedules()
    assert (read["name"], read["enabled"]) == (config["name"], True)
    assert read["ports_by_switch"] == config["portsMap"]


async def test_a_change_goes_with_the_whole_schedule(fake: Any) -> None:
    """E1419: the controller takes no part of one (-1001, PATCH -1600)."""
    _stored(fake, **SUPPLY)

    changed = await (await _adapter()).update_poe_schedule("ps-1", {"status": False})

    assert changed.success, changed.error
    sent = {**SUPPLY, "status": False, "scheduleType": 0}
    assert fake.sent == [("PUT", f"{HOME}/0/ps-1", sent)]
    assert fake.rows["ps-1"]["status"] is False


async def test_a_change_of_the_kind_leaves_the_other_kinds_time_out(fake: Any) -> None:
    """E1419: as the controller's own page does."""
    _stored(fake, **SUPPLY)

    changed = await (await _adapter()).update_poe_schedule(
        "ps-1", {"poeScheduleType": 1, "occurrence": DAILY}
    )

    assert changed.success, changed.error
    assert fake.sent[0][2]["occurrence"] == DAILY and "turnOnTime" not in fake.sent[0][2]


async def test_a_change_of_the_ports_can_take_a_switch_out(fake: Any) -> None:
    """E1419: the ports are replaced, not joined to those of before."""
    _stored(fake, **SUPPLY)

    changed = await (await _adapter()).update_poe_schedule("ps-1", {"portsMap": {SWITCH: [4]}})

    assert changed.success, changed.error
    assert fake.rows["ps-1"]["portsMap"] == {SWITCH: [4]}


async def test_a_deleted_schedule_is_gone(fake: Any) -> None:
    """E1419."""
    _stored(fake, **RESTART)

    gone = await (await _adapter()).delete_poe_schedule("ps-1")

    assert gone.success, gone.error
    assert fake.sent == [("DELETE", f"{HOME}/0/ps-1", None)] and fake.rows == {}


@pytest.mark.parametrize(
    ("change", "word"),
    [
        ({"poeScheduleType": 1}, "occurrence"),
        ({"poeScheduleType": 1, "occurrence": {"timingType": 2, "hour": 3}}, "dayOfWeek, minute"),
        ({"poeScheduleType": 1, "occurrence": {**DAILY, "hour": 24}}, "hour"),
        ({"poeScheduleType": 1, "occurrence": {**DAILY, "day": 1}}, "day"),
        ({"poeScheduleType": 1, "occurrence": {**DAILY, "timingType": [1]}}, "timingType"),
        ({"poeScheduleType": 2}, "poeScheduleType"),
        ({"turnOnTime": "tr-9"}, "no time range tr-9"),
        ({"turnOnTime": ""}, "turnOnTime"),
        ({"name": " a"}, "name"),
        ({"status": 1}, "status"),
        ({"portsMap": {"ports": [1]}}, "portsMap"),
        ({"portsMap": {SWITCH: []}}, "portsMap"),
        ({"scheduleType": 1}, "scheduleType"),
        ({"enable": False}, "enable"),
    ],
)
async def test_what_would_harm_the_controller_is_refused_unsent(
    fake: Any, change: dict[str, Any], word: str
) -> None:
    """E1419: the controller answers a time range that it does not have with an error and
    deletes the schedule. A restart without its time it takes, and cannot read its own list
    from then on. Another key it drops."""
    before = _stored(fake, **SUPPLY)

    changed = await (await _adapter()).update_poe_schedule("ps-1", change)

    assert not changed.success
    assert word in changed.error and "Nothing was sent" in changed.error
    assert fake.sent == [] and fake.rows["ps-1"] == before


async def test_a_schedule_that_the_controller_deleted_is_said_so(fake: Any) -> None:
    """E1419: the time range was deleted while the change was on its way."""
    _stored(fake, **SUPPLY)
    fake.range_goes = True

    changed = await (await _adapter()).update_poe_schedule("ps-1", {"turnOnTime": "tr-2"})

    assert fake.rows == {}
    assert not changed.success
    assert "does not have the schedule any more" in changed.error


async def test_a_change_that_is_not_kept_is_no_success(fake: Any) -> None:
    """E1419."""
    _stored(fake, **SUPPLY)
    fake.keeps = False

    changed = await (await _adapter()).update_poe_schedule("ps-1", {"name": "Hall"})

    assert not changed.success
    assert "did not keep: status" in (changed.message or "")


@pytest.mark.parametrize("what", ["change", "delete"])
async def test_a_port_on_off_schedule_is_not_touched(fake: Any, what: str) -> None:
    """E1419: the controller keeps both kinds in one list."""
    fake.rows["ps-2"] = {**RESTART, "id": "ps-2", "scheduleType": 1}
    adapter = await _adapter()

    if what == "change":
        answer = await adapter.update_poe_schedule("ps-2", {"status": False})
    else:
        answer = await adapter.delete_poe_schedule("ps-2")

    assert (answer.success, answer.error_code, fake.sent) == (False, "NOT_FOUND", [])


async def test_a_firmware_without_that_list_is_written_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1419: the caller's own form, at the older path."""
    older = FakeScheduleController(older=True)
    _install(monkeypatch, older)  # type: ignore[arg-type]
    older.rows["p-1"] = {"id": "p-1", "name": "Office", "enable": True, "ports": [1]}
    adapter = await _adapter()

    assert (await adapter.create_poe_schedule({"name": "New", "ports": [2]})).success
    assert (await adapter.update_poe_schedule("p-1", {"enable": False})).success
    assert (await adapter.delete_poe_schedule("p-1")).success

    assert older.sent == [
        ("POST", OLDER, {"name": "New", "ports": [2]}),
        ("PATCH", f"{OLDER}/p-1", {"name": "Office", "enable": False, "ports": [1], "id": "p-1"}),
        ("DELETE", f"{OLDER}/p-1", None),
    ]
