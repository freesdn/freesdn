"""Omada 6.3's PoE schedules (SORT row 62).

6.3 keeps them with the port on/off schedules, unpaged, at ``setting/port-schedules``
(``{data: [...]}``), and answers -1600 at ``setting/lan/poeSchedule``, the one path
FreeSDN read: 6.3 showed no PoE schedule. Its row (lab 6.3.0.111 web UI form, probed
2026-12-15, not recorded) is ``name``, ``status``, ``scheduleType`` (0 PoE, 1 port on/off),
``poeScheduleType`` (0 supply in the time range ``turnOnTime`` names, 1 reboot at
``occurrence``) and ``portsMap`` ({switch MAC: [ports]}); it has none of the older row's
``enable``, ``ports``, ``days``, ``startTime``, ``endTime`` or ``action``."""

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

PORT_SCHEDULES = f"/sites/{SITE}/setting/port-schedules"
OLDER = f"/sites/{SITE}/setting/lan/poeSchedule"
SWITCH = "02-00-00-00-02-00"
OTHER = "02-00-00-00-03-00"
DAILY = {"timingType": 1, "hour": 3, "minute": 0, "dayOfWeek": 0, "dayOfMonth": 1}


class FakePoeController(FakeLanController):
    """6.3's port schedules; ``older`` is a firmware with only ``setting/lan/poeSchedule``."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__()
        self.older = older
        self.rows: list[dict[str, Any]] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == PORT_SCHEDULES:
            if self.older:
                return _err(*UNSUPPORTED)
            return _ok({"data": copy.deepcopy(self.rows)})
        if path == OLDER and self.older:
            return _ok(copy.deepcopy(self.rows))
        return super().route(path, params)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakePoeController:
    ctrl = FakePoeController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakePoeController:
    ctrl = FakePoeController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _row(**extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {"id": "ps-1", "name": "Night", "status": True, "scheduleType": 0}
    return row | extra


async def test_a_supply_schedule_reads_with_its_switch_ports_and_time_range(fake):
    fake.rows = [_row(poeScheduleType=0, turnOnTime="tr-1", portsMap={SWITCH: [2, 1]})]

    assert await (await _adapter()).get_poe_schedules() == [
        {
            "id": "ps-1",
            "name": "Night",
            "enabled": True,
            "ports": [1, 2],
            "days": [],
            "start_time": None,
            "end_time": None,
            "action": "supply",
            "ports_by_switch": {SWITCH: [1, 2]},
            "time_range_id": "tr-1",
            "occurrence": None,
        }
    ]


async def test_a_reboot_schedule_turned_off_reads_as_off_with_its_time(fake):
    """Read as the older row, a schedule turned off read as on."""
    fake.rows = [_row(status=False, poeScheduleType=1, occurrence=DAILY, portsMap={})]

    [schedule] = await (await _adapter()).get_poe_schedules()

    assert schedule["enabled"] is False
    assert schedule["action"] == "reboot"
    assert schedule["occurrence"] == DAILY
    assert schedule["time_range_id"] is None
    assert schedule["ports"] == [] and schedule["ports_by_switch"] == {}


async def test_a_schedule_over_two_switches_keeps_each_switchs_ports(fake):
    fake.rows = [_row(poeScheduleType=0, turnOnTime="tr-1", portsMap={SWITCH: [1], OTHER: [5]})]

    [schedule] = await (await _adapter()).get_poe_schedules()

    assert schedule["ports"] == []
    assert schedule["ports_by_switch"] == {SWITCH: [1], OTHER: [5]}


async def test_a_port_on_off_schedule_is_not_a_poe_schedule(fake):
    fake.rows = [
        _row(poeScheduleType=0, turnOnTime="tr-1", portsMap={SWITCH: [1]}),
        _row(id="ps-2", name="Ports", scheduleType=1, portsMap={SWITCH: [3]}),
    ]

    assert [s["id"] for s in await (await _adapter()).get_poe_schedules()] == ["ps-1"]


@pytest.mark.parametrize("kind", [2, None, "0"])
async def test_a_poe_schedule_type_6_3_did_not_name_is_unknown(fake, kind):
    fake.rows = [_row(poeScheduleType=kind, turnOnTime="tr-1", occurrence=DAILY, portsMap={})]

    [schedule] = await (await _adapter()).get_poe_schedules()

    assert schedule["action"] == "unknown"
    assert schedule["time_range_id"] is None and schedule["occurrence"] is None


async def test_6_3_is_read_at_its_own_path(fake):
    fake.rows = [_row(poeScheduleType=0, turnOnTime="tr-1", portsMap={SWITCH: [1]})]

    await (await _adapter()).get_poe_schedules()

    assert fake.paths(PORT_SCHEDULES)
    assert not fake.paths(OLDER)


async def test_a_firmware_without_6_3_s_path_reads_the_older_row_as_before(older):
    older.rows = [
        {
            "id": "p-1",
            "name": "Office",
            "enable": False,
            "ports": [1, 2],
            "days": ["mon"],
            "startTime": "08:00",
            "endTime": "18:00",
            "action": "enable",
        }
    ]

    [schedule] = await (await _adapter()).get_poe_schedules()

    assert schedule == {
        "id": "p-1",
        "name": "Office",
        "enabled": False,
        "ports": [1, 2],
        "days": ["mon"],
        "start_time": "08:00",
        "end_time": "18:00",
        "action": "enable",
        "ports_by_switch": {},
        "time_range_id": None,
        "occurrence": None,
    }
