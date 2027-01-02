# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The storage monitor does not take "not read" for "all well" (E266, E279).

It compares each reading with a small snapshot of the last one. A pool that was missing
from the answer was announced as healthy again, an outage emptied the snapshot (so a pool
that was still degraded was announced as new), and a failed alert read counted as no
alerts (so every active alert was announced again). New alerts were found by their number:
one raised as another cleared was never announced.

The tests run the whole poll, turn by turn, with the appliance's readings given; the
database session, the device turn and the event bus are stand-ins.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.truenas.client import TrueNASLoginLimitError
from app.adapters.truenas.models import parse_pool
from app.modules.storage import providers
from app.modules.storage.health import summarize_health
from app.modules.storage.providers import StorageReading
from app.tasks import storage


def _pool(name: str, status: str) -> SimpleNamespace:
    return SimpleNamespace(name=name, status=status, usage=SimpleNamespace(size=100, allocated=10))


def _tank(used: int) -> SimpleNamespace:
    """An ONLINE pool of 100 with so much of it used."""
    usage = SimpleNamespace(size=100, allocated=used)
    return SimpleNamespace(name="tank", status="ONLINE", usage=usage)


def _alert(at: int, level: str = "CRITICAL") -> dict[str, Any]:
    return {"level": level, "klass": "SMART", "at_ms": at, "message": f"disk {at}"}


class _Monitor:
    """One appliance polled turn by turn; ``turn`` returns the events of that turn."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, known: dict[str, Any] | None = None):
        config = {} if known is None else {storage._SNAP_KEY: known}
        self.ctrl = SimpleNamespace(
            id=uuid4(), name="nas", host="nas.lab", controller_type="truenas", config=config
        )
        self.reading: StorageReading | None = None
        self.events: list[Any] = []
        self.verdicts: list[str] = []
        self.refuses = False
        monitor = self

        class _Result(list):
            def scalars(self) -> _Result:
                return self

            def all(self) -> list[Any]:
                return list(self)

        class _Session:
            async def __aenter__(self) -> _Session:
                return self

            async def __aexit__(self, *_exc: Any) -> None:
                return None

            async def execute(self, _query: Any) -> _Result:
                return _Result([monitor.ctrl])

            async def commit(self) -> None:
                return None

        @asynccontextmanager
        async def device_poll(**_kw: Any) -> AsyncIterator[Any]:
            yield SimpleNamespace(
                skipped=False,
                reason=None,
                unreachable=monitor.verdicts.append,
                no_verdict=lambda: monitor.verdicts.append("none"),
            )

        async def org(*_a: Any) -> Any:
            return uuid4()

        async def none_disabled(*_a: Any) -> set[Any]:
            return set()

        async def read(_ctrl: Any) -> StorageReading | None:
            if monitor.refuses:
                raise TrueNASLoginLimitError
            return monitor.reading

        class _Bus:
            async def publish(self, event: Any) -> None:
                monitor.events.append(event)

        monkeypatch.setattr(storage, "CelerySessionLocal", _Session)
        monkeypatch.setattr(storage, "_org_for_controller", org)
        monkeypatch.setattr(storage, "flag_modified", lambda *_a: None)
        monkeypatch.setattr(providers, "read_controller_storage", read)
        monkeypatch.setattr("app.core.device_poll.device_poll", device_poll)
        monkeypatch.setattr("app.modules.poll_gate.orgs_with_module_disabled", none_disabled)
        monkeypatch.setattr("app.core.events.get_event_bus", _Bus)

    async def turn(
        self,
        pools: list[Any] | None,
        alerts: list[dict[str, Any]] | None = None,
        *,
        raw_capacity: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """``pools`` None: the appliance did not answer. ``alerts`` None: it did not give
        its alerts."""
        self.reading = (
            None if pools is None else StorageReading(pools, alerts, {}, raw_capacity=raw_capacity)
        )
        self.events.clear()
        await storage._poll_storage_health()
        return {event.event_type: event.payload for event in self.events}

    @property
    def known(self) -> dict[str, Any]:
        return self.ctrl.config[storage._SNAP_KEY]


async def test_too_many_logins_say_nothing_about_the_pools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1877: a poll in that minute sent ``storage.appliance.unreachable`` (HIGH)."""
    nas = _Monitor(monkeypatch)
    await nas.turn([_pool("tank", "DEGRADED")], [])
    known = dict(nas.known)
    nas.refuses = True
    assert await nas.turn([]) == {}
    assert (nas.verdicts, nas.known) == (["none"], known)
    nas.refuses = False
    assert set(await nas.turn(None)) == {"storage.appliance.unreachable"}


async def test_a_degraded_pool_missing_from_the_answer_is_not_healthy_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E266: ``storage.pool.healthy`` was sent for a pool nobody had looked at."""
    nas = _Monitor(monkeypatch)
    assert "storage.pool.degraded" in await nas.turn([_pool("tank", "DEGRADED")], [])
    assert await nas.turn([_pool("backup", "ONLINE")], []) == {}
    assert nas.known["degraded_pools"] == ["tank"]
    healed = await nas.turn([_pool("tank", "ONLINE"), _pool("backup", "ONLINE")], [])
    assert set(healed) == {"storage.pool.healthy"}


async def test_a_pool_the_appliance_calls_unhealthy_is_announced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E512: ONLINE with ``healthy`` false, and a state FreeSDN has no word for, sent no
    event. The event names the state."""
    nas = _Monitor(monkeypatch)
    sick = _pool("tank", "ONLINE")
    sick.healthy = False
    events = await nas.turn([sick], [])
    assert events["storage.pool.degraded"]["pool_status"] == "ONLINE"
    events = await nas.turn([sick, _pool("backup", "SUSPENDED")], [])
    payload = events["storage.pool.degraded"]
    assert (payload["pool"], payload["pool_status"]) == ("backup", "SUSPENDED")
    sick.healthy = True
    assert set(await nas.turn([sick], [])) == {"storage.pool.healthy"}


def _truenas_pool(**more: Any) -> Any:
    """A pool as TrueNAS sends it: ONLINE, and called unhealthy."""
    return parse_pool({"id": 1, "name": "tank", "status": "ONLINE", "healthy": False, **more})


#: py-libzfs calls every ZFS status unhealthy but OK, RESILVERING and three notes about
#: features; a rebuild (dRAID) and the check after it are among the unhealthy ones.
REBUILDS = {
    "a rebuild": {"status_code": "REBUILDING", "scan": {"state": "FINISHED"}},
    "the check of a rebuild": {"status_code": "REBUILD_SCRUB", "scan": {"state": "SCANNING"}},
    "a scan, with no reason given": {"scan": {"function": "RESILVER", "state": "SCANNING"}},
}


@pytest.mark.parametrize("name", REBUILDS)
async def test_a_pool_that_is_only_being_rebuilt_is_not_announced(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E512: such a pool was ONLINE and fine for the monitor before it looked at
    ``healthy``; the first poll after the update announced it as degraded (HIGH). It is
    announced when it is still unhealthy with the rebuild done."""
    before = {"reachable": True, "degraded_pools": [], "critical_alerts": 0}
    nas = _Monitor(monkeypatch, before)
    assert await nas.turn([_truenas_pool(**REBUILDS[name])], []) == {}
    assert nas.known["status"] == "warning", "the page's word for it stays"
    done = _truenas_pool(status_code="FAILING_DEV", scan={"state": "FINISHED"})
    assert "storage.pool.degraded" in await nas.turn([done], [])


@pytest.mark.parametrize("why", ["FAILING_DEV", "CORRUPT_DATA", None])
async def test_a_fault_is_announced_also_during_a_scrub(
    why: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E512: a scrub does not make a pool unhealthy; what it finds does. Without a reason
    (None) any running scan counted as a rebuild."""
    nas = _Monitor(monkeypatch)
    sick = _truenas_pool(status_code=why, scan={"function": "SCRUB", "state": "SCANNING"})
    assert "storage.pool.degraded" in await nas.turn([sick], [])


async def test_a_degraded_pool_is_not_healthy_again_while_it_is_rebuilt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The replaced disk is in and the pool ONLINE: healthy again is what TrueNAS says
    after the rebuild."""
    nas = _Monitor(monkeypatch)
    assert "storage.pool.degraded" in await nas.turn([_pool("tank", "DEGRADED")], [])
    assert await nas.turn([_truenas_pool(status_code="REBUILDING")], []) == {}
    healed = _truenas_pool(status_code="OK", healthy=True)
    assert set(await nas.turn([healed], [])) == {"storage.pool.healthy"}


async def test_a_full_pool_is_not_announced_again_after_a_reading_of_raw_sizes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E979: 90 % of the usable space is 83 % of the disks. A round that read no datasets
    took the pool from the full ones, and the next one sent the warning again."""

    def tank(used: int) -> Any:
        pool = _pool("tank", "ONLINE")
        pool.usage = SimpleNamespace(size=100, allocated=used)
        return pool

    nas = _Monitor(monkeypatch)
    assert set(await nas.turn([tank(90)], [])) == {"storage.capacity.warning"}
    assert await nas.turn([tank(83)], [], raw_capacity=True) == {}
    assert await nas.turn([tank(90)], []) == {}
    assert await nas.turn([tank(50)], []) == {}
    assert set(await nas.turn([tank(90)], [])) == {"storage.capacity.warning"}


async def test_a_pool_whose_usable_space_is_never_read_is_not_full_for_ever(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1018: an appliance whose datasets always take too long. What was read before stands
    for an hour; then the raw size counts, and the warning says that it does."""
    nas = _Monitor(monkeypatch)
    first = (await nas.turn([_tank(90)], []))["storage.capacity.warning"]
    assert "detail" not in first

    for _ in range(30):
        assert await nas.turn([_tank(83)], [], raw_capacity=True) == {}
        assert nas.known["over_capacity_pools"] == ["tank"]
    assert await nas.turn([_tank(83)], [], raw_capacity=True) == {}
    assert nas.known["over_capacity_pools"] == []

    again = (await nas.turn([_tank(91)], [], raw_capacity=True))["storage.capacity.warning"]
    assert again["capacity_pct"] == 91.0 and "raw size of the disks" in again["detail"]
    assert await nas.turn([_tank(91)], [], raw_capacity=True) == {}, "once"


async def test_only_rounds_in_a_row_without_the_usable_space_are_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1018: one good reading starts the hour again, an outage does not count."""
    nas = _Monitor(monkeypatch)
    await nas.turn([_tank(90)], [])
    for _ in range(2):
        for _ in range(29):
            assert await nas.turn([_tank(83)], [], raw_capacity=True) == {}
        await nas.turn(None)
        assert set(await nas.turn([_tank(83)], [], raw_capacity=True)) == {
            "storage.appliance.online"
        }
        assert nas.known["over_capacity_pools"] == ["tank"]
        assert await nas.turn([_tank(90)], []) == {}, "still full, so not new"


async def test_a_full_pool_is_not_announced_again_when_its_usable_space_is_read_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E979, E1018: 90 % of the usable space is 83 % of the raw size. An appliance that gives
    the usable space only now and then was announced about once an hour."""
    nas = _Monitor(monkeypatch)
    assert "storage.capacity.warning" in await nas.turn([_tank(90)], [])
    for _ in range(2):
        for _ in range(35):
            assert await nas.turn([_tank(83)], [], raw_capacity=True) == {}
        assert nas.known["over_capacity_pools"] == []
        await nas.turn(None)
        assert set(await nas.turn([_tank(90)], [])) == {"storage.appliance.online"}
        assert nas.known["over_capacity_pools"] == ["tank"]

    # Emptied and filled again it is new, and so it is for the raw size after an hour.
    assert await nas.turn([_tank(70)], []) == {}
    assert "storage.capacity.warning" in await nas.turn([_tank(90)], [])
    for _ in range(35):
        assert await nas.turn([_tank(83)], [], raw_capacity=True) == {}
    assert "storage.capacity.warning" in await nas.turn([_tank(91)], [], raw_capacity=True)
    assert await nas.turn([_tank(95)], []) == {}, "announced a moment ago"


async def test_an_unlisted_proxmox_node_does_not_vouch_for_its_storage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E266: ``node/*`` stands for a node whose storage was not listed. One of that node's
    storages in a later answer settles it, another node's does not."""
    pve = _Monitor(monkeypatch)
    await pve.turn([_pool("pve1/*", "UNAVAIL")], [])
    assert await pve.turn([_pool("pve2/local", "ONLINE")], []) == {}
    assert set(await pve.turn([_pool("pve1/local", "ONLINE")], [])) == {"storage.pool.healthy"}


async def test_an_outage_does_not_forget_what_was_wrong(monkeypatch: pytest.MonkeyPatch) -> None:
    """E266, E279: after the outage the same pool and alert were announced as new."""
    nas = _Monitor(monkeypatch)
    await nas.turn([_pool("tank", "DEGRADED")], [_alert(1)])
    assert set(await nas.turn(None)) == {"storage.appliance.unreachable"}
    back = await nas.turn([_pool("tank", "DEGRADED")], [_alert(1)])
    assert set(back) == {"storage.appliance.online"}


async def test_alerts_that_were_not_read_are_not_new_the_next_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E279: a failed alert read counted as none."""
    nas = _Monitor(monkeypatch)
    await nas.turn([], [_alert(1), _alert(2)])
    assert await nas.turn([], None) == {}
    assert nas.known["critical_alerts"] == 2
    assert await nas.turn([], [_alert(1), _alert(2)]) == {}


async def test_a_new_alert_beside_one_that_cleared_is_announced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E279: the count stayed at one, so the second alert was never sent."""
    nas = _Monitor(monkeypatch)
    await nas.turn([], [_alert(1)])
    events = await nas.turn([], [_alert(2)])
    payload = events["storage.alert.critical"]
    assert (payload["critical_alerts"], payload["new_alerts"]) == (1, 1)


async def test_the_first_poll_after_the_update_compares_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A snapshot from before this change has a count and no alert ids: the alerts it
    counted are not announced again."""
    old = {
        "reachable": True,
        "degraded_pools": [],
        "over_capacity_pools": [],
        "critical_alerts": 1,
    }
    nas = _Monitor(monkeypatch, old)
    assert await nas.turn([], [_alert(1)]) == {}
    assert "storage.alert.critical" in await nas.turn([], [_alert(1), _alert(2)])


@pytest.mark.parametrize("level", ["ERROR", "CRITICAL", "ALERT", "EMERGENCY"])
async def test_every_level_from_error_up_is_announced(
    level: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E278: ALERT and EMERGENCY, TrueNAS's two highest levels, sent no event."""
    nas = _Monitor(monkeypatch)
    assert "storage.alert.critical" in await nas.turn([], [_alert(1, level)])


@pytest.mark.parametrize("level", ["INFO", "NOTICE", "WARNING"])
def test_lower_levels_are_not_critical(level: str) -> None:
    assert summarize_health([], [_alert(1, level)], {})["critical_alerts"] == 0
