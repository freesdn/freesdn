# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Omada monitor announces the alerts of every mapped site (E246).

Omada keeps one alert log per site, and the monitor read the first site's only: a rogue
access point or a dead switch on any other site raised nothing.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

import app.core.device_poll as device_poll_module
import app.modules.poll_gate as poll_gate
from app.tasks import omada_monitor
from app.tasks.omada_monitor import _omada_snapshot, _omada_transitions, _read_current


class _Omada:
    def __init__(self, logs: dict[str, Any], *, sites_fail: bool = False) -> None:
        self.logs = logs
        self.sites_fail = sites_fail
        self.site = next(iter(logs))
        self.holds = 0  # what the controller counts, when it is more than it answers

    async def connect(self) -> None:
        return None

    async def disconnect(self) -> None:
        return None

    async def get_sites(self) -> list[dict[str, Any]]:
        if self.sites_fail:
            raise TimeoutError("no answer")
        return [{"id": s, "name": s} for s in self.logs]

    def set_active_site(self, site_id: str) -> None:
        self.site = site_id

    async def get_alerts(self, *, limit: int, strict: bool, counted: Any) -> list[dict[str, Any]]:
        answer = self.logs[self.site]
        if isinstance(answer, Exception):
            raise answer
        counted.append(self.holds or len(answer))
        return answer


def _alert(alert_id: str) -> dict[str, Any]:
    return {"id": alert_id, "category": "Device", "message": f"{alert_id} went offline"}


def _ctrl(*mapped: str) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        name="Omada",
        host="192.0.2.1",
        site_id=uuid4(),
        site_mappings={s: str(uuid4()) for s in mapped},
    )


def _announced(prev: dict[str, Any], cur: dict[str, Any], ctrl: Any) -> list[str]:
    return [e.payload["alert_id"] for e in _omada_transitions(prev, cur, True, ctrl, "org")]


class _Poll:
    """The monitor's whole poll of ``controllers``: ``saved`` is its state store."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.controllers: list[tuple[Any, Any]] = []
        self.saved: dict[str, dict[str, Any]] = {}
        self.announced: list[str] = []
        poll = self

        class _Session:
            async def __aenter__(self) -> _Session:
                return self

            async def __aexit__(self, *_exc: object) -> bool:
                return False

            async def execute(self, _stmt: Any) -> Any:
                rows = [ctrl for ctrl, _adapter in poll.controllers]
                return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: rows))

        class _Turn:
            skipped = False

            def __init__(self, **_kwargs: Any) -> None:
                return None

            async def __aenter__(self) -> _Turn:
                return self

            async def __aexit__(self, *_exc: object) -> bool:
                return False

            def failed(self, exc: Exception) -> None:
                raise exc

        async def _none_disabled(*_args: Any, **_kwargs: Any) -> list[Any]:
            return []

        async def _deliver(cid: str, snapshot: dict[str, Any], events: list[Any]) -> int:
            self.saved[cid] = snapshot
            self.announced += [e.payload["alert_id"] for e in events if "alert_id" in e.payload]
            return len(events)

        monkeypatch.setattr(omada_monitor, "CelerySessionLocal", _Session)
        monkeypatch.setattr(device_poll_module, "device_poll", _Turn)
        monkeypatch.setattr(poll_gate, "orgs_with_module_disabled", _none_disabled)
        monkeypatch.setattr(omada_monitor, "_state_get", lambda cid: self.saved.get(cid, {}))
        monkeypatch.setattr(omada_monitor, "_forget_removed", lambda _kept: None)
        monkeypatch.setattr(omada_monitor, "_deliver", _deliver)
        monkeypatch.setattr(
            omada_monitor,
            "_build_omada_adapter",
            lambda wanted: next(a for c, a in self.controllers if c is wanted),
        )

    def add(self, adapter: Any, *mapped: str) -> Any:
        ctrl = _ctrl(*mapped)
        ctrl.connection_mode = "local"
        ctrl.site = SimpleNamespace(organization_id=uuid4())
        self.controllers.append((ctrl, adapter))
        return ctrl

    async def __call__(self) -> list[str]:
        """What one poll announces."""
        self.announced = []
        await omada_monitor._poll_omada_health()
        return self.announced


@pytest.fixture
def poll(monkeypatch: pytest.MonkeyPatch) -> _Poll:
    return _Poll(monkeypatch)


async def test_a_poll_announces_the_second_sites_alert_too(poll: _Poll) -> None:
    """E246: the whole poll of a controller with two mapped sites, both read before."""
    ctrl = poll.add(_Omada({"s1": [_alert("a1")], "s2": [_alert("b1")]}), "s1", "s2")
    poll.saved[str(ctrl.id)] = {"reachable": True, "alert_ids": [], "alert_sites": ["s1", "s2"]}

    assert await poll() == ["a1", "b1"]


async def test_a_page_shorter_than_the_log_is_not_the_whole_log(poll: _Poll) -> None:
    """SORT row 67: a controller that answers fewer rows than it was asked for, of a log
    that holds more. What it left out was forgotten, and announced again when it was back
    on the page."""
    logs = {"s1": [_alert("a1"), _alert("a2")]}
    omada = _Omada(logs)
    ctrl = poll.add(omada, "s1")
    poll.saved[str(ctrl.id)] = {"reachable": True, "alert_ids": [], "alert_sites": ["s1"]}
    assert await poll() == ["a1", "a2"]

    omada.holds = 3
    logs["s1"] = [_alert("a3"), _alert("a2")]
    assert await poll() == ["a3"]
    logs["s1"] = [_alert("a2"), _alert("a1")]  # a3 was cleared, a1 is on the page again
    assert await poll() == []


async def test_the_first_poll_after_the_upgrade_does_not_announce_a_further_sites_log(
    poll: _Poll,
) -> None:
    """Review point 4: the log of a site that was never read goes back a month, and an
    automation could act on each of its alerts. It is recorded; what comes after it is
    announced."""
    logs = {"s1": [_alert("a1")], "s2": [_alert("b1"), _alert("b2")]}
    ctrl = poll.add(_Omada(logs), "s1", "s2")
    # As the version before stored it: the first site's alerts, and no word on sites.
    poll.saved[str(ctrl.id)] = {"reachable": True, "alert_ids": ["a1"]}

    assert await poll() == []

    logs["s1"].append(_alert("a2"))
    logs["s2"].append(_alert("b3"))
    assert await poll() == ["a2", "b3"]


async def test_a_site_whose_first_read_failed_is_still_read_for_the_first_time(
    poll: _Poll,
) -> None:
    """Review point 4: a site that did not answer has not been read."""
    logs: dict[str, Any] = {"s1": [_alert("a1")], "s2": TimeoutError("no answer")}
    ctrl = poll.add(_Omada(logs), "s1", "s2")
    poll.saved[str(ctrl.id)] = {"reachable": True, "alert_ids": ["a1"]}
    assert await poll() == []

    logs["s2"] = [_alert("b1")]
    assert await poll() == []
    logs["s2"] = [_alert("b1"), _alert("b2")]
    assert await poll() == ["b2"]


async def test_a_run_that_is_stopped_keeps_what_the_controllers_before_it_said(
    poll: _Poll,
) -> None:
    """Review point 8: the state was saved once every controller had been read, so one
    that used up the task's time lost the cycle for all."""

    class _TimeLimit(BaseException):
        pass

    class _StopsTheTask(_Omada):
        async def connect(self) -> None:
            raise _TimeLimit

    first = poll.add(_Omada({"s1": [_alert("a1")]}), "s1")
    poll.add(_StopsTheTask({"s1": []}), "s1")

    with pytest.raises(_TimeLimit):
        await poll()

    assert poll.announced == ["a1"]
    assert poll.saved[str(first.id)]["alert_ids"] == ["a1"]


class _Slow(_Omada):
    """Every site takes its time to answer; ``read`` has the sites that did."""

    def __init__(self, logs: dict[str, Any], seconds: float) -> None:
        super().__init__(logs)
        self.seconds = seconds
        self.read: list[str] = []

    async def get_alerts(self, *, limit: int, strict: bool, counted: Any) -> list[dict[str, Any]]:
        await asyncio.sleep(self.seconds)
        self.read.append(self.site)
        return self.logs[self.site]


async def test_many_silent_sites_take_a_bounded_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review point 8: each site that does not answer took the whole read timeout, one
    after the other. No further one is asked once the controller's time is used."""
    sites = [f"s{n}" for n in range(10)]
    monkeypatch.setattr(omada_monitor, "_READ_TIMEOUT", 0.2)
    monkeypatch.setattr(omada_monitor, "_SITES_READ_TIMEOUT", 0.5)
    adapter = _Slow({s: [_alert(s)] for s in sites}, 5)
    started = time.monotonic()

    cur = await _read_current(adapter, _ctrl(*sites))

    assert time.monotonic() - started < 2
    assert cur["alerts"] is None


async def test_a_site_has_the_whole_read_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review of the second round, point 7: the first of ten sites had a tenth of the
    controller's time, and a site that takes 7 seconds to answer was never read."""
    sites = [f"s{n}" for n in range(10)]
    monkeypatch.setattr(omada_monitor, "_READ_TIMEOUT", 1.0)
    monkeypatch.setattr(omada_monitor, "_SITES_READ_TIMEOUT", 0.5)
    adapter = _Slow({s: [_alert(s)] for s in sites}, 0.2)

    cur = await _read_current(adapter, _ctrl(*sites))

    assert adapter.read == ["s0", "s1", "s2"]
    assert [a["id"] for a in cur["alerts"]] == adapter.read


async def test_the_sites_that_were_not_reached_are_read_next_time(
    poll: _Poll, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review of the second round, point 7: in turns, so that each site is read, and
    nothing is announced twice or lost on the way."""
    sites = ["s0", "s1", "s2", "s3", "s4"]
    monkeypatch.setattr(omada_monitor, "_READ_TIMEOUT", 1.0)
    monkeypatch.setattr(omada_monitor, "_SITES_READ_TIMEOUT", 0.3)
    adapter = _Slow({s: [_alert(f"new-{s}")] for s in sites}, 0.2)
    ctrl = poll.add(adapter, *sites)
    poll.saved[str(ctrl.id)] = {"reachable": True, "alert_ids": [], "alert_sites": sites}

    announced = [await poll() for _ in range(3)]

    assert adapter.read == ["s0", "s1", "s2", "s3", "s4", "s0"]
    assert announced == [["new-s0", "new-s1"], ["new-s2", "new-s3"], ["new-s4"]]


async def test_the_alerts_of_every_mapped_site_are_announced() -> None:
    ctrl = _ctrl("s1", "s2")

    cur = await _read_current(_Omada({"s1": [_alert("a1")], "s2": [_alert("b1")]}), ctrl)

    assert _announced({}, cur, ctrl) == ["a1", "b1"]


async def test_a_site_that_does_not_answer_is_not_announced_again_later() -> None:
    """The other site's alerts go on, and the silent site's known alerts stay known."""
    ctrl = _ctrl("s1", "s2")
    logs: dict[str, Any] = {"s1": [_alert("a1")], "s2": [_alert("b1")]}
    first = _omada_snapshot(True, await _read_current(_Omada(logs), ctrl), {})

    cur = await _read_current(
        _Omada({"s1": [_alert("a1"), _alert("a2")], "s2": TimeoutError("no answer")}), ctrl
    )
    assert _announced(first, cur, ctrl) == ["a2"]
    second = _omada_snapshot(True, cur, first)

    logs["s1"].append(_alert("a2"))
    assert _announced(second, await _read_current(_Omada(logs), ctrl), ctrl) == []


async def test_no_site_answering_is_a_read_that_failed() -> None:
    ctrl = _ctrl("s1", "s2")
    silent = {"s1": TimeoutError("no answer"), "s2": TimeoutError("no answer")}

    cur = await _read_current(_Omada(silent), ctrl)

    assert cur["alerts"] is None


async def test_a_controller_without_a_mapping_is_read_once() -> None:
    """Its adapter reads the first site by itself, as before."""
    ctrl = _ctrl()

    cur = await _read_current(_Omada({"s1": [_alert("a1")], "s2": [_alert("b1")]}), ctrl)

    assert _announced({}, cur, ctrl) == ["a1"]
