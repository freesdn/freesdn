"""The phone health check reaches every phone, slow ones or not (baseline B37).

It visited phones one at a time in name order: at two seconds a phone, 300 phones
outlast the run's 300 s soft limit, and the phones at the end of the list were reached
late or never, run after run.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from app.core.crypto import encrypt_credential
from app.modules.voip import tasks
from tests.modules.test_voip_phone_polling import _FakeService, _FakeSession, _phone


class _MemRotation:
    """PollRotation in memory: never visited first, then least recently visited."""

    def __init__(self) -> None:
        self.at: dict[str, int] = {}
        self.clock = 0

    async def order(self, targets: list, key: Any = str) -> list:
        return sorted(targets, key=lambda t: (key(t) in self.at, self.at.get(key(t), 0)))

    async def visited(self, targets: Any, key: Any = str, *, at: Any = None) -> None:
        self.clock += 1
        for target in targets:
            self.at[key(target)] = self.clock


@pytest.fixture
def fleet(monkeypatch):
    import app.db.session as db_session
    import app.modules.voip.service as voip_service

    _FakeService.by_state = {}
    _FakeService.updates = []
    monkeypatch.setattr(db_session, "celery_session_factory", _FakeSession)
    monkeypatch.setattr(voip_service, "VoIPService", _FakeService)
    rotation = _MemRotation()
    # raising=False: on the old check these names did not exist, and the tests below
    # then fail on what the check did, not on the patch.
    monkeypatch.setattr(tasks, "_phone_rotation", lambda: rotation, raising=False)
    started: list[tuple[str, float]] = []

    def _make(count: int, seconds: dict[int, float] | float) -> list:
        phones = []
        for n in range(count):
            phone = _phone({"web_password": encrypt_credential("pw")}, state="managed")
            phone.ip_address = f"192.0.2.{n + 1}"
            phone.name = f"phone-{n:02d}"
            phones.append(phone)
        _FakeService.by_state = {"managed": phones}
        delay = {
            p.ip_address: (seconds.get(i, 0.0) if isinstance(seconds, dict) else seconds)
            for i, p in enumerate(phones)
        }

        class _Phone:
            def __init__(self, **kwargs: Any) -> None:
                self.host = kwargs.get("host") or kwargs.get("phone_ip") or ""

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_exc):
                return False

            def add_phone(self, ip, **_kw):
                self.host = ip
                return ip

            async def get_device_status(self, _key):
                started.append((self.host, time.monotonic()))
                await asyncio.sleep(delay.get(self.host, 0.0))
                return {"data": {"sip_registered": True}}

        monkeypatch.setattr(tasks, "_get_adapter", lambda _vendor, **kw: _Phone(**kw))
        return phones

    return _make, started, rotation


def test_phones_on_one_host_are_polled_one_after_another_not_skipped(fleet, monkeypatch):
    """The DB run of 12-19 (real Valkey): two phones on one host share a device slot;
    polled at once, the second found it held by the first and was skipped every run."""
    import contextlib
    from types import SimpleNamespace

    import app.core.device_poll as device_poll_module

    held: set[str] = set()
    overlaps: list[str] = []

    @contextlib.asynccontextmanager
    async def _one_holder(*, slot_key: str, **_kw: Any):
        turn = SimpleNamespace(skipped=slot_key in held, failed=lambda _exc: None)
        if turn.skipped:
            overlaps.append(slot_key)
            yield turn
            return
        held.add(slot_key)
        try:
            yield turn
        finally:
            held.discard(slot_key)

    monkeypatch.setattr(device_poll_module, "device_poll", _one_holder)
    make, _, _ = fleet
    phones = make(4, 0.05)
    phones[1].ip_address = phones[0].ip_address  # two phones on one host

    result = tasks.health_check()

    assert overlaps == []
    assert result["healthy"] == 4 and result["skipped"] == 0


def test_slow_phones_do_not_hold_back_the_rest_of_the_list(fleet):
    """Fails on the old check: the eighth phone was asked after 1.4 s, not 0.2 s."""
    make, started, _ = fleet
    make(8, 0.2)
    began = time.monotonic()

    result = tasks.health_check()

    assert result["healthy"] == 8
    assert max(at for _, at in started) - began < 0.35


def test_a_run_past_its_budget_leaves_the_rest_first_for_the_next(fleet, monkeypatch):
    """Fails on the old check: every phone was polled one after another, however long
    that took, and nothing said which were reached late."""
    make, started, _ = fleet
    phones = make(6, 0.2)
    monkeypatch.setattr(tasks, "_phone_poll_budget", lambda: 0.15, raising=False)

    first = tasks.health_check()
    first_hosts = [host for host, _ in started]
    started.clear()
    second = tasks.health_check()
    second_hosts = [host for host, _ in started]

    assert first["left"] == 2 and len(first_hosts) == 4
    left = {p.ip_address for p in phones} - set(first_hosts)
    # By name the next run would start with the same four again.
    assert left <= set(second_hosts)
    assert second["left"] == 2


def test_every_phone_is_reached_within_a_few_runs_when_a_few_are_slow(fleet, monkeypatch):
    make, started, _ = fleet
    phones = make(12, {0: 0.3, 1: 0.3})
    monkeypatch.setattr(tasks, "_phone_poll_budget", lambda: 0.05, raising=False)
    reached: set[str] = set()

    for _ in range(4):
        started.clear()
        tasks.health_check()
        reached |= {host for host, _ in started}

    assert reached == {p.ip_address for p in phones}


def test_the_phones_are_updated_one_after_another_after_the_polls(fleet):
    make, _, _ = fleet
    make(5, 0.01)

    result = tasks.health_check()

    assert result["healthy"] == 5 and result["left"] == 0
    assert [d.get("status") for _, d in _FakeService.updates] == ["online"] * 5
