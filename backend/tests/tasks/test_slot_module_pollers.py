# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Module monitors (Omada, NVR, phone) take the device slot and the breaker.

Evidence (2026-11 soak): the office OPNsense got the full sync, the 2-minute
health poll and drift reads at the same moments, each holding a PHP worker,
and nothing coordinated them. These tests run the real poll bodies against
synthetic devices; the device slots and the breakers they consult live in the
real Valkey of the test run.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from app.core.crypto import encrypt_credential
from app.core.device_breaker import controller_key, phone_key
from app.core.device_slot import device_slots, nvr_slot_key
from app.db.models import ControllerStatus
from app.tasks import sync as sync_tasks
from tests.tasks.test_controller_health_recovery import _Controller, _row
from tests.tasks.test_controller_health_recovery import env as env


def _hold(key: str, holder: str = "another poller"):
    lease = device_slots.try_acquire(key, holder, ttl=60)
    assert lease is not None and lease.guarded, "the test needs real Valkey"
    return lease


class _Rows(list):
    def all(self):
        return list(self)


class _MonitorResult:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return _Rows(self._rows)

    def all(self):
        return []  # no organization has the module switched off


def test_the_omada_monitor_leaves_an_unreachable_controller_alone(monkeypatch):
    from app.core.device_breaker import controller_breaker
    from app.tasks import omada_monitor

    ctrl = SimpleNamespace(
        id=uuid4(),
        name="omada",
        host="192.0.2.50",
        connection_mode="local",
        status="connected",
        site=SimpleNamespace(organization_id=uuid4()),
    )

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def execute(self, _stmt):
            return _MonitorResult([ctrl])

    built: list = []
    monkeypatch.setattr(omada_monitor, "CelerySessionLocal", _Session)
    # The Valkey of the test run may hold other tests' state: none of it is deleted.
    monkeypatch.setattr(omada_monitor, "_forget_removed", lambda _kept: None)

    class _Down:
        async def connect(self):
            raise httpx.ConnectTimeout("no answer")

        async def disconnect(self):
            return None

    monkeypatch.setattr(omada_monitor, "_build_omada_adapter", lambda c: built.append(c) or _Down())
    results = [asyncio.run(omada_monitor._poll_omada_health()) for _ in range(4)]
    assert len(built) == 2, "two failed cycles, then the breaker holds it off"
    assert [r["skipped"] for r in results] == [0, 0, 1, 1]
    assert controller_breaker.peek(controller_key(ctrl.id)) == "open"


def _monitor(monkeypatch, which: str, ctrl, asked: list):
    """One of the three monitors of controllers, whose device notes that it was asked."""
    from app.modules import poll_gate
    from app.modules.storage import providers
    from app.services import adapter_proxmox_vm
    from app.tasks import hypervisor, omada_monitor, storage

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def execute(self, _stmt):
            return _MonitorResult([ctrl])

        async def commit(self):
            return None

    async def _none_off(*_a, **_kw):
        return set()

    async def _org(*_a, **_kw):
        return uuid4()

    async def _nothing(*_a, **_kw):
        asked.append(which)
        raise httpx.ConnectTimeout("no answer")

    monkeypatch.setattr(poll_gate, "orgs_with_module_disabled", _none_off)
    monkeypatch.setattr(omada_monitor, "_forget_removed", lambda _kept: None)
    monkeypatch.setattr(omada_monitor, "_build_omada_adapter", lambda _c: asked.append(which))
    monkeypatch.setattr(providers, "read_controller_storage", _nothing)
    monkeypatch.setattr(adapter_proxmox_vm, "build_proxmox_adapter", _nothing)
    for module in (hypervisor, omada_monitor, storage):
        monkeypatch.setattr(module, "CelerySessionLocal", _Session)
    for module in (hypervisor, storage):
        monkeypatch.setattr(module, "_org_for_controller", _org)
        monkeypatch.setattr(module, "flag_modified", lambda *_a: None)
    return {
        "omada": omada_monitor._poll_omada_health,
        "proxmox": hypervisor._poll_hypervisor_health,
        "storage": storage._poll_storage_health,
    }[which]


def _controller_of(which: str, status: str = "connected") -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        name=which,
        host="192.0.2.51",
        connection_mode="local",
        config={},
        controller_type=which,
        status=status,
        site=SimpleNamespace(organization_id=uuid4()),
    )


def _pause_is_over(controller_id) -> None:
    """Two failed polls, and the pause after them has just ended."""
    from app.core.device_breaker import controller_breaker

    key = controller_key(controller_id)
    for _ in range(controller_breaker.failure_threshold):
        controller_breaker.record_failure(key, "ConnectTimeout")
    state = controller_breaker.status(key)
    controller_breaker._store(key, {**state, "opened_until": 1.0})
    assert controller_breaker.peek(key) == "half_open"


@pytest.mark.parametrize("which", ["omada", "proxmox", "storage"])
def test_a_monitor_asks_no_controller_that_was_silent_before_the_health_check(monkeypatch, which):
    """Only that check stores "unreachable" and "connected". With a monitor taking the one
    probe after each pause, it did not come to its turn in 7 hours (E1886)."""
    from app.core.device_breaker import controller_breaker

    ctrl = _controller_of(which)
    asked: list = []
    monitor = _monitor(monkeypatch, which, ctrl, asked)
    _pause_is_over(ctrl.id)
    asyncio.run(monitor())
    assert asked == []
    assert controller_breaker.check(controller_key(ctrl.id)).probe


@pytest.mark.parametrize(
    ("which", "event"),
    [
        ("omada", "omada.event.controller_unreachable"),
        ("proxmox", "hypervisor.controller.unreachable"),
        ("storage", "storage.appliance.unreachable"),
    ],
)
def test_a_monitor_announces_an_outage_the_health_check_found_first(monkeypatch, which, event):
    """It asked no more until the controller was back, and its own event, the one that
    automations use, was never sent (E1886)."""
    from app.core import events

    sent: list = []

    class _Bus:
        async def publish(self, ev, **_kw):
            sent.append(str(getattr(ev, "event_type", ev)))

    monkeypatch.setattr(events, "get_event_bus", _Bus)
    ctrl = _controller_of(which)
    asked: list = []
    monitor = _monitor(monkeypatch, which, ctrl, asked)
    _pause_is_over(ctrl.id)
    asyncio.run(monitor())
    assert sent == [], "the check has not found it silent: nothing is known"
    ctrl.status = "unreachable"
    for _ in range(3):
        asyncio.run(monitor())
    assert sent == [event], "once for one outage"
    assert asked == []


def test_the_health_check_comes_to_its_turn_beside_a_monitor(monkeypatch, env):  # noqa: F811
    """One beat starts both, and the monitor had the box each time the pause was over."""
    row = _row(ControllerStatus.CONNECTED, name="nas")
    env([(row, lambda w: _Controller(w, fail=httpx.ConnectTimeout("no answer")))])
    row.config = {}
    monitor = _monitor(monkeypatch, "storage", row, [])
    _pause_is_over(row.id)

    async def one_tick():
        await asyncio.gather(monitor(), sync_tasks._check_controller_health())

    asyncio.run(one_tick())
    assert row.status == ControllerStatus.UNREACHABLE


def test_the_camera_health_poll_leaves_an_nvr_the_alert_ingest_is_reading(monkeypatch):
    import app.adapters.hikvision.adapter as hik
    from app.tasks import cameras

    nvr = SimpleNamespace(
        id=uuid4(),
        username="admin",
        password_encrypted=encrypt_credential("pw"),
        ip_address="192.0.2.60",
        port=80,
        organization_id=uuid4(),
    )

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def get(self, _model, _id):
            return nvr

    calls: list = []

    class _Nvr:
        def __init__(self, **_kw):
            pass

        async def connect(self):
            calls.append("connect")

        async def disconnect(self):
            calls.append("disconnect")

    monkeypatch.setattr(cameras, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(hik, "HikvisionAdapter", _Nvr)
    held = _hold(nvr_slot_key(nvr), "NVR alert ingest")
    result = asyncio.run(cameras._poll_single_nvr_health(nvr.id))
    device_slots.release(held)
    assert calls == []
    assert result["skipped"] is True and "NVR alert ingest" in result["reason"]


@pytest.fixture
def phone_fakes(monkeypatch):
    import app.db.session as db_session
    import app.modules.voip.service as voip_service
    from tests.modules.test_voip_phone_polling import _FakeService, _FakeSession

    _FakeService.by_state = {}
    _FakeService.updates = []
    monkeypatch.setattr(db_session, "celery_session_factory", _FakeSession)
    monkeypatch.setattr(voip_service, "VoIPService", _FakeService)
    return _FakeService


def test_a_phone_that_does_not_answer_is_not_logged_into_every_cycle(phone_fakes, monkeypatch):
    """Fails on the old check: one login attempt per phone on every run."""
    from app.core.device_breaker import phone_breaker
    from app.modules.voip import tasks
    from tests.modules.test_voip_phone_polling import _phone

    phone = _phone({"web_password": encrypt_credential("pw")}, state="managed")
    phone.ip_address = "192.0.2.70"
    phone_fakes.by_state = {"managed": [phone]}
    logins: list = []

    class _Down:
        def __init__(self, **_kw):
            logins.append(1)

        async def __aenter__(self):
            raise httpx.ConnectTimeout("no answer")

        async def __aexit__(self, *_exc):
            return False

    monkeypatch.setattr(tasks, "_get_adapter", lambda _vendor, **kw: _Down(**kw))
    results = [tasks.health_check() for _ in range(4)]
    assert len(logins) == 2
    assert [r["skipped"] for r in results] == [0, 0, 1, 1]
    assert phone_breaker.peek(phone_key(phone.id)) == "open"
