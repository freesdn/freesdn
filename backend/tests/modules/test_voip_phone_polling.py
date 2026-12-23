# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Phone polling must reach the phones an operator adopted, with their saved login.

Found on the 2026-11 soak VM with 15 real Grandstream phones: ``voip.health_check``
ran every five minutes and changed nothing. Two defects, each enough on its own:

* it polled only ``lifecycle_state == "managed"``, and nothing in the product
  moves a phone there (onboarding stops at "onboarding"; ``mark_phone_managed``
  has no caller), so it polled no phone at all;
* ``_phone_creds`` read ``settings.username/password``, which nothing writes,
  and defaulted to ``admin``/``admin``. ``save_phone_credentials`` stores
  ``web_username`` + an encrypted ``web_password``, so a polled phone would have
  been sent the factory default every five minutes.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.core.crypto import encrypt_credential
from app.modules.voip import tasks


def _phone(settings: dict, *, state: str = "onboarding") -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        ip_address="192.0.2.10",
        vendor="grandstream",
        settings=settings,
        mac_address="00:0b:82:00:00:01",
        status="online",
        last_seen=None,
        lifecycle_state=state,
    )


def test_the_saved_encrypted_login_is_used():
    phone = _phone({"web_username": "ops", "web_password": encrypt_credential("s3cret")})
    assert tasks._phone_creds(phone) == ("ops", "s3cret")


def test_rows_with_the_older_plain_keys_still_work():
    assert tasks._phone_creds(_phone({"username": "u", "password": "p"})) == ("u", "p")


@pytest.mark.parametrize("settings", [{}, {"web_username": "admin"}, {"web_password": ""}])
def test_no_saved_password_means_no_guess(settings):
    assert tasks._phone_creds(_phone(settings)) is None


class _FakeSession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def commit(self):
        return None


class _FakeService:
    by_state: dict[str, list] = {}
    updates: list = []

    def __init__(self, _session):
        pass

    async def list_phones(self, *, site_id=None, lifecycle_state=None, limit=100, offset=0):
        rows = list(self.by_state.get(lifecycle_state, []))
        return rows[offset : offset + limit], len(rows)

    async def update_phone(self, phone_id, data):
        self.updates.append((phone_id, dict(data)))


class _FakeAdapter:
    logins: list = []

    def __init__(self, **kwargs):
        self.logins.append((kwargs["username"], kwargs["password"]))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def get_device_status(self, _mac):
        return {"data": {"sip_registered": True, "uptime": 42}}


@pytest.fixture
def fakes(monkeypatch):
    import app.db.session as db_session
    import app.modules.voip.service as voip_service

    _FakeService.by_state = {}
    _FakeService.updates = []
    _FakeAdapter.logins = []
    monkeypatch.setattr(db_session, "celery_session_factory", _FakeSession)
    monkeypatch.setattr(voip_service, "VoIPService", _FakeService)
    monkeypatch.setattr(tasks, "_get_adapter", lambda _vendor, **kw: _FakeAdapter(**kw))
    return _FakeService


def test_the_health_check_polls_adopted_phones_with_their_saved_login(fakes):
    onboarding = _phone({"web_username": "ops", "web_password": encrypt_credential("pw1")})
    managed = _phone({"web_password": encrypt_credential("pw2")}, state="managed")
    fakes.by_state = {"onboarding": [onboarding], "managed": [managed]}

    result = tasks.health_check()

    assert result["total"] == 2 and result["healthy"] == 2
    assert sorted(_FakeAdapter.logins) == [("admin", "pw2"), ("ops", "pw1")]
    statuses = {pid: data.get("status") for pid, data in fakes.updates}
    assert statuses == {onboarding.id: "online", managed.id: "online"}


def test_the_health_check_never_polls_a_discovered_phone(fakes):
    fakes.by_state = {"discovered": [_phone({"web_password": "x"}, state="discovered")]}
    result = tasks.health_check()
    assert result["total"] == 0 and _FakeAdapter.logins == []


def test_a_phone_without_a_saved_login_is_left_alone(fakes):
    phone = _phone({}, state="managed")
    fakes.by_state = {"managed": [phone]}

    result = tasks.health_check()

    assert result["no_credentials"] == 1
    assert _FakeAdapter.logins == [], "no login may be attempted without saved credentials"
    assert fakes.updates == [], "an unknown login says nothing about the phone's status"


# What the Grandstream adapter really answers: PhoneStatus.model_dump(), nested. The polls
# looked for flat keys (the fake above) and every real phone read "not registered" (lab
# GXP2170 registered as 7920, 2026-12-09).


def _real_status(*, registered: bool) -> dict:
    from app.adapters.grandstream.models import (
        PhoneInfo,
        PhoneStatus,
        RegistrationStatus,
        SIPAccountStatus,
    )

    state = RegistrationStatus.REGISTERED if registered else RegistrationStatus.UNREGISTERED
    return PhoneStatus(
        info=PhoneInfo(
            mac_address="00:0b:82:00:00:01", model="GXP2170", firmware_version="1.0.11.106"
        ),
        accounts=[SIPAccountStatus(account_index=0, sip_user_id="7920", registration_status=state)],
        network={"ip_address": "192.0.2.10", "phone_state": "idle", "uptime": "0 days 01:02"},
    ).model_dump()


@pytest.mark.parametrize("registered", [True, False])
def test_the_real_status_reads_as_the_phone_row(registered):
    polled = tasks._phone_poll_fields(_real_status(registered=registered))
    assert polled == {"firmware_version": "1.0.11.106", "sip_registered": registered}


def test_a_failed_read_is_not_a_good_poll():
    failed = {"mac": "00:0b:82:00:00:01", "status": "offline", "error": "ConnectTimeout"}
    assert tasks._phone_poll_fields(failed) is None


def test_the_health_check_records_a_registered_phone(fakes, monkeypatch):
    async def _status(_self, _mac):
        return _real_status(registered=True)

    monkeypatch.setattr(_FakeAdapter, "get_device_status", _status)
    phone = _phone({"web_password": encrypt_credential("pw")})
    phone.sip_registered = False
    fakes.by_state = {"onboarding": [phone]}

    result = tasks.health_check()

    assert result["healthy"] == 1
    assert phone.sip_registered is True
    ((_, update),) = fakes.updates
    assert update["status"] == "online" and update["firmware_version"] == "1.0.11.106"


def test_the_health_check_counts_an_unregistered_phone_as_degraded(fakes, monkeypatch):
    async def _status(_self, _mac):
        return _real_status(registered=False)

    monkeypatch.setattr(_FakeAdapter, "get_device_status", _status)
    phone = _phone({"web_password": encrypt_credential("pw")})
    phone.sip_registered = True
    fakes.by_state = {"onboarding": [phone]}

    result = tasks.health_check()

    assert result["degraded"] == 1 and phone.sip_registered is False


def test_the_health_check_does_not_call_a_failed_read_online(fakes, monkeypatch):
    async def _status(_self, _mac):
        return {"mac": "00:0b:82:00:00:01", "status": "offline", "error": "ConnectTimeout"}

    monkeypatch.setattr(_FakeAdapter, "get_device_status", _status)
    monkeypatch.setattr(tasks, "_should_mark_phone_offline", lambda _p: True)
    monkeypatch.setattr(tasks, "_bump_phone_fail_count", AsyncMock())
    phone = _phone({"web_password": encrypt_credential("pw")})
    fakes.by_state = {"onboarding": [phone]}

    tasks.health_check()

    assert [u.get("status") for _, u in fakes.updates] == ["offline"]


# The real Grandstream adapter answers only for phones added to it (lab, 2026-12-09: the
# GXP2170 registered and in calls was shown offline; every poll read "Phone ... not
# registered").


class _RealishAdapter:
    """GrandstreamAdapter's own phone list: a read of a phone not added is a failed read."""

    built: list = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.phones: dict = {}
        self.added: list = []
        self.built.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        self.phones.clear()
        return False

    def add_phone(self, ip, *, mac="", password=None, acknowledge_plaintext=False):
        self.phones[mac] = (ip, password, acknowledge_plaintext)
        self.added.append((ip, password, acknowledge_plaintext))
        return mac

    async def get_device_status(self, mac):
        if mac not in self.phones:
            return {"mac": mac, "status": "offline", "error": f"Phone {mac} not registered"}
        return _real_status(registered=True)


def _realish(monkeypatch):
    _RealishAdapter.built = []
    monkeypatch.setattr(tasks, "_get_adapter", lambda _vendor, **kw: _RealishAdapter(**kw))


def test_the_health_check_adds_the_phone_before_reading_it(fakes, monkeypatch):
    _realish(monkeypatch)
    phone = _phone({"web_password": encrypt_credential("pw")}, state="managed")
    phone.use_ssl, phone.acknowledge_plaintext = True, False
    fakes.by_state = {"managed": [phone]}

    result = tasks.health_check()

    assert result["healthy"] == 1 and result["offline"] == 0
    assert {d.get("status") for _pid, d in fakes.updates} == {"online"}
    assert _RealishAdapter.built[0].kwargs["phone_use_ssl"] is True


def test_the_phone_sync_adds_the_phone_before_reading_it(fakes, monkeypatch):
    _realish(monkeypatch)
    phone = _phone({"web_password": encrypt_credential("pw")}, state="managed")
    fakes.by_state = {"managed": [phone]}

    tasks.sync_phones()

    assert {d.get("status") for _pid, d in fakes.updates} == {"online"}


def test_a_plain_http_phone_is_polled_with_its_own_opt_in(fakes, monkeypatch):
    _realish(monkeypatch)
    phone = _phone({"web_password": encrypt_credential("pw")}, state="managed")
    phone.use_ssl, phone.acknowledge_plaintext = False, True
    fakes.by_state = {"managed": [phone]}

    tasks.health_check()

    adapter = _RealishAdapter.built[0]
    assert adapter.kwargs["phone_use_ssl"] is False
    assert adapter.added == [("192.0.2.10", "pw", True)]


async def test_the_adapter_logs_in_with_the_saved_username(monkeypatch):
    """It logged in as "admin" whatever login was saved: a failed login every poll for a
    phone saved with another user (the phone locks its admin after five)."""
    from app.adapters.grandstream import adapter as gs_adapter

    built: list = []

    class _Client:
        connected = False

        def __init__(self, host, password, **kwargs):
            built.append((host, password, kwargs.get("username")))

        async def connect(self):
            return True

    monkeypatch.setattr(gs_adapter, "GrandstreamPhoneClient", _Client)
    adapter = gs_adapter.GrandstreamAdapter("192.0.2.10", "ops", "pw")
    key = adapter.add_phone("192.0.2.10", mac="00:0B:82:00:00:01")
    await adapter._get_or_connect(adapter._key(key))
    assert built == [("192.0.2.10", "pw", "ops")]


def test_a_phone_added_without_a_mac_is_found_by_its_key():
    from app.adapters.grandstream.adapter import GrandstreamAdapter

    adapter = GrandstreamAdapter("192.168.10.10", "admin", "pw")
    key = adapter.add_phone("192.168.10.10")
    assert key == "pending:192.168.10.10"
    # Normalizing mangles this one (its hex digits are 12): ed:19:21:68:10:10.
    assert adapter._key(key) == key


def test_the_poll_reads_the_uptime_and_never_writes_0_0_0_0():
    from app.adapters.grandstream.models import PhoneInfo, PhoneStatus

    status = PhoneStatus(info=PhoneInfo(firmware_version="0.0.0.0", uptime=7620)).model_dump()
    polled = tasks._phone_poll_fields(status)
    assert polled["uptime_seconds"] == 7620
    assert "firmware_version" not in polled, "0.0.0.0 is no version"


def test_an_unknown_uptime_is_not_written():
    from app.adapters.grandstream.models import PhoneInfo, PhoneStatus

    polled = tasks._phone_poll_fields(PhoneStatus(info=PhoneInfo(uptime=0)).model_dump())
    assert "uptime_seconds" not in polled
