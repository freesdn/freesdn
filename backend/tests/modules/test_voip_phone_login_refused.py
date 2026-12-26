# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A phone that refuses its saved login is not asked with it again and again (E1497).

A Grandstream phone locks its admin after five refused logins. The health check brought
one every five minutes and an open phone page one every five seconds, for as long as the
phone had another password than the saved one: after a factory reset, always. The phone
was then shown offline, and its operator was locked out.

Also: one phone whose saved password cannot be read any more does not end the poll of the
others (E1501), and a reset or restart the phone said nothing to is neither done nor
refused (E1505). The phone here is its web server's answers; nothing is contacted.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.runtime_flags as rf
from app.adapters.exceptions import leaves_outcome_unknown
from app.core.crypto import decrypt_credential, encrypt_credential
from app.db.session import CelerySessionLocal
from app.models.core import Organization, Site
from app.models.security_audit import AuditLogRecord
from app.modules.voip import tasks
from app.modules.voip.models import Phone
from app.modules.voip.service import VoIPError, VoIPService, merge_settings

TOKEN = "tok"
LONG_AGO = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)


class _Reply:
    """An aiohttp answer: awaited, or entered."""

    content_type = "application/json"
    status = 200

    def __init__(self, body: Any) -> None:
        self._body = body

    def __await__(self) -> Iterator[Any]:
        return asyncio.sleep(0, self).__await__()

    async def __aenter__(self) -> _Reply:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def json(self, **_kwargs: Any) -> Any:
        return self._body

    async def text(self) -> str:
        return json.dumps(self._body)


class _Phone:
    """A phone's web server as the client's HTTP session: it takes one password."""

    closed = False
    cookie_jar = SimpleNamespace(clear=lambda: None)

    def __init__(self) -> None:
        self.password = "right"
        self.refused = self.taken = 0
        self.operation: Any = {"response": "success"}
        self.while_refusing: Any = None

    def post(self, url: str, *, data: Any = None, **_kwargs: Any) -> Any:
        if url.endswith("/cgi-bin/access"):
            return _Reply({"response": "success", "body": TOKEN})
        if not url.endswith("/cgi-bin/dologin"):
            return _Reply({"response": "success"})
        if data["password"] == hashlib.sha256((self.password + TOKEN).encode()).hexdigest():
            self.taken += 1
            return _Reply({"response": "success", "body": {"sid": "s", "role": "admin"}})
        self.refused += 1
        return self._refusal()

    def _refusal(self) -> Any:
        phone = self

        class _Refusal(_Reply):
            async def __aenter__(self) -> _Reply:
                if phone.while_refusing is not None:
                    await phone.while_refusing()
                return self

        return _Refusal({"response": "error", "body": "wrong4"})

    def request(self, _method: str, url: str, **_kwargs: Any) -> Any:
        if url.endswith("/cgi-bin/api-sys_operation"):
            if isinstance(self.operation, Exception):
                raise self.operation
            return _Reply(self.operation)
        return _Reply({"response": "success", "body": ""})

    async def close(self) -> None:
        return None


@pytest.fixture
def phone(monkeypatch: pytest.MonkeyPatch) -> _Phone:
    fake = _Phone()

    async def _turn(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(
        "app.adapters.grandstream.client.build_aiohttp_session", lambda **_kwargs: fake
    )
    monkeypatch.setattr("app.modules.voip.service.take_device_turn", _turn)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    return fake


def _row(site_id: UUID, **fields: Any) -> Phone:
    values: dict[str, Any] = {
        "name": "desk",
        "ip_address": "192.0.2.77",
        "mac_address": "00:0b:82:aa:bb:01",
        "vendor": "grandstream",
        "status": "offline",
        "lifecycle_state": "managed",
        "sip_registered": True,
        "last_seen": LONG_AGO,
        "settings": {"web_username": "admin", "web_password": encrypt_credential("old")},
        "tags": [],
    }
    return Phone(site_id=site_id, **{**values, **fields})


def _in_db(work: Any) -> Any:
    async def _run() -> Any:
        async with CelerySessionLocal() as db:
            result = await work(db)
            await db.commit()
            return result

    return asyncio.run(_run())


@pytest.fixture
def site() -> Iterator[UUID]:
    """A committed site: the tasks open their own sessions."""
    org_id, site_id = uuid4(), uuid4()

    async def _create(db: AsyncSession) -> None:
        db.add(Organization(id=org_id, name="E1497", slug="e1497-" + org_id.hex))
        await db.flush()
        db.add(Site(id=site_id, name="s", slug="e1497-" + site_id.hex, organization_id=org_id))

    async def _drop(db: AsyncSession) -> None:
        await db.execute(delete(Phone).where(Phone.site_id == site_id))
        await db.execute(delete(Site).where(Site.id == site_id))
        await db.execute(delete(Organization).where(Organization.id == org_id))

    _in_db(_create)
    try:
        yield site_id
    finally:
        _in_db(_drop)


def _saved(site_id: UUID, **fields: Any) -> UUID:
    async def _add(db: AsyncSession) -> UUID:
        row = _row(site_id, **fields)
        db.add(row)
        await db.flush()
        return row.id

    return _in_db(_add)


def _stored(phone_id: UUID) -> Phone:
    async def _read(db: AsyncSession) -> Phone:
        return (await db.execute(select(Phone).where(Phone.id == phone_id))).scalar_one()

    return _in_db(_read)


def _save_login(phone_id: UUID, password: str) -> None:
    _in_db(lambda db: VoIPService(db).save_phone_credentials(phone_id, "admin", password))


def _an_hour_passes(phone_id: UUID) -> None:
    async def _age(db: AsyncSession) -> None:
        row = await db.get(Phone, phone_id)
        then = datetime.now(UTC) - timedelta(minutes=61)
        await merge_settings(db, row, {"login_refused_at": then.isoformat()})

    _in_db(_age)


@pytest.mark.parametrize("poll", [tasks.health_check, tasks.sync_phones])
def test_a_refused_login_is_not_sent_again_until_another_is_saved(phone, site, poll) -> None:
    phone_id = _saved(site)

    runs = [poll(str(site)) for _ in range(3)]

    assert phone.refused == 1
    assert [run["login_refused"] for run in runs] == [1, 1, 1]
    row = _stored(phone_id)
    assert datetime.now(UTC) - datetime.fromisoformat(row.settings["login_refused_at"]) < (
        timedelta(minutes=5)
    )
    # It answered: it is there, whatever it thinks of the password.
    assert row.status == "online" and row.last_seen > LONG_AGO
    assert row.sip_registered is True, "nothing was read about the account"

    _save_login(phone_id, "right")
    poll(str(site))

    assert (phone.refused, phone.taken) == (1, 1)
    assert "login_refused_at" not in _stored(phone_id).settings


def test_a_refused_login_is_tried_again_after_an_hour(phone, site) -> None:
    """The phone may have been given the saved password meanwhile."""
    phone_id = _saved(site)
    tasks.health_check(str(site))
    tasks.health_check(str(site))
    assert phone.refused == 1

    _an_hour_passes(phone_id)
    tasks.health_check(str(site))
    tasks.health_check(str(site))
    assert phone.refused == 2

    _an_hour_passes(phone_id)
    phone.password = "old"
    tasks.health_check(str(site))
    assert (phone.refused, phone.taken) == (2, 1)
    assert "login_refused_at" not in _stored(phone_id).settings


def test_a_login_saved_while_the_old_one_was_refused_is_not_held_back(phone, site) -> None:
    phone_id = _saved(site)
    tasks.health_check(str(site))
    assert "login_refused_at" in _stored(phone_id).settings
    _an_hour_passes(phone_id)

    async def _saves() -> None:
        async with CelerySessionLocal() as db:
            await VoIPService(db).save_phone_credentials(phone_id, "admin", "right")

    phone.while_refusing = _saves
    tasks.health_check(str(site))
    assert "login_refused_at" not in _stored(phone_id).settings

    tasks.health_check(str(site))
    assert (phone.refused, phone.taken) == (2, 1)


def test_a_phone_that_does_not_answer_is_no_refused_login(phone, site, monkeypatch) -> None:
    """The adapter answered both as "offline", so its breaker never heard of either."""
    from app.core.device_breaker import phone_breaker, phone_key

    phone_id = _saved(site)
    asked: list[str] = []

    def _away(url: str, **_kwargs: Any) -> Any:
        asked.append(url)
        raise TimeoutError

    monkeypatch.setattr(phone, "post", _away)
    for _ in range(4):
        tasks.health_check(str(site))

    assert len(asked) == 2 and phone_breaker.peek(phone_key(phone_id)) == "open"
    row = _stored(phone_id)
    assert row.status == "offline" and "login_refused_at" not in row.settings


def test_one_unreadable_password_does_not_end_the_poll_of_the_others(phone, site) -> None:
    """E1501: a password stored with another key raised, and no phone was polled."""
    other_key = Fernet(Fernet.generate_key()).encrypt(b"a password").decode()
    broken = _saved(site, name="a", settings={"web_password": other_key})
    fine = _saved(
        site,
        name="b",
        ip_address="192.0.2.78",
        mac_address="00:0b:82:aa:bb:02",
        settings={"web_password": encrypt_credential("right")},
    )

    for poll in (tasks.health_check, tasks.sync_phones):
        run = poll(str(site))
        assert (run["total"], run["no_credentials"]) == (2, 1)

    assert phone.taken == 2 and _stored(fine).status == "online"
    row = _stored(broken)
    assert (row.status, row.last_seen) == ("offline", LONG_AGO), "nothing is known of it"
    assert "cannot be read" not in str(tasks.reboot_phone(str(fine)))
    assert "can be read" in tasks.reboot_phone(str(broken))["reason"]


# ── a page, a restart and a factory reset ─────────────────


async def _one_phone(db: AsyncSession, **fields: Any) -> Phone:
    org = Organization(name="E1497", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.flush()
    row = _row(site.id, **fields)
    db.add(row)
    await db.commit()
    return row


async def test_an_open_phone_page_does_not_lock_the_phone(db_session, phone) -> None:
    """It reads the phone's lines every five seconds."""
    row = await _one_phone(db_session)

    for _ in range(4):
        with pytest.raises(VoIPError, match="refused its saved admin credentials"):
            await VoIPService(db_session).get_phone_live_status(row.id)

    assert phone.refused == 1


async def test_an_unreadable_password_is_said_to_the_operator(db_session, phone) -> None:
    other_key = Fernet(Fernet.generate_key()).encrypt(b"a password").decode()
    row = await _one_phone(db_session, settings={"web_password": other_key})

    with pytest.raises(VoIPError, match="save them on the phone again"):
        await VoIPService(db_session).reboot_phone(row.id)


async def _login_of(db: AsyncSession, row: Phone) -> str | None:
    kept = await db.scalar(select(Phone.settings).where(Phone.id == row.id))
    return decrypt_credential(kept["web_password"]) if "web_password" in kept else None


async def test_a_factory_reset_takes_the_saved_login_with_it(db_session, phone) -> None:
    """The phone no longer has that password."""
    row = await _one_phone(
        db_session, settings={"web_password": encrypt_credential("right"), "kept": 1}
    )

    done = await VoIPService(db_session).factory_reset_phone(row.id)

    assert done["status"] == "success"
    assert await _login_of(db_session, row) is None
    assert row.settings == {"kept": 1}


@pytest.mark.parametrize("command", ["factory_reset_phone", "reboot_phone"])
async def test_a_command_the_phone_refused_was_not_carried_out(db_session, phone, command) -> None:
    """E1505: whatever the phone answered counted as done."""
    phone.operation = {"response": "error", "body": "no right"}
    row = await _one_phone(db_session, settings={"web_password": encrypt_credential("right")})

    done = await getattr(VoIPService(db_session), command)(row.id)

    assert done["status"] == "failed" and row.last_reboot is None
    assert await _login_of(db_session, row) == "right"


@pytest.mark.parametrize("answer", [TimeoutError(), "<html>please log in</html>"])
@pytest.mark.parametrize("command", ["factory_reset_phone", "reboot_phone"])
async def test_a_command_without_a_clear_answer_is_not_known(
    db_session, phone, command, answer
) -> None:
    """E1505: a timeout was a success. The phone keeps its password if it did nothing, and
    the command is on record in case it did."""
    phone.operation = answer
    row = await _one_phone(db_session, settings={"web_password": encrypt_credential("right")})

    with pytest.raises(VoIPError, match="not known whether the phone took") as unknown:
        await getattr(VoIPService(db_session), command)(row.id)

    assert leaves_outcome_unknown(unknown.value), "the API says so, not that it was refused"
    assert row.last_reboot is None
    assert await _login_of(db_session, row) == "right"
    kept = (
        await db_session.execute(
            select(AuditLogRecord).where(AuditLogRecord.resource_id == str(row.id))
        )
    ).scalars()
    assert [record.action for record in kept] == [
        "device_action:" + command.removesuffix("_phone")
    ]
