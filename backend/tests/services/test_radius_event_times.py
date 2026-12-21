# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""802.1X auth events keep their time, as a timezone-aware datetime.

Omada gives an event's time in epoch milliseconds, and the adapter passed the number
on to ``Dot1xAuthEvent.timestamp``, a timezone-aware column: the flush failed, and the
sync shares one transaction across controllers, so the rest of the cycle failed too
(OM-2, piece OM). The sync now turns each time into a UTC datetime, and
each controller's sync has its own savepoint.

The real service and the real Omada adapter run against rows in PostgreSQL; only the
adapter's connection and its event read are replaced.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.omada.adapter import OmadaAdapter
from app.core.crypto import encrypt_credential
from app.models.core import Controller, Organization, Site
from app.models.radius import Dot1xAuthEvent
from app.services.radius import RadiusProfileService, _event_time

AT = datetime(2026, 12, 13, 10, 0, tzinfo=UTC)


async def _omada(db: AsyncSession, host: str = "192.0.2.12") -> Controller:
    org = Organization(id=uuid4(), name="802.1X times", slug="dot1x-t-" + uuid4().hex[:10])
    db.add(org)
    await db.flush()
    site = Site(id=uuid4(), organization_id=org.id, name="Office", slug="o-" + uuid4().hex[:8])
    db.add(site)
    await db.flush()
    controller = Controller(
        id=uuid4(),
        site_id=site.id,
        name="Omada 802.1X times",
        controller_type="omada",
        host=host,
        port=8043,
        use_ssl=True,
        verify_ssl=False,
        config={"username": "dot1x-times", "password": encrypt_credential("not-a-secret")},
    )
    db.add(controller)
    await db.flush()
    return controller


async def test_event_times_in_milliseconds_reach_the_database(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    controller = await _omada(db_session)
    stamp = int(AT.timestamp())
    times = [stamp * 1000, stamp, str(stamp * 1000), "2026-12-13T10:00:00Z"]

    async def _connect(self: OmadaAdapter) -> bool:
        return True

    async def _disconnect(self: OmadaAdapter) -> None:
        return None

    async def _events(self: OmadaAdapter, limit: int = 100) -> list[dict[str, Any]]:
        return [
            {"client_mac": f"02:00:00:00:00:0{n}", "auth_result": "success", "timestamp": t}
            for n, t in enumerate(times)
        ]

    monkeypatch.setattr(OmadaAdapter, "connect", _connect)
    monkeypatch.setattr(OmadaAdapter, "disconnect", _disconnect)
    monkeypatch.setattr(OmadaAdapter, "get_dot1x_auth_events", _events)

    outcome = await RadiusProfileService(db_session).sync_auth_events(controller.id)

    assert outcome["synced"] == 4
    rows = (
        await db_session.execute(
            select(Dot1xAuthEvent.timestamp).where(Dot1xAuthEvent.controller_id == controller.id)
        )
    ).scalars()
    assert sorted(rows) == [AT] * 4


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (AT.replace(tzinfo=None), AT),
        (AT, AT),
        ("2026-12-13T10:00:00", AT),
        (int(AT.timestamp()) * 1000 + 0.0, AT),
        (int(AT.timestamp()) * 1000 + 0.5, AT + timedelta(microseconds=500)),
        ("2026-12-13T12:00:00+02:00", AT),
        (AT.astimezone(timezone(timedelta(hours=-5))), AT),
        ("2026-12-13t10:00:00z", AT),
    ],
    ids=[
        "a naive datetime",
        "an aware one",
        "ISO text without a zone",
        "milliseconds as float",
        "milliseconds with a fraction",
        "ISO text with an offset",
        "a datetime with an offset",
        "a lowercase z",
    ],
)
def test_an_event_time_is_read_as_utc(given: Any, expected: datetime) -> None:
    """The instant, and given in UTC."""
    got = _event_time(given)
    assert got == expected
    assert got.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "given",
    [
        None,
        "",
        "yesterday",
        True,
        10**30,
        {"t": 1},
        "\u00b2",  # a digit to str.isdigit, not to int
        "1" * 5000,  # too long for int() and for the column's range
        10**400,  # too large for a float
        float("nan"),
        "Z" * 1000,  # text too long to read
        "2026-12-13T10:00:00ZZ",  # only a final Z is UTC
        "9999-12-31T23:59:59-14:00",  # past the range once in UTC
    ],
)
def test_an_event_time_that_cannot_be_read_is_the_time_of_the_sync(given: Any) -> None:
    before = datetime.now(UTC)
    assert before <= _event_time(given) <= datetime.now(UTC)


async def test_a_controller_whose_rows_fail_is_rolled_back_alone(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """through PostgreSQL, the second of three
    controllers gives a row the database refuses (a client MAC longer than its column);
    the task's per-controller step rolls back that controller alone, and the first and
    the third keep their rows in the same session."""
    from sqlalchemy.exc import DBAPIError

    from app.tasks.radius import _sync_one

    first, refused, third = [await _omada(db_session, f"192.0.2.{n}") for n in (21, 22, 23)]
    macs = {
        "192.0.2.21": "02:00:00:00:00:01",
        "192.0.2.22": "02:00:00:00:00:02:ff:ff",
        "192.0.2.23": "02:00:00:00:00:03",
    }
    stamp = int(AT.timestamp()) * 1000

    async def _connect(self: OmadaAdapter) -> bool:
        return True

    async def _disconnect(self: OmadaAdapter) -> None:
        return None

    async def _events(self: OmadaAdapter, limit: int = 100) -> list[dict[str, Any]]:
        mac = macs[self.host]
        return [{"client_mac": mac, "auth_result": "success", "timestamp": stamp}]

    monkeypatch.setattr(OmadaAdapter, "connect", _connect)
    monkeypatch.setattr(OmadaAdapter, "disconnect", _disconnect)
    monkeypatch.setattr(OmadaAdapter, "get_dot1x_auth_events", _events)

    outcomes = {}
    for controller in (first, refused, third):
        try:
            outcomes[controller.id] = await _sync_one(db_session, controller.id)
        except DBAPIError:
            outcomes[controller.id] = "refused"
    await db_session.flush()

    assert outcomes[refused.id] == "refused"
    assert outcomes[first.id]["synced"] == outcomes[third.id]["synced"] == 1
    kept = (
        await db_session.execute(
            select(Dot1xAuthEvent.controller_id).where(
                Dot1xAuthEvent.controller_id.in_([first.id, refused.id, third.id])
            )
        )
    ).scalars()
    assert sorted(map(str, kept)) == sorted([str(first.id), str(third.id)])
