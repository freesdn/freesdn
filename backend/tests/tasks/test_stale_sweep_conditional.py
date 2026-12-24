"""The stale sweep leaves a device a poll made fresh (baseline review B29).

The sweep read device objects, set their status in memory and committed: a poll that
made a device fresh between the read and the write was overwritten with offline, and a
stale-offline change was announced for a device that had just answered.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql.dml import Update

import app.tasks.sync as sync_tasks
from app.db.models import Device, DeviceStatus
from app.db.session import CelerySessionLocal
from app.models.core import Controller, Organization, Site
from app.models.platform_settings import PlatformSetting


class _Result:
    def __init__(self, rows: list[Any]) -> None:
        self.rows = rows

    def all(self) -> list[Any]:
        return list(self.rows)

    def scalars(self) -> _Result:
        return self


class _Session:
    """The sweep's session: one stale device read; ``still_stale`` says whether the
    device is still stale and online when the write comes."""

    def __init__(self, row: Any, *, still_stale: bool) -> None:
        self.row, self.still_stale = row, still_stale
        self.updates: list[str] = []
        self.committed = False

    async def execute(self, statement: Any, *_a: Any, **_kw: Any) -> _Result:
        if isinstance(statement, Update):
            self.updates.append(str(statement.compile(dialect=postgresql.dialect())))
            return _Result([self.row.id] if self.still_stale else [])
        return _Result([self.row])

    async def commit(self) -> None:
        self.committed = True

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        return None


def _stale_row() -> Any:
    return SimpleNamespace(
        id=uuid4(),
        status="online",
        name="sw-1",
        device_type="switch",
        controller_id=uuid4(),
        site_id=uuid4(),
        last_seen=datetime.now(UTC) - timedelta(hours=2),
        standalone=False,
        not_polled=False,
    )


@pytest.fixture
def published(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []

    async def _publish(event_type: Any, **kwargs: Any) -> None:
        seen.append({"type": str(event_type), **kwargs})

    async def _org(_session: Any, _site_id: Any) -> str:
        return "org-1"

    monkeypatch.setattr(sync_tasks, "publish_device_event", _publish)
    monkeypatch.setattr(sync_tasks, "org_id_for_site", _org)
    return seen


async def test_a_device_a_poll_made_fresh_after_the_read_is_not_marked_or_announced(
    monkeypatch: pytest.MonkeyPatch, published: list[dict[str, Any]]
) -> None:
    session = _Session(_stale_row(), still_stale=False)
    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", lambda: session)

    result = await sync_tasks._mark_stale_devices_offline()

    assert published == []
    assert result["devices_marked_offline"] == 0
    [written] = session.updates
    where = written.split("WHERE", 1)[1]
    assert "last_seen <" in where and "status =" in where and "RETURNING" in written


async def test_a_device_still_stale_at_the_write_is_marked_and_announced_once(
    monkeypatch: pytest.MonkeyPatch, published: list[dict[str, Any]]
) -> None:
    row = _stale_row()
    session = _Session(row, still_stale=True)
    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", lambda: session)

    result = await sync_tasks._mark_stale_devices_offline()

    assert result["devices_marked_offline"] == 1
    [change] = published
    assert change["device_id"] == str(row.id)
    assert change["data"]["old_status"] == "online"
    assert change["data"]["new_status"] == DeviceStatus.OFFLINE
    assert change["organization_id"] == "org-1"
    assert session.committed


# ---------------------------------------------------------------------------
# Database: the sweep and a poll on two connections, the poll committing after the
# sweep's read.
# ---------------------------------------------------------------------------


class _ReadThenPoll:
    """The sweep's session; right after its first read a poll commits on its own
    connection."""

    def __init__(self, session: Any, poll: Any) -> None:
        self._session, self._poll, self._polled = session, poll, False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        result = await self._session.execute(*args, **kwargs)
        if not self._polled:
            self._polled = True
            await self._poll()
        return result


async def test_a_poll_committed_between_the_sweeps_read_and_write_wins(
    monkeypatch: pytest.MonkeyPatch, published: list[dict[str, Any]]
) -> None:
    org_id, site_id, device_id = uuid4(), uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="B29", slug="b29-" + org_id.hex))
        await db.flush()
        db.add(Site(id=site_id, name="B29", slug="b29-" + site_id.hex, organization_id=org_id))
        await db.flush()
        db.add(
            Device(
                id=device_id,
                site_id=site_id,
                name="sw-b29",
                external_id="sw-b29",
                device_type="switch",
                status=DeviceStatus.ONLINE,
                last_seen=datetime.now(UTC) - timedelta(hours=2),
            )
        )
        await db.commit()

    async def _poll() -> None:
        async with CelerySessionLocal() as other:
            await other.execute(
                update(Device)
                .where(Device.id == device_id)
                .values(last_seen=datetime.now(UTC), status=DeviceStatus.ONLINE)
            )
            await other.commit()

    @contextlib.asynccontextmanager
    async def _sweep_session() -> AsyncIterator[Any]:
        async with CelerySessionLocal() as session:
            yield _ReadThenPoll(session, _poll)

    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _sweep_session)
    try:
        await sync_tasks._mark_stale_devices_offline()
        async with CelerySessionLocal() as db:
            status = (
                await db.execute(select(Device.status).where(Device.id == device_id))
            ).scalar_one()
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Device).where(Device.id == device_id))
            await db.execute(delete(Site).where(Site.id == site_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()

    assert status == DeviceStatus.ONLINE
    assert [c for c in published if c["device_id"] == str(device_id)] == []


@pytest.fixture
async def adopted(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, published: list[dict[str, Any]]
) -> Any:
    """Stores a device adopted two days ago without a controller, and runs the sweep."""
    org = Organization(name="Alone", slug="alone-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="Alone", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.commit()
    then = datetime.now(UTC) - timedelta(days=2)

    @contextlib.asynccontextmanager
    async def _session() -> AsyncIterator[Any]:
        yield db_session

    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _session)

    async def _swept(**fields: Any) -> str:
        device = Device(
            **{
                "site_id": site.id,
                "name": "d",
                "device_type": "camera",
                "status": DeviceStatus.ONLINE,
                "is_adopted": True,
                "adopted_at": then,
                "last_seen": then,
                **fields,
            }
        )
        db_session.add(device)
        await db_session.commit()
        await sync_tasks._mark_stale_devices_offline()
        status: str = await db_session.scalar(select(Device.status).where(Device.id == device.id))
        return status

    _swept.site_id = site.id  # type: ignore[attr-defined]
    return _swept


@pytest.mark.parametrize("kind", ["camera", "voip_phone", "firewall", "switch", "printer"])
async def test_a_device_nothing_looks_at_becomes_unknown(
    adopted: Any, published: list[dict[str, Any]], kind: str
) -> None:
    """Review of the second round, point 6: a camera, phone or firewall adopted without a
    controller stayed online for good, and any other device was called offline although
    nobody had looked. Nobody is alarmed by it (review of the fourth round, point 4)."""
    assert await adopted(device_type=kind) == "unknown"

    assert [c for c in published if c["data"]["name"] == "d"] == []


async def test_a_device_a_poll_stopped_reading_is_offline(
    adopted: Any, db_session: Any, published: list[dict[str, Any]]
) -> None:
    """Review of the second round, point 6: something read it, and does not any more. The
    first sweep after an upgrade says so as well: it kept this from the operator to keep
    quiet about devices without a controller (review of the fourth round, point 5)."""
    seen = datetime.now(UTC) - timedelta(minutes=40)
    await db_session.execute(delete(PlatformSetting))  # as on the first sweep

    assert await adopted(device_type="switch", external_id="sw:1", last_seen=seen) == "offline"
    assert [c["data"]["new_status"] for c in published if c["data"]["name"] == "d"] == ["offline"]


@pytest.mark.parametrize(
    ("switches", "reads"),
    [({}, "offline"), ({"sync_enabled": False}, "unknown"), ({"is_active": False}, "unknown")],
    ids=["polled", "auto-sync-off", "controller-off"],
)
async def test_a_device_of_a_controller_that_is_not_polled_is_not_called_offline(
    adopted: Any,
    db_session: Any,
    published: list[dict[str, Any]],
    switches: dict[str, bool],
    reads: str,
) -> None:
    """E1240: Auto sync switched off, and thirty minutes after the last sync every device of
    the controller was offline, with an event for each that an alert rule could act on."""
    controller = Controller(
        site_id=adopted.site_id,
        name="c",
        controller_type="omada",
        host="192.0.2.10",
        port=443,
        **switches,
    )
    db_session.add(controller)
    await db_session.commit()
    seen = datetime.now(UTC) - timedelta(minutes=40)
    of_it = {"controller_id": controller.id, "external_id": uuid4().hex, "last_seen": seen}

    assert await adopted(device_type="switch", **of_it) == reads

    told = [c["data"]["new_status"] for c in published if c["data"]["name"] == "d"]
    assert told == ([] if switches else ["offline"])


async def test_a_modules_own_row_is_left_to_the_module(adopted: Any) -> None:
    """As before: the camera module writes the status of the rows it imported."""
    assert await adopted(external_id="camera:1") == "online"


async def test_a_device_adopted_a_moment_ago_is_still_online(adopted: Any) -> None:
    """E550 stays: the operator adopted what a scan had just found."""
    now = datetime.now(UTC)

    assert await adopted(adopted_at=now, last_seen=now) == "online"
