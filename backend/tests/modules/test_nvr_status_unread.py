# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A recorder no task reads is unknown once its last reading is old, not offline (R13).

R3 stopped an unread NVR's device from flapping: the stale sweep marks it offline 30
minutes after its last read, and the import no longer puts online back. But for a
recorder no task reads at all (an ONVIF one, or one with no stored login) nothing failed:
the health poll never tries it, and only an operator's sync reads it. Its device went
offline as if it had stopped answering. The NVR source now says which recorders a task
reads; the import shows the others "unknown" once their last reading is past the sweep's
window, and the sweep leaves them alone.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from app.core.crypto import encrypt_credential
from app.models.core import Organization, Site
from app.models.devices import Device
from app.modules.base import DeviceSource
from app.modules.cameras.models import NVR
from app.modules.cameras.module import CamerasModule

_LOGIN = encrypt_credential("pw")


def _source() -> Any:
    [source] = CamerasModule().get_device_sources()
    return source


def _row(kind: str | None, *, login: bool = True, seen: timedelta | None = None) -> Any:
    return SimpleNamespace(
        device_type=kind,
        username="admin" if login else None,
        password_encrypted=_LOGIN if login else None,
        status="online",
        last_seen=None if seen is None else datetime.now(UTC) - seen,
    )


@pytest.mark.parametrize(
    ("kind", "login", "read"),
    [
        (None, True, True),  # predates vendor detection: the column default, hikvision
        ("hikvision", True, True),
        ("Hikvision", True, True),
        ("onvif", True, False),
        ("hikvision", False, False),
    ],
)
def test_the_nvr_source_says_which_recorders_a_task_reads(kind, login, read) -> None:
    """Fails on the old source: it said nothing, so every recorder was swept."""
    assert _source().status_read(_row(kind, login=login)) is read


@pytest.mark.parametrize(
    ("vendor", "read"), [("Dahua", False), ("Annke", True), ("House brand", True), (None, True)]
)
def test_a_recorder_the_polls_leave_out_for_its_maker_is_unread(vendor, read) -> None:
    """E1198. Fails on the old source, which went by the type alone: "hikvision" is also the
    type of a recorder saved without one, and the polls no longer read a Dahua."""
    row = _row("hikvision")
    row.vendor = vendor
    assert _source().status_read(row) is read


def test_an_unread_recorder_past_the_window_is_imported_unknown() -> None:
    from app.services.device_sync import DEVICE_STALE_AFTER, _imported_status

    source = _source()
    cutoff = datetime.now(UTC) - DEVICE_STALE_AFTER
    two_hours, a_minute = timedelta(hours=2), timedelta(minutes=1)

    assert _imported_status(_row("onvif", seen=two_hours), source, cutoff) == ("unknown", False)
    assert _imported_status(_row("onvif", seen=None), source, cutoff) == ("unknown", False)
    # Read within the window (an operator's sync): its status is the reading's.
    assert _imported_status(_row("onvif", seen=a_minute), source, cutoff) == ("online", False)
    # Read by the health poll: the import's dated rule and the sweep decide (R3).
    assert _imported_status(_row(None, seen=two_hours), source, cutoff) == ("online", True)


def test_a_source_that_says_nothing_is_read() -> None:
    from app.services.device_sync import DEVICE_STALE_AFTER, _imported_status

    source = DeviceSource(
        model=NVR, device_type="nvr", external_id_prefix="x", status_map={"online": "online"}
    )
    cutoff = datetime.now(UTC) - DEVICE_STALE_AFTER
    row = _row("onvif", seen=timedelta(hours=2))
    assert _imported_status(row, source, cutoff) == ("online", True)


# ---------------------------------------------------------------------------
# Database: the import and the real stale sweep, on committed rows
# ---------------------------------------------------------------------------


async def test_an_unread_recorder_is_unknown_and_the_sweep_leaves_it(monkeypatch) -> None:
    """Fails on the old import and sweep: the ONVIF recorder was imported online and
    swept offline. The recorder the health poll reads still goes offline."""
    import app.tasks.sync as sync_tasks
    from app.db.session import CelerySessionLocal
    from app.services.device_sync import DeviceSyncService

    async def _publish(*_a: Any, **_k: Any) -> None:
        return None

    async def _org(_session: Any, _site_id: Any) -> None:
        return None

    monkeypatch.setattr(sync_tasks, "publish_device_event", _publish)
    monkeypatch.setattr(sync_tasks, "org_id_for_site", _org)

    org_id, site_id = uuid4(), uuid4()
    unread_id, polled_id = uuid4(), uuid4()
    two_hours_ago = datetime.now(UTC) - timedelta(hours=2)
    source = _source()

    async def _import() -> None:
        async with CelerySessionLocal() as db:
            await DeviceSyncService._sync_source_batch(
                db, source, {site_id}, site_id, {site_id: org_id}
            )
            await db.commit()

    async def _statuses() -> dict[Any, Any]:
        async with CelerySessionLocal() as db:
            rows = (
                await db.execute(
                    select(Device.external_id, Device.status).where(
                        Device.external_id.in_([f"nvr:{unread_id}", f"nvr:{polled_id}"])
                    )
                )
            ).all()
        return {ext: str(status) for ext, status in rows}

    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="R13", slug="r13-" + org_id.hex))
        await db.flush()
        db.add(Site(id=site_id, name="R13", slug="r13-" + site_id.hex, organization_id=org_id))
        await db.flush()
        for nvr_id, kind in ((unread_id, "onvif"), (polled_id, "hikvision")):
            db.add(
                NVR(
                    id=nvr_id,
                    organization_id=org_id,
                    site_id=site_id,
                    name=f"nvr-{kind}",
                    ip_address="192.0.2.50",
                    device_type=kind,
                    username="admin",
                    password_encrypted=_LOGIN,
                    status="online",
                    last_seen=two_hours_ago,
                )
            )
        await db.commit()
    try:
        await _import()
        assert await _statuses() == {f"nvr:{unread_id}": "unknown", f"nvr:{polled_id}": "online"}

        await sync_tasks._mark_stale_devices_offline()
        assert await _statuses() == {f"nvr:{unread_id}": "unknown", f"nvr:{polled_id}": "offline"}

        await _import()  # neither comes back: R3's dated rule, and R13's unknown
        assert await _statuses() == {f"nvr:{unread_id}": "unknown", f"nvr:{polled_id}": "offline"}
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(Device).where(
                    Device.external_id.in_([f"nvr:{unread_id}", f"nvr:{polled_id}"])
                )
            )
            await db.execute(delete(NVR).where(NVR.id.in_([unread_id, polled_id])))
            await db.execute(delete(Site).where(Site.id == site_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


async def test_the_recorders_said_read_are_the_ones_the_health_poll_reads(
    db_session: Any,
) -> None:
    """The source's rule and the poll's own selection (``_polled_nvr_ids`` and its login
    check) name the same recorders."""
    from app.tasks.cameras import _polled_nvr_ids

    org = Organization(name="R13b", slug="r13b-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="R13b", slug="r13b-" + uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    rows = []
    for kind, login in (
        ("hikvision", True),
        ("Hikvision", True),
        ("onvif", True),
        ("hikvision", False),
        ("dahua", True),
    ):
        nvr = NVR(
            organization_id=org.id,
            site_id=site.id,
            name=f"nvr-{kind}-{login}",
            ip_address="192.0.2.51",
            device_type=kind,
            username="admin" if login else None,
            password_encrypted=_LOGIN if login else None,
        )
        db_session.add(nvr)
        rows.append(nvr)
    await db_session.flush()

    mine = {nvr.id: nvr for nvr in rows}
    polled = {
        nvr_id
        for nvr_id in await _polled_nvr_ids(db_session, NVR)
        if nvr_id in mine and mine[nvr_id].username and mine[nvr_id].password_encrypted
    }
    said = {nvr.id for nvr in rows if _source().status_read(nvr)}
    assert said == polled
    assert len(said) == 2
