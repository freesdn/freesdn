# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A push discarded before it was sent does not hold a tunnel's teardown.

A tunnel's teardown takes every push that may have reached its gateway from the staging
ledger: made, sent, unknown, or discarded. A discarded row said nothing of whether it
had been sent, so an OpenVPN push discarded while still pending (it made nothing and
recorded no id) read as an unnamed push that may have reached the gateway, and the
teardown stayed refused for good (gate 10, tracked Medium). The discard now records the
status it ended (``discarded_from``); the ledger skips one discarded from pending. A row
discarded before that was recorded (NULL) is read as before.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest_asyncio
from sqlalchemy import select

from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_staging import AdapterStagingService
from app.services.vpn_orchestration import _may_have_reached


@pytest_asyncio.fixture
async def scope(db_session):
    org = Organization(name="unsent-discard", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="opnsense", host="127.0.0.1", port=443
    )
    db_session.add(ctrl)
    await db_session.commit()
    return SimpleNamespace(org=org, site=site, ctrl=ctrl)


def _push(scope, target: str, status: str, discarded_from: str | None = None):
    return AdapterPendingChange(
        organization_id=scope.org.id,
        site_id=scope.site.id,
        controller_id=scope.ctrl.id,
        feature="direct.vpn.s2s.push",
        operation="update",
        target_id=target,
        payload={"side": "a"},
        status=status,
        discarded_from=discarded_from,
    )


async def test_a_discard_records_the_status_it_ended(db_session, scope) -> None:
    row = _push(scope, str(uuid4()), "pending")
    db_session.add(row)
    await db_session.commit()

    done = await AdapterStagingService(db_session).discard(row.id, organization_id=scope.org.id)

    assert (done.status, done.discarded_from) == ("discarded", "pending")


async def test_a_forced_discard_of_an_applying_row_records_applying(db_session, scope) -> None:
    row = _push(scope, str(uuid4()), "applying")
    db_session.add(row)
    await db_session.commit()

    done = await AdapterStagingService(db_session).discard(
        row.id, organization_id=scope.org.id, force=True
    )

    assert (done.status, done.discarded_from) == ("discarded", "applying")


async def test_the_ledger_skips_only_a_push_discarded_before_it_was_sent(db_session, scope) -> None:
    target = str(uuid4())
    rows = {
        "never sent": _push(scope, target, "discarded", "pending"),
        "discarded in flight": _push(scope, target, "discarded", "applying"),
        "discarded, unknown outcome": _push(scope, target, "discarded", "reconciliation_required"),
        "discarded before it was recorded": _push(scope, target, "discarded", None),
        "applied": _push(scope, target, "applied"),
        "pending": _push(scope, target, "pending"),
        "failed": _push(scope, target, "failed"),
    }
    db_session.add_all(rows.values())
    await db_session.commit()

    found = set(
        (
            await db_session.execute(
                select(AdapterPendingChange.id).where(
                    AdapterPendingChange.target_id == target,
                    _may_have_reached(AdapterPendingChange),
                )
            )
        ).scalars()
    )

    reached = {name for name, row in rows.items() if row.id in found}
    assert reached == {
        "discarded in flight",
        "discarded, unknown outcome",
        "discarded before it was recorded",
        "applied",
    }
