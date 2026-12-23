# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A bulk operation says how each device went, and why one failed.

The job row stores each device's status and reason, but the reply carried counts
only: a bulk reboot across the lab firewalls answered "devices_failed: 1" and
nothing said which box or why (fsdn-lab, 2026-12-10). One job's reply (and a new
job's) now carries ``device_results`` with each device's current name; the list
leaves it out. A reason goes straight onto the page, so it is one line, capped, and
hidden whole when it may hold a credential. Real PostgreSQL: the names come through
the tenant filter.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio

from app.api.v1.endpoints import enterprise as ep
from app.models.core import Organization, Site
from app.models.devices import Device


@pytest_asyncio.fixture
async def world(db_session):
    orgs = [Organization(name=f"bulk results {i}", slug=uuid4().hex) for i in range(2)]
    db_session.add_all(orgs)
    await db_session.flush()
    sites = [Site(name=f"s{i}", slug=uuid4().hex, organization_id=o.id) for i, o in enumerate(orgs)]
    db_session.add_all(sites)
    await db_session.flush()

    def device(name: str, site: Site, mac: str, *, deleted: bool = False) -> Device:
        return Device(
            name=name,
            site_id=site.id,
            device_type="firewall",
            mac_address=mac,
            status="online",
            deleted_at=datetime.now(UTC) if deleted else None,
        )

    mine, gone, theirs = (
        device("lab-chr", sites[0], "aa:bb:cc:00:01:01"),
        device("old-box", sites[0], "aa:bb:cc:00:01:02", deleted=True),
        device("not-yours", sites[1], "aa:bb:cc:00:01:03"),
    )
    db_session.add_all([mine, gone, theirs])
    await db_session.flush()
    user = SimpleNamespace(organization_id=orgs[0].id, role="admin", is_superuser=False)
    return SimpleNamespace(user=user, mine=mine, gone=gone, theirs=theirs)


def _job(rows: list) -> SimpleNamespace:
    return SimpleNamespace(device_results=rows)


async def test_each_device_has_its_status_reason_and_name(db_session, world) -> None:
    job = _job(
        [
            {"device_id": str(world.mine.id), "status": "success", "duration_ms": 812},
            {
                "device_id": str(world.gone.id),
                "status": "failed",
                "error": "pfSense connection error: All connection attempts failed",
            },
            {"device_id": str(world.theirs.id), "status": "skipped"},
        ]
    )
    results = await ep._bulk_device_results(db_session, job, world.user)
    assert [(r.device_name, r.status, r.error, r.duration_ms) for r in results] == [
        ("lab-chr", "success", None, 812),
        (None, "failed", "pfSense connection error: All connection attempts failed", None),
        (None, "skipped", None, None),
    ]
    assert [r.device_id for r in results] == [
        str(world.mine.id),
        str(world.gone.id),
        str(world.theirs.id),
    ]


async def test_odd_rows_are_kept_without_a_name(db_session, world) -> None:
    job = _job([{"device_id": "not-a-uuid", "status": "failed", "duration_ms": "7"}, "junk"])
    results = await ep._bulk_device_results(db_session, job, world.user)
    assert [(r.device_id, r.device_name, r.duration_ms) for r in results] == [
        ("not-a-uuid", None, None)
    ]


def test_a_reason_that_may_hold_a_credential_is_hidden_whole() -> None:
    for error in (
        "POST https://admin:hunter2@10.250.0.12/api failed",
        "device answered {'password': 'hunter2'}",
        "token=abc123 refused",
    ):
        assert ep._bulk_reason(error) == ep._HIDDEN_REASON, error


def test_a_reason_is_one_short_line() -> None:
    assert ep._bulk_reason("  refused\n  by   the device\t") == "refused by the device"
    long = ep._bulk_reason("x" * 1000)
    assert long is not None and len(long) == ep._REASON_MAX and long.endswith("...")
    assert ep._bulk_reason(None) is None and ep._bulk_reason("") is None


def test_the_records_only_refusal_reaches_the_page_whole() -> None:
    """A 300-character cap cut it before "Firewall > Orchestration" (lab, 2026-12-10)."""
    from app.services.device_writes import full_config_push_refusal

    refusal = full_config_push_refusal(
        type("PfSenseAdapter", (), {})(), "Bulk config push", records_only=True
    )
    assert refusal is not None and ep._bulk_reason(refusal) == refusal


def test_the_reply_carries_the_results_only_when_given() -> None:
    job = SimpleNamespace(
        id=uuid4(),
        operation="reboot",
        status="failed",
        devices_total=1,
        devices_completed=0,
        devices_failed=1,
        devices_skipped=0,
        current_stage=0,
        created_at=datetime.now(UTC),
    )
    assert ep._bulk_op_response(job).device_results is None
    assert ep._bulk_op_response(job, []).device_results == []


@pytest.mark.parametrize(("stored", "started", "told"), [(0, False, 0), (0, True, 1), (1, True, 2)])
def test_the_stage_is_told_as_it_is_counted(stored: int, started: bool, told: int) -> None:
    """E500: stored from 0, the first stage read "-" and the second "Stage 1"."""
    now = datetime.now(UTC)
    job = SimpleNamespace(
        id=uuid4(),
        operation="reboot",
        status="running" if started else "pending",
        devices_total=4,
        devices_completed=0,
        devices_failed=0,
        devices_skipped=0,
        current_stage=stored,
        created_at=now,
        started_at=now if started else None,
    )

    assert ep._bulk_op_response(job).current_stage == told


def test_the_api_reference_does_not_promise_a_rollback() -> None:
    """E501: a job over its failure limit stops; what was done to a device stays."""
    from app.schemas.enterprise import RolloutStrategy

    said = (ep.create_bulk_operation.__doc__ or "").lower()
    option = RolloutStrategy.model_json_schema()["properties"]["rollback_on_failure"]

    assert "automatic rollback" not in said and "nothing is rolled back" in " ".join(said.split())
    assert "Nothing is rolled back" in option.get("description", "")
