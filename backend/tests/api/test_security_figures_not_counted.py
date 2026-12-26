# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A security figure nobody counted is null, not 0.

Failed sign-ins and blocked addresses belong to no organization, so only a super
administrator gets them. An organization administrator read "0 failed sign-ins" on the
Analytics, Security and Logs pages, and on the first so did everybody when the query
failed. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.analytics import get_enterprise_analytics
from app.core.dependencies import CurrentUser
from app.models.core import Site, User
from app.models.devices import Device
from app.models.security_audit import (
    FailedLoginRecord,
    IPBlockRecord,
    SecurityAnomalyRecord,
    SecurityEventRecord,
)
from app.schemas.security_audit import ComplianceReportResponse
from app.services.security_audit import PersistentSecurityAuditService as Svc
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    sign_in_as,
    use_session,
)

#: An organization whose one device is online and idle. Without a device there is no score.
FULL_CREDIT = 100


async def _rated_organization(db_session) -> Any:
    org = await organization(db_session)
    now = datetime.now(UTC)
    site = Site(organization_id=org.id, name="Main", slug=f"main-{uuid4().hex[:8]}")
    db_session.add(site)
    db_session.add(
        Device(
            site=site,
            name="idle",
            device_type="switch",
            status="online",
            cpu_usage_percent=0.0,
            memory_usage_percent=0.0,
            cpu_measured_at=now,
            memory_measured_at=now,
        )
    )
    await db_session.flush()
    return org


async def _overview(db_session, org: Any, role: str) -> dict[str, Any]:
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role=role), permissions=["analytics:read"]
    )
    return await get_enterprise_analytics(hours=24, site_id=None, session=db_session, user=user)


async def _attack(db_session) -> None:
    for _ in range(20):
        await Svc.record_failed_login(db_session, username="nobody", ip_address=fresh_address())
    await Svc.block_ip(db_session, ip_address=fresh_address(), reason="manual")


async def test_only_a_super_administrator_gets_the_numbers_of_the_platform(db_session) -> None:
    org = await _rated_organization(db_session)
    before = (await _overview(db_session, org, "super_admin"))["security"]
    await _attack(db_session)

    platform = await _overview(db_session, org, "super_admin")
    own = await _overview(db_session, org, "org_admin")

    assert platform["security"]["failed_logins_window"] == before["failed_logins_window"] + 20
    assert platform["security"]["active_ip_blocks"] == before["active_ip_blocks"] + 1
    assert platform["health_score"] == FULL_CREDIT - 10
    assert own["security"] == {
        "failed_logins_window": None,
        "active_ip_blocks": None,
        "unresolved_anomalies": 0,
        "total_security_events": 0,
    }
    assert own["health_score"] == FULL_CREDIT, "nobody loses points for what they cannot see"


@pytest.mark.parametrize("role", ["super_admin", "org_admin"])
@pytest.mark.parametrize(
    ("model", "figure"),
    [
        (FailedLoginRecord, "failed_logins_window"),
        (IPBlockRecord, "active_ip_blocks"),
        (SecurityAnomalyRecord, "unresolved_anomalies"),
        (SecurityEventRecord, "total_security_events"),
    ],
)
async def test_a_query_that_fails_costs_its_own_number_only(
    db_session, role: str, model: Any, figure: str
) -> None:
    """The error also ended the transaction, so the rest of the page failed with it."""
    org = await _rated_organization(db_session)
    await _attack(db_session)
    table = model.__table__
    await db_session.execute(text(f"ALTER TABLE {table.schema}.{table.name} RENAME TO moved_away"))

    data = await _overview(db_session, org, role)

    unknown = {figure}
    if role == "org_admin":
        unknown |= {"failed_logins_window", "active_ip_blocks"}
    assert {name for name, number in data["security"].items() if number is None} == unknown
    if "failed_logins_window" in unknown:
        assert data["health_score"] == FULL_CREDIT


PAGES = pytest.mark.parametrize(
    ("path", "failed", "blocked"),
    [
        ("/api/v1/security/summary", "failed_logins", "blocked_ips"),
        ("/api/v1/logs/health", "failed_logins_24h", "active_ip_blocks"),
    ],
)


async def _page(db_session, org: Any, monkeypatch: Any, role: str, path: str) -> dict[str, Any]:
    use_session(db_session, monkeypatch)
    sign_in_as(await account(db_session, org, role), monkeypatch, "audit:read")
    async with client_from(fresh_address()) as client:
        answer = await client.get(path)
    assert answer.status_code == 200, answer.text
    return answer.json()


@PAGES
async def test_the_other_pages_do_not_say_0_either(
    db_session, monkeypatch: pytest.MonkeyPatch, path: str, failed: str, blocked: str
) -> None:
    org = await organization(db_session)
    before = await _page(db_session, org, monkeypatch, "super_admin", path)
    await _attack(db_session)

    platform = await _page(db_session, org, monkeypatch, "super_admin", path)
    own = await _page(db_session, org, monkeypatch, "org_admin", path)

    assert (platform[failed], platform[blocked]) == (before[failed] + 20, before[blocked] + 1)
    assert (own[failed], own[blocked]) == (None, None)


@PAGES
@pytest.mark.parametrize("model", [FailedLoginRecord, IPBlockRecord])
async def test_a_query_that_fails_is_null_on_the_other_pages(
    db_session, monkeypatch: pytest.MonkeyPatch, path: str, failed: str, blocked: str, model: Any
) -> None:
    org = await organization(db_session)
    await _attack(db_session)
    table = model.__table__
    await db_session.execute(text(f"ALTER TABLE {table.schema}.{table.name} RENAME TO moved_away"))

    page = await _page(db_session, org, monkeypatch, "super_admin", path)

    lost, kept = (failed, blocked) if model is FailedLoginRecord else (blocked, failed)
    assert page[lost] is None
    assert page[kept] >= 1


async def test_the_activity_of_an_address_does_not_say_what_nobody_looked_up(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An organization administrator read "not blocked" about an address that was."""
    org = await organization(db_session)
    blocked, other = fresh_address(), fresh_address()
    await Svc.record_failed_login(db_session, username="nobody", ip_address=blocked)
    await Svc.block_ip(db_session, ip_address=blocked, reason="manual")

    async def activity(role: str, address: str) -> tuple[Any, ...]:
        path = f"/api/v1/security/ip/{address}/activity"
        said = await _page(db_session, org, monkeypatch, role, path)
        return said["failed_logins"], said["is_blocked"], (said["block_info"] or {}).get("reason")

    assert await activity("super_admin", blocked) == (1, True, "manual")
    assert await activity("super_admin", other) == (0, False, None)
    assert await activity("org_admin", blocked) == (None, None, None)

    await db_session.execute(text("ALTER TABLE audit.ip_blocks RENAME TO moved_away"))
    assert await activity("super_admin", blocked) == (1, None, None)


@pytest.mark.parametrize("is_super_admin", [True, False])
async def test_the_compliance_report_leaves_them_empty_too(db_session, is_super_admin) -> None:
    org = await organization(db_session)
    await _attack(db_session)
    now = datetime.now(UTC)

    data = await Svc.generate_compliance_report(
        db_session,
        start_date=now - timedelta(days=1),
        end_date=now + timedelta(minutes=1),
        organization_id=org.id,
        is_super_admin=is_super_admin,
    )

    report = ComplianceReportResponse(**data).model_dump()
    numbers = [
        report["total_ip_blocks"],
        report["compliance_details"]["active_ip_blocks"],
        report["login_summary"]["failed"],
        report["login_summary"]["total"],
    ]
    assert report["login_summary"]["successful"] == 0
    if is_super_admin:
        assert min(numbers[:2]) >= 1 and min(numbers[2:]) >= 20
    else:
        assert numbers == [None] * 4
        assert report["compliance_score"] == 100


@PAGES
async def test_a_block_that_ran_out_is_not_counted(
    db_session, monkeypatch: pytest.MonkeyPatch, path: str, failed: str, blocked: str
) -> None:
    """E1236: it stays marked active until the next clean-up, refuses nobody, and was counted
    and listed as active."""
    org = await organization(db_session)
    before = await _page(db_session, org, monkeypatch, "super_admin", path)
    address = fresh_address()
    row = await Svc.block_ip(db_session, ip_address=address, reason="manual")
    row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.flush()

    now = await _page(db_session, org, monkeypatch, "super_admin", path)

    assert now[blocked] == before[blocked]
    # E1462: the page of the address said "blocked" until then.
    activity = await Svc.get_ip_activity(db_session, address, is_super_admin=True)
    assert (activity["is_blocked"], activity["block_info"]) == (False, None)
    for active_only in (True, False):
        listed, _ = await Svc.get_blocked_ips(db_session, active_only=active_only)
        assert (address in {block.ip_address for block in listed}) is not active_only
