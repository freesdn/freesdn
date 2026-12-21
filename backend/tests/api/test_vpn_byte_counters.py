# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""VPN byte counters are whole numbers, and wide enough for a busy tunnel.

Found on fsdn-lab (2026-12-10): ``/vpn/dashboard`` answered ``"total_rx_bytes": "92"``.
SUM over a BIGINT column is a NUMERIC, so the routes without a response model sent a
string, and the dashboard widget's byte formatter showed "-" for it.

The VPN health log stored the tunnel's running byte totals as INTEGER while FreeSDN
keeps them as BIGINT: from the first tunnel past 2 GiB the health-check row could not
be stored, and the whole cycle's LogDB transaction with it. The model and the LogDB
DDL are BIGINT now; ``migrate_logdb`` widens an existing table (its TimescaleDB path,
through the rollup and compressed chunks, was proven on the lab's LogDB).

Real PostgreSQL through the ``db_session`` savepoint fixture; requests go through
the real endpoints."""

from __future__ import annotations

import inspect
from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import BigInteger
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, get_password_hash
from app.db.session import get_session
from app.main import app
from app.models.core import Organization, User
from app.models.vpn import VPNConnectionRecord, VPNHealthCheck
from scripts import migrate_logdb

BIG = 3_000_000_000  # past 2**31 - 1


@pytest.fixture
async def token(db_session: AsyncSession) -> AsyncIterator[str]:
    org = Organization(id=uuid4(), name="Bytes probe", slug="bytes-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    admin = User(
        id=uuid4(),
        email=f"bytes-{uuid4().hex[:8]}@example.com",
        username=f"bytes-{uuid4().hex[:8]}",
        hashed_password=get_password_hash("Bytes-Probe-Passw0rd!"),
        role="org_admin",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
    )
    db_session.add(admin)
    for name, rx, tx in (("small", 92, 212), ("busy", BIG, 2 * BIG)):
        db_session.add(
            VPNConnectionRecord(
                id=uuid4(), name=name, vpn_type="wireguard", status="connected",
                organization_id=org.id, rx_bytes=rx, tx_bytes=tx,
            )
        )  # fmt: skip
    await db_session.flush()

    async def _session() -> AsyncIterator[AsyncSession]:
        yield db_session

    app.dependency_overrides[get_session] = _session
    try:
        yield create_access_token(str(admin.id), token_version=admin.token_version)
    finally:
        app.dependency_overrides.pop(get_session, None)


async def _get(token: str, path: str) -> dict[str, Any]:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(
            f"/api/v1/vpn{path}", headers={"Authorization": f"Bearer {token}"}
        )
    assert response.status_code == 200, response.text
    return response.json()


async def test_the_dashboard_totals_are_numbers(token: str) -> None:
    body = await _get(token, "/dashboard")
    assert body["total_rx_bytes"] == BIG + 92
    assert body["total_tx_bytes"] == 2 * BIG + 212


async def test_the_aggregate_metrics_are_numbers(token: str) -> None:
    body = await _get(token, "/metrics/aggregate")
    assert body["total_rx_bytes"] == BIG + 92
    assert body["total_tx_bytes"] == 2 * BIG + 212
    wireguard = body["by_provider"]["wireguard"]
    assert (wireguard["rx_bytes"], wireguard["tx_bytes"]) == (BIG + 92, 2 * BIG + 212)


def test_the_health_log_keeps_byte_totals_as_bigint() -> None:
    columns = VPNHealthCheck.__table__.c
    assert isinstance(columns.rx_bytes.type, BigInteger)
    assert isinstance(columns.tx_bytes.type, BigInteger)
    # The DDL lives inside the function that runs it.
    ddl = " ".join(inspect.getsource(migrate_logdb._create_logdb_tables).split())
    table = ddl.split("CREATE TABLE IF NOT EXISTS vpn.vpn_health_checks", 1)[1].split(");", 1)[0]
    assert "rx_bytes BIGINT" in table and "tx_bytes BIGINT" in table


def test_an_existing_health_log_is_widened_with_its_rollup() -> None:
    widen = {(s, t): (cols, rollups) for s, t, cols, rollups in migrate_logdb.WIDEN_TO_BIGINT}
    assert widen[("vpn", "vpn_health_checks")] == (
        ("rx_bytes", "tx_bytes"),
        ("vpn.health_checks_hourly",),
    )
