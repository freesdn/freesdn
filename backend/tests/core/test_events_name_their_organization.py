# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An event about an organization names it where consumers look (E122).

Webhooks, automation rules and the live updates read ``Event.organization_id`` and pass
over an event without one. The SLA breach, VPN and adoption events carried the
organization in their payload only, so none of the three ever reached anybody.
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.core import Organization, Site
from app.models.sla import SLAPolicy
from app.models.vpn import SiteToSiteTunnel, VPNConnectionRecord, VPNEvent
from app.services.sla import SLAMonitoringService
from app.services.vpn_alerts import VPNAlertService
from app.services.ztp import AdoptionOrchestrator

APP = Path(__file__).resolve().parents[2] / "app"


@pytest.fixture
def published(monkeypatch) -> list[Any]:
    events: list[Any] = []

    async def _publish(event: Any, **_kw: Any) -> None:
        events.append(event)

    bus = SimpleNamespace(publish=_publish)
    for module in ("app.core.events", "app.services.sla", "app.services.vpn_alerts"):
        monkeypatch.setattr(f"{module}.get_event_bus", lambda: bus)
    return events


async def test_sla_breach_events_name_their_organization(db_session, published):
    org = Organization(name="SLA events", slug="sla-events-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    policy = SLAPolicy(
        organization_id=org.id,
        name="Health",
        scope="organization",
        thresholds={"health_score_min": 80},
        breach_after_consecutive=1,
    )
    db_session.add(policy)
    await db_session.flush()
    service = SLAMonitoringService(db_session)
    for score in (10, 100):
        service._gather_health_data = AsyncMock(  # type: ignore[method-assign]
            return_value={"avg_health_score": score}
        )
        await service._evaluate_policy(policy, datetime.now(UTC))
        await db_session.flush()
        await service._tell()

    assert [(e.event_type, e.organization_id) for e in published] == [
        ("sla.breach.created", str(org.id)),
        ("sla.breach.resolved", str(org.id)),
    ]


async def test_vpn_events_name_their_organization(published):
    org = uuid4()
    service = VPNAlertService(AsyncMock())
    service._record_event = AsyncMock()  # type: ignore[method-assign]
    service._try_notify = AsyncMock()  # type: ignore[method-assign]
    connection = SimpleNamespace(
        id=uuid4(),
        name="branch",
        vpn_type="wireguard",
        organization_id=org,
        site_id=None,
        status="error",
        endpoint="192.0.2.1:51820",
    )

    await service.on_connection_down(connection, "no handshake")
    await service.on_connection_restored(connection)

    assert [(e.event_type, e.organization_id) for e in published] == [
        ("vpn.connection.down", str(org)),
        ("vpn.connection.restored", str(org)),
    ]


async def test_a_tunnel_event_names_the_two_sites_of_the_tunnel(db_session, published):
    """E839: a tunnel has no name of its own, and its page could only say that some tunnel
    had changed. One that is gone keeps the start of its id."""
    org = Organization(name="Tunnel events", slug="tunnel-events-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(organization_id=org.id, name=n, slug=n.lower()) for n in ("Oslo", "Bergen")]
    db_session.add_all(sites)
    await db_session.flush()
    tunnel = SiteToSiteTunnel(
        organization_id=org.id, site_a_id=sites[0].id, site_b_id=sites[1].id, status="active"
    )
    db_session.add(tunnel)
    await db_session.flush()
    service = VPNAlertService(db_session)
    service._record_event = AsyncMock()  # type: ignore[method-assign]
    service._try_notify = AsyncMock()  # type: ignore[method-assign]
    gone = uuid4()

    await service.on_tunnel_status_change(tunnel.id, org.id, "active", "error")
    await service.on_tunnel_status_change(gone, org.id, "active", "error")

    assert [(e.organization_id, e.payload.get("tunnel_name")) for e in published] == [
        (str(org.id), "Oslo \u2194 Bergen"),
        (str(org.id), None),
    ]
    titles = [call.kwargs["title"] for call in service._record_event.await_args_list]
    assert "Oslo \u2194 Bergen" in titles[0] and str(gone)[:8] in titles[1]


async def test_adoption_events_name_their_organization(published):
    org = uuid4()
    await AdoptionOrchestrator()._publish_event(
        "adoption.completed",
        SimpleNamespace(id=uuid4(), name="sw1", site_id=uuid4()),
        SimpleNamespace(id=uuid4(), organization_id=org, status="completed", current_step="verify"),
    )

    (event,) = published
    assert event.organization_id == str(org)


def test_no_event_keeps_its_organization_in_the_payload_only():
    """Every ``Event(...)`` in the application whose payload names an organization names
    it as the event's own too."""
    offenders = []
    for path in sorted(APP.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "Event(" not in source:
            continue
        for node in ast.walk(ast.parse(source)):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "Event"
            ):
                continue
            given = {keyword.arg: keyword.value for keyword in node.keywords}
            payload = given.get("payload")
            names_it = isinstance(payload, ast.Dict) and any(
                isinstance(key, ast.Constant) and key.value == "organization_id"
                for key in payload.keys
            )
            if names_it and "organization_id" not in given and None not in given:
                offenders.append((path.relative_to(APP).as_posix(), node.lineno))
    assert offenders == []


async def test_a_vpn_with_the_longest_name_still_records_its_events(db_session, published):
    """E977: the event's words around a name of 255 characters made a title longer than
    its column; the event was not saved, and the database session failed with it."""
    org = Organization(name="vpn", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    connection = VPNConnectionRecord(name="v" * 255, vpn_type="wireguard", organization_id=org.id)
    db_session.add(connection)
    await db_session.flush()
    service = VPNAlertService(db_session)
    service._try_notify = AsyncMock()  # type: ignore[method-assign]

    await service.on_health_degraded(connection, 900.0)
    await service.on_reconnect_started(connection, 1, 5)
    await service.on_reconnect_success(connection, 1)
    await service.on_reconnect_exhausted(connection, 5)

    titles = list(
        await db_session.scalars(select(VPNEvent.title).where(VPNEvent.organization_id == org.id))
    )
    assert len(titles) == 4 and all(len(title) == 255 for title in titles)
