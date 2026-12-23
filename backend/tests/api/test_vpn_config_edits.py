# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Edits of saved VPN settings, and what the VPN page counts and draws.

``PUT /vpn/sites/{id}/health-config`` failed for a site with two VPN configs, and renaming
a connection to a name another one has failed on the database's unique constraint, where
creating one with that name answers 409 (E322). Clearing a field of a site's VPN changed
nothing, the dashboard counted a site with two configs twice, and the history of seven days
held its newest hours only (all three from the page walk).

Real PostgreSQL through the ``db_session`` savepoint fixture.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import vpn as vpn_ep
from app.models.core import Organization, Site
from app.models.vpn import SiteVPNConfiguration, VPNConnectionRecord, VPNHealthCheck
from app.schemas.vpn import SiteVPNConfigCreate, SiteVPNConfigUpdate, VPNConnectionUpdate


@pytest.fixture
async def org(db_session: Any) -> Organization:
    row = Organization(name="Edits", slug=f"edits-{uuid4().hex[:8]}")
    db_session.add(row)
    await db_session.flush()
    return row


def _admin(org: Organization) -> Any:
    return SimpleNamespace(
        id=uuid4(), organization_id=org.id, is_superuser=True, role="super_admin",
        is_site_limited=False, accessible_site_ids=set(),
    )  # fmt: skip


async def test_health_settings_of_a_site_with_two_configs(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E322: they go to the config the site's panel shows, its primary one."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    site = Site(organization_id=org.id, name="Branch", slug=f"branch-{uuid4().hex[:8]}")
    db_session.add(site)
    await db_session.flush()
    backup, primary = (
        SiteVPNConfiguration(
            site_id=site.id, organization_id=org.id, vpn_type=vpn_type, is_primary=is_primary
        )
        for vpn_type, is_primary in (("openvpn", False), ("wireguard", True))
    )
    db_session.add_all([backup, primary])
    await db_session.flush()

    await vpn_ep.update_health_config(
        site.id,
        session=db_session,
        current_user=_admin(org),
        health_check_interval=None,
        health_check_ip="10.8.0.1",
        latency_threshold_ms=None,
    )

    assert (primary.health_check_ip, backup.health_check_ip) == ("10.8.0.1", None)


async def test_a_name_another_connection_has_is_refused(db_session: Any, org: Organization) -> None:
    """E322."""
    first, second = (
        VPNConnectionRecord(
            name=name, vpn_type="wireguard", status="disconnected", organization_id=org.id
        )
        for name in ("Office", "Depot")
    )
    db_session.add_all([first, second])
    await db_session.flush()
    user = _admin(org)
    saved = await vpn_ep.update_connection(
        second.id, VPNConnectionUpdate(name="Depot 2"), session=db_session, user=user
    )
    assert saved.name == "Depot 2"

    with pytest.raises(HTTPException) as refused:
        await vpn_ep.update_connection(
            second.id, VPNConnectionUpdate(name="Office"), session=db_session, user=user
        )

    assert (refused.value.status_code, refused.value.detail) == (
        409,
        "Connection name already exists",
    )


async def _site(db: Any, org: Organization, *configs: dict[str, Any]) -> Site:
    site = Site(organization_id=org.id, name="Branch", slug=f"branch-{uuid4().hex[:8]}")
    db.add(site)
    await db.flush()
    for config in configs:
        db.add(SiteVPNConfiguration(site_id=site.id, organization_id=org.id, **config))
    await db.flush()
    return site


_SAVED = {
    "vpn_type": "wireguard", "enabled": True, "auto_connect": True, "is_primary": True,
    "priority": 7, "vpn_source": "manual", "tailscale_node": "node",
    "tailscale_hostname": "host", "wireguard_interface": "wg0",
    "wireguard_endpoint": "192.0.2.7:51820", "wireguard_peer_public_key": "pub",
    "vpn_endpoint": "192.0.2.7", "vpn_port": 51820, "health_check_ip": "10.8.0.1",
    "remote_subnets": ["10.8.0.0/24"], "local_subnets": ["10.9.0.0/24"],
    "openvpn_config_path": "/etc/openvpn/a.conf", "openvpn_protocol": "udp",
    "openvpn_config_content": "gAAAA-stored", "openvpn_mode": "client",
    "zerotier_network_id": "8056c2e21c000001", "zerotier_node_id": "89e92ceee5",
    "netbird_peer_id": "peer", "netbird_group": "branches",
}  # fmt: skip
_KEPT = (
    "vpn_type", "enabled", "auto_connect", "is_primary", "priority", "vpn_source",
    "openvpn_config_content",
)  # fmt: skip


@pytest.mark.parametrize("empty", [None, ""], ids=["null", "empty"])
async def test_a_field_of_a_sites_vpn_can_be_cleared(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch, empty: Any
) -> None:
    """A health check address or an endpoint, once saved, could never be removed: null was
    read as "not sent". What every config has, and the stored .ovpn text, stay."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    site = await _site(db_session, org, _SAVED)
    # "" is no switch, number or list: only what such a box can send.
    sent = {
        k: empty
        for k in _SAVED
        if empty is None or (isinstance(_SAVED[k], str) and k != "vpn_type") or k == "vpn_port"
    }

    config = await vpn_ep.update_site_vpn_config(
        site.id, SiteVPNConfigUpdate(**sent), session=db_session, user=_admin(org)
    )
    await db_session.refresh(config)

    for name, before in _SAVED.items():
        now = getattr(config, name)
        if name in _KEPT or name not in sent:
            assert now == before, name
        else:
            assert now == ([] if isinstance(before, list) else None), name


async def test_a_field_that_was_not_sent_stays(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    site = await _site(db_session, org, _SAVED)

    config = await vpn_ep.update_site_vpn_config(
        site.id,
        SiteVPNConfigUpdate(health_check_ip=None, vpn_endpoint="192.0.2.8"),
        session=db_session,
        user=_admin(org),
    )

    changed = {k: getattr(config, k) for k in _SAVED if getattr(config, k) != _SAVED[k]}
    assert changed == {"health_check_ip": None, "vpn_endpoint": "192.0.2.8"}


async def test_the_dashboard_counts_sites_not_configs(db_session: Any, org: Organization) -> None:
    """A site with a primary and a standby was two sites, one of them unhealthy."""
    up = {"vpn_type": "wireguard", "is_primary": True, "status": "connected"}
    standby = {"vpn_type": "tailscale", "status": "disconnected"}
    await _site(db_session, org, up, standby)
    await _site(db_session, org, standby)

    board = await vpn_ep.vpn_dashboard(session=db_session, current_user=_admin(org))

    assert (board["sites_with_vpn"], board["sites_healthy"]) == (2, 1)


async def test_seven_days_of_history_reach_back_seven_days(
    db_session: Any, org: Organization
) -> None:
    """The page asks for 200 checks of seven days. It got the newest 200, which at one every
    five minutes are 17 hours."""
    connection = await db_session.connection()
    await connection.run_sync(lambda c: VPNHealthCheck.__table__.create(c, checkfirst=True))
    record = VPNConnectionRecord(
        name="Office", vpn_type="wireguard", status="connected", organization_id=org.id
    )
    db_session.add(record)
    await db_session.flush()
    now = datetime.now(UTC)
    total = 7 * 24 * 12 - 1
    db_session.add_all(
        VPNHealthCheck(
            id=uuid4(), time=now - timedelta(minutes=5 * i), connection_id=record.id,
            is_healthy=i % 4 != 0, status="connected",
        )
        for i in range(total)
    )  # fmt: skip
    await db_session.flush()

    async def _history(hours: int, limit: int) -> list[Any]:
        return await vpn_ep.get_health_history(
            record.id, hours=hours, limit=limit, session=db_session, logdb=db_session,
            current_user=_admin(org),
        )  # fmt: skip

    week = await _history(168, 200)
    times = [row["time"] for row in week]
    assert len(week) == 200
    assert times[0] == now and times == sorted(times, reverse=True)
    assert now - times[-1] > timedelta(days=6, hours=23)
    gaps = [a - b for a, b in zip(times, times[1:], strict=False)]
    assert max(gaps) - min(gaps) <= timedelta(minutes=5)

    # Fewer than asked for: all of them.
    assert len(await _history(1, 200)) == 12
    assert set(week[0]) == {
        "time", "is_healthy", "latency_ms", "status", "error_message", "rx_bytes",
        "tx_bytes", "peer_count",
    }  # fmt: skip


async def test_a_site_offers_no_switch_that_does_nothing(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E630: "auto connect" was saved and shown, and nothing read it: a site's VPN config
    brings up no tunnel. A page from before the update still sends it."""
    site = await _site(db_session, org)
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock(return_value=site))
    old_page = {"vpn_type": "wireguard", "enabled": True, "auto_connect": False}

    saved = await vpn_ep.create_site_vpn_config(
        site.id, SiteVPNConfigCreate(**old_page), session=db_session, current_user=_admin(org)
    )

    assert saved.vpn_type == "wireguard"
    assert "auto_connect" not in saved.model_dump()
    assert "auto_connect" not in SiteVPNConfigUpdate(**old_page).model_dump(exclude_unset=True)
