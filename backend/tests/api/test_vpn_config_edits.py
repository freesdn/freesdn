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
from sqlalchemy import insert, select, text

from app.api.v1.endpoints import vpn as vpn_ep
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.vpn import (
    SiteToSiteTunnel,
    SiteVPNConfiguration,
    VPNConnectionRecord,
    VPNHealthCheck,
)
from app.schemas.vpn import SiteVPNConfigCreate, SiteVPNConfigUpdate, VPNConnectionUpdate
from app.services.vpn_alerts import VPNAlertService


@pytest.fixture
async def org(db_session: Any) -> Organization:
    row = Organization(name="Edits", slug=f"edits-{uuid4().hex[:8]}")
    db_session.add(row)
    await db_session.flush()
    return row


def _admin(org: Organization) -> Any:
    return SimpleNamespace(
        id=uuid4(), organization_id=org.id, is_superuser=True, role="super_admin",
        is_site_limited=False, accessible_site_ids=set(), can_access_site=lambda _site: True,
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


@pytest.mark.parametrize(
    ("sent", "told"),
    [
        ({"health_check_interval": 30}, True),
        ({"latency_threshold_ms": 90}, True),
        ({"health_check_ip": "10.8.0.1"}, False),
    ],
)
async def test_health_settings_that_nothing_reads_are_said_to_have_no_effect(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch, sent: Any, told: bool
) -> None:
    """E1157: the interval and the latency limit were answered with "success" alone, but a
    site's VPN is checked only by a test, whatever they say."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    site = await _site(db_session, org, _TESTED)
    none = {"health_check_interval": None, "health_check_ip": None, "latency_threshold_ms": None}

    answer = await vpn_ep.update_health_config(
        site.id, session=db_session, current_user=_admin(org), **{**none, **sent}
    )

    assert {name: answer[name] for name in sent} == sent
    assert ("have no effect" in (answer["note"] or "")) is told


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


@pytest.mark.parametrize("meanwhile", ["another address", "another name", "removed"])
async def test_a_test_does_not_answer_for_what_was_saved_meanwhile(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch, meanwhile: str
) -> None:
    """E885: "connected" of the old address was stored for the new one."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    monkeypatch.setattr(vpn_ep, "get_vpn_manager", lambda: SimpleNamespace())
    site = await _site(
        db_session, org, {"vpn_type": "ipsec", "is_primary": True, "health_check_ip": "10.8.0.1"}
    )
    row = SiteVPNConfiguration.__table__
    here = row.c.site_id == site.id

    async def _ping(_address: str) -> float:
        # Somebody else saves while the ping runs: past this session's own copy.
        change = {
            "another address": row.update().where(here).values(health_check_ip="10.8.0.9"),
            "another name": row.update().where(here).values(priority=7),
            "removed": row.delete().where(here),
        }[meanwhile]
        await db_session.execute(change)
        return 7.5

    monkeypatch.setattr(vpn_ep, "icmp_ping", _ping)

    result = await vpn_ep.test_site_vpn(site.id, session=db_session, user=_admin(org))

    stored = (await db_session.execute(row.select().where(here))).mappings().one_or_none()
    if meanwhile == "another name":
        assert (result["checked"], result["vpn_connected"]) == (True, True)
        assert stored["status"] == "connected"
    else:
        assert (result["checked"], result["vpn_connected"]) == (False, False)
        assert "changed while it was tested" in result["error"]
        assert stored is None or stored["status"] == "not_configured"


async def test_any_configuration_of_a_site_can_be_tested(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E857: the test took the primary one only, so a second configuration was "never
    checked" for good."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    monkeypatch.setattr(vpn_ep, "get_vpn_manager", lambda: SimpleNamespace())
    asked: list[str] = []

    async def _ping(address: str) -> float:
        asked.append(address)
        return 7.5

    monkeypatch.setattr(vpn_ep, "icmp_ping", _ping)
    site = await _site(
        db_session,
        org,
        {"vpn_type": "ipsec", "is_primary": True, "health_check_ip": "10.8.0.1"},
        {"vpn_type": "openvpn", "is_primary": False, "health_check_ip": "10.9.0.1"},
    )
    rows = select(SiteVPNConfiguration).where(SiteVPNConfiguration.site_id == site.id)
    configs = {c.vpn_type: c for c in (await db_session.execute(rows)).scalars()}
    first, second = configs["ipsec"], configs["openvpn"]
    assert (first.status, second.status) == ("not_configured", "not_configured")

    result = await vpn_ep.test_site_vpn(
        site.id, config_id=second.id, session=db_session, user=_admin(org)
    )

    assert (result["vpn_type"], result["vpn_connected"]) == ("openvpn", True)
    assert (second.status, first.status, first.last_health_check) == (
        "connected",
        "not_configured",
        None,
    )
    assert second.last_health_check is not None

    # Without an id: the primary one, as before.
    await vpn_ep.test_site_vpn(site.id, session=db_session, user=_admin(org))
    assert (first.status, asked) == ("connected", ["10.9.0.1", "10.8.0.1"])

    # Another site's configuration is not found through this one.
    elsewhere = await _site(db_session, org)
    with pytest.raises(HTTPException) as refused:
        await vpn_ep.test_site_vpn(
            elsewhere.id, config_id=second.id, session=db_session, user=_admin(org)
        )
    assert refused.value.status_code == 404


_TESTED = {**_SAVED, "status": "connected", "last_health_check": datetime(2026, 12, 1, tzinfo=UTC)}


@pytest.mark.parametrize(
    ("sent", "unchecked"),
    [
        ({"vpn_endpoint": "192.0.2.8"}, True),
        ({"vpn_port": 51821}, True),
        ({"wireguard_peer_public_key": "another"}, True),
        ({"openvpn_config_content": "client\ndev tun\nremote 192.0.2.8 1194\n"}, True),
        ({"remote_subnets": ["10.8.0.0/24", "10.8.1.0/24"]}, True),
        ({"local_subnets": []}, True),
        ({"health_check_ip": None}, True),
        ({"vpn_type": "ipsec"}, True),
        ({"priority": 3, "enabled": False, "is_primary": False}, False),
        ({"netbird_group": "offices"}, False),
        # The form sends every field again.
        ({k: v for k, v in _SAVED.items() if k != "openvpn_config_content"}, False),
    ],
    ids=lambda v: "+".join(v)[:40] if isinstance(v, dict) else None,
)
async def test_an_edit_of_what_was_tested_makes_a_sites_vpn_unchecked(
    db_session: Any,
    org: Organization,
    monkeypatch: pytest.MonkeyPatch,
    sent: dict[str, Any],
    unchecked: bool,
) -> None:
    """A site's VPN with a new address, port, key or network kept the "connected" of the
    tunnel that was tested before."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    site = await _site(db_session, org, _TESTED)

    config = await vpn_ep.update_site_vpn_config(
        site.id, SiteVPNConfigUpdate(**sent), session=db_session, user=_admin(org)
    )
    await db_session.refresh(config)

    kept = ("connected", _TESTED["last_health_check"])
    assert (config.status, config.last_health_check) == (
        ("not_configured", None) if unchecked else kept
    )


async def test_an_empty_list_is_no_edit_of_networks_that_were_never_set(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the form sends it with every save."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    site = await _site(db_session, org, {**_TESTED, "remote_subnets": None})

    config = await vpn_ep.update_site_vpn_config(
        site.id,
        SiteVPNConfigUpdate(remote_subnets=[], priority=3),
        session=db_session,
        user=_admin(org),
    )

    assert (config.status, config.priority) == ("connected", 3)


async def test_another_health_check_address_makes_a_sites_vpn_unchecked(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same through the health settings; how often it is checked changes nothing."""
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    site = await _site(db_session, org, _TESTED)
    rows = select(SiteVPNConfiguration).where(SiteVPNConfiguration.site_id == site.id)
    config = (await db_session.execute(rows)).scalar_one()

    async def _save(**settings: Any) -> str:
        sent = {
            "health_check_interval": None,
            "health_check_ip": None,
            "latency_threshold_ms": None,
        }
        await vpn_ep.update_health_config(
            site.id, session=db_session, current_user=_admin(org), **{**sent, **settings}
        )
        await db_session.refresh(config)
        return config.status

    assert await _save(health_check_interval=300, latency_threshold_ms=90) == "connected"
    assert await _save(health_check_ip="10.8.0.1") == "connected"  # the one it had
    assert await _save(health_check_ip="10.8.0.2") == "not_configured"
    assert config.last_health_check is None


async def test_a_new_key_for_a_sites_agent_makes_its_vpn_unchecked(
    db_session: Any, org: Organization
) -> None:
    """The same when the agent's key is made anew: the agent still has the old one."""
    site = await _site(db_session, org, {**_TESTED, "vpn_source": "agent_provision"})
    rows = select(SiteVPNConfiguration).where(SiteVPNConfiguration.site_id == site.id)
    config = (await db_session.execute(rows)).scalar_one()

    made = await vpn_ep.provision_agent_wireguard(
        vpn_ep._ProvisionAgentRequest(
            site_id=site.id,
            server_public_key="A" * 43 + "=",
            server_endpoint="vpn.example.com:51820",
            agent_address="10.100.0.5/32",
        ),
        session=db_session,
        current_user=_admin(org),
    )
    await db_session.refresh(config)

    assert config.wireguard_peer_public_key == made["agent_public_key"]
    assert (config.status, config.last_health_check) == ("not_configured", None)


@pytest.mark.parametrize(
    ("sent", "forgotten"),
    [
        ({"endpoint": "192.0.2.12"}, True),
        ({"remote_ip": "10.20.0.1"}, True),
        ({"endpoint": ""}, True),
        ({"name": "Depot", "endpoint": "192.0.2.11", "remote_ip": ""}, False),
    ],
    ids=["endpoint", "remote_ip", "cleared", "renamed"],
)
async def test_another_address_of_a_connection_has_not_answered_yet(
    db_session: Any, org: Organization, sent: dict[str, Any], forgotten: bool
) -> None:
    """E866: the last round trip says that the address answered once. Kept for another one,
    which never did, the next checks reported that as lost."""
    record = VPNConnectionRecord(
        name="Office", vpn_type="ipsec", status="not_configured", endpoint="192.0.2.11",
        latency_ms=9.0, extra_data={"endpoint_missed": True, "keep": 1}, organization_id=org.id,
    )  # fmt: skip
    db_session.add(record)
    await db_session.flush()

    saved = await vpn_ep.update_connection(
        record.id, VPNConnectionUpdate(**sent), session=db_session, user=_admin(org)
    )
    await db_session.refresh(record)

    kept = {"endpoint_missed": True, "keep": 1}
    assert (record.latency_ms, record.extra_data) == (
        (None, {"keep": 1}) if forgotten else (9.0, kept)
    )
    assert saved.latency_ms == record.latency_ms


async def test_checks_that_did_not_look_at_the_tunnel_are_not_in_its_health(
    db_session: Any, org: Organization
) -> None:
    """E866: an endpoint that answers says nothing about the tunnel, and counted as 0 %."""
    connection = await db_session.connection()
    await connection.run_sync(lambda c: VPNHealthCheck.__table__.create(c, checkfirst=True))
    # TimescaleDB's, which the test database does not have; gone with the test's transaction.
    await db_session.execute(
        text(
            "CREATE FUNCTION time_bucket(interval, timestamptz) RETURNS timestamptz "
            "LANGUAGE sql AS $$ SELECT date_bin($1, $2, TIMESTAMPTZ '2000-01-01') $$"
        )
    )
    record = VPNConnectionRecord(
        name="Office", vpn_type="ipsec", status="not_configured", organization_id=org.id
    )
    db_session.add(record)
    await db_session.flush()
    hour = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    for hours_ago, states in {
        2: ["not_configured", "not_configured"],
        3: ["not_configured", "error", "connected"],
    }.items():
        for minute, state in enumerate(states):
            db_session.add(
                VPNHealthCheck(
                    id=uuid4(), time=hour - timedelta(hours=hours_ago, minutes=-minute),
                    connection_id=record.id, status=state, is_healthy=state == "connected",
                    latency_ms=8.0,
                )
            )  # fmt: skip
    await db_session.flush()

    buckets = await vpn_ep.get_connection_metrics(
        record.id, hours=24, interval="1h", session=db_session, logdb=db_session,
        current_user=_admin(org),
    )  # fmt: skip

    assert [(b["health_pct"], b["avg_latency_ms"]) for b in buckets] == [(None, 8.0), (50.0, 8.0)]


async def test_the_history_of_a_connection_is_the_whole_period(
    db_session: Any, org: Organization
) -> None:
    """E1164: the newest 500 buckets came back, whatever was asked for: a week of 5 minutes
    was its last 41 hours, and the reply did not say so."""
    connection = await db_session.connection()
    await connection.run_sync(lambda c: VPNHealthCheck.__table__.create(c, checkfirst=True))
    # As in the test above.
    await db_session.execute(
        text(
            "CREATE FUNCTION time_bucket(interval, timestamptz) RETURNS timestamptz "
            "LANGUAGE sql AS $$ SELECT date_bin($1, $2, TIMESTAMPTZ '2000-01-01') $$"
        )
    )
    record = VPNConnectionRecord(
        name="Office", vpn_type="ipsec", status="connected", organization_id=org.id
    )
    db_session.add(record)
    await db_session.flush()
    checks = 7 * 24 * 12 - 1
    await db_session.execute(
        insert(VPNHealthCheck),
        [
            {
                "id": uuid4(),
                "time": datetime.now(UTC) - timedelta(minutes=5 * n + 1),
                "connection_id": record.id,
                "status": "connected",
                "is_healthy": True,
                "latency_ms": 8.0,
            }
            for n in range(checks)
        ],
    )

    buckets = await vpn_ep.get_connection_metrics(
        record.id, hours=168, interval="5m", session=db_session, logdb=db_session,
        current_user=_admin(org),
    )  # fmt: skip

    assert len(buckets) == checks


async def test_the_events_of_a_tunnel_are_for_who_may_see_both_its_sites(
    db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1169: no VPN event names a site, and the list compared that one: with a site selected
    it was empty, and for an account that is limited to sites always. The event names the
    gateways and addresses of both ends, so it is for who may see both, like the tunnel;
    and it is found under either site."""
    monkeypatch.setattr(
        "app.services.vpn_alerts.get_event_bus", lambda: SimpleNamespace(publish=AsyncMock())
    )
    oslo, bergen, depot = sites = [
        Site(organization_id=org.id, name=name, slug=f"{name}-{uuid4().hex[:8]}")
        for name in ("oslo", "bergen", "depot")
    ]
    db_session.add_all(sites)
    connection = VPNConnectionRecord(name="Office", vpn_type="ipsec", organization_id=org.id)
    db_session.add(connection)
    await db_session.flush()
    tunnel = SiteToSiteTunnel(
        organization_id=org.id, site_a_id=oslo.id, site_b_id=bergen.id, status="active"
    )
    db_session.add(tunnel)
    await db_session.flush()
    alerts = VPNAlertService(db_session)
    await alerts.on_tunnel_status_change(tunnel.id, org.id, "active", "error")
    await alerts.on_reconnect_started(connection, 1, 5)

    def limited_to(*sites: Site) -> CurrentUser:
        return CurrentUser(
            User(id=uuid4(), organization_id=org.id, role="site_admin"),
            permissions=["vpn:read"],
            accessible_site_ids={site.id for site in sites},
        )

    async def seen(user: Any, site: Site | None = None) -> list[str]:
        listed = await vpn_ep.list_vpn_events(
            site_id=site.id if site else None, event_type=None, severity=None, hours=24,
            limit=50, offset=0, session=db_session, current_user=user,
        )  # fmt: skip
        assert listed["total"] == len(listed["events"])
        return sorted(event["event_type"] for event in listed["events"])

    admin = _admin(org)
    assert await seen(admin) == ["vpn.reconnect_started", "vpn.tunnel_error"]
    both = limited_to(oslo, bergen)
    for site, expected in (
        (oslo, ["vpn.tunnel_error"]),
        (bergen, ["vpn.tunnel_error"]),
        (depot, []),
    ):
        assert await seen(admin, site) == expected
        assert await seen(both, site) == expected
    for limited, expected in (
        (both, ["vpn.tunnel_error"]),
        (limited_to(oslo), []),
        (limited_to(bergen, depot), []),
    ):
        assert await seen(limited) == expected
        assert await seen(limited, bergen) == expected
        summary = await vpn_ep.vpn_events_summary(
            hours=24, session=db_session, current_user=limited
        )
        assert summary["total"] == len(expected)
        board = await vpn_ep.vpn_dashboard(session=db_session, current_user=limited)
        assert board["vpn_alerts"] == len(expected)
        # The number of tunnels as well: it counted one that ends at either site (E1271).
        assert board["active_tunnels"] == len(expected)
