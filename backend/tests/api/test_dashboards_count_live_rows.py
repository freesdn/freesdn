# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Dashboard and the Analytics overview count live devices, sites and controllers.

On the lab (2026-12-10) the Dashboard said 14 devices on 9 sites for an organization
with 9 devices on 3 sites: its counts used ``select_from(Device)`` and
``select_from(Site)`` with no deleted filter, which the soft-delete guard does not
see. Its health average read a device metadata key nothing writes, so it was always
0.0. The Analytics overview counted deleted devices in the fleet, per site and per
controller. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select, update

from app.api.v1.endpoints import controllers, dashboard, organizations, sites
from app.api.v1.endpoints.analytics import get_enterprise_analytics
from app.core.dependencies import CurrentUser
from app.models.alert_rules import Alert, AlertRule
from app.models.core import Controller, Organization, Site, User
from app.models.correlation import Incident
from app.models.devices import Device, DeviceClient, DevicePort
from app.models.enterprise import DeviceHealth
from app.models.security_audit import AuditLogRecord
from app.schemas.analytics import DashboardSummaryResponse
from app.services.analytics import PersistentAnalyticsService as svc
from app.services.audit import AuditService


async def _org(db):
    now = datetime.now(UTC)
    org = Organization(name="Live counts", slug="live-counts-" + uuid4().hex)
    db.add(org)
    await db.flush()
    live = Site(organization_id=org.id, name="Main", slug="main-" + uuid4().hex[:8])
    gone_site = Site(
        organization_id=org.id, name="Gone", slug="gone-" + uuid4().hex[:8], deleted_at=now
    )
    db.add_all([live, gone_site])
    await db.flush()
    ctrl = Controller(
        site_id=live.id, name="fw", controller_type="opnsense", host="192.0.2.1", port=443
    )
    gone_ctrl = Controller(
        site_id=live.id,
        name="old fw",
        controller_type="opnsense",
        host="192.0.2.2",
        port=443,
        deleted_at=now,
    )
    db.add_all([ctrl, gone_ctrl])
    await db.flush()
    rows = [
        # (site, status, deleted, health)
        (live, "online", False, 100),
        (live, "offline", False, 0),
        (live, "online", True, 100),  # deleted device on a live site
        (gone_site, "online", False, 100),  # live device on a deleted site
    ]
    for site, status, deleted, score in rows:
        dev = Device(
            site=site,
            name=f"{status}-{deleted}",
            device_type="firewall",
            status=status,
            controller_id=ctrl.id if site is live else None,
            deleted_at=now if deleted else None,
        )
        db.add(dev)
        await db.flush()
        db.add(
            DeviceHealth(
                device_id=dev.id,
                site_id=site.id,
                organization_id=org.id,
                health_score=score,
                health_status="healthy" if score else "critical",
            )
        )
    await db.flush()
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"),
        permissions=["analytics:read"],
    )
    return org, user


async def test_the_dashboard_summary_counts_live_rows(db_session):
    org, _ = await _org(db_session)

    summary = await svc.get_dashboard_summary(db_session, organization_id=org.id)

    assert summary["total_devices"] == 2
    assert (summary["devices_online"], summary["devices_offline"]) == (1, 1)
    assert summary["total_sites"] == 1
    assert summary["health_score_avg"] == 50.0


@pytest.mark.parametrize(
    ("errors", "total"), [([], None), ([None, None], None), ([0, None], 0), ([2, 3], 5)], ids=str
)
async def test_port_errors_that_nobody_counts_are_not_zero(db_session, errors, total):
    """E864: the dashboard said "0 errors" of ports whose errors are not read."""
    org, user = await _org(db_session)
    device_id = await db_session.scalar(
        select(Device.id)
        .join(Site, Site.id == Device.site_id)
        .where(Site.organization_id == org.id, Device.name == "online-False")
        .where(Site.deleted_at.is_(None))
    )
    for number, count in enumerate(errors, 1):
        db_session.add(DevicePort(device_id=device_id, port_number=number, errors=count))
    await db_session.flush()

    data = await get_enterprise_analytics(hours=24, site_id=None, session=db_session, user=user)

    assert data["ports"]["total_errors"] == total


@pytest.mark.parametrize(("status", "warnings"), [("unknown", 0), ("degraded", 1)])
async def test_a_device_nobody_looked_at_is_no_warning(db_session, status, warnings):
    """Review of the fourth round, point 4: a device that no scan looked for becomes
    unknown, and the dashboard counted it as a device with a warning."""
    org, _ = await _org(db_session)
    site_id = await db_session.scalar(
        select(Site.id).where(Site.organization_id == org.id, Site.deleted_at.is_(None))
    )
    db_session.add(Device(site_id=site_id, name="cam", device_type="camera", status=status))
    await db_session.flush()

    summary = await svc.get_dashboard_summary(db_session, organization_id=org.id)

    assert summary["devices_warning"] == warnings


async def test_a_device_nobody_could_tell_about_has_its_own_count(db_session):
    """The pages worked out "offline" as all minus online: a device whose state nobody
    knows was shown as offline."""
    org, _ = await _org(db_session)
    site_id, ctrl_id = (
        await db_session.execute(
            select(Site.id, Controller.id)
            .join(Controller, Controller.site_id == Site.id)
            .where(Site.organization_id == org.id, Controller.deleted_at.is_(None))
        )
    ).one()
    now = datetime.now(UTC)
    for status, deleted_at in (("unknown", None), ("", None), ("unknown", now)):
        db_session.add(
            Device(
                site_id=site_id,
                controller_id=ctrl_id,
                name="cam",
                device_type="camera",
                status=status,
                deleted_at=deleted_at,
            )
        )
    await db_session.flush()
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"),
        permissions=["site:read", "controller:read"],
    )
    paged = {"page": 1, "per_page": 20}

    site_list = await sites.list_sites(db_session, user, search=None, **paged)
    overview = await organizations.get_organization_dashboard(org.id, db_session, user)
    controller_list = await controllers.list_controllers(user, db_session, **paged)
    counted = {
        "sites": site_list.items[0],
        "site": await sites.get_site(site_id, db_session, user),
        "organization": overview,
        "its sites": overview.recent_sites[0],
        "controllers": controller_list.items[0],
        "controller": await controllers.get_controller(ctrl_id, user, db_session),
    }

    assert {
        name: (row.device_count, row.online_device_count, row.unknown_device_count)
        for name, row in counted.items()
    } == dict.fromkeys(counted, (4, 1, 2))
    stats = await controllers.get_controller_stats(ctrl_id, user, db_session)
    assert (stats["unknown_device_count"], stats["offline_device_count"]) == (2, 1)


async def test_the_analytics_overview_counts_live_rows(db_session):
    _, user = await _org(db_session)

    data = await get_enterprise_analytics(hours=24, site_id=None, session=db_session, user=user)

    assert (data["fleet"]["total"], data["fleet"]["online"]) == (2, 1)
    assert data["total_sites"] == 1
    assert [s["devices"] for s in data["sites"]] == [2]
    assert [(c["name"], c["device_count"]) for c in data["controllers"]] == [("fw", 2)]


async def _fleet(db, *devices: tuple[str, str, float | None, float | None, int]):
    """Devices as (name, status, cpu, memory, minutes since the figures were read)."""
    org = Organization(name="Readings", slug="readings-" + uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(organization_id=org.id, name="Main", slug="main-" + uuid4().hex[:8])
    db.add(site)
    await db.flush()
    for name, status, cpu, memory, age in devices:
        row = Device(
            site=site,
            name=name,
            device_type="switch",
            status=status,
            cpu_usage_percent=cpu,
            memory_usage_percent=memory,
        )
        db.add(row)
        await db.flush()
        read_at = datetime.now(UTC) - timedelta(minutes=age)
        await db.execute(
            update(Device)
            .where(Device.id == row.id)
            .values(cpu_measured_at=read_at, memory_measured_at=read_at)
        )
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"),
        permissions=["analytics:read"],
    )
    return await get_enterprise_analytics(hours=24, site_id=None, session=db, user=user)


async def test_an_old_reading_is_not_in_the_fleet_figures(db_session):
    """E336: a device offline since last month at 95 % stayed in the average for good."""
    data = await _fleet(
        db_session,
        ("live", "online", 10.0, 20.0, 1),
        ("gone", "offline", 95.0, 90.0, 30 * 24 * 60),
    )

    fleet = data["fleet"]
    assert (fleet["avg_cpu"], fleet["max_cpu"]) == (10.0, 10.0)
    assert (fleet["avg_memory"], fleet["max_memory"]) == (20.0, 20.0)
    assert [d["name"] for d in data["top_devices_cpu"]] == ["live"]
    assert [d["name"] for d in data["top_devices_memory"]] == ["live"]


async def test_a_figure_nobody_reports_does_not_raise_the_health_score(db_session):
    """E336: no reading at all counted as 0 % load, the best there is."""
    data = await _fleet(db_session, ("gone", "offline", None, None, 1))

    # 0 of 40 for the devices, 10 of 10 for logins and incidents each: 20 of 60.
    assert data["health_score"] == 33

    data = await _fleet(db_session, ("live", "online", 50.0, 50.0, 1))
    assert data["health_score"] == 80  # measured: 40 + 10 + 10 + 10 + 10


async def test_nothing_to_rate_is_not_a_number(db_session):
    """E490: a new installation read 60, its empty site 100 and its load 0 %."""
    data = await _fleet(db_session)

    assert data["health_score"] is None
    assert [(s["devices"], s["health"]) for s in data["sites"]] == [(0, None)]
    assert (data["fleet"]["avg_cpu"], data["fleet"]["avg_memory"]) == (None, None)

    data = await _fleet(db_session, ("idle", "online", 0.0, 0.0, 1))
    assert (data["fleet"]["avg_cpu"], data["fleet"]["avg_memory"]) == (0.0, 0.0)
    assert data["health_score"] == 100


async def test_a_selected_site_shows_its_own_incidents_and_audit_events(db_session):
    """E489: both counted every site, and the incidents every one there ever was."""
    now = datetime.now(UTC)
    org = Organization(name="Two sites", slug="two-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [
        Site(organization_id=org.id, name=name, slug=name + uuid4().hex[:8])
        for name in ("main", "branch")
    ]
    db_session.add_all(sites)
    await db_session.flush()
    main, branch = (site.id for site in sites)
    db_session.add(Device(site_id=main, name="sw", device_type="switch", status="online"))
    long_ago, today = now - timedelta(days=30), now - timedelta(hours=2)
    db_session.add_all(
        Incident(
            organization_id=org.id,
            site_id=site,
            title="Owned",
            status=status,
            opened_at=opened,
            resolved_at=ended,
        )
        for site, status, opened, ended in (
            (main, "investigating", long_ago, None),  # still going on
            (main, "resolved", long_ago, today),
            (main, "resolved", long_ago, long_ago + timedelta(hours=1)),
            (branch, "open", today, None),
        )
    )
    for site, status in ((main, "success"), (branch, "failure"), (None, "success")):
        # Audit rows are signed into the chain; a plain INSERT is refused.
        await AuditService(db_session).persist_record(
            AuditLogRecord(
                timestamp=now,
                action="update",
                resource_type="device" if site else "user",
                organization_id=org.id,
                site_id=site,
                status=status,
            )
        )
    await db_session.flush()
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"),
        permissions=["analytics:read"],
    )

    async def numbers(site_id):
        return await get_enterprise_analytics(
            hours=24, site_id=site_id, session=db_session, user=user
        )

    data = await numbers(main)
    assert data["incidents"] == {"open": 0, "investigating": 1, "resolved": 1, "total": 2}
    assert data["audit"] == {
        "total_events": 1,
        "by_level": {"success": 1},
        "by_source": {"device": 1},
    }
    assert data["health_score"] == 100  # the open incident is the other site's

    # What cannot follow the site is named, so the page can say so.
    assert data["organization_wide"] == [
        "security.unresolved_anomalies",
        "security.total_security_events",
    ]
    for name in data["organization_wide"]:
        section, number = name.split(".")
        assert number in data[section]
    summary = await svc.get_dashboard_summary(db_session, organization_id=org.id, site_id=main)
    assert summary["organization_wide"] == ["total_sites"] and summary["total_sites"] == 2
    assert DashboardSummaryResponse(**summary).organization_wide == ["total_sites"]

    data = await numbers(None)
    assert data["organization_wide"] == []
    summary = await svc.get_dashboard_summary(db_session, organization_id=org.id)
    assert summary["organization_wide"] == []
    assert data["incidents"] == {"open": 1, "investigating": 1, "resolved": 1, "total": 3}
    assert data["audit"]["total_events"] == 3


async def test_a_wireless_client_of_an_unknown_band_is_not_wired(db_session):
    """E867: the pages take every client outside the three bands for a wired one."""
    org, user = await _org(db_session)
    rows = select(Device).where(Device.deleted_at.is_(None), Device.controller_id.is_not(None))
    device = (await db_session.execute(rows)).scalars().first()
    for n, (ssid, band) in enumerate(
        [("office", "5GHz"), ("office", None), ("guest", "5g"), (None, None)]
    ):
        db_session.add(
            DeviceClient(
                device_id=device.id,
                mac_address=f"AA:00:00:00:00:0{n}",
                ssid=ssid,
                band=band,
                last_seen=datetime.now(UTC),
            )
        )
    await db_session.flush()

    data = await get_enterprise_analytics(hours=24, site_id=None, session=db_session, user=user)

    clients = data["clients"]
    bands = [clients[f"band_{name}"] for name in ("2g", "5g", "6g", "unknown")]
    assert (clients["total"], bands) == (4, [0, 1, 0, 2])


async def test_clients_that_left_are_not_in_the_wifi_figures(db_session):
    """E1152: a client keeps its row, with its last band, signal and traffic, after it
    left, and every figure counted it, whatever the period."""
    org, user = await _org(db_session)
    rows = select(Device).where(Device.deleted_at.is_(None), Device.controller_id.is_not(None))
    device = (await db_session.execute(rows)).scalars().first()
    now = datetime.now(UTC)
    for n, (online, hours_ago, band, signal, ssid) in enumerate(
        [
            (True, 0, "5GHz", -50, "office"),
            (False, 3, "2.4GHz", -90, "guest"),  # here this morning
            (False, 24 * 90, "2.4GHz", -90, "old name"),
            (True, 24 * 90, "2.4GHz", -90, "old name"),  # its access point is gone
            (True, 0, None, None, None),  # on a cable
            (False, 3, None, None, None),
        ]
    ):
        db_session.add(
            DeviceClient(
                device_id=device.id,
                mac_address=f"AA:00:00:00:00:0{n}",
                ssid=ssid,
                band=band,
                signal_dbm=signal,
                tx_bytes=100,
                rx_bytes=10,
                is_online=online,
                last_seen=now - timedelta(hours=hours_ago),
            )
        )
    await db_session.flush()

    data = await get_enterprise_analytics(hours=24, site_id=None, session=db_session, user=user)

    clients = data["clients"]
    # Wired is said: the page took it for the total less the bands, which made wired
    # clients of the phones that left.
    assert (clients["total"], clients["online"], clients["wired"]) == (4, 2, 1)
    assert [clients[f"band_{name}"] for name in ("2g", "5g", "6g", "unknown")] == [0, 1, 0, 0]
    assert clients["avg_signal_dbm"] == -50
    assert (clients["total_tx_bytes"], clients["total_rx_bytes"]) == (200, 20)
    assert sum(clients["signal_distribution"].values()) == 1
    assert [row["ssid"] for row in clients["top_ssids"]] == ["office"]


async def test_the_dashboard_numbers_leave_out_what_is_gone(db_session):
    """E1158: deleted devices, sites and controllers and resolved alerts stayed in them."""
    org, user = await _org(db_session)
    rule = AlertRule(organization_id=org.id, name="Offline")
    db_session.add(rule)
    await db_session.flush()
    for status in ("firing", "acknowledged", "resolved", "suppressed"):
        db_session.add(
            Alert(
                organization_id=org.id,
                rule_id=rule.id,
                severity="critical",
                title=status,
                message="",
                status=status,
                fingerprint=status,
            )
        )
    await db_session.flush()

    stats = await dashboard.get_dashboard_stats(user, db_session, site_id=None)

    assert (stats.sites, stats.controllers) == (1, 1)
    assert (stats.devices.total, stats.devices.online, stats.devices.offline) == (2, 1, 1)
    assert (stats.alerts.total, stats.alerts.critical) == (2, 2)

    # E1459: these alerts have no site, and the Alerts page does not show them to a person
    # limited to sites.
    limited = CurrentUser(user=user.user, permissions=["*"], accessible_site_ids={uuid4()})
    limited.user.role = "site_admin"
    stats = await dashboard.get_dashboard_stats(limited, db_session, site_id=None)
    assert stats.alerts.total == 0
