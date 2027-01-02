# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An import's rollback deletes only what the import made, and an export limited to some
sites holds only those sites.

E222: the rollback deleted an imported site with everything below it, also the devices
added to it since, for good.
E224: an export limited to one site held every controller, device, user and agent of the
organization, and a user granted that one site could download it.
E225: the export held deleted rows, and an import made them live devices again.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.api.v1.endpoints import data as data_routes
from app.core.dependencies import CurrentUser
from app.models.agents import RemoteAgent
from app.models.alert_rules import Alert, AlertRule
from app.models.core import Controller, Organization, Site, User, UserSiteAccess
from app.models.devices import Device, DeviceClient, DevicePort, DiscoveredHost
from app.models.enterprise import DeviceHealth, DeviceTag, HealthDailySnapshot
from app.models.firmware import DeviceFirmwareStatus
from app.models.import_export import ExportJob, ImportJob, JobStatus
from app.services import import_export
from app.services.import_export import DataImportExportService


async def _org(db: Any) -> Organization:
    org = Organization(name="Data", slug="data-" + uuid4().hex)
    db.add(org)
    await db.flush()
    return org


async def _site(db: Any, org: Organization, name: str, **fields: Any) -> Site:
    site = Site(name=name, slug=uuid4().hex, organization_id=org.id, **fields)
    db.add(site)
    await db.flush()
    return site


async def _add(db: Any, row: Any) -> Any:
    db.add(row)
    await db.flush()
    return row


def _controller(site: Site, name: str, **fields: Any) -> Controller:
    return Controller(
        name=name,
        controller_type="omada",
        host="192.0.2.10",
        port=443,
        site_id=site.id,
        **fields,
    )


def _agent(site: Site, name: str, **fields: Any) -> RemoteAgent:
    return RemoteAgent(
        name=name,
        agent_key=uuid4().hex,
        organization_id=site.organization_id,
        site_id=site.id,
        **fields,
    )


def _user(org: Organization, name: str, **fields: Any) -> User:
    return User(
        username=f"{name}-{uuid4().hex[:8]}",
        email=f"{name}-{uuid4().hex[:8]}@example.com",
        hashed_password="x",
        organization_id=org.id,
        is_active=True,
        **fields,
    )


# ---------------------------------------------------------------------------
# E222: rollback
# ---------------------------------------------------------------------------


async def _imported(db: Any) -> Any:
    """A completed import of one site with a controller and a device."""
    org = await _org(db)
    s1, c1 = str(uuid4()), str(uuid4())
    data = {
        "entities": {
            "sites": [{"id": s1, "name": "Branch"}],
            "controllers": [
                {
                    "id": c1,
                    "name": "edge",
                    "controller_type": "omada",
                    "host": "192.0.2.10",
                    "port": 443,
                    "site_id": s1,
                }
            ],
            "devices": [
                {
                    "id": str(uuid4()),
                    "name": "sw1",
                    "device_type": "switch",
                    "site_id": s1,
                    "controller_id": c1,
                }
            ],
        }
    }
    result = await DataImportExportService._import_freesdn(db, data, "skip", org.id)
    made = result["rollback_data"]
    job = await _add(
        db,
        ImportJob(
            organization_id=org.id,
            status=JobStatus.COMPLETED,
            source_format="freesdn",
            conflict_resolution="skip",
            rollback_data=made,
            can_rollback=True,
        ),
    )
    await db.commit()
    return SimpleNamespace(
        org=org,
        job=job,
        site_id=UUID(made["sites"][0]),
        controller_id=UUID(made["controllers"][0]),
        device_id=UUID(made["devices"][0]),
    )


async def _left(db: Any, model: Any, *ids: UUID) -> int:
    return len((await db.execute(select(model.id).where(model.id.in_(ids)))).all())


def _admin(org: Organization) -> CurrentUser:
    return CurrentUser(
        user=_user(org, "admin", id=uuid4(), role="org_admin"),
        permissions=["*"],
        accessible_site_ids=set(),
    )


async def test_a_rollback_is_refused_while_the_site_holds_other_devices(db_session: Any) -> None:
    """E222: the switch added to the imported site went with it. The answer is a 409
    that names what is in the way, and nothing is deleted."""
    w = await _imported(db_session)
    added = await _add(
        db_session, Device(name="added later", device_type="switch", site_id=w.site_id)
    )
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await data_routes.rollback_import(w.job.id, session=db_session, user=_admin(w.org))

    assert refused.value.status_code == 409
    assert 'site "Branch": 1 devices' in refused.value.detail
    assert await _left(db_session, Device, added.id, w.device_id) == 2
    assert await _left(db_session, Site, w.site_id) == 1
    assert await _left(db_session, Controller, w.controller_id) == 1
    assert w.job.status == JobStatus.COMPLETED


async def test_a_deleted_device_still_counts_as_the_sites(db_session: Any) -> None:
    """E222: a device in the trash can be restored; a hard delete of its site ends that."""
    w = await _imported(db_session)
    added = await _add(
        db_session,
        Device(
            name="trashed", device_type="switch", site_id=w.site_id, deleted_at=datetime.now(UTC)
        ),
    )

    result = await DataImportExportService.rollback_import(db_session, w.job.id)

    assert "conflict" in result
    assert await _left(db_session, Device, added.id) == 1


async def test_a_rollback_of_only_the_imported_rows_goes_through(db_session: Any) -> None:
    """E222: an import nobody added to is rolled back as before."""
    w = await _imported(db_session)

    result = await DataImportExportService.rollback_import(db_session, w.job.id)

    assert "conflict" not in result and "error" not in result, result
    assert w.job.status == JobStatus.ROLLED_BACK
    assert await _left(db_session, Site, w.site_id) == 0
    assert await _left(db_session, Controller, w.controller_id) == 0
    assert await _left(db_session, Device, w.device_id) == 0


async def _an_hour_later(db: Any, w: Any) -> None:
    """What FreeSDN itself writes about an imported site and its device: the firmware
    check, the scoring, the polls, an alert and the nightly figures."""
    now = datetime.now(UTC)
    rule = AlertRule(organization_id=w.org.id, name="offline", rule_type="device_offline")
    await _add(db, rule)
    db.add_all(
        [
            DeviceFirmwareStatus(device_id=w.device_id, site_id=w.site_id, current_version="1.0"),
            DeviceHealth(device_id=w.device_id, organization_id=w.org.id, site_id=w.site_id),
            DevicePort(device_id=w.device_id, port_number=1),
            DeviceClient(device_id=w.device_id, mac_address="AA:BB:CC:00:00:01"),
            Alert(
                organization_id=w.org.id,
                rule_id=rule.id,
                site_id=w.site_id,
                device_id=w.device_id,
                severity="warning",
                title="offline",
                message="offline",
                fingerprint=uuid4().hex,
            ),
            DiscoveredHost(
                site_id=w.site_id,
                organization_id=w.org.id,
                ip_address="192.0.2.77",
                discovered_via=["arp"],
                first_seen=now,
                last_seen=now,
            ),
            HealthDailySnapshot(
                organization_id=w.org.id,
                site_id=w.site_id,
                snapshot_date=date(2026, 12, 1),
                avg_health_score=90.0,
            ),
        ]
    )
    await db.commit()


async def test_what_freesdn_wrote_itself_does_not_hold_an_import(db_session: Any) -> None:
    """Review point 3: the first firmware check after an import with devices (at most an
    hour) ended every rollback of it."""
    w = await _imported(db_session)
    await _an_hour_later(db_session, w)

    result = await DataImportExportService.rollback_import(db_session, w.job.id)

    assert "conflict" not in result and "error" not in result, result
    assert await _left(db_session, Site, w.site_id) == 0
    assert await _left(db_session, Device, w.device_id) == 0
    assert (
        await db_session.execute(
            select(DeviceFirmwareStatus.id).where(DeviceFirmwareStatus.device_id == w.device_id)
        )
    ).all() == []


async def test_what_a_user_made_still_holds_it(db_session: Any) -> None:
    """Review point 3: beside the system's rows, a tag somebody gave the device."""
    w = await _imported(db_session)
    await _an_hour_later(db_session, w)
    db_session.add(DeviceTag(device_id=w.device_id, tag="core"))
    await db_session.commit()

    result = await DataImportExportService.rollback_import(db_session, w.job.id)

    assert '. device "sw1": 1 device_tags. ' in result["conflict"]
    assert await _left(db_session, Device, w.device_id) == 1


# ---------------------------------------------------------------------------
# E224, E225: export
# ---------------------------------------------------------------------------


async def _two_sites(db: Any) -> Any:
    org = await _org(db)
    a, b = await _site(db, org, "A"), await _site(db, org, "B")
    for site in (a, b):
        ctrl = await _add(db, _controller(site, f"ctrl {site.name}"))
        await _add(
            db,
            Device(
                name=f"sw {site.name}", device_type="switch", site_id=site.id, controller_id=ctrl.id
            ),
        )
        await _add(db, _agent(site, f"agent {site.name}"))
        user = await _add(db, _user(org, f"user-{site.name.lower()}", role="site_admin"))
        await _add(db, UserSiteAccess(user_id=user.id, site_id=site.id))
    await _add(db, _user(org, "everywhere", role="org_admin"))
    return SimpleNamespace(org=org, a=a, b=b)


async def _export(db: Any, org: Organization, sites: list[Site], by: Any = None) -> Any:
    job = await DataImportExportService.create_export_job(
        db, organization_id=org.id, site_ids=[s.id for s in sites], created_by=by and by.id
    )
    await DataImportExportService.run_export(db, job.id)
    return job, json.loads(Path(job.file_path).read_text(encoding="utf-8"))


@pytest.fixture
def data_dir(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(import_export, "DATA_DIR", tmp_path)


async def test_an_export_of_one_site_holds_only_that_site(db_session: Any, data_dir: None) -> None:
    """E224: only the list of sites was limited; everything else was the organization's."""
    w = await _two_sites(db_session)

    _job, exported = await _export(db_session, w.org, [w.a])

    entities = exported["entities"]
    assert [s["name"] for s in entities["sites"]] == ["A"]
    assert [c["name"] for c in entities["controllers"]] == ["ctrl A"]
    assert [d["name"] for d in entities["devices"]] == ["sw A"]
    assert [a["name"] for a in entities["agents"]] == ["agent A"]
    [user] = entities["users"]
    assert user["email"].startswith("user-a-")


async def test_an_export_without_sites_holds_the_organization(
    db_session: Any, data_dir: None
) -> None:
    """E224: the full export is as it was."""
    w = await _two_sites(db_session)

    _job, exported = await _export(db_session, w.org, [])

    entities = exported["entities"]
    assert {s["name"] for s in entities["sites"]} == {"A", "B"}
    assert {d["name"] for d in entities["devices"]} == {"sw A", "sw B"}
    assert len(entities["users"]) == 3


async def test_an_export_names_the_controller_of_another_site(
    db_session: Any, data_dir: None
) -> None:
    """Review point 9: one controller manages the devices of several sites. An export of
    the others leaves it out, and an import adds their devices without a controller; the
    file and its preview say so, without its record or its site."""
    w = await _two_sites(db_session)
    shared = await _add(db_session, _controller(w.b, "shared"))
    for n in range(2):
        await _add(
            db_session,
            Device(
                name=f"ap {n}", device_type="access_point", site_id=w.a.id, controller_id=shared.id
            ),
        )

    admin = await _add(db_session, _user(w.org, "admin", role="org_admin"))

    job, exported = await _export(db_session, w.org, [w.a], admin)

    assert [c["name"] for c in exported["entities"]["controllers"]] == ["ctrl A"]
    [warning] = exported["warnings"]
    assert warning.startswith('Controller "shared" manages 2 of these devices')
    assert "without a controller" in warning
    preview = await DataImportExportService.validate_import_file(job.file_path, "freesdn")
    assert warning in preview["warnings"]


@pytest.mark.parametrize("granted", ["this site", "both sites", "nobody known"])
async def test_an_export_names_it_only_to_who_may_see_its_site(
    db_session: Any, data_dir: None, granted: str
) -> None:
    """Review of the second round, point 11: the warning told a user of one site the name
    of another site's controller."""
    w = await _two_sites(db_session)
    shared = await _add(db_session, _controller(w.b, "shared"))
    await _add(
        db_session,
        Device(name="ap", device_type="access_point", site_id=w.a.id, controller_id=shared.id),
    )
    user = None
    if granted != "nobody known":
        user = await _add(db_session, _user(w.org, "limited", role="site_admin"))
        for site in [w.a, w.b][: 1 if granted == "this site" else 2]:
            await _add(db_session, UserSiteAccess(user_id=user.id, site_id=site.id))
        await db_session.refresh(user, ["site_access"])

    _job, exported = await _export(db_session, w.org, [w.a], user)

    [warning] = exported["warnings"]
    named = "A controller of another site"
    if granted == "both sites":
        named = 'Controller "shared"'
    assert warning.startswith(f"{named} manages 1 of these devices")
    assert ("shared" in json.dumps(exported)) is (granted == "both sites")


@pytest.mark.parametrize("sites", [1, 2])
async def test_an_export_with_the_controllers_site_has_no_warning(
    db_session: Any, data_dir: None, sites: int
) -> None:
    """Review point 9: nothing is left behind."""
    w = await _two_sites(db_session)

    _job, exported = await _export(db_session, w.org, [w.a, w.b][:sites])

    assert "warnings" not in exported


async def test_an_old_file_is_hidden_from_a_user_of_that_site(
    db_session: Any, data_dir: None
) -> None:
    """E224: a file made before the fix holds the whole organization, whatever sites its
    job names. An administrator still sees it; a user granted the site sees new files."""
    w = await _two_sites(db_session)
    job, _exported = await _export(db_session, w.org, [w.a])
    limited = CurrentUser(
        user=_user(w.org, "limited", id=uuid4(), role="site_admin"),
        permissions=["*"],
        accessible_site_ids={w.a.id},
    )
    old = ExportJob(
        organization_id=w.org.id,
        site_ids=[str(w.a.id)],
        file_path=f"/tmp/freesdn_data/export_{uuid4()}_20261201_101010.json",
    )

    assert data_routes._export_visible_to(limited, job) is True
    assert data_routes._export_visible_to(limited, old) is False
    assert data_routes._export_visible_to(_admin(w.org), old) is True


async def test_an_export_that_is_cut_says_so(
    db_session: Any, data_dir: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1895: 10,000 of 12,628 ports were written like all of them. The file says it now,
    where an import shows it."""
    w = await _two_sites(db_session)
    for name in ("B", "C", "D"):
        sw = await _add(db_session, Device(name=name, device_type="switch", site_id=w.b.id))
        await _add(db_session, DevicePort(device_id=sw.id, port_number=1, speed_mbps=2500))
    monkeypatch.setattr(import_export, "EXPORT_ROW_LIMIT", 4)
    monkeypatch.setattr(import_export, "EXPORT_PORT_LIMIT", 2)

    job, exported = await _export(db_session, w.org, [])

    assert {k: len(v) for k, v in exported["entities"].items() if k in ("devices", "sites")} == {
        "devices": 4,
        "sites": 2,
    }
    assert [p["speed"] for p in exported["entities"]["device_ports"]] == [2500, 2500]
    assert sorted(exported["warnings"]) == [
        "Only 2 of 3 ports are in this file",
        "Only 4 of 5 devices are in this file",
    ]
    told = await DataImportExportService.validate_import_file(job.file_path)
    assert "Only 2 of 3 ports are in this file" in told["warnings"]


async def test_an_export_that_is_whole_has_no_warning(db_session: Any, data_dir: None) -> None:
    w = await _two_sites(db_session)
    _job, exported = await _export(db_session, w.org, [])
    assert "warnings" not in exported


async def test_an_export_leaves_deleted_rows_out(db_session: Any, data_dir: None) -> None:
    """E225: a deleted site, controller, device and agent came back live from an import
    of the export."""
    org = await _org(db_session)
    site = await _site(db_session, org, "Live")
    now = datetime.now(UTC)
    gone_site = await _site(db_session, org, "Gone", deleted_at=now)
    await _add(db_session, _controller(site, "gone ctrl", deleted_at=now))
    await _add(db_session, _controller(gone_site, "ctrl of a gone site"))
    for name, where, deleted in (
        ("live", site, None),
        ("gone", site, now),
        ("of a gone site", gone_site, None),
    ):
        await _add(
            db_session,
            Device(name=name, device_type="switch", site_id=where.id, deleted_at=deleted),
        )
    await _add(db_session, _agent(site, "gone agent", deleted_at=now))

    _job, exported = await _export(db_session, org, [])

    entities = exported["entities"]
    assert [s["name"] for s in entities["sites"]] == ["Live"]
    assert entities["controllers"] == []
    assert [d["name"] for d in entities["devices"]] == ["live"]
    assert entities["agents"] == []


async def test_an_import_does_not_link_a_device_to_a_deleted_controller(db_session: Any) -> None:
    """E225: a deleted controller with the same id counted as existing, so the imported
    device hung on it."""
    org = await _org(db_session)
    site = await _site(db_session, org, "HQ")
    gone = await _add(db_session, _controller(site, "old", deleted_at=datetime.now(UTC)))
    data = {
        "entities": {
            "sites": [{"id": str(site.id), "name": "HQ"}],
            "controllers": [
                {
                    "id": str(gone.id),
                    "name": "old",
                    "controller_type": "omada",
                    "host": "192.0.2.77",
                    "port": 8043,
                    "site_id": str(site.id),
                }
            ],
            "devices": [
                {
                    "id": str(uuid4()),
                    "name": "sw1",
                    "device_type": "switch",
                    "site_id": str(site.id),
                    "controller_id": str(gone.id),
                }
            ],
        }
    }

    result = await DataImportExportService._import_freesdn(db_session, data, "skip", org.id)

    assert result["errors"] == []
    linked = await db_session.execute(
        select(Controller.name, Controller.deleted_at)
        .join(Device, Device.controller_id == Controller.id)
        .where(Device.site_id == site.id, Device.name == "sw1")
    )
    assert linked.all() == [("old", None)]


async def test_an_imported_device_has_its_mac_as_every_device(db_session: Any) -> None:
    """E241: an imported lower-case MAC was another MAC to the next discovery."""
    org = await _org(db_session)
    s1 = str(uuid4())
    tail = uuid4().hex[:6]
    data = {
        "entities": {
            "sites": [{"id": s1, "name": "HQ"}],
            "devices": [
                {
                    "id": str(uuid4()),
                    "name": "phone",
                    "device_type": "voip_phone",
                    "site_id": s1,
                    "mac_address": f"00-0b-82-{tail[:2]}-{tail[2:4]}-{tail[4:]}",
                }
            ],
        }
    }

    result = await DataImportExportService._import_freesdn(db_session, data, "skip", org.id)

    device = await db_session.get(Device, UUID(result["rollback_data"]["devices"][0]))
    assert device.mac_address == f"00:0B:82:{tail[:2]}:{tail[2:4]}:{tail[4:]}".upper()
