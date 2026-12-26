# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Data import and export against the real database.

Every FreeSDN-format import failed on the lab (2026-12-11): a new site was inserted
without its required, per-organization unique ``slug``, the failed flush left the
session in a failed transaction, and every later statement, the job's own status
included, raised "This Session's transaction has been rolled back". The fake session
in ``test_import_export_remap.py`` accepts any row, so it never saw it.

The export wrote ``getattr(row, "metadata")``, which on a mapped class is SQLAlchemy's
``MetaData`` object: the file said "MetaData()" for every site, device and VPN
connection, and the YAML export failed outright.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
import yaml
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.private_files import write_private
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.models.import_export import ImportJob, JobStatus
from app.services.import_export import DataImportExportService


async def _org(db: AsyncSession) -> Organization:
    org = Organization(name="Import test", slug="import-test-" + uuid4().hex)
    db.add(org)
    await db.flush()
    return org


def _native(sites=(), controllers=(), devices=()) -> dict:  # noqa: ANN001
    return {
        "entities": {
            "sites": list(sites),
            "controllers": list(controllers),
            "devices": list(devices),
        }
    }


async def test_a_native_import_creates_sites_controllers_and_devices(
    db_session: AsyncSession,
) -> None:
    org = await _org(db_session)
    s1, s2, c1 = str(uuid4()), str(uuid4()), str(uuid4())
    data = _native(
        sites=[{"id": s1, "name": "Branch Office"}, {"id": s2, "name": "Branch Office"}],
        controllers=[
            {
                "id": c1,
                "name": "edge",
                "controller_type": "opnsense",
                "host": "192.0.2.10",
                "port": 443,
                "site_id": s1,
            }
        ],
        devices=[
            {
                "id": str(uuid4()),
                "name": "fw",
                "device_type": "firewall",
                "site_id": s1,
                "controller_id": c1,
            }
        ],
    )

    result = await DataImportExportService._import_freesdn(db_session, data, "skip", org.id)

    assert (result["imported"], result["failed"]) == (4, 0), result["errors"]
    sites = (
        (
            await db_session.execute(
                select(Site).where(Site.id.in_(result["rollback_data"]["sites"]))
            )
        )
        .scalars()
        .all()
    )
    assert {s.organization_id for s in sites} == {org.id}
    assert len({s.slug for s in sites}) == 2, "two sites of the same name need two slugs"
    controller = await db_session.get(Controller, result["rollback_data"]["controllers"][0])
    device = await db_session.get(Device, result["rollback_data"]["devices"][0])
    assert controller is not None and device is not None
    assert device.site_id == controller.site_id
    assert device.controller_id == controller.id


async def test_one_bad_row_does_not_fail_the_rest(db_session: AsyncSession) -> None:
    org = await _org(db_session)
    s1 = str(uuid4())
    data = _native(
        sites=[{"id": s1, "name": "Depot"}],
        # port is required: this controller cannot be stored
        controllers=[{"id": str(uuid4()), "name": "no port", "host": "192.0.2.11", "site_id": s1}],
        devices=[{"id": str(uuid4()), "name": "switch", "device_type": "switch", "site_id": s1}],
    )

    result = await DataImportExportService._import_freesdn(db_session, data, "skip", org.id)

    assert (result["imported"], result["failed"]) == (2, 1), result["errors"]
    # the session is still usable: no "transaction has been rolled back"
    assert (await db_session.execute(select(func.count()).select_from(Site))).scalar_one() > 0


async def test_importing_the_same_export_again_skips_what_exists(
    db_session: AsyncSession,
) -> None:
    org = await _org(db_session)
    site = Site(name="HQ", slug="hq-" + uuid4().hex[:8], organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    controller = Controller(
        name="edge", controller_type="opnsense", host="192.0.2.12", port=443, site_id=site.id
    )
    db_session.add(controller)
    await db_session.flush()
    device = Device(name="fw", device_type="firewall", site_id=site.id, controller_id=controller.id)
    db_session.add(device)
    await db_session.flush()
    data = _native(
        sites=[{"id": str(site.id), "name": "HQ"}],
        controllers=[
            {
                "id": str(controller.id),
                "name": "edge",
                "controller_type": "opnsense",
                "host": "192.0.2.12",
                "port": 443,
                "site_id": str(site.id),
            }
        ],
        devices=[
            {
                "id": str(device.id),
                "name": "fw",
                "device_type": "firewall",
                "site_id": str(site.id),
                "controller_id": str(controller.id),
            }
        ],
    )

    result = await DataImportExportService._import_freesdn(db_session, data, "skip", org.id)

    assert (result["imported"], result["skipped"], result["failed"]) == (0, 3, 0)
    count = select(func.count()).select_from(Controller).where(Controller.site_id == site.id)
    assert (await db_session.execute(count)).scalar_one() == 1


async def test_a_vendor_format_is_refused_with_its_reason(
    db_session: AsyncSession, tmp_path
) -> None:  # noqa: ANN001
    org = await _org(db_session)
    path = tmp_path / "unifi.json"
    write_private(path, json.dumps({"data": [{"name": "ap", "mac": "aa:bb:cc:00:00:01"}]}).encode())
    job = ImportJob(
        organization_id=org.id,
        source_format="unifi",
        conflict_resolution="skip",
        original_filename="unifi.json",
        file_path=str(path),
        file_size_bytes=path.stat().st_size,
    )
    db_session.add(job)
    await db_session.flush()

    reply = await DataImportExportService.run_import(db_session, job.id)

    assert "target site" in reply["error"]
    assert job.status == JobStatus.FAILED
    assert "target site" in (job.error_message or "")


async def test_the_export_carries_the_real_metadata(db_session: AsyncSession) -> None:
    org = await _org(db_session)
    site = Site(name="Lab", slug="lab-" + uuid4().hex[:8], organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    db_session.add(
        Device(
            name="cam",
            device_type="camera",
            site_id=site.id,
            device_metadata={"rack": "A1", "api_key": "not-for-export"},
        )
    )
    await db_session.flush()
    job = SimpleNamespace(
        scope="full",
        entity_types=None,
        entity_filters=None,
        organization_id=org.id,
        site_ids=None,
        export_format="json",
    )

    data = await DataImportExportService._collect_export_data(db_session, job)  # type: ignore[arg-type]

    (device,) = data["entities"]["devices"]
    assert device["metadata"]["rack"] == "A1"
    assert "not-for-export" not in json.dumps(device["metadata"])
    assert "MetaData()" not in json.dumps(data, default=str)
    yaml.dump(data, default_flow_style=False, allow_unicode=True)  # as the YAML export does


async def test_a_refused_row_says_why(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every row the database refused read "The error text is hidden: it may contain a
    credential.", because the database's text is the whole statement (review of
    7f1e26290)."""
    from app.services import site_contents

    org = await _org(db_session)
    home = Site(name="HQ", slug="hq-" + uuid4().hex[:8], organization_id=org.id)
    db_session.add(home)
    await db_session.flush()
    # "ca" is the name of a credential too: this address hid the text once (E1239).
    mac = "02:CA:53:6E:AE:A0"
    db_session.add(Device(name="there", device_type="switch", site_id=home.id, mac_address=mac))
    await db_session.flush()
    real = site_contents.hold_live_sites

    async def saved_meanwhile(session, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        """Another person adds a site of the same name after the names were read."""
        held = await real(session, *args, **kwargs)
        session.add(Site(name="Depot", slug="depot", organization_id=org.id))
        await session.flush()
        return held

    monkeypatch.setattr(site_contents, "hold_live_sites", saved_meanwhile)
    at_home = {"site_id": str(home.id)}
    box = {**at_home, "controller_type": "opnsense", "host": "192.0.2.11"}
    data = _native(
        sites=[{"id": str(home.id), "name": "HQ"}, {"name": "Depot"}],
        controllers=[
            {**box, "name": "no port"},
            {**box, "name": "port", "port": 99999999999},
        ],
        devices=[
            {**at_home, "name": "same", "device_type": "switch", "mac_address": mac},
            {**at_home, "name": "long", "device_type": "switch", "ip_address": "1" * 60},
        ],
    )

    result = await DataImportExportService._import_freesdn(db_session, data, "skip", org.id)

    assert [(e["name"], e["error"]) for e in result["errors"]] == [
        ("Depot", "Another site already has the name Depot, or one like it"),
        ("no port", "This controller has no port in the file"),
        ("port", "The database could not store this controller; check the values of its row"),
        ("same", f"Another device already has the MAC address {mac}"),
        ("long", "The database could not store this device; check the values of its row"),
    ]


async def test_a_login_in_an_imported_host_is_refused(db_session: AsyncSession) -> None:
    """It was stored and shown on the controllers page (review of 7f1e26290)."""
    org = await _org(db_session)
    box = {"site_id": "s", "controller_type": "opnsense", "port": 443}
    data = _native(
        sites=[{"id": "s", "name": "Depot"}],
        controllers=[
            {**box, "name": "login", "host": "admin:owned-secret@192.0.2.13"},
            {**box, "name": "spaces", "host": " 192.0.2.14 "},
        ],
    )

    result = await DataImportExportService._import_freesdn(db_session, data, "skip", org.id)

    [error] = result["errors"]
    assert error["name"] == "login" and "Enter the host without a login" in error["error"]
    assert "owned-secret" not in json.dumps(result)
    [row] = result["rollback_data"]["controllers"]
    assert (await db_session.get(Controller, row)).host == "192.0.2.14"


@pytest.mark.parametrize(
    ("resolution", "row", "expected"),
    [
        (
            "overwrite",
            {"name": "New", "address": "2 New Street", "timezone": "Europe/Rome"},
            ("New", "2 New Street", "Europe/Rome"),
        ),
        # Overwritten with nothing is nothing; a site always has a timezone.
        ("overwrite", {"address": None, "timezone": None}, ("Old", None, "Europe/Paris")),
        # What the file does not say stays.
        ("overwrite", {"name": "New"}, ("New", "1 Old Street", "Europe/Paris")),
        (
            "merge",
            {"name": "New", "address": "2 New Street", "timezone": "Europe/Rome"},
            ("New", "2 New Street", "Europe/Rome"),
        ),
        (
            "merge",
            {"name": "", "address": None, "timezone": ""},
            ("Old", "1 Old Street", "Europe/Paris"),
        ),
        (
            "skip",
            {"name": "New", "address": "2 New Street", "timezone": "Europe/Rome"},
            ("Old", "1 Old Street", "Europe/Paris"),
        ),
    ],
)
async def test_a_site_that_exists_gets_all_that_the_file_says(
    db_session: AsyncSession, resolution: str, row: dict, expected: tuple
) -> None:
    """E961: "overwrite" and "merge" took the name alone and counted the site as imported;
    the address and the timezone of the file were dropped without a word."""
    org = await _org(db_session)
    site = Site(
        name="Old",
        slug="old-" + uuid4().hex[:8],
        organization_id=org.id,
        address="1 Old Street",
        timezone="Europe/Paris",
    )
    db_session.add(site)
    await db_session.flush()

    result = await DataImportExportService._import_freesdn(
        db_session, _native(sites=[{"id": str(site.id), **row}]), resolution, org.id
    )

    assert result["failed"] == 0, result["errors"]
    await db_session.refresh(site)
    assert (site.name, site.address, site.timezone) == expected


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "169.254.169.254", "[::1]"])
async def test_a_controller_at_an_address_the_page_refuses_is_not_stored(
    db_session: AsyncSession, host: str
) -> None:
    """E1328: the page refuses such an address; from a file it was stored, and the worker
    then asked this server's own services."""
    org = await _org(db_session)
    s1 = str(uuid4())
    row = {"id": str(uuid4()), "name": "me", "controller_type": "opnsense", "port": 443}
    data = _native(
        sites=[{"id": s1, "name": "Depot"}], controllers=[{**row, "host": host, "site_id": s1}]
    )

    result = await DataImportExportService._import_freesdn(db_session, data, "skip", org.id)

    assert (result["imported"], result["failed"]) == (1, 1)
    assert result["errors"][0]["entity"] == "controller"
    count = select(func.count()).select_from(Controller)
    assert (await db_session.execute(count)).scalar_one() == 0


async def test_a_yaml_file_is_not_read_at_all(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """E1330: nested aliases of a few lines became gigabytes in the preview."""
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 9)}]" for n in range(1, 9)]
    path = tmp_path / "bomb.yaml"
    write_private(path, "\n".join(lines).encode())
    import yaml

    monkeypatch.setattr(yaml, "safe_load", lambda *_a: pytest.fail("the file was parsed"))

    preview = await DataImportExportService.validate_import_file(str(path), "yaml")

    assert preview["valid"] is False
    assert "JSON" in preview["errors"][0]
