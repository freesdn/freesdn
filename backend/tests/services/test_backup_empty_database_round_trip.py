# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A backup restored on an empty database gives back what the operator had.

E329: one deleted site that a user had a grant on made every full vault fail.
E330: devices of a mapped site, or with a credential of another site or a deleted
one, were dropped by the restore. E331: a Proxmox API token travelled under the old
system's key. E332: sites and devices came back without the settings the app uses.

Each test makes the state, writes a real archive, empties the database, restores and
compares. Real PostgreSQL.
"""

from __future__ import annotations

import gzip
import io
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from cryptography.fernet import Fernet
from fastapi import HTTPException, UploadFile
from pydantic import ValidationError
from sqlalchemy import DateTime, delete, select

import app.services.backup_contributors as contributors
from app.api.v1.endpoints import backups as api
from app.core import crypto
from app.core.config import settings
from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.dependencies import CurrentUser
from app.core.redaction import redact_secrets
from app.core.security import get_password_hash
from app.models.automation import AutomationRuleRecord
from app.models.core import (
    Controller,
    Credential,
    Organization,
    Site,
    User,
    UserSiteAccess,
)
from app.models.devices import Device
from app.modules.backup.models import Backup, BackupStatus, StorageLocation
from app.schemas.backup import RestoreRequest
from app.services.backup import (
    CONTROLLER_SECRET_CONFIG_KEYS,
    BackupEncryption,
    BackupService,
    LocalStorageBackend,
)
from app.services.backup_contributors import (
    BackupArchive,
    BackupContributorRegistry,
    CoreBackupContributor,
)
from app.services.backup_contributors.account_security_codec import ACCOUNT_SETUP_STEPS

PHRASE = "owned-empty-database-passphrase"
PASSWORD_HASH = get_password_hash("Owned round trip password")


@pytest.fixture(autouse=True)
def core_only(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = BackupContributorRegistry()
    registry.register(CoreBackupContributor())
    monkeypatch.setattr(contributors, "get_registry", lambda: registry)
    monkeypatch.setattr(BackupService, "_contributors_initialized", True)
    monkeypatch.setattr(crypto, "_fernet", Fernet(Fernet.generate_key()))


def _user(org: Organization, name: str, role: str) -> User:
    return User(
        email=f"{name}@owned.example.test",
        username=name,
        organization_id=org.id,
        hashed_password=PASSWORD_HASH,
        role=role,
        is_active=True,
    )


@pytest_asyncio.fixture
async def source(db_session, tmp_path):
    """An organization with two live sites, one deleted site and a super administrator."""
    db = db_session
    tag = uuid4().hex[:10]
    org = Organization(name="Owned round trip", slug=f"round-{tag}")
    db.add(org)
    await db.flush()
    sites = {
        name: Site(
            name=name,
            slug=f"{name}-{tag}",
            organization_id=org.id,
            deleted_at=datetime.now(UTC) if name == "closed" else None,
        )
        for name in ("main", "branch", "closed")
    }
    admin = _user(org, f"admin-{tag}", "super_admin")
    storage = StorageLocation(
        name="Owned round trip archive",
        organization_id=org.id,
        storage_type="local",
        config={"path": str(tmp_path)},
        is_active=True,
    )
    db.add_all([*sites.values(), admin, storage])
    await db.flush()
    return SimpleNamespace(
        db=db,
        org=org,
        org_id=org.id,
        sites=sites,
        admin=admin,
        storage=storage,
        tag=tag,
        root=tmp_path,
    )


async def _write(f, *, secrets: bool) -> tuple[Backup, bytes]:
    backup = await BackupService(f.db).create_backup(
        name="Owned round trip",
        organization_id=f.org_id,
        include_secrets=secrets,
        passphrase=PHRASE if secrets else None,
        storage_location_id=f.storage.id,
        is_encrypted=True,
    )
    assert backup.status == BackupStatus.COMPLETED
    raw = await LocalStorageBackend({"path": str(f.root)}).load(backup.storage_path)
    return backup, raw


def _open(raw: bytes, *, secrets: bool) -> BackupArchive:
    n = int.from_bytes(raw[:4], "big")
    header = json.loads(raw[4 : 4 + n])
    encryption = BackupEncryption(master_key=PHRASE) if secrets else BackupService(None).encryption
    return BackupArchive.model_validate_json(
        gzip.decompress(encryption.decrypt(raw[4 + n :], header["key_id"]))
    )


async def _empty(f) -> None:
    """Remove the organization and everything in it, as on a new installation."""
    db, org_id = f.db, f.org_id
    db.expunge_all()
    sites = select(Site.id).where(Site.organization_id == org_id)
    users = select(User.id).where(User.organization_id == org_id)
    for statement in (
        delete(UserSiteAccess).where(UserSiteAccess.user_id.in_(users)),
        delete(Backup).where(Backup.organization_id == org_id),
        delete(StorageLocation).where(StorageLocation.organization_id == org_id),
        delete(Device).where(Device.site_id.in_(sites)),
        delete(Controller).where(Controller.site_id.in_(sites)),
        delete(Credential).where(Credential.organization_id == org_id),
        delete(AutomationRuleRecord).where(AutomationRuleRecord.organization_id == org_id),
        delete(Site).where(Site.organization_id == org_id),
        delete(User).where(User.organization_id == org_id),
        delete(Organization).where(Organization.id == org_id),
    ):
        await db.execute(statement.execution_options(synchronize_session=False))
    await db.flush()


async def _restore(f, raw: bytes, *, secrets: bool, overwrite: bool = True) -> dict[str, Any]:
    """The core part of the restore report, on whatever the database holds now."""
    if secrets:
        out = await BackupService(f.db).restore_fresh_instance_from_vault(raw, passphrase=PHRASE)
        report = out["result"]
    else:
        report = await _restore_archive(f, _open(raw, secrets=False), overwrite=overwrite)
    f.db.expunge_all()
    assert report["summary"]["total_errors"] == 0, report
    return report["contributors"][0]


async def _restore_archive(
    f,
    archive: BackupArchive,
    *,
    secrets: bool = False,
    overwrite: bool = True,
    dry_run: bool = False,
    users: bool = True,
) -> dict[str, Any]:
    if await f.db.get(Organization, f.org_id) is None:
        f.db.add(Organization(id=f.org_id, name="Fresh", slug=f"fresh-{f.tag}"))
        await f.db.flush()
    return await BackupService(f.db)._dispatch_restore_via_contributors(
        archive,
        organization_id=f.org_id,
        dry_run=dry_run,
        restore_options={
            "include_secrets": secrets,
            "restore_users": users,
            "restore_devices": True,
            "overwrite_existing": overwrite,
        },
    )


async def _round_trip(f, *, secrets: bool) -> tuple[Backup, dict[str, Any]]:
    await f.db.commit()
    backup, raw = await _write(f, secrets=secrets)
    await _empty(f)
    return backup, await _restore(f, raw, secrets=secrets)


# ── E329: grants on a deleted site ─────────────────────────────────────────


async def _people(f) -> SimpleNamespace:
    """One account per kind of grant: only the deleted site, both, live only, none."""
    people = {
        name: _user(f.org, f"{name}-{f.tag}", role)
        for name, role in (
            ("stranded", "site_admin"),
            ("both", "operator"),
            ("live", "viewer"),
            ("everywhere", "operator"),
            ("orgadmin", "org_admin"),
        )
    }
    f.db.add_all(people.values())
    await f.db.flush()
    for name, site, level in (
        ("stranded", "closed", "admin"),
        ("both", "closed", "write"),
        ("both", "main", "read"),
        ("live", "main", "read"),
        ("orgadmin", "closed", "read"),
    ):
        f.db.add(
            UserSiteAccess(user_id=people[name].id, site_id=f.sites[site].id, access_level=level)
        )
    await f.db.flush()
    return SimpleNamespace(**{name: user.id for name, user in people.items()})


async def test_a_grant_on_a_deleted_site_does_not_stop_the_vault(source) -> None:
    """E329: the vault is made, and everybody comes back with the rights from before: who
    was limited to a deleted site is still limited to it, and so reaches nothing."""
    f = source
    ids = await _people(f)

    backup, report = await _round_trip(f, secrets=True)

    users = {
        u.id: u for u in await f.db.scalars(select(User).where(User.organization_id == f.org_id))
    }
    assert set(users) == {f.admin.id, *vars(ids).values()}
    assert all(user.is_active for user in users.values())
    grants = {
        (g.user_id, g.site_id, g.access_level)
        for g in await f.db.scalars(
            select(UserSiteAccess).where(UserSiteAccess.user_id.in_(list(users)))
        )
    }
    main, closed = f.sites["main"].id, f.sites["closed"].id
    assert grants == {
        (ids.stranded, closed, "admin"),
        (ids.both, closed, "write"),
        (ids.both, main, "read"),
        (ids.live, main, "read"),
        (ids.orgadmin, closed, "read"),
    }
    assert (await f.db.get(Site, closed)).deleted_at is not None
    assert backup.error_message is None and report["warnings"] == []


async def test_a_config_snapshot_brings_no_account_back_ready_to_use(source) -> None:
    """E329: the normal archive (.fsdn) has no grants, and an account without one reaches
    every site. So each comes back switched off, and the report says what to do first."""
    f = source
    ids = await _people(f)

    backup, report = await _round_trip(f, secrets=False)

    assert backup.error_message is None
    for identifier in vars(ids).values():
        assert (await f.db.get(User, identifier)).is_active is False
    assert any(ACCOUNT_SETUP_STEPS in warning for warning in report["warnings"])


async def test_a_vault_goes_back_over_the_system_it_came_from(source) -> None:
    """E329: a grant left on a deleted site is no conflict for an overwrite restore."""
    f = source
    ids = await _people(f)
    await f.db.commit()
    _, raw = await _write(f, secrets=True)
    f.db.expunge_all()

    report = await _restore_archive(f, _open(raw, secrets=True), secrets=True)

    assert report["summary"]["total_errors"] == 0, report
    f.db.expunge_all()
    left = set(
        await f.db.scalars(
            select(UserSiteAccess.site_id).where(UserSiteAccess.user_id == ids.stranded)
        )
    )
    assert left == {f.sites["closed"].id}  # still limited, still to nothing


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("overwrite", [True, False])
async def test_an_account_deleted_since_the_backup_does_not_stop_the_restore(
    source, overwrite, dry_run
) -> None:
    """E617: one such account refused every account, site and controller in the backup."""
    f = source
    ids = await _people(f)
    await f.db.commit()
    _, raw = await _write(f, secrets=True)
    for name in ("live", "orgadmin"):
        account = await f.db.get(User, getattr(ids, name), populate_existing=True)
        account.deleted_at = datetime.now(UTC)
    f.sites["main"].city = "Changed since"
    await f.db.commit()
    f.db.expunge_all()

    report = await _restore_archive(
        f, _open(raw, secrets=True), secrets=True, overwrite=overwrite, dry_run=dry_run
    )

    assert report["summary"]["total_errors"] == 0, report
    [core] = report["contributors"]
    [warning] = [w for w in core["warnings"] if w.startswith("2 users record(s) NOT restored")]
    assert "deleted on this system" in warning
    assert f"live-{f.tag} and" not in warning and f"live-{f.tag}" in warning
    assert f"orgadmin-{f.tag}" in warning and f"both-{f.tag}" not in warning
    # The grant of the deleted account goes with it.
    assert any(w.startswith("1 user_site_access record(s) NOT") for w in core["warnings"])
    f.db.expunge_all()
    assert (await f.db.get(User, ids.live)).deleted_at is not None
    changed = overwrite and not dry_run
    assert (await f.db.get(Site, f.sites["main"].id)).city == (None if changed else "Changed since")
    assert (await f.db.get(User, ids.both)).token_version == int(changed)


@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_restore_does_not_leave_an_organization_without_an_administrator(
    source, dry_run
) -> None:
    """E617: when the deleted accounts were its only administrators, it is refused."""
    f = source
    ids = await _people(f)
    await f.db.commit()
    _, raw = await _write(f, secrets=True)
    for identifier in (f.admin.id, ids.orgadmin):
        account = await f.db.get(User, identifier, populate_existing=True)
        account.deleted_at = datetime.now(UTC)
    await f.db.commit()
    f.db.expunge_all()

    report = await _restore_archive(f, _open(raw, secrets=True), secrets=True, dry_run=dry_run)

    assert "Create an administrator first" in str(report["contributors"][0]["errors"])


@pytest.mark.parametrize("overwrite", [True, False])
async def test_an_account_that_lost_its_last_limit_is_named(source, overwrite) -> None:
    """E614 review: the backup limits it to a site that was deleted here, together with the
    grant. An account without a grant reaches every site, and nothing said so."""
    f = source
    limited, free = (_user(f.org, f"{n}-{f.tag}", "operator") for n in ("limited", "free"))
    f.db.add_all([limited, free])
    await f.db.flush()
    branch = f.sites["branch"]
    f.db.add(UserSiteAccess(user_id=limited.id, site_id=branch.id, access_level="read"))
    await f.db.commit()
    _, raw = await _write(f, secrets=True)
    await f.db.execute(delete(UserSiteAccess).where(UserSiteAccess.user_id == limited.id))
    await _delete_site(f, "branch")
    f.db.expunge_all()

    report = await _restore_archive(f, _open(raw, secrets=True), secrets=True, overwrite=overwrite)

    assert report["summary"]["total_errors"] == 0, report
    [warning] = [w for w in report["contributors"][0]["warnings"] if "no site limit here" in w]
    assert f"limited-{f.tag}" in warning and "had one in the backup" in warning
    assert f"free-{f.tag}" not in warning


async def _delete_site(f, name: str) -> UUID:
    site = f.sites[name]
    site.deleted_at = datetime.now(UTC)
    await f.db.commit()
    return site.id


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("overwrite", [True, False])
async def test_a_site_deleted_since_the_backup_does_not_stop_the_restore(
    source, overwrite, dry_run
) -> None:
    """E329: the grants on it are still here, and one of them refused every account."""
    f = source
    ids = await _people(f)
    await f.db.commit()
    _, raw = await _write(f, secrets=True)
    # One of the two was edited afterwards, so its row for the deleted site is gone.
    await _delete_site(f, "main")
    await f.db.execute(
        delete(UserSiteAccess).where(
            UserSiteAccess.user_id == ids.both, UserSiteAccess.site_id == f.sites["main"].id
        )
    )
    (await f.db.get(User, ids.live)).full_name = "Changed since"
    await f.db.commit()
    grants = select(
        UserSiteAccess.user_id, UserSiteAccess.site_id, UserSiteAccess.access_level
    ).where(UserSiteAccess.user_id.in_(list(vars(ids).values())))
    before = set((await f.db.execute(grants)).all())
    f.db.expunge_all()

    report = await _restore_archive(
        f, _open(raw, secrets=True), secrets=True, overwrite=overwrite, dry_run=dry_run
    )

    assert report["summary"]["total_errors"] == 0, report
    assert any(
        w.startswith("2 user_site_access record(s) NOT restored") and "were deleted on this" in w
        for w in report["contributors"][0]["warnings"]
    )
    f.db.expunge_all()
    # Nobody has more or fewer sites than before, and the rest of the restore is done.
    assert set((await f.db.execute(grants)).all()) == before
    live = await f.db.get(User, ids.live)
    assert live.is_active is True
    assert live.full_name == (None if overwrite and not dry_run else "Changed since")


async def test_an_account_comes_back_limited_to_a_site_deleted_since(source) -> None:
    """E329: with its only site deleted here, an account the restore creates would reach
    every site without that grant. It refused the whole vault for that."""
    f = source
    ids = await _people(f)
    await f.db.commit()
    _, raw = await _write(f, secrets=True)
    main = await _delete_site(f, "main")
    await f.db.execute(delete(UserSiteAccess).where(UserSiteAccess.user_id == ids.live))
    await f.db.execute(delete(User).where(User.id == ids.live))
    await f.db.commit()
    f.db.expunge_all()

    report = await _restore_archive(f, _open(raw, secrets=True), secrets=True)

    assert report["summary"]["total_errors"] == 0, report
    f.db.expunge_all()
    assert (await f.db.get(User, ids.live)).is_active is True
    grants = await f.db.scalars(
        select(UserSiteAccess.site_id).where(UserSiteAccess.user_id == ids.live)
    )
    assert list(grants) == [main]
    assert (await f.db.get(Site, main)).deleted_at is not None


# ── E330: what a device may belong to ──────────────────────────────────────


async def _network(f) -> SimpleNamespace:
    """A controller of the main site that also serves the branch, with its devices."""
    db = f.db
    main, branch, closed = (f.sites[name] for name in ("main", "branch", "closed"))
    shared = Credential(
        organization_id=f.org.id,
        site_id=main.id,
        name="Main login",
        credential_type="password",
        username="reader",
    )
    deleted = Credential(
        organization_id=f.org.id,
        name="Old login",
        credential_type="password",
        deleted_at=datetime.now(UTC),
    )
    controller = Controller(
        site_id=main.id,
        name="Omada",
        controller_type="omada",
        host="192.0.2.10",
        port=8043,
        config={
            "username": "reader",
            "site_mappings": {
                "up-main": str(main.id),
                "up-branch": str(branch.id),
                "up-closed": str(closed.id),
            },
        },
    )
    db.add_all([shared, deleted, controller])
    await db.flush()
    devices = {
        name: Device(
            name=name,
            device_type="switch",
            status="online",
            site_id=site.id,
            controller_id=controller.id,
            credential_id=credential,
        )
        for name, site, credential in (
            ("home", main, None),
            ("mapped", branch, None),
            ("other-site-login", branch, shared.id),
            ("deleted-login", main, deleted.id),
        )
    }
    db.add_all(devices.values())
    await db.flush()
    return SimpleNamespace(
        controller=controller.id,
        shared=shared.id,
        deleted=deleted.id,
        main=main.id,
        branch=branch.id,
        ids={name: device.id for name, device in devices.items()},
    )


@pytest.mark.parametrize("secrets", [True, False])
async def test_every_device_of_a_multi_site_controller_comes_back(source, secrets) -> None:
    """E330: mapped sites, a credential of another site and a deleted credential."""
    f = source
    net = await _network(f)

    _, report = await _round_trip(f, secrets=secrets)

    rows = {
        d.name: (d.id, d.site_id, d.controller_id, d.credential_id)
        for d in await f.db.scalars(select(Device).where(Device.controller_id == net.controller))
    }
    assert rows == {
        "home": (net.ids["home"], net.main, net.controller, None),
        "mapped": (net.ids["mapped"], net.branch, net.controller, None),
        "other-site-login": (
            net.ids["other-site-login"],
            net.branch,
            net.controller,
            net.shared,
        ),
        "deleted-login": (net.ids["deleted-login"], net.main, net.controller, None),
    }
    controller = await f.db.get(Controller, net.controller)
    # The deleted site is in no archive, so its mapping would point at nothing.
    assert controller.site_mappings == {"up-main": str(net.main), "up-branch": str(net.branch)}
    lost = [w for w in report["warnings"] if "stored credential that is deleted" in w]
    assert len(lost) == 1 and lost[0].startswith("1 devices record(s)")
    assert not any("cross-tenant" in w for w in report["warnings"])


async def test_a_parent_of_another_organization_is_still_refused(source) -> None:
    """E330: a mapping, a credential id or a controller id opens no other organization."""
    f = source
    net = await _network(f)
    other = Organization(name="Owned other", slug=f"other-{f.tag}")
    f.db.add(other)
    await f.db.flush()
    foreign_site = Site(name="Foreign", slug=f"foreign-{f.tag}", organization_id=other.id)
    f.db.add(foreign_site)
    await f.db.flush()
    foreign_login = Credential(
        organization_id=other.id, name="Foreign login", credential_type="password"
    )
    foreign_controller = Controller(
        site_id=foreign_site.id,
        name="Foreign controller",
        controller_type="omada",
        host="192.0.2.20",
        port=8043,
        config={"site_mappings": {"x": str(net.main)}},
    )
    f.db.add_all([foreign_login, foreign_controller])
    await f.db.commit()
    foreign = {
        "site_id": str(foreign_site.id),
        "credential_id": str(foreign_login.id),
        "controller_id": str(foreign_controller.id),
    }
    _, raw = await _write(f, secrets=True)
    archive = _open(raw, secrets=True)
    core = archive.contributors["core"]
    core["controllers"][0]["config"]["site_mappings"]["up-foreign"] = foreign["site_id"]
    template = next(d for d in core["devices"] if d["name"] == "home")
    attacks = {
        field: {**template, "id": str(uuid4()), "name": f"via {field}", field: value}
        for field, value in foreign.items()
    }
    core["devices"].extend(attacks.values())
    await _empty(f)

    report = await _restore_archive(f, archive, secrets=True)

    assert report["summary"]["total_errors"] == 0, report
    for record in attacks.values():
        assert await f.db.get(Device, UUID(record["id"])) is None
    warnings = report["contributors"][0]["warnings"]
    assert any(w.startswith("3 devices record(s)") and "cross-tenant" in w for w in warnings)
    controller = await f.db.get(Controller, net.controller, populate_existing=True)
    assert foreign["site_id"] not in controller.site_mappings.values()


@pytest.mark.parametrize("here", ["gone", "deleted-link", "own-controller"])
async def test_a_device_in_a_site_its_controller_left_comes_back_without_it(source, here) -> None:
    """E330: the site is no longer mapped to the controller, and the device was dropped."""
    f = source
    net = await _network(f)
    await f.db.commit()
    _, raw = await _write(f, secrets=False)
    controller = await f.db.get(Controller, net.controller)
    controller.config = {**controller.config, "site_mappings": {"up-main": str(net.main)}}
    kept = None
    if here == "gone":
        await f.db.execute(delete(Device).where(Device.id == net.ids["mapped"]))
    else:
        if here == "own-controller":
            other = Controller(
                site_id=net.branch,
                name="Its own",
                controller_type="omada",
                host="192.0.2.12",
                port=8043,
            )
            f.db.add(other)
            await f.db.flush()
            kept = other.id
        mapped = await f.db.get(Device, net.ids["mapped"])
        mapped.controller_id, mapped.name = kept, "Changed since"
    await f.db.commit()

    report = await _restore(f, raw, secrets=False)

    device = await f.db.get(Device, net.ids["mapped"])
    assert (device.name, device.site_id, device.controller_id) == ("mapped", net.branch, kept)
    home = await f.db.get(Device, net.ids["home"])
    assert home.controller_id == net.controller
    # "mapped" and "other-site-login" are the two devices in that site.
    assert any(w.startswith("2 devices record(s) are in a site") for w in report["warnings"])
    assert not any("NOT restored" in w for w in report["warnings"])


async def test_a_deleted_record_is_not_blamed_on_another_organization(source) -> None:
    """E340: restoring to get a deleted device back says why it does not come back."""
    f = source
    net = await _network(f)
    await f.db.commit()
    _, raw = await _write(f, secrets=False)
    device = await f.db.get(Device, net.ids["home"], populate_existing=True)
    device.deleted_at = datetime.now(UTC)
    await f.db.commit()

    report = await _restore(f, raw, secrets=False)

    assert (await f.db.get(Device, net.ids["home"])).deleted_at is not None
    assert any(
        w.startswith("1 devices record(s) NOT restored") and "deleted on this system" in w
        for w in report["warnings"]
    )
    assert not any("cross-tenant" in w for w in report["warnings"])


# ── E331: controller secrets under a new key ───────────────────────────────


def _proxmox(f) -> Controller:
    return Controller(
        site_id=f.sites["main"].id,
        name="Proxmox",
        controller_type="proxmox",
        host="192.0.2.30",
        port=8006,
        config={
            "auth_type": "token",
            "token_id": "root@pam!freesdn",
            "token_secret": encrypt_credential("owned-proxmox-token"),
            "password": encrypt_credential("owned-password"),
            "client_secret": encrypt_credential("owned-client-secret"),
        },
    )


async def test_a_proxmox_token_opens_under_the_new_key(source, monkeypatch) -> None:
    """E331: every controller secret is sealed again under the new system's key."""
    f = source
    controller = _proxmox(f)
    f.db.add(controller)
    await f.db.commit()
    old = dict(controller.config)
    _, raw = await _write(f, secrets=True)
    await _empty(f)
    monkeypatch.setattr(crypto, "_fernet", Fernet(Fernet.generate_key()))

    await _restore(f, raw, secrets=True)

    config = (await f.db.get(Controller, controller.id)).config
    assert {k: decrypt_credential(config[k]) for k in CONTROLLER_SECRET_CONFIG_KEYS} == {
        "password": "owned-password",
        "client_secret": "owned-client-secret",
        "token_secret": "owned-proxmox-token",
    }
    assert all(config[k] != old[k] for k in CONTROLLER_SECRET_CONFIG_KEYS)
    assert config["token_id"] == "root@pam!freesdn"


async def test_a_login_under_an_old_key_does_not_stop_the_backup(source) -> None:
    """E331: an install that restored an old vault still holds such a token; from the
    upgrade on, every full backup of it failed. It is left out, and the backup says so."""
    f = source
    broken, healthy = _proxmox(f), _proxmox(f)
    healthy.name = "Healthy"
    lost = Fernet(Fernet.generate_key()).encrypt(b"owned-lost-token").decode()
    broken.config = {**broken.config, "token_secret": lost}
    f.db.add_all([broken, healthy])
    await f.db.commit()
    broken_id = broken.id

    backup, raw = await _write(f, secrets=True)

    assert backup.omitted_contributors == []
    assert backup.error_message.startswith("1 controller(s) are incomplete in this backup")
    assert "Enter it again" in backup.error_message
    archive = _open(raw, secrets=True)
    assert lost not in archive.model_dump_json()
    configs = {c["name"]: c["config"] for c in archive.contributors["core"]["controllers"]}
    assert "token_secret" not in configs["Proxmox"]
    assert configs["Proxmox"]["password"] == "owned-password"
    assert configs["Healthy"]["token_secret"] == "owned-proxmox-token"

    # Entered again meanwhile: a restore over this system keeps it, and still says so.
    broken.config = {**broken.config, "token_secret": encrypt_credential("owned-new-token")}
    await f.db.commit()
    f.db.expunge_all()
    report = await _restore_archive(f, archive, secrets=True, users=False)
    assert any("Proxmox" in w for w in report["contributors"][0]["warnings"])
    f.db.expunge_all()
    config = (await f.db.get(Controller, broken_id)).config
    assert decrypt_credential(config["token_secret"]) == "owned-new-token"
    # On an empty system there is none to keep.
    await _empty(f)
    await _restore(f, raw, secrets=True)
    config = (await f.db.get(Controller, broken_id)).config
    assert "token_secret" not in config
    assert decrypt_credential(config["password"]) == "owned-password"


async def test_an_older_vault_says_which_secret_it_cannot_open(source, monkeypatch) -> None:
    """E331: a vault made before the fix holds the token under the old system's key."""
    f = source
    controller = _proxmox(f)
    f.db.add(controller)
    await f.db.commit()
    sealed = controller.config["token_secret"]
    _, raw = await _write(f, secrets=True)
    archive = _open(raw, secrets=True)
    archive.contributors["core"]["controllers"][0]["config"]["token_secret"] = sealed
    await _empty(f)
    monkeypatch.setattr(crypto, "_fernet", Fernet(Fernet.generate_key()))

    report = await _restore_archive(f, archive, secrets=True)

    config = (await f.db.get(Controller, controller.id, populate_existing=True)).config
    assert "token_secret" not in config
    assert decrypt_credential(config["password"]) == "owned-password"
    warnings = report["contributors"][0]["warnings"]
    assert any("came back incomplete: Proxmox" in w and "enter it again" in w for w in warnings)


def test_every_secret_a_controller_is_saved_with_is_in_the_one_list() -> None:
    """E331: a key sealed by the controller or setup code and missing here is lost again."""
    root = Path(crypto.__file__).parents[1]
    sealed: set[str] = set()
    for name in ("api/v1/endpoints/controllers.py", "setup/service.py"):
        source_text = (root / name).read_text(encoding="utf-8")
        sealed |= set(re.findall(r'"(\w+)"\]\s*=\s*\(?\s*encrypt_credential\(', source_text))
    assert {"password", "client_secret", "token_secret"} <= sealed
    assert sealed <= set(CONTROLLER_SECRET_CONFIG_KEYS)


# ── E332: the settings of sites and devices ────────────────────────────────

SITE_VALUES: dict[str, Any] = {
    "description": "Head office",
    "address": "1 Example Street",
    "city": "Example",
    "country": "CA",
    "timezone": "America/Toronto",
    "time_format": "12h",
    "date_format": "DD/MM/YYYY",
    "subnets": [{"cidr": "192.0.2.0/24", "name": "Phones", "vlan_id": 20}],
    "gateway_ip": "192.0.2.1",
    "settings": {"reach_mode": "agent"},
    "is_active": True,
}
DEVICE_VALUES: dict[str, Any] = {
    "manufacturer": "TP-Link",
    "model": "SG3428X",
    "serial_number": "OWNED-1",
    "mac_address": "02:00:00:00:10:01",
    "ip_address": "192.0.2.40",
    "external_id": "owned-external",
    "firmware_version": "1.2.3",
    "connection_type": "wired",
    "vlan_id": 20,
    "location": "Rack 2",
    "floor": "1",
    "room": "Server room",
    "notes": "Do not reboot during office hours",
    "is_adopted": True,
    "is_managed": True,
    "is_active": True,
    "lifecycle_state": "managed",
    "device_metadata": {"ports": 28},
    "capabilities": {"poe": True},
}


@pytest.mark.parametrize("secrets", [True, False])
async def test_sites_and_devices_keep_their_settings(source, secrets) -> None:
    """E332: subnets, reach mode, notes, places and the lifecycle state come back."""
    f = source
    site = f.sites["main"]
    for name, value in SITE_VALUES.items():
        setattr(site, name, value)
    device = Device(name="Core", device_type="switch", status="online", site_id=site.id)
    for name, value in DEVICE_VALUES.items():
        setattr(device, name, value)
    rule = AutomationRuleRecord(
        organization_id=f.org.id,
        name="Nightly",
        trigger_type="manual",
        trigger_config={"a": 1},
        actions=[{"type": "log"}],
        priority=7,
    )
    f.db.add_all([device, rule])
    await f.db.flush()

    await _round_trip(f, secrets=secrets)

    restored = await f.db.get(Site, site.id)
    assert {k: getattr(restored, k) for k in SITE_VALUES} == SITE_VALUES
    restored = await f.db.get(Device, device.id)
    assert {k: getattr(restored, k) for k in DEVICE_VALUES} == DEVICE_VALUES
    restored = await f.db.get(AutomationRuleRecord, rule.id)
    assert (restored.priority, restored.trigger_config, restored.actions) == (
        7,
        {"a": 1},
        [{"type": "log"}],
    )


# ── E458: the switches of the restore dialog ───────────────────────────────


@pytest.mark.parametrize("switch", [{}, {"restore_automation": False}])
async def test_the_automation_switch_decides_about_the_rules(source, monkeypatch, switch) -> None:
    """E458: switched off, the current rules stay. They were replaced all the same."""
    monkeypatch.setattr(contributors, "capture_rollback_slot", AsyncMock())
    f = source
    admin = CurrentUser(
        User(id=f.admin.id, organization_id=f.org_id, role="super_admin"), permissions=[]
    )
    kept = AutomationRuleRecord(
        organization_id=f.org_id, name="Then", trigger_type="manual", trigger_config={}, actions=[]
    )
    removed = AutomationRuleRecord(
        organization_id=f.org_id, name="Gone", trigger_type="manual", trigger_config={}, actions=[]
    )
    site = f.sites["main"]
    site.city = "Then"
    f.db.add_all([kept, removed])
    await f.db.commit()
    backup, _raw = await _write(f, secrets=False)
    backup_id, kept_id, removed_id, site_id = backup.id, kept.id, removed.id, site.id
    kept.name, site.city = "Now", "Now"
    await f.db.delete(removed)
    await f.db.commit()

    job = await api.restore_backup(
        RestoreRequest(backup_id=backup_id, overwrite_existing=True, dry_run=False, **switch),
        f.db,
        admin,
    )

    assert job.status == "completed", job.restore_log
    f.db.expunge_all()
    restored = not switch
    assert (await f.db.get(AutomationRuleRecord, kept_id)).name == ("Then" if restored else "Now")
    assert (await f.db.get(AutomationRuleRecord, removed_id) is not None) is restored
    assert (await f.db.get(Site, site_id)).city == "Then"  # nothing else is left out


@pytest.mark.parametrize("target", ["target_site_id", "target_device_ids"])
def test_a_limit_the_restore_does_not_apply_is_refused(target) -> None:
    """E458: "only this site" restored everything in the archive."""
    value = uuid4() if target == "target_site_id" else [uuid4()]

    with pytest.raises(ValidationError, match="cannot be limited to a site") as refused:
        RestoreRequest(backup_id=uuid4(), **{target: value})

    assert refused.value.errors()[0]["loc"] == (target,)
    assert RestoreRequest(backup_id=uuid4(), **{target: None}).dry_run is True


# ── E508: the files Import takes ───────────────────────────────────────────


async def _import(f, raw: bytes, **options: bool) -> dict[str, Any]:
    admin = User(id=f.admin.id, organization_id=f.org_id, role="super_admin")
    return await api.import_config(
        f.db,
        CurrentUser(admin, permissions=[]),
        file=UploadFile(io.BytesIO(raw)),
        dry_run=options.get("dry_run", True),
        overwrite_existing=options.get("overwrite_existing", False),
    )


async def _export(f, **options: bool) -> bytes:
    return await BackupService(f.db).export_config(organization_id=f.org_id, **options)


@pytest.mark.parametrize("kind", ["fsdn", "json", "json.gz"])
async def test_import_takes_what_this_installation_writes(source, kind) -> None:
    """E508: an encrypted .fsdn and the file of Export; both were refused."""
    f = source
    site = f.sites["main"]
    for name, value in SITE_VALUES.items():
        setattr(site, name, value)
    controller = Controller(
        site_id=site.id,
        name="Then",
        controller_type="omada",
        host="192.0.2.10",
        port=8043,
        config={"username": "reader", "password": encrypt_credential("owned-secret")},
    )
    f.db.add(controller)
    await f.db.flush()
    device = Device(
        name="Core",
        device_type="switch",
        status="online",
        site_id=site.id,
        controller_id=controller.id,
        **{k: v for k, v in DEVICE_VALUES.items() if k != "is_active"},
    )
    f.db.add(device)
    await f.db.commit()
    if kind == "fsdn":
        _backup, raw = await _write(f, secrets=False)
        assert json.loads(raw[4 : 4 + int.from_bytes(raw[:4], "big")])["encrypted"] is True
    else:
        raw = await _export(f, compress=kind == "json.gz")
    assert b"owned-secret" not in raw
    ids = SimpleNamespace(site=site.id, controller=controller.id, device=device.id)
    site.city, controller.name = "Now", "Now"
    await f.db.delete(device)
    await f.db.commit()

    preview = await _import(f, raw)
    assert preview["would_import"]["devices"]["created"] == 1
    assert (await f.db.get(Site, ids.site, populate_existing=True)).city == "Now"
    done = await _import(f, raw, dry_run=False, overwrite_existing=True)

    assert done["success"] is True
    f.db.expunge_all()
    restored = await f.db.get(Site, ids.site)
    assert {k: getattr(restored, k) for k in SITE_VALUES} == SITE_VALUES
    restored = await f.db.get(Device, ids.device)
    assert {k: getattr(restored, k) for k in DEVICE_VALUES} == DEVICE_VALUES
    assert restored.controller_id == ids.controller
    restored = await f.db.get(Controller, ids.controller)
    assert (restored.name, decrypt_credential(restored.config["password"])) == (
        "Then",
        "owned-secret",
    )


async def test_import_says_why_it_cannot_open_a_file(source, monkeypatch) -> None:
    """E508: another installation's key and a Full backup each get their own reason."""
    f = source
    await f.db.commit()
    _backup, snapshot = await _write(f, secrets=False)
    _backup, vault = await _write(f, secrets=True)

    async def refused(raw: bytes) -> str:
        with pytest.raises(HTTPException) as error:
            await _import(f, raw)
        assert error.value.status_code == 400
        return error.value.detail

    assert "This is a Full backup (.fsdnvault)" in await refused(vault)
    monkeypatch.setattr(settings, "SECRET_KEY", "owned-key-of-another-installation-" + "x" * 32)
    assert "made by another installation" in await refused(snapshot)


@pytest.mark.parametrize("saved_as", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le"])
@pytest.mark.parametrize("packed", [False, True])
async def test_import_reads_an_export_that_an_editor_saved(source, saved_as, packed) -> None:
    """E1932: with a mark in front or in UTF-16 it was a damaged .fsdn file."""
    f = source
    await f.db.commit()
    export = json.loads(await _export(f))
    export["data"]["sites"][0]["name"] = "Büro 前门"
    text = json.dumps(export, ensure_ascii=False)
    file = (("\n" if saved_as == "utf-8" else "") + text).encode(saved_as)
    answer = await _import(f, gzip.compress(file) if packed else file, dry_run=True)
    plain = await _import(f, text.encode(), dry_run=True)
    assert answer == plain


async def test_import_reads_only_an_export_it_knows(source) -> None:
    """E508: damaged, too deep, of another layout, no export, another organization's."""
    f = source
    await f.db.commit()
    raw = await _export(f)
    export = json.loads(raw)
    assert export["data"]["sites"]
    foreign = json.loads(raw)
    foreign["data"]["sites"][0]["organization_id"] = str(uuid4())
    deep = b'{"schema_version": 2, "data": {"sites": ' + b"[" * 200_000

    for content, reason in (
        (raw[:-40], "damaged or incomplete"),
        (gzip.compress(raw)[:-40], "damaged or incomplete"),
        (deep, "damaged or incomplete"),
        (json.dumps({**export, "schema_version": 3}).encode(), "another file layout"),
        (json.dumps({"openapi": "3.1.0"}).encode(), "not a FreeSDN configuration export"),
        (json.dumps(foreign).encode(), "another organization"),
    ):
        with pytest.raises(HTTPException) as error:
            await _import(f, content, dry_run=False)
        assert (error.value.status_code, reason in error.value.detail) == (400, True), reason


# ── E574: an import after something was deleted here ────────────────────────


def _as_the_app_stores_them(sites: list[Site]) -> list[Any]:
    """A controller of each kind that is its own device, reached by name, and the devices
    their discovery makes: address and MAC as the adapters give them."""
    rows: list[Any] = []
    for number, (kind, device_type, host, mac, address) in enumerate(
        (
            ("opnsense", "firewall", "fw.corp.local", None, "fw.corp.local"),
            ("pfsense", "firewall", "gw-2", None, "gw-2"),
            ("mikrotik", "router", "router_1.corp", None, "router_1.corp"),
            ("freepbx", "voip_pbx", "pbx.corp.local", "00:00:00:00:00:00", "pbx.corp.local"),
            ("hikvision", "nvr", "nvr.example.com", "02:00:00:00:20:01", "nvr.example.com"),
            ("generic_onvif", "camera", "kamera-süd", "02:00:00:00:20:02", "kamera-süd"),
            ("openwrt", "router", "fe80::1%eth0", "02:00:00:00:20:03", "fe80::1%eth0"),
            ("proxmox", "hypervisor", "192.0.2.5", "proxmox-pve1", "::ffff:192.0.2.5"),
            ("truenas", "storage", "nas", "VMware-56 4d 00 0", None),
            ("grandstream", "phone", "192.0.2.6", "02:00:00:00:20:04", ""),
        )
    ):
        controller = Controller(
            id=uuid4(),
            site_id=sites[number % len(sites)].id,
            name=f"Own {kind}",
            controller_type=kind,
            host=host,
            port=443,
            status=("connected", "unreachable", "syncing", "unknown")[number % 4],
            sync_interval_seconds=600,
            config={"connection_mode": "local"},
        )
        rows += [
            controller,
            Device(
                site_id=controller.site_id,
                controller_id=controller.id,
                name=f"{kind} @ {host}",
                device_type=device_type,
                status=("online", "offline", "adopting", "degraded", "unknown")[number % 5],
                mac_address=mac,
                ip_address=address,
                firmware_version="" if number % 2 else None,
                discovery_data={"source_name": kind},
            ),
        ]
    return rows


def _records_of(raw: bytes) -> dict[str, dict[str, Any]]:
    """What an export says of each record, without the times and people of its writing."""
    data = json.loads(raw)
    data = data.get("data", data)
    written = {"created_at", "updated_at", "created_by", "updated_by"}
    return {
        f"{section} {record['id']}": {k: v for k, v in record.items() if k not in written}
        for section in ("sites", "controllers", "devices")
        for record in data[section]
    }


@pytest.mark.parametrize("emptied", [False, True])
async def test_an_import_of_an_own_export_drops_nothing(source, emptied: bool) -> None:
    """E1081: the import leaves out what the pages do not accept, and FreeSDN stores more than
    that by itself: a firewall that is its own controller has the name of that one as its
    address. What an export of a filled database says is what it says after its import."""
    from app.setup import sample_data

    f = source
    main = f.sites["main"]
    for name, value in SITE_VALUES.items():
        setattr(main, name, value)
    # As an agent reports them, more than the page takes, and as a tunnel's brain does.
    f.sites["branch"].subnets = [
        {
            "cidr": f"10.{n // 256}.{n % 256}.0/24",
            "name": "auto-discovered" if n % 2 else "Brain (Own opnsense)",
            "vlan_id": None if n % 2 else n + 1,
            "description": "Discovered by agent Edge",
        }
        for n in range(300)
    ]
    more = await sample_data._create_extra_sites(f.db, f.org_id)
    ids = [main.id, *(site.id for site in more)]
    controllers = await sample_data._create_sample_controllers(f.db, ids)
    controllers[0].config = {"site_mappings": {"up-main": str(main.id), "up-dc": str(ids[1])}}
    await sample_data._create_devices(f.db, controllers, ids)
    f.db.add_all(_as_the_app_stores_them([main, f.sites["branch"], *more]))
    await f.db.commit()

    raw = await _export(f, include_users=False)
    before = _records_of(raw)
    assert len(before) > 60
    if emptied:
        await _empty(f)
        f.db.add(Organization(id=f.org_id, name="Fresh", slug=f"fresh-{f.tag}"))
        await f.db.commit()
    done = await _import(f, raw, dry_run=False, overwrite_existing=True)
    f.db.expunge_all()
    assert done["success"] is True, done
    assert done["message"].partition(". ")[2] == "", done["message"]
    after = _records_of(await _export(f))
    assert after.keys() == before.keys()
    assert [(k, after[k], before[k]) for k in before if after[k] != before[k]] == []


async def _both_ways(f, raw: bytes) -> tuple[dict[str, dict[str, int]], str]:
    """The counts and the notes of an overwriting import; its preview says the same."""
    preview = await _import(f, raw, overwrite_existing=True)
    f.db.expunge_all()
    done = await _import(f, raw, dry_run=False, overwrite_existing=True)
    f.db.expunge_all()
    assert (preview["success"], done["success"]) == (True, True)
    assert preview["would_import"] == done["imported"]
    notes = done["message"].partition(". ")[2]
    assert notes and notes == preview["message"].partition(". ")[2]
    return done["imported"], notes


async def test_an_import_leaves_out_what_was_deleted_here(source) -> None:
    """E574: one deletion since the export made Import refuse the whole file."""
    f = source
    net = await _network(f)
    leaver = _user(f.org, f"leaver-{f.tag}", "viewer")
    retired = Controller(
        site_id=net.main, name="Retired", controller_type="omada", host="192.0.2.11", port=8043
    )
    f.db.add_all([leaver, retired])
    await f.db.flush()
    f.db.add_all(
        Device(name=name, device_type="switch", site_id=net.main, controller_id=controller)
        for name, controller in (("returns", net.controller), ("under-retired", retired.id))
    )
    f.sites["main"].city = "Then"
    await f.db.commit()
    _backup, raw = await _write(f, secrets=False)
    # Since then: a device, a site, a controller and a user were deleted. The rows of
    # three devices are gone altogether, so only what they belong to can tell.
    now = datetime.now(UTC)
    home = await f.db.get(Device, net.ids["home"])
    for row in (home, f.sites["branch"], retired, leaver):
        row.deleted_at = now
    await f.db.execute(
        delete(Device).where(Device.name.in_(["mapped", "returns", "under-retired"]))
    )
    f.sites["main"].city = "Now"
    await f.db.commit()
    deleted = [(type(row), row.id) for row in (home, f.sites["branch"], retired, leaver)]
    leaver_name = leaver.username

    counts, notes = await _both_ways(f, raw)

    assert counts["sites"] == {
        "created": 0,
        "updated": 1,
        "skipped": 1,
        "rejected_cross_org": 0,
        "rejected_deleted": 1,
    }
    assert counts["controllers"] == {
        "created": 0,
        "updated": 1,
        "skipped": 1,
        "rejected_cross_org": 0,
        "rejected_deleted": 1,
    }
    assert (counts["users"]["skipped"], counts["users"]["rejected_deleted"]) == (1, 1)
    # "home" itself and, by its site, "other-site-login"; then the two whose rows are gone.
    assert (counts["devices"]["rejected_deleted"], counts["devices"]["rejected_parent"]) == (2, 2)
    assert (counts["devices"]["created"], counts["devices"]["skipped"]) == (1, 4)
    for name in (
        "site branch",
        "controller Retired",
        "device home",
        "device mapped",
        "device other-site-login",
        "device under-retired",
        f"user {leaver_name}",
    ):
        assert name in notes, name
    assert "device returns" not in notes and "site main" not in notes
    assert "New user profiles" not in notes  # the one user in it is not a new one
    for model, identifier in deleted:
        assert (await f.db.get(model, identifier)).deleted_at is not None
    assert (await f.db.get(Site, net.main)).city == "Then"
    here = set(await f.db.scalars(select(Device.name).where(Device.site_id == net.main)))
    assert here == {"home", "deleted-login", "returns"}


async def test_an_import_says_how_a_new_account_becomes_usable(source) -> None:
    """E342: it said "complete account setup", which no page can do."""
    f = source
    newcomer = _user(f.org, f"newcomer-{f.tag}", "viewer")
    f.db.add(newcomer)
    await f.db.commit()
    raw = await _export(f)
    _, snapshot = await _write(f, secrets=False)
    await f.db.delete(newcomer)
    await f.db.commit()

    done = await _import(f, raw, dry_run=False)

    assert done["imported"]["users"]["created"] == 1
    await f.db.execute(delete(User).where(User.username == f"newcomer-{f.tag}"))
    await f.db.commit()
    report = await _restore(f, snapshot, secrets=False)
    for text in (done["message"], " ".join(report["warnings"])):
        assert "account setup" not in text
        assert "reset-password" in text and "then activate it" in text


async def test_an_import_brings_a_device_in_without_a_credential_that_is_gone(source) -> None:
    """E574: a new device has none, one that is here keeps its own; both are named."""
    f = source
    net = await _network(f)
    removed = Credential(organization_id=f.org_id, name="Removed login", credential_type="password")
    f.db.add(removed)
    await f.db.flush()
    home = await f.db.get(Device, net.ids["home"])
    home.credential_id = removed.id
    await f.db.commit()
    raw = await _export(f)
    home.credential_id = net.shared
    await f.db.execute(delete(Device).where(Device.id == net.ids["deleted-login"]))
    await f.db.execute(delete(Credential).where(Credential.id == removed.id))
    await f.db.commit()

    counts, notes = await _both_ways(f, raw)

    assert counts["devices"] == {
        "created": 1,
        "updated": 3,
        "skipped": 0,
        "rejected_cross_org": 0,
        "credentials_missing": 2,
    }
    assert "credential" in notes and "device home" in notes and "device deleted-login" in notes
    assert "device mapped" not in notes and "device other-site-login" not in notes
    assert (await f.db.get(Device, net.ids["deleted-login"])).credential_id is None
    assert (await f.db.get(Device, net.ids["home"])).credential_id == net.shared
    assert (await f.db.get(Device, net.ids["other-site-login"])).credential_id == net.shared


@pytest.mark.parametrize("here", ["gone", "same-controller", "own-controller"])
async def test_an_import_brings_a_device_in_without_a_controller_that_left(source, here) -> None:
    """E617: the site is no longer mapped to the controller. The restore brought such a
    device in without it, the import refused the whole file."""
    f = source
    net = await _network(f)
    await f.db.commit()
    raw = await _export(f)
    controller = await f.db.get(Controller, net.controller)
    # Moved since, too: the import takes it back to its old site, and a device that does
    # not come with it must not hold it here.
    controller.site_id, controller.config = net.branch, {}
    kept = None
    if here == "gone":
        await f.db.execute(delete(Device).where(Device.id == net.ids["mapped"]))
    elif here == "own-controller":
        other = Controller(
            site_id=net.branch,
            name="Its own",
            controller_type="omada",
            host="192.0.2.12",
            port=8043,
        )
        f.db.add(other)
        await f.db.flush()
        kept = other.id
        (await f.db.get(Device, net.ids["mapped"])).controller_id = kept
    await f.db.commit()

    counts, notes = await _both_ways(f, raw)

    assert counts["devices"]["controllers_missing"] == 2
    assert "device mapped" in notes and "device other-site-login" in notes
    assert "site mappings" in notes and "device home" not in notes
    device = await f.db.get(Device, net.ids["mapped"])
    assert (device.site_id, device.controller_id) == (net.branch, kept)
    assert (await f.db.get(Device, net.ids["home"])).controller_id == net.controller
    assert (await f.db.get(Controller, net.controller)).site_id == net.main


async def test_a_deleted_device_does_not_hold_its_controller_in_place(source) -> None:
    """E574: a controller goes back to its old site, though a deleted device was at the new."""
    f = source
    controller = Controller(
        site_id=f.sites["main"].id,
        name="Omada",
        controller_type="omada",
        host="192.0.2.10",
        port=8043,
    )
    f.db.add(controller)
    await f.db.commit()
    raw = await _export(f)
    controller.site_id = f.sites["branch"].id
    f.db.add(
        Device(
            name="late",
            device_type="switch",
            site_id=f.sites["branch"].id,
            controller_id=controller.id,
            deleted_at=datetime.now(UTC),
        )
    )
    await f.db.commit()
    controller_id, main = controller.id, f.sites["main"].id

    done = await _import(f, raw, dry_run=False, overwrite_existing=True)

    assert done["imported"]["controllers"]["updated"] == 1
    f.db.expunge_all()
    assert (await f.db.get(Controller, controller_id)).site_id == main


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("deleted", [True, False])
async def test_a_record_of_another_organization_still_refuses_the_file(
    source, deleted, dry_run
) -> None:
    """E574: only what was deleted here is left out; next to it nothing comes in either."""
    f = source
    other = Organization(name="Other", slug=f"other-{f.tag}")
    f.db.add(other)
    await f.db.flush()
    theirs = Site(
        name="Theirs",
        slug=f"theirs-{f.tag}",
        organization_id=other.id,
        deleted_at=datetime.now(UTC) if deleted else None,
    )
    f.db.add(theirs)
    await f.db.commit()
    export = json.loads(await _export(f))
    sites = export["data"]["sites"]
    sites[0]["city"] = "Changed"
    sites.append({**sites[0], "id": str(theirs.id)})
    f.sites["branch"].deleted_at = datetime.now(UTC)
    await f.db.commit()

    with pytest.raises(HTTPException) as error:
        await _import(f, json.dumps(export).encode(), dry_run=dry_run, overwrite_existing=True)

    assert error.value.status_code == 400
    f.db.expunge_all()
    assert "Changed" not in set(await f.db.scalars(select(Site.city)))


async def test_a_config_snapshot_holds_no_secret_from_free_settings(source) -> None:
    """E332: the settings travel now, a secret somebody put in them does not."""
    f = source
    f.sites["main"].settings = {"reach_mode": "direct", "wifi_password": "owned-free-secret"}
    f.db.add(
        Credential(
            organization_id=f.org.id,
            name="SNMP",
            credential_type="snmp",
            options={"port": 161, "auth_password": "owned-option-secret"},
        )
    )
    await f.db.commit()

    _, raw = await _write(f, secrets=False)

    text = _open(raw, secrets=False).model_dump_json()
    assert "owned-free-secret" not in text and "owned-option-secret" not in text
    assert '"reach_mode":"direct"' in text.replace(" ", "")
    # Restored over the same system, the entry that was left out stays as it is.
    f.sites["main"].settings = {"reach_mode": "agent", "wifi_password": "owned-free-secret"}
    await f.db.commit()
    await _restore(f, raw, secrets=False)
    assert (await f.db.get(Site, f.sites["main"].id)).settings == {
        "reach_mode": "direct",
        "wifi_password": "owned-free-secret",
    }


async def test_a_config_snapshot_holds_no_key_to_a_stream(source) -> None:
    """E332: a UniFi Protect camera's record travels now; these two open its picture."""
    f = source
    device = Device(
        name="Door",
        device_type="camera",
        site_id=f.sites["main"].id,
        device_metadata={
            "type": "G4 Pro",
            "channels": [{"id": 0, "rtspAlias": "ownedStreamAlias"}],
            "streamSharing": {"enabled": True, "shareLink": "https://192.0.2.9/s/ownedShare"},
        },
    )
    f.db.add(device)
    await f.db.commit()

    _, snapshot = await _write(f, secrets=False)
    _, vault = await _write(f, secrets=True)

    for text in (
        _open(snapshot, secrets=False).model_dump_json(),
        (await _export(f)).decode(),
        json.dumps(redact_secrets(device.device_metadata)),
    ):
        assert "ownedStreamAlias" not in text and "ownedShare" not in text
        assert "G4 Pro" in text
    text = _open(vault, secrets=True).model_dump_json()
    assert "ownedStreamAlias" in text and "ownedShare" in text


async def test_an_archive_with_the_old_keys_still_restores(source) -> None:
    """E332: archives made before 27.01 name keys no column has, and fewer that exist."""
    f = source
    await f.db.commit()
    _, raw = await _write(f, secrets=False)
    archive = _open(raw, secrets=False)
    site_id, device_id = str(f.sites["main"].id), str(uuid4())
    core = archive.contributors["core"]
    core["sites"] = [
        {
            "id": site_id,
            "name": "main",
            "slug": f"main-{f.tag}",
            "description": None,
            "address": None,
            "city": "Example",
            "state": None,
            "country": None,
            "zip_code": None,
            "latitude": None,
            "longitude": None,
            "timezone": "UTC",
            "site_type": None,
            "is_active": True,
            "organization_id": str(f.org_id),
        }
    ]
    core["devices"] = [
        {
            "id": device_id,
            "name": "Old",
            "device_type": "switch",
            "vendor": None,
            "model": "M",
            "ip_address": "192.0.2.41",
            "external_id": None,
            "credential_id": None,
            "mac_address": None,
            "hostname": None,
            "firmware_version": None,
            "serial_number": None,
            "status": "online",
            "site_id": site_id,
            "controller_id": None,
        }
    ]
    await _empty(f)

    report = await _restore_archive(f, archive)

    assert report["summary"]["total_errors"] == 0, report
    site = await f.db.get(Site, UUID(site_id), populate_existing=True)
    device = await f.db.get(Device, UUID(device_id), populate_existing=True)
    assert (site.city, site.subnets, site.settings) == ("Example", [], {})
    assert (device.model, device.ip_address) == ("M", "192.0.2.41")


def test_no_core_column_is_left_out_without_a_decision() -> None:
    """E332: a renamed exclusion is caught, and no date can break an older restore.

    An archive holds a date as text, and a FreeSDN before 27.01 writes the text as it
    is; the database then refuses the whole core section.
    """
    from app.services.backup import _FILTERED_JSON, _NOT_EXPORTED

    models = {
        model.__name__: model
        for model in (Site, Controller, Credential, Device, AutomationRuleRecord)
    }
    assert set(_NOT_EXPORTED) == set(models)
    for name, model in models.items():
        columns = {prop.key: prop.columns[0] for prop in model.__mapper__.column_attrs}
        assert set(_NOT_EXPORTED[name]) <= set(columns), name
        exported = set(columns) - set(_NOT_EXPORTED[name])
        assert not [k for k in exported if isinstance(columns[k].type, DateTime)], name
    json_columns = {
        prop.key
        for model in models.values()
        for prop in model.__mapper__.column_attrs
        if prop.columns[0].type.__class__.__name__ == "JSONB"
        and prop.key not in _NOT_EXPORTED[model.__name__]
    }
    # Lists and rule bodies hold no login; every free-form object is filtered.
    assert json_columns - _FILTERED_JSON == {"subnets", "trigger_config", "conditions", "actions"}
