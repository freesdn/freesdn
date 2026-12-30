# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E614: one secret that cannot be opened costs that secret, not the full backup.

A value under a key this installation no longer has made every full backup fail, unless
it was a controller's. Now each kind leaves it out, the backup's row counts the records and
the administrator who makes it gets their names, and a restore keeps a secret and the
address it is sent to together: the login of today never goes to the address in the backup.
Real PostgreSQL, all five collectors.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from botocore.exceptions import ClientError
from cryptography.fernet import Fernet
from fastapi import HTTPException
from sqlalchemy import delete, select
from starlette.requests import Request

import app.services.backup_contributors as contributors
import app.services.vault_export_creation as creation
from app.api.v1.endpoints import backups as api
from app.core import crypto
from app.core.backup_artifacts import make_identity
from app.core.crypto import decrypt_credential, encrypt_credential, encrypt_dict
from app.core.dependencies import CurrentUser
from app.core.security_utils import MAX_BACKUP_IMPORT_BYTES, decrypt_field, encrypt_field
from app.core.site_access import current_user_var
from app.core.url_secrets import reply_text
from app.models.core import Controller, Credential, User
from app.models.sso import SSOProtocol, SSOProvider, SSOProviderStatus
from app.models.vpn import VPNConnectionRecord
from app.modules.backup.models import Backup, BackupSchedule, BackupStatus, StorageLocation
from app.modules.cameras.backup import CamerasBackupContributor
from app.modules.cameras.models import NVR, Camera
from app.modules.firewall.backup import FirewallBackupContributor
from app.modules.firewall.models import GatewayConnection
from app.modules.network.backup import VpnBackupContributor
from app.modules.voip.backup import VoipBackupContributor
from app.modules.voip.models import PBX, ConfigTemplate, Extension, Phone
from app.schemas.backup import BackupCreate, BackupResponse
from app.services import backup as backups
from app.services.backup import BackupRecoveryError, BackupService, LocalStorageBackend
from app.services.backup_contributors import BackupContributorRegistry, CoreBackupContributor
from app.services.backup_contributors import vault_settings as texts
from tests.services import test_backup_empty_database_round_trip as trip

source = trip.source
SEED = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


@pytest.fixture(autouse=True)
def every_collector(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = BackupContributorRegistry()
    for contributor in (
        CoreBackupContributor(),
        VpnBackupContributor(),
        FirewallBackupContributor(),
        CamerasBackupContributor(),
        VoipBackupContributor(),
    ):
        registry.register(contributor)
    monkeypatch.setattr(contributors, "get_registry", lambda: registry)
    monkeypatch.setattr(BackupService, "_contributors_initialized", True)
    monkeypatch.setattr(crypto, "_fernet", Fernet(Fernet.generate_key()))


def _lost(_value: str = "") -> str:
    """A value sealed under a key nobody has any more."""
    return Fernet(Fernet.generate_key()).encrypt(b"owned-lost-value").decode()


def _login_columns(host: str, seal: Any, login: str) -> dict[str, dict[str, Any]]:
    """For each kind, the columns that hold its secret and say where that is sent."""
    secret = seal(login)
    whole = {"_encrypted": secret} if seal is _lost else encrypt_dict({"api_secret": login})
    web = {"web_username": login, "web_password": secret}
    return {
        "controllers": {
            "host": host,
            "port": 8006,
            "config": {"token_id": f"{login}@pam!t", "token_secret": secret},
        },
        "credentials": {"username": login, "encrypted_password": secret},
        "vpn_connections": {
            "netbird_management_url": f"https://{host}",
            "netbird_setup_key": secret,
        },
        "gateway_connections": {"host": host, "port": 443, "credentials": whole},
        "nvrs": {"ip_address": host, "username": login, "password_encrypted": secret},
        "cameras": {
            "ip_address": host,
            "username": login,
            "password_encrypted": secret,
            "settings": {
                "lpr_config": {"api_url": f"https://{host}/lpr", "api_key_encrypted": secret}
            },
        },
        "pbx": {"ip_address": host, "ami_secret_enc": secret},
        "extensions": {"settings": {"voicemail": True, "secret": secret}},
        "config_templates": {
            "sip_settings": {"server": host, "password": secret},
            "line_key_settings": [{"server": host}, secret],
        },
        "phones": {"ip_address": host, "sip_password_enc": secret, "settings": web},
    }


@pytest_asyncio.fixture
async def world(source):
    """One record of each kind whose secret cannot be opened, and one healthy login."""
    f = source
    site, org = f.sites["main"].id, f.org.id
    then = _login_columns("192.0.2.10", _lost, "then")
    pbx = PBX(site_id=site, name="Dead pbx", **then["pbx"])
    f.db.add(pbx)
    await f.db.flush()
    dead = {
        "controllers": Controller(
            site_id=site,
            name="Dead controllers",
            controller_type="proxmox",
            **then["controllers"],
        ),
        "credentials": Credential(
            organization_id=org,
            name="Dead credentials",
            credential_type="password",
            **then["credentials"],
        ),
        "vpn_connections": VPNConnectionRecord(
            organization_id=org,
            name="Dead vpn_connections",
            vpn_type="netbird",
            **then["vpn_connections"],
        ),
        "gateway_connections": GatewayConnection(
            org_id=org,
            site_id=site,
            name="Dead gateway_connections",
            vendor="opnsense",
            **then["gateway_connections"],
        ),
        "nvrs": NVR(organization_id=org, site_id=site, name="Dead nvrs", **then["nvrs"]),
        "cameras": Camera(
            organization_id=org, site_id=site, name="Dead cameras", port=554, **then["cameras"]
        ),
        "pbx": pbx,
        "extensions": Extension(
            pbx_id=pbx.id,
            extension_number="Dead extensions",
            display_name="Reception",
            **then["extensions"],
        ),
        "config_templates": ConfigTemplate(
            site_id=site,
            name="Dead config_templates",
            vendor="grandstream",
            **then["config_templates"],
        ),
        "phones": Phone(site_id=site, name="Dead phones", **then["phones"]),
    }
    healthy = Controller(
        site_id=site,
        name="Healthy",
        controller_type="omada",
        host="192.0.2.20",
        port=8043,
        config={"username": "reader", "password": encrypt_credential("owned-healthy")},
    )
    f.db.add_all([*dead.values(), healthy])
    await f.db.commit()
    f.dead = {kind: (type(row), row.id) for kind, row in dead.items()}
    f.healthy = healthy.id
    return f


def _warnings(report: dict[str, Any]) -> str:
    return "\n".join(w for part in report["contributors"] for w in part["warnings"])


async def test_the_backup_is_made_without_them_and_counts_each(world) -> None:
    """E614: an unreadable camera, gateway, phone, ... login refused the whole backup. Its
    row then named the records of every site to every active user."""
    f = world

    backup, raw = await trip._write(f, secrets=True)

    assert backup.omitted_contributors == []  # complete: nothing is missing but the values
    assert backup.metadata_json["secrets_left_out"] == dict.fromkeys(f.dead, 1)
    lines = backup.error_message.splitlines()
    assert len(lines) == len(f.dead)
    assert all(line.startswith("1 ") for line in lines)
    assert "Dead" not in backup.error_message and "Healthy" not in backup.error_message
    assert BackupResponse.model_validate(backup).secrets_left_out == dict.fromkeys(f.dead, 1)
    archive = trip._open(raw, secrets=True)
    text = archive.model_dump_json()
    assert "gAAAAA" not in text  # no ciphertext that nobody can open travels as a secret
    assert "owned-healthy" in text


@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_login_entered_since_stays_with_its_address(world, dry_run) -> None:
    """E614: the restore kept today's secret and wrote the old address next to it, so the
    next poll sent the new password to the old host."""
    f = world
    _, raw = await trip._write(f, secrets=True)
    now = _login_columns("192.0.2.99", encrypt_credential, "now")
    for kind, (model, identifier) in f.dead.items():
        row = await f.db.get(model, identifier, populate_existing=True)
        for column, value in now[kind].items():
            setattr(row, column, value)
        if hasattr(row, "description"):
            row.description = "Changed since"
    healthy = await f.db.get(Controller, f.healthy, populate_existing=True)
    healthy.host, healthy.config = "192.0.2.98", {"password": encrypt_credential("newer")}
    await f.db.commit()
    f.db.expunge_all()

    report = await trip._restore_archive(
        f, trip._open(raw, secrets=True), secrets=True, users=False, dry_run=dry_run
    )

    assert report["summary"]["total_errors"] == 0, report
    f.db.expunge_all()
    warnings = _warnings(report)
    for kind, (model, identifier) in f.dead.items():
        row = await f.db.get(model, identifier)
        assert {column: getattr(row, column) for column in now[kind]} == now[kind], kind
        # The address in the backup where there is one, and only that sentence.
        kept = f"for Dead {kind}, but not the password." in warnings
        assert kept != (f"on this system: Dead {kind}. The backup" in warnings), kind
        assert kept == (kind != "extensions"), kind
        if hasattr(row, "description") and not dry_run:
            assert row.description is None, kind  # the rest is restored
    assert "address 192.0.2.10, user name then@pam!t for Dead controllers" in warnings
    # A login the backup does have comes back as a whole too, with its address.
    healthy = await f.db.get(Controller, f.healthy)
    host, login = ("192.0.2.98", "newer") if dry_run else ("192.0.2.20", "owned-healthy")
    assert (healthy.host, decrypt_credential(healthy.config["password"])) == (host, login)
    assert "Healthy" not in warnings


async def test_a_record_that_is_gone_comes_back_without_its_login(world) -> None:
    """E614: the address of the backup, no secret, and the report says what to enter."""
    f = world
    then = _login_columns("192.0.2.10", str, "then")
    _, raw = await trip._write(f, secrets=True)
    for kind in ("phones", "extensions", "pbx", *(set(f.dead) - {"phones", "extensions", "pbx"})):
        model, identifier = f.dead[kind]
        await f.db.delete(await f.db.get(model, identifier, populate_existing=True))
        await f.db.flush()
    await f.db.commit()
    f.db.expunge_all()

    report = await trip._restore_archive(
        f, trip._open(raw, secrets=True), secrets=True, users=False
    )

    assert report["summary"]["total_errors"] == 0, report
    f.db.expunge_all()
    warnings = _warnings(report)
    rows = {kind: await f.db.get(*found) for kind, found in f.dead.items()}
    for kind, row in rows.items():
        assert f"came back incomplete: Dead {kind}. The backup" in warnings, kind
        for column in ("host", "ip_address", "netbird_management_url", "username"):
            if column in then[kind]:
                assert getattr(row, column) == then[kind][column], (kind, column)
    assert rows["controllers"].config == {"token_id": "then@pam!t"}
    assert rows["credentials"].encrypted_password is None
    assert rows["vpn_connections"].netbird_setup_key is None
    assert rows["gateway_connections"].credentials == {}
    assert rows["nvrs"].password_encrypted is None
    assert rows["cameras"].password_encrypted is None
    assert rows["cameras"].settings == {"lpr_config": {"api_url": "https://192.0.2.10/lpr"}}
    assert rows["pbx"].ami_secret_enc is None
    assert rows["extensions"].settings == {"voicemail": True}
    assert rows["config_templates"].sip_settings == {"server": "192.0.2.10"}
    assert rows["config_templates"].line_key_settings == [{"server": "192.0.2.10"}, ""]
    assert rows["phones"].sip_password_enc is None
    assert rows["phones"].settings == {"web_username": "then"}


async def test_an_empty_login_in_the_backup_is_restored_as_it_was(source) -> None:
    """E614: "no value" is a healthy value. It was taken for one the backup could not
    open, and today's password stayed next to the address of the backup."""
    f = source
    controller = Controller(
        site_id=f.sites["main"].id,
        name="Open",
        controller_type="omada",
        host="192.0.2.10",
        port=8043,
        config={"username": "reader", "password": None},
    )
    f.db.add(controller)
    await f.db.commit()
    _, raw = await trip._write(f, secrets=True)
    controller.host = "192.0.2.99"
    controller.config = {"username": "now", "password": encrypt_credential("now")}
    await f.db.commit()
    identifier = controller.id
    f.db.expunge_all()

    await trip._restore_archive(f, trip._open(raw, secrets=True), secrets=True, users=False)

    f.db.expunge_all()
    row = await f.db.get(Controller, identifier)
    assert (row.host, row.config) == ("192.0.2.10", {"username": "reader", "password": None})


async def test_an_older_vault_does_not_move_a_login_either(source, monkeypatch) -> None:
    """E614: a vault from before 27.01 holds a Proxmox token under the old system's key.
    Restored over a controller that has a new one, the new one keeps its address."""
    f = source
    controller = trip._proxmox(f)
    f.db.add(controller)
    await f.db.commit()
    identifier, sealed = controller.id, _lost()
    _, raw = await trip._write(f, secrets=True)
    archive = trip._open(raw, secrets=True)
    archive.contributors["core"]["controllers"][0]["config"]["token_secret"] = sealed
    now = {
        "auth_type": "token",
        "token_id": "now@pam!t",
        "token_secret": encrypt_credential("now"),
    }
    controller.host, controller.config = "192.0.2.99", now
    await f.db.commit()
    f.db.expunge_all()

    report = await trip._restore_archive(f, archive, secrets=True, users=False)

    f.db.expunge_all()
    row = await f.db.get(Controller, identifier)
    assert (row.host, row.config) == ("192.0.2.99", now)
    assert "address 192.0.2.30, user name root@pam!freesdn for Proxmox, but" in _warnings(report)


async def test_without_a_login_here_the_address_is_the_backups(world) -> None:
    """E614: a record the backup lacks the secret of kept its present address also when it
    has no secret here either. Nothing can be sent there, so it takes the backup's."""
    f = world
    _, raw = await trip._write(f, secrets=True)
    for kind, column in (("nvrs", "password_encrypted"), ("controllers", "config")):
        row = await f.db.get(*f.dead[kind], populate_existing=True)
        setattr(row, column, {} if column == "config" else None)
        setattr(row, "host" if kind == "controllers" else "ip_address", "192.0.2.99")
    await f.db.commit()
    f.db.expunge_all()

    report = await trip._restore_archive(
        f, trip._open(raw, secrets=True), secrets=True, users=False
    )

    f.db.expunge_all()
    assert (await f.db.get(*f.dead["nvrs"])).ip_address == "192.0.2.10"
    controller = await f.db.get(*f.dead["controllers"])
    assert (controller.host, controller.config) == ("192.0.2.10", {"token_id": "then@pam!t"})
    for kind in ("nvrs", "controllers"):
        assert f"came back incomplete: Dead {kind}. The backup" in _warnings(report)


@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_login_saved_after_the_vault_does_not_stay_in_its_way(source, dry_run) -> None:
    """E614: a vault wins whole, except for what it marks as left out. A login it does not
    have was not set then, so it does not hold back the vault's address and logins."""
    f = source
    site = f.sites["main"].id
    controller = Controller(
        site_id=site, name="C", controller_type="omada", host="192.0.2.10", port=8043, config={}
    )
    pbx = PBX(
        site_id=site,
        name="P",
        ip_address="192.0.2.11",
        web_password_enc=encrypt_credential("then"),
        settings={"poll": 60},
    )
    f.db.add_all([controller, pbx])
    await f.db.commit()
    _, raw = await trip._write(f, secrets=True)
    controller.host = "192.0.2.98"
    controller.config = {"username": "now", "password": encrypt_credential("now")}
    pbx.ip_address, pbx.web_password_enc = "192.0.2.99", encrypt_credential("now")
    pbx.settings = {"poll": 5, "api_username": "now", "api_password": encrypt_credential("now")}
    await f.db.commit()
    here = dict(controller.config), pbx.settings
    ids = controller.id, pbx.id
    f.db.expunge_all()

    report = await trip._restore_archive(
        f, trip._open(raw, secrets=True), secrets=True, users=False, dry_run=dry_run
    )

    assert _warnings(report) == ""
    f.db.expunge_all()
    controller, pbx = await f.db.get(Controller, ids[0]), await f.db.get(PBX, ids[1])
    if dry_run:
        assert (controller.host, controller.config) == ("192.0.2.98", here[0])
        assert (pbx.ip_address, pbx.settings) == ("192.0.2.99", here[1])
        return
    assert (controller.host, controller.config) == ("192.0.2.10", {})
    assert (pbx.ip_address, pbx.settings) == ("192.0.2.11", {"poll": 60})
    assert decrypt_credential(pbx.web_password_enc) == "then"


# ── One lost login, or the wrong key ───────────────────────────────────────


def _login(f: Any, site: str, name: str, secret: str) -> Controller:
    return Controller(
        site_id=f.sites[site].id,
        name=name,
        controller_type="omada",
        host="192.0.2.10",
        port=8043,
        config={"username": "reader", "password": secret},
    )


def _with_factor(f: Any, name: str, secret: str) -> User:
    user = trip._user(f.org, f"{name}-{f.tag}", "viewer")
    user.mfa_enabled, user.mfa_secret, user.mfa_backup_codes = True, secret, "[]"
    return user


async def _vault(f: Any, **options: Any) -> Backup:
    await f.db.commit()
    return await BackupService(f.db).create_backup(
        name="Owned vault",
        organization_id=f.org_id,
        include_secrets=True,
        passphrase=trip.PHRASE,
        storage_location_id=f.storage.id,
        **options,
    )


async def test_the_only_login_of_an_installation_may_be_lost(source) -> None:
    """E614: with one stored login, and that one dead, there was no full backup at all."""
    f = source
    f.db.add_all([_login(f, "main", "Dead", _lost()), _with_factor(f, "dead", "fernet:" + _lost())])

    backup = await _vault(f)

    assert backup.status == BackupStatus.COMPLETED
    assert backup.metadata_json["secrets_left_out"] == {"controllers": 1, "users": 1}
    assert "Dead" not in backup.error_message and f"dead-{f.tag}" not in backup.error_message


async def test_one_site_does_not_judge_the_key(source) -> None:
    """E614: the only login of a site was dead, and its backup was refused with the advice to
    change SECRET_KEY, which opened every other login of the organization."""
    f = source
    f.db.add_all([_login(f, "branch", f"Dead {n}", _lost()) for n in range(3)])
    good = _login(f, "main", "Good", encrypt_credential("owned-good"))
    f.db.add(good)
    site = f.sites["branch"].id

    backup = await _vault(f, site_id=site)

    assert backup.metadata_json["secrets_left_out"] == {"controllers": 3}
    # Without the one that opens it is the key, also where the site alone has too few.
    good.config = {"password": _lost()}
    with pytest.raises(BackupRecoveryError, match="SECRET_KEY") as refused:
        await _vault(f, site_id=f.sites["main"].id)
    assert "4 controllers" in refused.value.reply


async def test_accounts_left_out_of_the_backup_still_tell_about_the_key(source) -> None:
    """E614: the key is judged over the whole organization, not over what is backed up."""
    f = source
    f.db.add(_login(f, "main", "Dead", _lost()))
    f.db.add_all([_with_factor(f, name, "fernet:" + _lost()) for name in ("one", "two")])

    with pytest.raises(BackupRecoveryError) as refused:
        await _vault(f, include_users=False)

    assert "1 controllers, 2 accounts" in refused.value.reply


async def test_a_second_factor_that_opens_does_not_hide_another_salt(source) -> None:
    """E614: its key comes from SECRET_KEY alone, that of the logins from ENCRYPTION_SALT
    too. With another salt every login was left out of a backup that passed for a good one."""
    f = source
    f.db.add_all([_login(f, "main", f"Dead {n}", _lost()) for n in range(3)])
    f.db.add(_with_factor(f, "good", encrypt_field(SEED)))

    with pytest.raises(BackupRecoveryError) as refused:
        await _vault(f)

    assert "ENCRYPTION_SALT" in refused.value.reply and "SECRET_KEY" not in refused.value.reply
    assert "3 controllers" in refused.value.reply
    assert reply_text(refused.value.reply) == refused.value.reply


async def test_a_backup_in_which_nothing_opens_is_refused(source) -> None:
    """E614: not one lost login but the wrong key. An archive of blanks would pass for a
    full backup, so there is none, and the row says why."""
    f = source
    f.db.add_all(
        [
            Credential(
                organization_id=f.org_id,
                name="Dead",
                credential_type="password",
                encrypted_password=_lost(),
            ),
            _login(f, "main", "Dead", _lost()),
            _with_factor(f, "dead", "fernet:" + _lost()),
        ]
    )
    await f.db.commit()

    with pytest.raises(BackupRecoveryError) as refused:
        await trip._write(f, secrets=True)

    row = await f.db.scalar(select(Backup).where(Backup.organization_id == f.org_id))
    assert row.status == BackupStatus.FAILED
    assert refused.value.reply == str(refused.value) == row.error_message
    assert "SECRET_KEY" in row.error_message
    assert "1 controllers, 1 saved logins, 1 accounts" in row.error_message
    assert f"dead-{f.tag}" not in row.error_message
    assert not [path for path in f.root.rglob("*") if path.is_file()]
    # A configuration snapshot opens nothing, so it is still made.
    backup, _ = await trip._write(f, secrets=False)
    assert backup.error_message is None


# ── The two that must not simply come back ─────────────────────────────────


@pytest_asyncio.fixture
async def people(source):
    """Two accounts and a sign-in provider whose secrets cannot be opened."""
    f = source
    f.admin.mfa_enabled, f.admin.mfa_secret = True, encrypt_field(SEED)
    provider = SSOProvider(
        organization_id=f.org_id,
        name="Dead provider",
        slug=f"dead-{f.tag}",
        protocol=SSOProtocol.OIDC,
        status=SSOProviderStatus.ACTIVE,
        oidc_issuer="https://identity.example.test",
        oidc_client_id="owned-client",
        oidc_client_secret="fernet:" + _lost(),
    )
    f.db.add(provider)
    await f.db.flush()
    accounts = {
        name: trip._user(f.org, f"{name}-{f.tag}", role)
        for name, role in (
            ("active", "operator"),
            ("resting", "viewer"),
            ("external", "viewer"),
            ("starting", "viewer"),
        )
    }
    for name in ("active", "resting"):
        accounts[name].mfa_enabled = True
        accounts[name].mfa_secret = "fernet:" + _lost()
        accounts[name].mfa_backup_codes = "[]"
        accounts[name].mfa_last_totp_step = 5
    accounts["resting"].is_active = False
    accounts["external"].hashed_password = "!SSO_MANAGED"
    accounts["external"].auth_provider = "oidc"
    accounts["external"].external_id = "owned-subject"
    accounts["external"].sso_provider_id = provider.id
    # Began to set up a second factor and never finished.
    accounts["starting"].mfa_pending_secret = "fernet:" + _lost()
    accounts["starting"].mfa_pending_backup_codes = "[]"
    f.db.add_all(accounts.values())
    await f.db.commit()
    f.accounts = {name: user.id for name, user in accounts.items()}
    f.provider = provider.id
    return f


async def test_an_account_does_not_come_back_without_its_second_factor(people) -> None:
    """E614: such an account comes back inactive, a sign-in provider switched off."""
    f = people

    backup, raw = await trip._write(f, secrets=True)

    assert backup.metadata_json["secrets_left_out"] == {"users": 2, "sso_providers": 1}
    assert "2 account(s)" in backup.error_message
    assert "1 sign-in provider(s)" in backup.error_message
    # Every active user reads this.
    assert "Dead provider" not in backup.error_message and f.tag not in backup.error_message
    await f.db.delete(await f.db.get(User, f.accounts["external"]))
    await f.db.flush()
    await f.db.delete(await f.db.get(SSOProvider, f.provider))
    await f.db.flush()
    await trip._empty(f)

    report = await trip._restore(f, raw, secrets=True)

    for name in ("active", "resting"):
        account = await f.db.get(User, f.accounts[name])
        assert (account.is_active, account.mfa_enabled, account.mfa_secret) == (False, False, None)
        assert (account.mfa_backup_codes, account.mfa_last_totp_step) == (None, None)
    assert (await f.db.get(User, f.admin.id)).is_active is True
    starting = await f.db.get(User, f.accounts["starting"])
    assert (starting.is_active, starting.mfa_pending_secret) == (True, None)
    provider = await f.db.get(SSOProvider, f.provider)
    assert (provider.status, provider.oidc_client_secret) == (SSOProviderStatus.INACTIVE, None)
    warnings = "\n".join(report["warnings"])
    assert f"active-{f.tag}, resting-{f.tag}" in warnings
    assert "switched off: Dead provider" in warnings
    assert f"starting-{f.tag}" not in warnings


@pytest.mark.parametrize("dry_run", [True, False])
async def test_an_account_that_is_here_keeps_its_own_second_factor(people, dry_run) -> None:
    """E614: what was set up again since the backup stays, and so does the account."""
    f = people
    _, raw = await trip._write(f, secrets=True)
    active = await f.db.get(User, f.accounts["active"], populate_existing=True)
    active.mfa_secret, active.mfa_last_totp_step = encrypt_field(SEED), 77
    active.full_name = "Changed since"
    provider = await f.db.get(SSOProvider, f.provider, populate_existing=True)
    provider.oidc_client_secret = encrypt_field("owned-new-client-secret")
    provider.description = "Changed since"
    await f.db.commit()
    f.db.expunge_all()

    report = await trip._restore_archive(
        f, trip._open(raw, secrets=True), secrets=True, dry_run=dry_run
    )

    assert report["summary"]["total_errors"] == 0, report
    f.db.expunge_all()
    active = await f.db.get(User, f.accounts["active"])
    assert (active.is_active, active.mfa_enabled) == (True, True)
    assert (decrypt_field(active.mfa_secret), active.mfa_last_totp_step) == (SEED, 77)
    assert active.full_name == ("Changed since" if dry_run else None)
    provider = await f.db.get(SSOProvider, f.provider)
    assert provider.status == SSOProviderStatus.ACTIVE
    assert decrypt_field(provider.oidc_client_secret) == "owned-new-client-secret"
    assert provider.description == ("Changed since" if dry_run else None)
    warnings = "\n".join(report["contributors"][0]["warnings"])
    assert f"on this system: active-{f.tag}, resting-{f.tag}. The backup" in warnings
    assert "on this system: Dead provider. The backup" in warnings


async def test_a_good_backup_brings_back_what_the_new_key_cannot_open(people) -> None:
    """E614: after a lost key the last good backup is the way back. It was refused, as a
    second factor nobody can open any more was compared with the one in the backup."""
    f = people
    active = await f.db.get(User, f.accounts["active"])
    provider = await f.db.get(SSOProvider, f.provider)
    active.mfa_secret = encrypt_field(SEED)
    provider.oidc_client_secret = encrypt_field("owned-client-secret")
    await f.db.commit()
    _, raw = await trip._write(f, secrets=True)
    active.mfa_secret = provider.oidc_client_secret = "fernet:" + _lost()
    await f.db.commit()
    f.db.expunge_all()

    report = await trip._restore_archive(f, trip._open(raw, secrets=True), secrets=True)

    assert report["summary"]["total_errors"] == 0, report
    f.db.expunge_all()
    assert decrypt_field((await f.db.get(User, f.accounts["active"])).mfa_secret) == SEED
    provider = await f.db.get(SSOProvider, f.provider)
    assert decrypt_field(provider.oidc_client_secret) == "owned-client-secret"


@pytest.mark.parametrize(
    ("section", "change"),
    [
        ("users", {"is_active": True}),
        ("users", {"mfa_secret": SEED}),
        ("users", {"vault_left_out": [["role"]]}),
        ("users", {"vault_left_out": "mfa_secret"}),
        ("sso_providers", {"status": "active"}),
    ],
)
async def test_an_archive_cannot_claim_a_lost_factor_and_an_open_account(
    people, section, change
) -> None:
    """E614: the mark lets a value be missing, never more than that."""
    f = people
    _, raw = await trip._write(f, secrets=True)
    archive = trip._open(raw, secrets=True)
    [record] = [
        row
        for row in archive.contributors["core"][section]
        if row.get("username") == f"active-{f.tag}" or row.get("name") == "Dead provider"
    ]
    record.update(change)

    report = await trip._restore_archive(f, archive, secrets=True)

    assert report["contributors"][0]["status"] == "error"


# ── The row and its retention ──────────────────────────────────────────────


def _reader(f: Any, *sites: str) -> CurrentUser:
    """A viewer, limited to these sites if there are any."""
    return CurrentUser(
        trip._user(f.org, f"reader-{f.tag}", "viewer"),
        permissions=[],
        accessible_site_ids={f.sites[name].id for name in sites},
    )


async def test_only_who_makes_the_backup_gets_the_names(world, monkeypatch) -> None:
    """E614: the row named up to 20 records of each kind, of every site, and every active
    user can read it. The administrator who makes the backup gets them in the answer."""
    f = world
    monkeypatch.setattr(api, "_browser_context", lambda *_: None)
    body = BackupCreate(
        name="Full",
        include_secrets=True,
        passphrase=trip.PHRASE,
        storage_location_id=f.storage.id,
    )
    state = SimpleNamespace(
        binding=1,
        storage=SimpleNamespace(descriptor=SimpleNamespace(location_id=f.storage.id)),
        intent=SimpleNamespace(checked=lambda: (body, None)),
        authority=SimpleNamespace(actor_id=f.admin.id, organization_id=f.org_id),
    )

    async def captured(*_: Any, **__: Any) -> Any:
        return state

    monkeypatch.setattr(creation.VaultExportAuthority, "capture", captured)
    permission = SimpleNamespace(state=state, check=captured)

    async def consumed(*_: Any) -> Any:
        return permission

    monkeypatch.setattr(creation, "consume_export_permission", consumed)
    monkeypatch.setattr(
        creation, "backend_from_snapshot", lambda _: LocalStorageBackend({"path": str(f.root)})
    )
    headers = [(b"x-freesdn-vault-proof", b"owned-proof")]
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": headers})
    f.db.add(_with_factor(f, "dead", "fernet:" + _lost()))
    await f.db.commit()

    made = await api.create_backup(body, request, f.db, CurrentUser(f.admin, permissions=[]))

    answer = BackupResponse.model_validate(made)
    for name in (*(f"Dead {kind}" for kind in f.dead), f"dead-{f.tag}"):
        assert answer.error_message.count(name) == 1, name
    for reader in (_reader(f), CurrentUser(f.admin, permissions=[])):
        seen = await api.get_backup(answer.id, f.db, reader)
        assert "Dead" not in seen.error_message and f.tag not in seen.error_message
        assert BackupResponse.model_validate(seen).secrets_left_out == answer.secrets_left_out
    assert answer.secrets_left_out == dict.fromkeys(["controllers", "users"], 1) | dict.fromkeys(
        f.dead, 1
    )


async def test_a_backup_of_every_site_is_not_shown_to_one_site(source) -> None:
    """E614: the list left it out for a user of one site; its own address and the statistics
    showed it."""
    f = source
    rows = {
        name: Backup(
            organization_id=f.org_id,
            name=name,
            status="completed",
            storage_type="local",
            file_size=size,
            site_id=f.sites[name].id if name in f.sites else None,
        )
        for name, size in (("everything", 4), ("main", 2), ("branch", 1))
    }
    f.db.add_all(rows.values())
    await f.db.commit()

    for reader, visible in ((_reader(f, "main"), {"main"}), (_reader(f), set(rows))):
        token = current_user_var.set(reader)
        try:
            stats = await api.get_backup_stats(f.db, reader)
            listed = await api.list_backups(
                f.db, reader, page=1, per_page=20, search=None, status_filter=None
            )
            for name, row in rows.items():
                if name in visible:
                    assert (await api.get_backup(row.id, f.db, reader)).id == row.id
                    continue
                with pytest.raises(HTTPException) as refused:
                    await api.get_backup(row.id, f.db, reader)
                assert refused.value.status_code == 404
        finally:
            current_user_var.reset(token)
        assert {row.name for row in stats["recent_backups"]} == visible
        assert {row.name for row in listed["items"]} == visible
        assert stats["total_backups"] == stats["completed_backups"] == len(visible)
        assert stats["total_size_bytes"] == sum(rows[name].file_size for name in visible)


async def test_a_schedule_of_every_site_is_not_shown_to_one_site(source) -> None:
    """E614: the list, its own address and the statistics showed it to a user of one site,
    who does not see the backups it makes."""
    f = source
    rows = {
        name: BackupSchedule(
            organization_id=f.org_id,
            name=name,
            cron_expression="0 3 * * *",
            timezone="UTC",
            is_enabled=True,
            site_id=f.sites[name].id if name in f.sites else None,
        )
        for name in ("everything", "main", "branch")
    }
    f.db.add_all(rows.values())
    await f.db.commit()

    for reader, visible in ((_reader(f, "main"), {"main"}), (_reader(f), set(rows))):
        token = current_user_var.set(reader)
        try:
            stats = await api.get_backup_stats(f.db, reader)
            listed = await api.list_schedules(f.db, reader)
            for name, row in rows.items():
                if name in visible:
                    assert (await api.get_schedule(row.id, f.db, reader)).id == row.id
                    continue
                with pytest.raises(HTTPException) as refused:
                    await api.get_schedule(row.id, f.db, reader)
                assert refused.value.status_code == 404
        finally:
            current_user_var.reset(token)
        assert {row.name for row in listed} == visible
        assert stats["schedules_enabled"] == len(visible)


async def test_the_answer_says_whether_a_full_backup_has_every_secret(source) -> None:
    """E614: null is not "none": a backup from before did not say, and a configuration
    backup has no secrets."""
    f = source
    f.db.add(_login(f, "main", "Good", encrypt_credential("owned-good")))
    whole = await _vault(f)
    snapshot, _ = await trip._write(f, secrets=False)
    older = Backup(name="older", include_secrets=True, metadata_json={"artifact_identity": {}})

    assert whole.secrets_left_out == {}
    assert BackupResponse.model_validate(whole).model_dump()["secrets_left_out"] == {}
    assert BackupResponse.model_validate(snapshot).secrets_left_out is None
    assert older.secrets_left_out is None


async def test_the_last_whole_backup_outlives_its_date(source) -> None:
    """E614: it is the only way to get every secret back. It went with its date once the
    newer one that lacks some was gone, and one made without the accounts took its place."""
    f = source
    now = datetime.now(UTC)
    lacks = {"secrets_left_out": {"cameras": 1}}
    branch = f.sites["branch"].id

    def row(name: str, days: int, **columns: Any) -> Backup:
        return Backup(
            organization_id=f.org_id,
            name=name,
            status="completed",
            storage_path=f"{name}.fsdnvault",
            omitted_contributors=[],
            created_at=now - timedelta(days=days),
            **{
                "include_secrets": True,
                "expires_at": now - timedelta(hours=1),
                "storage_type": "local",
                "storage_location_id": f.storage.id,
                **columns,
            },
        )

    for name in ("last whole", "last branch", "new whole"):
        (f.root / f"{name}.fsdnvault").write_bytes(b"owned")
    f.db.add_all(
        [
            row("older whole", 9),
            row("last whole", 6, metadata_json={"secrets_left_out": {}}),
            row("older branch", 7, site_id=branch),
            row("older lacking", 5, metadata_json=lacks),
            row("newest lacking", 2, metadata_json=lacks, expires_at=now + timedelta(days=9)),
            row("a snapshot", 1, include_secrets=False),
            row("no accounts", 1, include_users=False),
            row("no devices", 1, include_devices=False),
            row("one device", 1, device_ids=["owned-device"]),
            row("last branch", 1, site_id=branch),
        ]
    )
    await f.db.commit()

    async def left() -> set[str]:
        await BackupService(f.db).cleanup_expired_backups()
        names = select(Backup.name).where(Backup.organization_id == f.org_id)
        return set(await f.db.scalars(names))

    assert await left() == {"last whole", "last branch", "newest lacking"}
    await f.db.execute(delete(Backup).where(Backup.name == "newest lacking"))
    await f.db.commit()
    assert await left() == {"last whole", "last branch"}
    # One that no restore can read stands in for nothing: its storage location was deleted
    # or is switched off, or what was recorded of the file is not valid.
    later = {"expires_at": now + timedelta(days=9)}
    off = StorageLocation(
        name="off", organization_id=f.org_id, storage_type="s3", config={}, is_active=False
    )
    f.db.add(off)
    await f.db.flush()
    identity = {"version": 1, "sha256": "0" * 64, "bytes": 900}
    broken = [
        row("no location", 0, storage_type="s3", storage_location_id=None, **later),
        row("location off", 0, storage_type="s3", storage_location_id=off.id, **later),
        *(
            row(f"broken {n}", 0, metadata_json={"artifact_identity": value}, **later)
            for n, value in enumerate(
                (
                    None,
                    "x",
                    {**identity, "sha256": "0"},
                    {**identity, "bytes": "900"},
                    {**identity, "bytes": MAX_BACKUP_IMPORT_BYTES + 1},
                    {**identity, "version": 2},
                )
            )
        ),
    ]
    f.db.add_all(broken)
    await f.db.commit()
    unreadable = {backup.name for backup in broken}
    assert await left() == {"last whole", "last branch", *unreadable}
    # One of the whole organization stands in for a site too.
    (f.root / "new whole.fsdnvault").write_bytes(b"o" * 900)
    whole = {"artifact_identity": make_identity(b"o" * 900)}
    f.db.add(row("new whole", 0, metadata_json=whole, **later))
    await f.db.commit()
    assert await left() == {"new whole", *unreadable}


async def test_a_backup_that_only_looks_readable_stands_in_for_nothing(source) -> None:
    """E614: the storage location of the newer full backup was deleted, which leaves a row
    that says "local"; its login does not open; its folder is not allowed any more; or the
    file is gone. The older one was deleted, and it was the last that a restore could read."""
    f = source
    now = datetime.now(UTC)
    vault = {
        "organization_id": f.org_id,
        "status": "completed",
        "storage_type": "local",
        "omitted_contributors": [],
        "include_secrets": True,
    }

    def place(name: str, **columns: Any) -> StorageLocation:
        columns = {"storage_type": "local", "config": {"path": str(f.root / name)}, **columns}
        return StorageLocation(name=name, organization_id=f.org_id, **columns)

    s3 = {"storage_type": "s3", "config": {"bucket": "owned", "region": "us-east-1"}}
    places = [
        place("deleted since"),
        place("login lost", encrypted_credentials=_lost(), **s3),
        place("not allowed", config={"path": "/etc/owned"}),
        place("file gone"),
    ]
    f.db.add_all(places)
    await f.db.flush()
    (f.root / "old.fsdnvault").write_bytes(b"owned")
    old = Backup(
        name="old",
        storage_path="old.fsdnvault",
        storage_location_id=f.storage.id,
        created_at=now - timedelta(days=9),
        expires_at=now - timedelta(hours=1),
        **vault,
    )
    f.db.add(old)
    for days, location in enumerate(places, start=1):
        kind = {**vault, "storage_type": location.storage_type}
        f.db.add(
            Backup(
                name=location.name,
                storage_path="2026/12/22/newer.fsdnvault",
                storage_location_id=location.id,
                created_at=now - timedelta(days=days),
                **kind,
            )
        )
    await f.db.commit()
    await f.db.execute(delete(StorageLocation).where(StorageLocation.name == "deleted since"))
    await f.db.commit()
    f.db.expire_all()

    assert await BackupService(f.db).cleanup_expired_backups() == 0
    assert (f.root / "old.fsdnvault").exists()

    # The file of the last one is back: now that one stands in.
    folder = f.root / "file gone" / "2026/12/22"
    folder.mkdir(parents=True)
    (folder / "newer.fsdnvault").write_bytes(b"owned")
    assert await BackupService(f.db).cleanup_expired_backups() == 1
    assert not (f.root / "old.fsdnvault").exists()


async def _old_and_newer(f: Any, storage: StorageLocation, **columns: Any) -> list[UUID]:
    """An expired full backup, a newer one on ``storage``, and an expired snapshot."""
    now = datetime.now(UTC)
    f.db.add(storage)
    await f.db.flush()
    here = {"storage_type": "local", "storage_location_id": f.storage.id}
    there = {"storage_type": storage.storage_type, "storage_location_id": storage.id}
    vault, gone = {"include_secrets": True}, {"expires_at": now - timedelta(hours=1)}
    rows = []
    for days, name, more in (
        (9, "old.fsdnvault", {**here, **vault, **gone}),
        (8, "snapshot.fsdn", {**here, **gone}),
        (1, "newer.fsdnvault", {**there, **vault, **columns}),
    ):
        (f.root / name).write_bytes(b"owned")
        rows.append(
            Backup(
                organization_id=f.org_id,
                name=name,
                storage_path=name,
                status="completed",
                omitted_contributors=[],
                created_at=now - timedelta(days=days),
                **more,
            )
        )
    f.db.add_all(rows)
    await f.db.commit()
    return [row.id for row in rows]


@pytest.mark.parametrize("there", [None, 3, 5], ids=["gone", "cut short", "whole"])
@pytest.mark.parametrize("kind", ["local", "s3", "truenas"])
async def test_only_a_whole_file_stands_in_for_an_older_full_backup(
    source, monkeypatch, kind, there
) -> None:
    """E614: a storage that can be opened counted as a backup that can be read. The file of the
    newer one was deleted on it, or cut short, and the last good full backup went."""
    f = source
    config = {"bucket": "owned", "region": "us-east-1"}
    if kind == "local":
        folder = f.root / "newer"
        folder.mkdir()
        config = {"path": str(folder)}
        if there:
            (folder / "newer.fsdnvault").write_bytes(b"owned"[:there])
    elif kind == "truenas":
        config = {"controller_id": str(uuid4()), "dataset_path": "tank/owned"}
    loop = asyncio.get_running_loop()

    async def stat(*_: Any) -> int | None:
        # It reads its controller with a database session, which belongs to one event loop.
        assert asyncio.get_running_loop() is loop
        return there

    class Bucket:
        def head_object(self, **_: Any) -> dict[str, Any]:
            if there is None:
                raise FileNotFoundError
            return {"ContentLength": there}

    monkeypatch.setattr(
        "boto3.session.Session", lambda: SimpleNamespace(client=lambda *_, **__: Bucket())
    )
    monkeypatch.setattr(backups.TrueNASStorageBackend, "exists", stat)
    monkeypatch.setattr(backups.TrueNASStorageBackend, "get_size", stat)
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type=kind, config=config
    )
    old, _, _ = await _old_and_newer(f, storage, file_size=5)

    await BackupService(f.db).cleanup_expired_backups()

    assert (await f.db.get(Backup, old, populate_existing=True) is None) == (there == 5)
    assert (f.root / "old.fsdnvault").exists() == (there != 5)


@pytest.mark.parametrize("newer", ["whole", "slow", "damaged", "before 27.01", "partial"])
async def test_only_a_sound_and_complete_file_stands_in_for_an_older_full_backup(
    source, monkeypatch, newer
) -> None:
    """E1559, E1560: a full backup from before 27.01 can lack a module that had not loaded,
    and nothing says so; a damaged file can have the right size. Either one stood in for the
    last good full backup, which then went with its date. E1581: also when it was too slow to
    be read, as here, where it is damaged."""
    f = source
    folder = f.root / "newer"
    folder.mkdir()
    (folder / "newer.fsdnvault").write_bytes(b"other" if newer in ("damaged", "slow") else b"owned")
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type="local", config={"path": str(folder)}
    )
    old, _, other = await _old_and_newer(
        f, storage, metadata_json={"artifact_identity": make_identity(b"owned")}
    )
    row = await f.db.get(Backup, other)
    row.omitted_contributors = {"before 27.01": None, "partial": ["voip"]}.get(newer, [])
    await f.db.commit()
    if newer == "slow":
        load = backups.LocalStorageBackend.load

        async def slowly(self: Any, path: str) -> bytes:
            await asyncio.sleep(1)
            return await load(self, path)

        monkeypatch.setattr(backups.LocalStorageBackend, "load", slowly)
        monkeypatch.setattr(backups, "_FILE_ANSWER_SECONDS", 0.2)

    await BackupService(f.db).cleanup_expired_backups()

    gone = await f.db.get(Backup, old, populate_existing=True) is None
    assert gone == (newer == "whole")


@pytest.mark.parametrize("second", ["slow", "whole", "damaged"])
async def test_an_older_full_backup_goes_only_once_a_newer_one_was_read(
    source, monkeypatch, second
) -> None:
    """E1581, review of 2026-12-29: a file that is not read in time says only its size. One
    alone took the place of the last good full backup, and then two did: a disk that fails
    has both damaged. The time is now what the backup itself may take."""
    f = source
    folder = f.root / "newer"
    folder.mkdir()
    (folder / "newer.fsdnvault").write_bytes(b"owned")
    (folder / "second.fsdnvault").write_bytes(b"other" if second == "damaged" else b"owned")
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type="local", config={"path": str(folder)}
    )
    sound = {"artifact_identity": make_identity(b"owned")}
    old, _, _ = await _old_and_newer(f, storage, metadata_json=sound)
    f.db.add(
        Backup(
            organization_id=f.org_id,
            name="second",
            storage_path="second.fsdnvault",
            storage_type="local",
            storage_location_id=storage.id,
            status="completed",
            omitted_contributors=[],
            include_secrets=True,
            metadata_json=sound,
            created_at=datetime.now(UTC),
        )
    )
    await f.db.commit()
    load = backups.LocalStorageBackend.load
    slow = {"newer.fsdnvault"} | ({"second.fsdnvault"} if second == "slow" else set())

    async def slowly(self: Any, path: str) -> bytes:
        await asyncio.sleep(1 if path in slow else 0)
        return await load(self, path)

    monkeypatch.setattr(backups.LocalStorageBackend, "load", slowly)
    monkeypatch.setattr(backups, "_FILE_ANSWER_SECONDS", 0.3)

    await BackupService(f.db).cleanup_expired_backups()

    kept = await f.db.get(Backup, old, populate_existing=True)
    assert (kept is None) == (second == "whole")
    says = {"slow": "could not be read from its storage in time", "damaged": "not found whole"}
    assert kept is None or says[second] in kept.error_message


async def test_the_cleanup_reads_full_backups_for_a_part_of_its_time_only(
    source, monkeypatch
) -> None:
    """The other backups go first, and the reading ends before the task is stopped. With no
    time left no other file is begun: each was loaded whole, with nobody waiting for it."""
    f = source
    folder = f.root / "newer"
    folder.mkdir()
    (folder / "newer.fsdnvault").write_bytes(b"owned")
    (folder / "second.fsdnvault").write_bytes(b"owned")
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type="local", config={"path": str(folder)}
    )
    sound = {"artifact_identity": make_identity(b"owned")}
    old, snapshot, _ = await _old_and_newer(f, storage, metadata_json=sound)
    second = {"name": "second", "storage_path": "second.fsdnvault", "metadata_json": sound}
    f.db.add(
        Backup(
            organization_id=f.org_id,
            storage_type="local",
            storage_location_id=storage.id,
            status="completed",
            omitted_contributors=[],
            include_secrets=True,
            created_at=datetime.now(UTC),
            **second,
        )
    )
    await f.db.commit()
    order: list[str] = []
    load, delete = backups.LocalStorageBackend.load, BackupService.delete_backup

    async def slowly(self: Any, path: str) -> bytes:
        order.append("read")
        await asyncio.sleep(5)
        return await load(self, path)

    async def deleted(self: Any, backup_id: Any, *args: Any, **kwargs: Any) -> Any:
        order.append("deleted")
        return await delete(self, backup_id, *args, **kwargs)

    monkeypatch.setattr(backups.LocalStorageBackend, "load", slowly)
    monkeypatch.setattr(BackupService, "delete_backup", deleted)
    monkeypatch.setattr(backups, "_FILES_READ_SECONDS", 0.5, raising=False)
    started = time.monotonic()

    assert await BackupService(f.db).cleanup_expired_backups() == 1

    assert time.monotonic() - started < 4
    assert order == ["deleted", "read"]
    assert await f.db.get(Backup, old, populate_existing=True) is not None
    assert await f.db.get(Backup, snapshot, populate_existing=True) is None


def test_the_time_to_read_fits_into_the_task() -> None:
    from app.tasks.backup import cleanup_expired_backups, run_backup

    assert run_backup.soft_time_limit <= backups._FILE_ANSWER_SECONDS
    assert cleanup_expired_backups.soft_time_limit >= backups._FILES_READ_SECONDS + 300


async def test_a_storage_that_hangs_does_not_hold_up_the_cleanup(source, monkeypatch) -> None:
    """E614: the folder of the newer full backup is on a server that does not answer. The
    cleanup waited for it until its task was stopped, and deleted nothing at all."""
    f = source
    asked, folder = [], f.root / "hangs"
    folder.mkdir()
    exists = backups.BackupFiles.exists

    def hangs(self: Any, path: str) -> bool:
        if self.root != folder:
            return exists(self, path)
        asked.append(path)
        time.sleep(4)
        return True

    monkeypatch.setattr(backups.BackupFiles, "exists", hangs)
    monkeypatch.setattr(backups, "_STORAGE_ANSWER_SECONDS", 0.3, raising=False)
    storage = StorageLocation(
        name="hangs", organization_id=f.org_id, storage_type="local", config={"path": str(folder)}
    )
    old, snapshot, _ = await _old_and_newer(f, storage)
    # A second one there is not asked for: it would take as long.
    f.db.add(
        Backup(
            organization_id=f.org_id,
            name="another",
            storage_path="another.fsdnvault",
            storage_type="local",
            storage_location_id=storage.id,
            status="completed",
            omitted_contributors=[],
            include_secrets=True,
            created_at=datetime.now(UTC),
        )
    )
    await f.db.commit()
    started = time.monotonic()

    assert await BackupService(f.db).cleanup_expired_backups() == 1

    assert time.monotonic() - started < 3
    assert len(asked) == 1
    assert await f.db.get(Backup, old, populate_existing=True) is not None
    assert await f.db.get(Backup, snapshot, populate_existing=True) is None


@pytest.mark.parametrize("answer", ["refused", "gone"])
async def test_the_cleanup_asks_once_for_each_newer_full_backup(
    source, monkeypatch, answer
) -> None:
    """E700: each expired full backup asked again for the same newer ones, and a storage that
    refuses was asked for every backup on it. That took the cleanup's time from the others."""
    f = source
    asked: list[str] = []

    async def exists(self: Any, path: str) -> bool:
        asked.append(path)
        if answer == "refused":
            raise ConnectionRefusedError
        return False

    monkeypatch.setattr(
        "boto3.session.Session", lambda: SimpleNamespace(client=lambda *_, **__: None)
    )
    monkeypatch.setattr(backups.S3StorageBackend, "exists", exists)
    config = {"bucket": "owned", "region": "us-east-1"}
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type="s3", config=config
    )
    old, _, _ = await _old_and_newer(f, storage)
    first = await f.db.get(Backup, old)
    vault = {
        "organization_id": f.org_id,
        "status": "completed",
        "omitted_contributors": [],
        "include_secrets": True,
    }
    f.db.add_all(
        [
            Backup(
                name="older",
                storage_path="older.fsdnvault",
                storage_type="local",
                storage_location_id=f.storage.id,
                created_at=first.created_at - timedelta(days=1),
                expires_at=first.expires_at,
                **vault,
            ),
            Backup(
                name="newest",
                storage_path="newest.fsdnvault",
                storage_type="s3",
                storage_location_id=storage.id,
                created_at=datetime.now(UTC),
                **vault,
            ),
        ]
    )
    # The older ones stand in for each other only if their file is there.
    (f.root / "old.fsdnvault").unlink()
    await f.db.commit()

    await BackupService(f.db).cleanup_expired_backups()

    newest_first = ["newest.fsdnvault", "newer.fsdnvault"]
    assert asked == (newest_first[:1] if answer == "refused" else newest_first)


@pytest.mark.parametrize("reads", [True, False], ids=["reads the others", "reads nothing"])
async def test_the_reader_learns_why_an_expired_full_backup_is_kept(
    source, monkeypatch, reads
) -> None:
    """E1041: S3 refuses the look-up of the newer full backup (403). The older one stayed for
    ever and nothing said why. A key that can look up another file there may only not list the
    bucket: then the newer file is missing. One that can look up none tells nothing."""
    f = source
    readable = {"beside.fsdn"} if reads else set()
    asked: list[str] = []

    class Bucket:
        def head_object(self, Key: str, **_: Any) -> dict[str, Any]:  # noqa: N803
            asked.append(Key)
            if Key not in readable:
                raise ClientError({"ResponseMetadata": {"HTTPStatusCode": 403}}, "HeadObject")
            return {"ContentLength": 5}

        def put_object(self, **_: Any) -> None:
            asked.append("test object written")

        def delete_object(self, **_: Any) -> None:
            asked.append("test object deleted")

    monkeypatch.setattr(
        "boto3.session.Session", lambda: SimpleNamespace(client=lambda *_, **__: Bucket())
    )
    config = {"bucket": "owned", "region": "us-east-1"}
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type="s3", config=config
    )
    old, _, _ = await _old_and_newer(f, storage, file_size=5)
    f.db.add(
        Backup(
            organization_id=f.org_id,
            name="beside",
            storage_path="beside.fsdn",
            storage_type="s3",
            storage_location_id=storage.id,
            status="completed",
            omitted_contributors=[],
            created_at=datetime.now(UTC) - timedelta(days=2),
        )
    )
    (await f.db.get(Backup, old)).error_message = "One login could not be opened."
    await f.db.commit()

    for _ in range(2):
        await BackupService(f.db).cleanup_expired_backups()

    row = await f.db.get(Backup, old, populate_existing=True)
    place = await f.db.get(StorageLocation, storage.id, populate_existing=True)
    asked = [key for key in asked if not key.endswith("_look_up_test.txt")]
    test = ["test object deleted", "test object written", "test object deleted"]
    test = [] if reads else test
    assert asked == ["newer.fsdnvault", "beside.fsdn", *test] * 2, "once in each cleanup"
    notes = row.error_message.split("\n")
    assert notes[0] == "One login could not be opened."
    if reads:
        assert len(notes) == 2 and "the newer full backup from" in notes[1]
        assert place.last_test_status is None
    else:
        assert len(notes) == 1, "said once, at the location"
        assert place.last_test_status == "failed"
        assert "cannot confirm what is stored" in place.last_test_message
    assert reply_text(row.error_message) == row.error_message

    readable.add("newer.fsdnvault")
    assert await BackupService(f.db).cleanup_expired_backups() == 1
    assert await f.db.get(Backup, old, populate_existing=True) is None


async def test_the_note_stays_while_the_storage_does_not_answer(source, monkeypatch) -> None:
    """E1041: a night without an answer took the note away, though nothing new was known."""
    f = source
    folder = f.root / "newer"
    folder.mkdir()
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type="local", config={"path": str(folder)}
    )
    old, _, _ = await _old_and_newer(f, storage)
    await BackupService(f.db).cleanup_expired_backups()
    note = (await f.db.get(Backup, old, populate_existing=True)).error_message
    assert "was not found whole" in note
    exists = backups.BackupFiles.exists

    def silent(self: Any, path: str) -> bool:
        if self.root == folder:
            raise OSError("the server of this folder is down")
        return exists(self, path)

    with monkeypatch.context() as patched:
        patched.setattr(backups.BackupFiles, "exists", silent)
        await BackupService(f.db).cleanup_expired_backups()
    assert (await f.db.get(Backup, old, populate_existing=True)).error_message == note

    await BackupService(f.db).cleanup_expired_backups()
    assert (await f.db.get(Backup, old, populate_existing=True)).error_message == note


async def _one_more_that_is_silent(f: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The newest full backup of all, on a storage that gives no answer."""
    folder = f.root / "silent"
    folder.mkdir()
    storage = StorageLocation(
        name="silent", organization_id=f.org_id, storage_type="local", config={"path": str(folder)}
    )
    f.db.add(storage)
    await f.db.flush()
    f.db.add(
        Backup(
            organization_id=f.org_id,
            name="newest",
            storage_path="newest.fsdnvault",
            storage_type="local",
            storage_location_id=storage.id,
            status="completed",
            omitted_contributors=[],
            include_secrets=True,
            created_at=datetime.now(UTC) - timedelta(hours=2),
        )
    )
    await f.db.commit()
    exists = backups.BackupFiles.exists

    def silent(self: Any, path: str) -> bool:
        if self.root == folder:
            raise OSError("the server of this folder is down")
        return exists(self, path)

    monkeypatch.setattr(backups.BackupFiles, "exists", silent)


@pytest.mark.parametrize("forgotten", [False, True], ids=["still listed", "forgotten"])
async def test_a_silent_storage_does_not_decide_about_the_note_of_another(
    source, monkeypatch, forgotten
) -> None:
    """E1041: beside a storage that never answers, nobody learned of the newer backup that is
    missing; and once its record was forgotten the note about it stayed for good."""
    f = source
    folder = f.root / "newer"
    folder.mkdir()
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type="local", config={"path": str(folder)}
    )
    old, _, missing = await _old_and_newer(f, storage)
    if forgotten:
        await BackupService(f.db).cleanup_expired_backups()
        row = await f.db.get(Backup, old, populate_existing=True)
        assert "was not found whole" in row.error_message
        await f.db.execute(delete(Backup).where(Backup.id == missing))
        await f.db.commit()
    await _one_more_that_is_silent(f, monkeypatch)

    await BackupService(f.db).cleanup_expired_backups()

    row = await f.db.get(Backup, old, populate_existing=True)
    assert row is not None, "kept: nothing newer is known to be whole"
    if forgotten:
        assert row.error_message is None
    else:
        assert "was not found whole" in row.error_message


async def test_the_note_goes_with_the_newer_full_backup(source) -> None:
    """E1041: once the record of the missing one is forgotten, this one is the newest."""
    f = source
    folder = f.root / "newer"
    folder.mkdir()
    storage = StorageLocation(
        name="newer", organization_id=f.org_id, storage_type="local", config={"path": str(folder)}
    )
    old, _, newer = await _old_and_newer(f, storage)
    await BackupService(f.db).cleanup_expired_backups()
    row = await f.db.get(Backup, old, populate_existing=True)
    assert "was not found whole" in row.error_message

    await f.db.execute(delete(Backup).where(Backup.id == newer))
    await f.db.commit()
    await BackupService(f.db).cleanup_expired_backups()
    row = await f.db.get(Backup, old, populate_existing=True)
    assert row.error_message is None


def test_every_text_reaches_the_reader_whole() -> None:
    """E614: a reply hides a text in which a word like "password" stands before a colon."""
    names = [f"Device {n}" for n in range(1, 24)]
    lost = dict.fromkeys(texts._KINDS, names)
    found: list[str] = [texts.nothing_opened(lost, only_the_salt=salt) for salt in (True, False)]
    for kind in texts._KINDS:
        row = texts.left_out_of_backup({kind: names})
        answer = texts.left_out_of_backup({kind: names}, by_name=True)
        report = texts.left_out_of_restore(kind, names, names)
        assert (len(row), len(answer), len(report)) == (1, 1, 2)
        assert "Device" not in row[0] and row[0].startswith("23 "), kind
        assert all("Device 20 and 3 more" in text for text in [*answer, *report]), kind
        assert "Device 21" not in "".join([*answer, *report])
        found += [*row, *answer, *report]
    for text in found:
        assert reply_text(text) == text
    hidden = texts.record_name({"name": "cam password=hunter2"})
    assert "hunter2" not in hidden


def test_the_marks_of_a_config_snapshot_are_none() -> None:
    """A collector that opened and lost nothing adds nothing to the archive."""
    secrets = texts.VaultSecrets()
    record = secrets.columns({"name": "plain"}, {"api_key": "typed", "token": None}, "credentials")
    assert record == {"name": "plain", "api_key": "typed", "token": None}
    plain = {"settings": {"a": 1}}
    assert secrets.settings(dict(plain), ("settings",), "pbx") == plain
    assert secrets.metadata() == {}
