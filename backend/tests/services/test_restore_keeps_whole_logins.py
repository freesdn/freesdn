# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E614: a restore keeps a login whole, and every login that is sent to an address it keeps.

A full backup names the secrets it could not open. The one that is here stays with its
address, and with it the other secrets of the same login; another login for that address does
not get the password of the backup either. Real PostgreSQL.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.url_secrets import reply_text
from app.models.core import Controller, Credential
from app.models.vpn import VPNConnectionRecord
from app.modules.cameras.models import Camera
from app.modules.voip.models import PBX, Extension
from app.services.backup_contributors.restore_helpers import another_address
from app.services.backup_contributors.vault_settings import record_name
from app.services.backup_import import _label
from tests.services import test_backup_empty_database_round_trip as trip
from tests.services import test_backup_secrets_left_out as lost

every_collector = lost.every_collector
source = trip.source


async def _over(
    f: Any,
    row: Any,
    now: dict[str, Any],
    *,
    secrets: bool = True,
    dry_run: bool = False,
    also: Any = None,
) -> list[str]:
    """Save ``row``, make a backup, change the row to ``now`` and restore the backup over it.
    What the report says."""
    f.db.add(row)
    await f.db.commit()
    _, raw = await trip._write(f, secrets=secrets)
    for column, value in now.items():
        setattr(row, column, value)
    if also is not None:
        await also()
    await f.db.commit()
    archive = trip._open(raw, secrets=secrets)
    report = await trip._restore_archive(f, archive, secrets=secrets, users=False, dry_run=dry_run)
    assert not [text for part in report["contributors"] for text in part["errors"]]
    if not dry_run:
        await f.db.commit()
    await f.db.refresh(row)
    return [text for part in report["contributors"] for text in part["warnings"]]


def _opened(row: Any, *columns: str) -> list[str | None]:
    return [decrypt_credential(value) if (value := getattr(row, c)) else None for c in columns]


@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_saved_login_with_one_lost_secret_stays_whole(source, dry_run) -> None:
    """E614: the backup had no SSH key for this login, but a password. Only a password was
    here, and it was replaced: nothing said so."""
    saved = Credential(
        organization_id=source.org_id,
        name="Switches",
        credential_type="password",
        username="admin",
        encrypted_password=encrypt_credential("then"),
        ssh_private_key=lost._lost(),
    )
    now = {
        "encrypted_password": encrypt_credential("now"),
        "ssh_private_key": None,
        "description": "Changed since",
    }

    said = await _over(source, saved, now, dry_run=dry_run)

    assert _opened(saved, "encrypted_password", "ssh_private_key") == ["now", None]
    assert saved.description == ("Changed since" if dry_run else None)
    assert any("keep the content they have on this system: Switches" in text for text in said)


async def test_a_proxmox_login_with_a_lost_token_keeps_its_password(source) -> None:
    """E614: the backup had the password of then and not the token, so the password of today
    was gone and the address of then was back."""
    row = Controller(
        site_id=source.sites["main"].id,
        name="Cluster",
        controller_type="proxmox",
        host="192.0.2.10",
        port=8006,
        config={
            "username": "root@pam",
            "password": encrypt_credential("then"),
            "token_id": "root@pam!t",
            "token_secret": lost._lost(),
        },
    )
    config = {"username": "root@pam", "password": encrypt_credential("now")}

    said = await _over(source, row, {"host": "192.0.2.99", "config": config})

    assert (row.host, row.config) == ("192.0.2.99", config)
    [text] = [text for text in said if "Cluster" in text]
    assert "address 192.0.2.10" in text and "for Cluster, but not the password" in text


async def test_a_login_in_the_settings_stays_whole_and_the_rest_is_restored(source) -> None:
    """E614: the same for a login that is kept in the settings of a phone system."""
    row = PBX(
        site_id=source.sites["main"].id,
        name="Office",
        ip_address="192.0.2.10",
        settings={
            "api_key": lost._lost(),
            "api_password": encrypt_credential("then"),
            "theme": "then",
        },
    )
    secret = encrypt_credential("now")

    said = await _over(source, row, {"settings": {"api_password": secret, "theme": "now"}})

    assert row.settings == {"api_password": secret, "theme": "then"}
    assert any("on this system: Office" in text for text in said)


@pytest.mark.parametrize("moved", [True, False])
async def test_every_login_of_an_address_that_stays_stays_with_it(source, moved) -> None:
    """E614: the manager login of a phone system stayed with today's address, and the API
    password in the backup was then sent to that address. At the same address it is right."""
    row = PBX(
        site_id=source.sites["main"].id,
        name="Office",
        ip_address="192.0.2.10",
        ami_secret_enc=lost._lost(),
        web_password_enc=encrypt_credential("then"),
        settings={"api_username": "then"},
    )
    address = "192.0.2.99" if moved else "192.0.2.10"
    now = {
        "ip_address": address,
        "ami_secret_enc": encrypt_credential("now"),
        "web_password_enc": encrypt_credential("now"),
        "settings": {"api_username": "now"},
    }

    said = await _over(source, row, now)

    login = "now" if moved else "then"
    assert (row.ip_address, row.settings["api_username"]) == (address, login)
    assert _opened(row, "ami_secret_enc", "web_password_enc") == ["now", login]
    [text] = [text for text in said if "Office" in text]
    assert ("address 192.0.2.10" in text) is moved


async def test_what_is_sealed_in_an_extensions_settings_stays_together(source) -> None:
    """E614: an extension's login is whatever is sealed in its settings, under any name. The
    password of today was replaced, and the backup lacked the other half of the login."""
    pbx = PBX(site_id=source.sites["main"].id, name="Office", ip_address="192.0.2.10")
    source.db.add(pbx)
    await source.db.flush()
    row = Extension(
        pbx_id=pbx.id,
        extension_number="101",
        display_name="Front desk",
        settings={
            "secret": encrypt_credential("then"),
            "web": {"password": lost._lost()},
            "theme": "then",
        },
    )
    settings = {"secret": encrypt_credential("now"), "theme": "now"}

    said = await _over(source, row, {"settings": settings})

    assert row.settings == {**settings, "web": {}, "theme": "then"}
    assert any("extensions keep the login they have on this system: 101" in x for x in said)


@pytest.mark.parametrize("secrets", [True, False])
async def test_a_vpn_connection_keeps_its_address_with_its_configuration(source, secrets) -> None:
    """E614: the configuration stayed, and the list showed the type, address and port of
    another connection next to it."""
    row = VPNConnectionRecord(
        organization_id=source.org_id,
        name="Branch",
        vpn_type="openvpn",
        endpoint="then.example.test",
        port=1194,
        remote_ip="10.8.0.1",
        openvpn_config_content=lost._lost() if secrets else encrypt_credential("then"),
    )
    address = {
        "vpn_type": "wireguard",
        "endpoint": "now.example.test",
        "port": 51820,
        "remote_ip": "10.9.0.1",
    }
    now = {
        "openvpn_config_content": None,
        "wireguard_config_content": encrypt_credential("now"),
    }

    said = await _over(source, row, {**address, **now}, secrets=secrets)

    assert {name: getattr(row, name) for name in address} == address
    assert _opened(row, "openvpn_config_content", "wireguard_config_content") == [None, "now"]
    [text] = [text for text in said if "Branch" in text]
    assert "address then.example.test, port 1194 for Branch" in text


async def test_the_report_names_twenty_and_counts_the_rest(source) -> None:
    """E614: a site that got other addresses filled the report with a line for each record,
    and the other warnings were not found in it."""
    f = source
    main, sealed = f.sites["main"].id, encrypt_credential("today")
    cameras = [
        Camera(
            organization_id=f.org_id,
            site_id=main,
            name=f"Gate {n}",
            ip_address=f"192.0.2.{n}",
            port=554,
            password_encrypted=sealed,
        )
        for n in range(1, 24)
    ]
    controllers = [
        Controller(
            site_id=main,
            name=f"Rack {n}",
            controller_type="omada",
            host=f"192.0.2.{n}",
            port=8043,
            config={"password": sealed},
        )
        for n in range(1, 22)
    ]
    f.db.add_all([*cameras, *controllers])
    await f.db.commit()
    _, raw = await trip._write(f, secrets=False)
    for n, camera in enumerate(cameras, 1):
        camera.ip_address = f"198.51.100.{n}"
    for n, controller in enumerate(controllers, 1):
        controller.host = f"198.51.100.{n}"
    await f.db.commit()

    report = await trip._restore_archive(f, trip._open(raw, secrets=False), users=False)

    said = {part["contributor_id"]: part["warnings"] for part in report["contributors"]}
    for part, name, more in (("cameras", "Gate", 3), ("core", "Rack", 1)):
        named = [text for text in said[part] if f"for {name} " in text]
        [rest] = [text for text in said[part] if text not in named]
        assert len(named) == 20
        assert f"and {more} more kept their present address and login" in rest
        assert reply_text(rest) == rest


async def test_a_backup_counts_the_stream_addresses_it_left_out(source) -> None:
    """E614: a stream address that may hold a password is in no snapshot. Nothing said so,
    and a camera that was gone came back without live video."""
    f = source
    secret = "rtsp://192.0.2.9/live?password=owned-typed-in"
    for name, streams in (
        ("Gate", {"rtsp_main_stream": secret, "snapshot_url": secret}),
        ("Yard", {"rtsp_sub_stream": secret}),
        ("Hall", {"rtsp_main_stream": "rtsp://192.0.2.9/live"}),
    ):
        f.db.add(
            Camera(
                organization_id=f.org_id,
                site_id=f.sites["main"].id,
                name=name,
                ip_address="192.0.2.9",
                port=554,
                **streams,
            )
        )
    await f.db.commit()

    snapshot, raw = await trip._write(f, secrets=False)
    vault, _ = await trip._write(f, secrets=True)

    [text] = snapshot.error_message.splitlines()
    assert text.startswith("2 camera(s)") and "stream or snapshot address" in text
    assert reply_text(text) == text
    assert "owned-typed-in" not in trip._open(raw, secrets=False).model_dump_json()
    assert vault.error_message is None


async def test_a_login_that_does_not_open_does_not_keep_out_the_one_of_the_backup(source) -> None:
    """E614: here are two dead secrets, and the backup has one of them. It said that the login
    of this system stays, which nobody can use."""
    f = source
    fields = {"username": "admin", "credential_type": "password", "organization_id": f.org_id}
    saved = Credential(
        name="Switches",
        encrypted_password=encrypt_credential("then"),
        ssh_private_key=lost._lost(),
        **fields,
    )
    phones = PBX(
        site_id=f.sites["main"].id,
        name="Office",
        ip_address="192.0.2.10",
        settings={"api_key": lost._lost(), "api_password": encrypt_credential("then")},
    )
    f.db.add(phones)
    await f.db.commit()
    dead = {"encrypted_password": lost._lost(), "ssh_private_key": lost._lost()}

    async def change(row: Any = phones) -> None:
        row.settings = {"api_key": lost._lost(), "api_password": lost._lost()}
        row.ip_address = "192.0.2.99"

    said = await _over(f, saved, dead, also=change)

    await f.db.refresh(phones)
    assert _opened(saved, "encrypted_password") == ["then"]
    assert decrypt_credential(phones.settings["api_password"]) == "then"
    assert phones.ip_address == "192.0.2.10"
    for name in ("Switches", "Office"):
        [text] = [text for text in said if name in text]
        assert f"came back incomplete: {name}." in text


def test_a_password_after_the_cut_is_seen() -> None:
    """E614: a name and an address were cut first and judged then. With its "@" cut off, an
    address showed the first part of the password in it."""
    for length in (50, 90):
        address = f"rtsp://viewer:{'x' * length}hunter2@192.0.2.10/1"
        assert "xxx" not in another_address({"rtsp_main_stream": address})
        assert "xxx" not in record_name({"name": address})
        assert "xxx" not in _label(PBX, {"name": address}, None)
    long = "Door " * 40
    assert record_name({"name": long}) == long[:64]
    assert another_address({"ip_address": long}) == f"address {long[:100]}"
