# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A config snapshot restored over the rows it was taken of deletes none of their secrets.

E526: the snapshot leaves the secrets in a row's settings out, and the restore with overwrite
wrote those settings back whole: a camera's stream key, a tunnel's pre-shared key and a phone
template's passwords were gone. A login that is kept stays with its address, type and user
name as they are now: an older snapshot, or an edited one, names another address, and the next
poll sent the login there.

Real PostgreSQL; each case takes a snapshot, changes the rows and restores it.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from uuid import uuid4
from xml.etree import ElementTree

import pytest
import pytest_asyncio
from sqlalchemy.orm.attributes import flag_modified

from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from app.models.core import Organization, Site
from app.models.vpn import VPNConnectionRecord
from app.modules.cameras.backup import CamerasBackupContributor
from app.modules.cameras.models import NVR, Camera
from app.modules.firewall.backup import FirewallBackupContributor
from app.modules.firewall.models import FirewallDevice, GatewayConnection, VPNTunnel
from app.modules.network.backup import VpnBackupContributor
from app.modules.voip.backup import VoipBackupContributor
from app.modules.voip.models import PBX, ConfigTemplate, Extension, Phone, RingGroup
from app.services.backup_contributors import ContributorPayload


@pytest_asyncio.fixture
async def home(db_session) -> Any:
    org = Organization(name="kept secrets", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="s", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()

    async def add(row: Any) -> Any:
        db_session.add(row)
        await db_session.flush()
        return row

    async def snapshot(contributor: Any, **options: Any) -> dict[str, Any]:
        """The archive's data, as it is written to the file and read back."""
        taken = await contributor.collect(db_session, org.id, options)
        return json.loads(json.dumps(taken.data, default=str))

    async def restore(
        contributor: Any,
        data: dict[str, Any],
        *rows: Any,
        moved: bool = False,
        dry_run: bool = False,
        **options: Any,
    ) -> int:
        """How many rows it says have kept their address and login, where the snapshot has
        another, or have lost a password. Unless ``moved``, that is none."""
        for row in rows:
            for column in ("settings", "raw_overrides", "sip_settings", "feature_settings"):
                if getattr(row, column, None) is not None:
                    flag_modified(row, column)
        await db_session.flush()
        result = await contributor.restore(
            db_session,
            org.id,
            ContributorPayload(schema_version="1.1.0", data=data),
            dry_run=dry_run,
            options={"overwrite_existing": True, **options},
        )
        assert not result.errors
        assert moved or not result.warnings, result.warnings
        assert all(
            "kept its present address and login" in said
            or "the default port is used" in said
            or "was taken out" in said
            for said in result.warnings
        )
        for row in rows:
            await db_session.refresh(row)
        return len(result.warnings)

    return SimpleNamespace(
        db=db_session, org=org, site=site, add=add, snapshot=snapshot, restore=restore
    )


# ── Cameras ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("model", [Camera, NVR])
async def test_a_camera_and_a_recorder_keep_their_stream_key(home: Any, model: Any) -> None:
    """Fails on the old restore: the codec came back and the key was gone."""
    row = await home.add(
        model(
            organization_id=home.org.id,
            site_id=home.site.id,
            name="gate",
            ip_address="192.0.2.9",
            settings={"codec": "h265", "stream_encryption_key": "K1"},
        )
    )
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor)
    assert "K1" not in json.dumps(data)

    row.settings = {"codec": "h264", "stream_encryption_key": "K2", "added_later": 1}
    await home.restore(contributor, data, row)

    # The key set since, not the snapshot's; everything else is the snapshot's.
    assert row.settings == {"codec": "h265", "stream_encryption_key": "K2"}


async def test_a_plate_key_is_in_no_snapshot(home: Any) -> None:
    """It is a login as every other, sealed or not: the reader comes back without it, and a
    snapshot of a camera without plate reading says that it was not set."""
    with_key = {"lpr_config": {"enabled": True, "api_key_encrypted": "gAAAA-1"}}
    cameras = [
        await home.add(
            Camera(
                organization_id=home.org.id,
                site_id=home.site.id,
                name=name,
                ip_address="192.0.2.9",
                settings=settings,
            )
        )
        for name, settings in (("had one", with_key), ("had none", {}))
    ]
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor)
    assert "gAAAA-1" not in json.dumps(data)

    cameras[0].settings = {}
    cameras[1].settings = dict(with_key)
    await home.restore(contributor, data, *cameras)

    assert [camera.settings for camera in cameras] == [{"lpr_config": {"enabled": True}}, {}]


# ── Firewall ─────────────────────────────────────────────────────────────────


async def test_a_firewall_keeps_its_tunnels_key(home: Any) -> None:
    """Fails on the old restore: the pre-shared key was deleted."""
    device = await home.add(
        FirewallDevice(
            site_id=home.site.id,
            name="fw",
            ip_address="192.0.2.20",
            settings={"api_key": "A", "mode": "ha"},
        )
    )
    tunnel = await home.add(
        VPNTunnel(
            device_id=device.id,
            name="t",
            vpn_type="ipsec",
            settings={"psk": "P", "ike": {"version": 2, "secret": "S"}},
        )
    )
    gateway = await home.add(
        GatewayConnection(
            org_id=home.org.id,
            name="gw",
            vendor="opnsense",
            host="192.0.2.20",
            settings={"token": "T", "poll": 60},
        )
    )
    contributor = FirewallBackupContributor()
    data = await home.snapshot(contributor)
    assert not {'"A"', '"P"', '"S"', '"T"'} & set(json.dumps(data).split())

    device.settings["mode"] = "single"
    tunnel.settings["ike"]["version"] = 1
    gateway.settings["poll"] = 5
    await home.restore(contributor, data, device, tunnel, gateway)

    assert device.settings == {"api_key": "A", "mode": "ha"}
    assert tunnel.settings == {"psk": "P", "ike": {"version": 2, "secret": "S"}}
    assert gateway.settings == {"token": "T", "poll": 60}


# ── VoIP ─────────────────────────────────────────────────────────────────────


async def test_a_pbx_a_phone_and_a_template_keep_their_passwords(home: Any) -> None:
    """Fails on the old restore, which also emptied a template's raw overrides."""
    pbx = await home.add(
        PBX(
            site_id=home.site.id,
            name="pbx",
            ip_address="192.0.2.10",
            settings={
                "ari_password": "X",
                "admin_users": [{"name": "anna", "password": "1"}, {"name": "bo", "password": "2"}],
            },
        )
    )
    group = await home.add(
        RingGroup(pbx_id=pbx.id, name="g", group_number="600", settings={"secret": "G", "n": 1})
    )
    template = await home.add(
        ConfigTemplate(
            site_id=home.site.id,
            name="t",
            vendor="grandstream",
            sip_settings={"sip_password": "Q", "expiry": 60},
            raw_overrides={"P2": "admin-pw", "P64": "TZ"},
        )
    )
    phone = await home.add(
        Phone(site_id=home.site.id, name="p", vendor="grandstream", settings={"web_password": "W"})
    )
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor)

    # The users in another order: a password stays with its own user.
    pbx.settings["admin_users"] = [*reversed(pbx.settings["admin_users"])]
    pbx.settings["ari_password"] = "Y"
    group.settings["n"] = 2
    template.sip_settings["expiry"] = 90
    phone.settings["label"] = "later"
    await home.restore(contributor, data, pbx, group, template, phone)

    assert pbx.settings == {
        "ari_password": "Y",
        "admin_users": [{"name": "anna", "password": "1"}, {"name": "bo", "password": "2"}],
    }
    assert group.settings == {"secret": "G", "n": 1}
    assert template.sip_settings == {"sip_password": "Q", "expiry": 60}
    assert template.raw_overrides == {"P2": "admin-pw", "P64": "TZ"}
    assert phone.settings == {"web_password": "W"}


async def test_a_vault_says_which_secrets_were_set(home: Any) -> None:
    """A vault leaves nothing out, so a key set since goes with the rest."""
    camera = await home.add(
        Camera(
            organization_id=home.org.id,
            site_id=home.site.id,
            name="gate",
            ip_address="192.0.2.9",
            settings={"codec": "h265"},
        )
    )
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor, include_secrets=True)

    camera.settings = {"codec": "h264", "stream_encryption_key": "K"}
    await home.restore(contributor, data, camera, include_secrets=True)

    assert camera.settings == {"codec": "h265"}


# ── Another address ──────────────────────────────────────────────────────────

LOGIN = {"username": "admin", "password_encrypted": "enc", "settings": {"rtsp_password": "K"}}


async def _device(home: Any, model: Any, **fields: Any) -> Any:
    return await home.add(
        model(
            organization_id=home.org.id,
            site_id=home.site.id,
            **{
                "name": "gate",
                "ip_address": "192.0.2.9",
                "port": 80,
                "vendor": "Hikvision",
                "device_type": "hikvision",
                **LOGIN,
                **fields,
            },
        )
    )


@pytest.mark.parametrize("model", [Camera, NVR])
@pytest.mark.parametrize(
    ("field", "in_snapshot", "said"),
    [
        ("ip_address", "198.51.100.7", 1),
        ("port", 8080, 1),
        ("vendor", "Acme", 1),
        ("device_type", "onvif", 1),
        ("username", "operator", 1),
        ("vendor", "HIKVISION ", 0),  # the same in another spelling
        ("ip_address", "192.0.2.9.", 0),
    ],
)
async def test_a_login_and_its_address_stay_as_they_are(
    home: Any, model: Any, field: str, in_snapshot: Any, said: int
) -> None:
    """Fails on the old restore: the row got the snapshot's address, first with its login,
    which the next poll sent there, and then without one, so that the device stopped working.
    An edited snapshot here; an older one is the same."""
    row = await _device(home, model)
    now = getattr(row, field)
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor)
    record = data["cameras" if model is Camera else "nvrs"][0]
    record |= {field: in_snapshot, "name": "back gate", "description": "restored"}

    # A dry run says the same, and writes nothing.
    assert await home.restore(contributor, data, row, moved=True, dry_run=True) == said
    assert row.name == "gate"
    assert await home.restore(contributor, data, row, moved=True) == said

    assert getattr(row, field) == now
    assert (row.password_encrypted, row.settings) == ("enc", {"rtsp_password": "K"})
    assert (row.name, row.description) == ("back gate", "restored")


@pytest.mark.parametrize("model", [Camera, NVR])
async def test_without_a_login_the_address_is_the_snapshots(home: Any, model: Any) -> None:
    """Nothing can be sent there. A record that does not exist here comes back without one."""
    row = await _device(home, model, password_encrypted=None, settings={})
    gone = await _device(home, model, name="gone")
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor)
    row.ip_address = "198.51.100.7"
    await home.db.delete(gone)

    await home.restore(contributor, data, row)

    again = await home.db.get(model, gone.id)
    assert row.ip_address == again.ip_address == "192.0.2.9"
    assert (again.username, again.password_encrypted, again.settings) == ("admin", None, {})


async def test_a_recorder_that_moved_keeps_its_cameras_live_video(home: Any) -> None:
    """Fails on the old restore: the recorder and its camera lost their login, and the camera
    got the streams at the recorder's address of then. Its own address on the camera network
    is the same in both."""
    streams = {
        "rtsp_main_stream": "rtsp://192.0.2.9:554/Streaming/Channels/201",
        "rtsp_sub_stream": "rtsp://192.0.2.9:554/Streaming/Channels/202",
        "snapshot_url": "http://192.0.2.9:80/ISAPI/Streaming/channels/201/picture",
    }
    recorder = await _device(home, NVR)
    camera = await _device(
        home, Camera, nvr_id=recorder.id, channel_id=2, ip_address="10.0.0.12", **streams
    )
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor)
    now = {field: url.replace("192.0.2.9", "198.51.100.7") for field, url in streams.items()}
    recorder.ip_address = "198.51.100.7"
    for field, url in now.items():
        setattr(camera, field, url)
    camera.location = "moved"

    assert await home.restore(contributor, data, recorder, camera, moved=True) == 2

    assert recorder.ip_address == "198.51.100.7"
    assert {field: getattr(camera, field) for field in streams} == now
    assert recorder.password_encrypted == camera.password_encrypted == "enc"
    assert camera.location is None


async def test_a_camera_stays_on_its_recorder_with_the_recorders_login(home: Any) -> None:
    """Fails on the old restore: on its own, its login goes to the camera's address. On
    another channel it would be another camera."""
    recorder = await _device(home, NVR)
    camera = await _device(home, Camera, nvr_id=recorder.id, channel_id=2)
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor)
    data["cameras"][0] |= {"nvr_id": None, "channel_id": 1}

    assert await home.restore(contributor, data, camera, moved=True) == 1

    assert (camera.nvr_id, camera.channel_id) == (recorder.id, 2)
    assert camera.password_encrypted == "enc"


@pytest.mark.parametrize("since", ["rtsp://u:p@192.0.2.9/live", "rtsp://u:q@198.51.100.7/live"])
async def test_a_login_typed_into_a_stream_address_stays_in_it(home: Any, since: str) -> None:
    """Fails on the old restore: the snapshot has the address without its login, and that
    was stored. The second has moved since."""
    camera = await _device(
        home,
        Camera,
        password_encrypted=None,
        settings={},
        rtsp_main_stream="rtsp://u:p@192.0.2.9/live",
    )
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor)
    assert data["cameras"][0]["rtsp_main_stream"] == "rtsp://192.0.2.9/live"
    camera.rtsp_main_stream = since

    said = await home.restore(contributor, data, camera, moved=True)

    assert camera.rtsp_main_stream == since
    assert said == int("198.51" in since)


async def test_a_vault_brings_its_own_login_to_its_own_address(home: Any) -> None:
    from app.core.crypto import decrypt_credential, encrypt_credential

    camera = await _device(home, Camera, password_encrypted=encrypt_credential("then"))
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor, include_secrets=True)

    camera.ip_address, camera.password_encrypted = "198.51.100.7", encrypt_credential("now")
    await home.restore(contributor, data, camera, include_secrets=True)

    assert camera.ip_address == "192.0.2.9"
    assert decrypt_credential(camera.password_encrypted) == "then"
    assert camera.settings == {"rtsp_password": "K"}


#: Per login: its contributor, its row's name in the snapshot, the row with the secret, what
#: goes with that secret, and what the snapshot has instead.
KINDS: dict[str, tuple[Any, str, Any, dict[str, Any], dict[str, Any]]] = {
    "gateway": (
        FirewallBackupContributor,
        "gateway_connections",
        lambda home: GatewayConnection(org_id=home.org.id, credentials={"_encrypted": "enc"}),
        {"host": "192.0.2.20", "port": 443, "vendor": "opnsense", "verify_ssl": True},
        {"host": "198.51.100.7", "port": 8443, "vendor": "pfsense", "verify_ssl": False},
    ),
    "pbx page": (
        VoipBackupContributor,
        "pbx",
        lambda home: PBX(site_id=home.site.id, web_password_enc="enc"),
        {
            "ip_address": "192.0.2.10",
            "api_port": 443,
            "pbx_type": "freepbx",
            "tls_verify_disabled_acknowledged": False,
            "settings": {"api_username": "now", "api_password": "enc"},
        },
        {
            "ip_address": "198.51.100.7",
            "api_port": 8443,
            "pbx_type": "asterisk",
            "tls_verify_disabled_acknowledged": True,
            "settings": {"api_username": "then"},
        },
    ),
    "pbx app": (
        VoipBackupContributor,
        "pbx",
        lambda home: PBX(
            site_id=home.site.id, ip_address="192.0.2.10", api_client_secret_enc="enc"
        ),
        {"api_client_id": "app-now"},
        {"api_client_id": "app-then"},
    ),
    "pbx manager": (
        VoipBackupContributor,
        "pbx",
        lambda home: PBX(site_id=home.site.id, ip_address="192.0.2.10", ami_secret_enc="enc"),
        {"settings": {"ami_username": "now"}},
        {"settings": {"ami_username": "then"}},
    ),
    "phone": (
        VoipBackupContributor,
        "phones",
        lambda home: Phone(site_id=home.site.id, admin_password_enc="enc"),
        {
            "ip_address": "192.0.2.11",
            "use_ssl": True,
            "acknowledge_plaintext": False,
            "vendor": "grandstream",
            "settings": {"web_username": "now", "web_password": "enc"},
        },
        {
            "ip_address": "198.51.100.7",
            "use_ssl": False,
            "acknowledge_plaintext": True,
            "vendor": "yealink",
            "settings": {"web_username": "then"},
        },
    ),
    "overlay": (
        VpnBackupContributor,
        "vpn_connections",
        lambda home: VPNConnectionRecord(
            organization_id=home.org.id, vpn_type="netbird", netbird_setup_key="enc"
        ),
        {"netbird_management_url": "https://netbird.example"},
        {"netbird_management_url": "https://elsewhere.example"},
    ),
}
SECRETS = (
    *("credentials", "ami_secret_enc", "api_client_secret_enc", "web_password_enc"),
    *("admin_password_enc", "netbird_setup_key"),
)


@pytest.mark.parametrize(
    ("kind", "field"), [(kind, field) for kind, (*_, now, _then) in KINDS.items() for field in now]
)
async def test_every_login_keeps_what_it_was_entered_for(home: Any, kind: str, field: str) -> None:
    """Fails on the old restore: a gateway's certificate check was off again and a PBX got
    another user name, and with another address the login was deleted: a phone that DHCP gave
    another address had lost its passwords."""
    contributor, resource, make, now, then = KINDS[kind]
    row = make(home)
    row.name = "now"
    for column, value in now.items():
        setattr(row, column, value)
    await home.add(row)
    login = {column: getattr(row, column, None) for column in SECRETS}
    data = await home.snapshot(contributor())
    assert '"enc"' not in json.dumps(data)
    data[resource][0] |= {field: then[field], "name": "then"}

    assert await home.restore(contributor(), data, row, moved=True) == 1

    assert {column: getattr(row, column) for column in now} == now
    assert {column: getattr(row, column, None) for column in SECRETS} == login
    assert row.name == "then"


async def test_one_spelling_of_an_address_is_not_another_address(home: Any) -> None:
    """Fails on the old restore: the key was deleted for a port that is the usual one."""
    overlay = await home.add(
        VPNConnectionRecord(
            organization_id=home.org.id,
            name="nb",
            vpn_type="netbird",
            netbird_management_url="https://netbird.example:443",
            netbird_setup_key="enc",
        )
    )
    contributor = VpnBackupContributor()
    data = await home.snapshot(contributor)
    data["vpn_connections"][0]["netbird_management_url"] = "https://NetBird.example/"

    await home.restore(contributor, data, overlay)

    assert overlay.netbird_setup_key == "enc"


async def test_a_phones_account_password_stays_with_its_extension(home: Any) -> None:
    """Fails on the old restore: the phone has another address since, and its password for
    the PBX was deleted with that. It goes with the extension."""
    pbx = await home.add(PBX(site_id=home.site.id, name="pbx", ip_address="192.0.2.10"))
    first, second = [
        await home.add(Extension(pbx_id=pbx.id, extension_number=n, display_name=n))
        for n in ("101", "102")
    ]
    phone = await home.add(
        Phone(
            site_id=home.site.id,
            name="p",
            ip_address="192.0.2.11",
            pbx_id=pbx.id,
            extension_id=first.id,
            sip_password_enc="enc",
        )
    )
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor)

    # No password for the phone's own page is stored, so its address is the snapshot's.
    phone.ip_address = "198.51.100.7"
    await home.restore(contributor, data, phone)
    assert (phone.ip_address, phone.sip_password_enc) == ("192.0.2.11", "enc")

    phone.extension_id = second.id
    assert await home.restore(contributor, data, phone, moved=True) == 1
    assert (phone.extension_id, phone.sip_password_enc) == (second.id, "enc")


async def test_a_phones_accounts_stay_with_the_servers_set_on_the_phone(home: Any) -> None:
    """E526. Fails on the old restore: the snapshot's SIP server (P47, and P402 of the second
    account) came back and the passwords of today stayed, for that server."""
    then = {"P47": "then.example", "P48": "proxy", "P64": "CET", "P402": "then-2.example"}
    now = {"P47": "now.example", "P64": "UTC", "P402": "now-2.example", "P406": "Q2"}
    phone = await home.add(
        Phone(
            site_id=home.site.id,
            name="p",
            sip_password_enc="enc",
            settings={"p_values": {**then, "P406": "Q1"}},
        )
    )
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor)
    phone.settings = {"p_values": now}

    assert await home.restore(contributor, data, phone, moved=True) == 1

    assert phone.settings == {"p_values": {**now, "P64": "CET"}}
    assert phone.sip_password_enc == "enc"


async def _template(home: Any, name: str, server: str, **fields: Any) -> ConfigTemplate:
    fields.setdefault("sip_settings", {"server": server, "port": 5060, "transport": "udp"})
    return await home.add(
        ConfigTemplate(site_id=home.site.id, name=name, vendor="grandstream", **fields)
    )


async def _registers_at(home: Any, phone: Phone, template: ConfigTemplate) -> dict[str, str]:
    """Server, transport and password of account 1 in the config the phone is given."""
    from app.modules.voip.provisioning import ProvisioningService

    await home.db.refresh(phone)
    await home.db.refresh(phone, ["extension"])
    xml = ProvisioningService(None)._generate_grandstream_xml(phone, template)  # type: ignore[arg-type]
    given = {element.tag: element.text or "" for element in ElementTree.fromstring(xml).iter()}
    return {key: given[key] for key in ("P47", "P130", "P34") if key in given}


async def _phone_with_a_password(home: Any, **fields: Any) -> Phone:
    """A phone with an extension and a password for it, as provisioning reads it."""
    pbx = await home.add(PBX(site_id=home.site.id, name="pbx", ip_address="192.0.2.10"))
    extension = await home.add(Extension(pbx_id=pbx.id, extension_number="101", display_name="101"))
    fields = {"sip_password_enc": encrypt_credential("today"), "settings": {}, **fields}
    phone = await home.add(
        Phone(site_id=home.site.id, name="p", pbx_id=pbx.id, extension_id=extension.id, **fields)
    )
    return phone


@pytest.mark.parametrize("password", [True, False])
async def test_a_phones_password_stays_with_its_template(home: Any, password: bool) -> None:
    """E526. Fails on the old restore: the phone went back to the template it had then, and
    the next provisioning sent today's password to that template's server."""
    then = await _template(home, "then", "then.example")
    now = await _template(home, "now", "now.example")
    phone = await _phone_with_a_password(
        home, config_template_id=then.id, **({} if password else {"sip_password_enc": None})
    )
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor)
    phone.config_template_id = now.id

    said = await home.restore(contributor, data, phone, moved=password)

    template = now if password else then
    assert (said, phone.config_template_id) == (int(password), template.id)
    sent = {"P47": "now.example", "P130": "0", "P34": "today"}
    assert not password or await _registers_at(home, phone, template) == sent


@pytest.mark.parametrize("password", ["column", "p_value", None])
async def test_a_template_keeps_its_server_for_the_phones_that_use_it(
    home: Any, password: str | None
) -> None:
    """E526. Fails on the old restore: the template has no password of its own, so its server
    was the snapshot's again, and the phones took today's password there."""
    template = await _template(home, "then", "then.example", network_settings={"vlan_id": 7})
    phone = await _phone_with_a_password(
        home,
        config_template_id=template.id,
        **({} if password == "column" else {"sip_password_enc": None}),
        **({"settings": {"p_values": {"P34": "today"}}} if password == "p_value" else {}),
    )
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor)
    now = {"server": "now.example", "port": 5061, "transport": "tls", "outbound_proxy": "proxy"}
    template.sip_settings, template.network_settings, template.name = dict(now), {}, "now"

    for dry_run in (True, False):
        flag_modified(template, "sip_settings")
        said = await home.restore(
            contributor, data, template, moved=password is not None, dry_run=dry_run
        )
        assert said == int(password is not None)

    assert (template.name, template.network_settings) == ("then", {"vlan_id": 7})
    if password:
        assert template.sip_settings == now
        sent = {"P47": "now.example:5061", "P130": "2", "P34": "today"}
        assert await _registers_at(home, phone, template) == sent
    else:
        assert template.sip_settings["server"] == "then.example"


@pytest.mark.parametrize("since", [False, True], ids=["in-the-vault", "added-since"])
async def test_a_vaults_template_waits_for_a_phone_it_does_not_have(home: Any, since: bool) -> None:
    """E526. Fails on the old restore for a phone added since: its password went to the server
    in the vault, here one in the raw P-values. A phone in the vault gets its password back
    with that server."""
    template = await _template(
        home, "t", "", sip_settings={}, raw_overrides={"P47": "then.example"}
    )
    contributor = VoipBackupContributor()
    old = encrypt_credential("then")
    phone = None if since else await _phone_with_a_password(home, sip_password_enc=old)
    if phone is not None:
        phone.config_template_id = template.id
    data = await home.snapshot(contributor, include_secrets=True)
    template.raw_overrides = {"P47": "now.example"}
    if phone is None:
        phone = await _phone_with_a_password(home, config_template_id=template.id)
    else:
        phone.sip_password_enc = encrypt_credential("today")

    said = await home.restore(contributor, data, template, phone, moved=since, include_secrets=True)

    sent = ("now.example", "today") if since else ("then.example", "then")
    assert (said, await _registers_at(home, phone, template)) == (
        int(since),
        dict(zip(("P47", "P34"), sent, strict=True)),
    )


async def test_a_vaults_template_password_waits_with_the_server(home: Any) -> None:
    """E526. Fails on the old restore: the server in the vault came back. It stays for a phone
    added since, so the template's password in the vault, for the other server, waits too."""
    then = {"P47": "then.example", "P34": "then", "P64": "CET"}
    template = await _template(home, "t", "", sip_settings={}, raw_overrides=then)
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor, include_secrets=True)
    now = {"P47": "now.example", "P34": "now", "P64": "UTC"}
    template.raw_overrides = now
    await _phone_with_a_password(home, config_template_id=template.id)

    assert await home.restore(contributor, data, template, moved=True, include_secrets=True) == 1

    assert template.raw_overrides == {**now, "P64": "CET"}


async def test_an_account_set_on_the_phone_since_goes_like_any_setting(home: Any) -> None:
    """The snapshot has no P-values at all, not an emptied part: none were set then. E712: the
    report says that the password was taken out."""
    phone = await home.add(Phone(site_id=home.site.id, name="p", settings={"theme": "dark"}))
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor)
    phone.settings = {"p_values": {"P47": "now.example", "P34": "Q"}}

    assert await home.restore(contributor, data, phone, moved=True) == 1

    assert phone.settings == {"theme": "dark"}


async def test_a_tunnels_key_stays_with_its_other_end(home: Any) -> None:
    """Fails on the old restore: the key was deleted, or went with another name."""
    device = await home.add(
        FirewallDevice(site_id=home.site.id, name="fw", ip_address="192.0.2.20")
    )
    tunnel = await home.add(
        VPNTunnel(
            device_id=device.id,
            name="t",
            vpn_type="ipsec",
            remote_address="192.0.2.30",
            remote_id="branch",
            settings={"psk": "P"},
        )
    )
    contributor = FirewallBackupContributor()
    data = await home.snapshot(contributor)
    tunnel.remote_id, tunnel.description = "branch-2", "changed"

    assert await home.restore(contributor, data, tunnel, moved=True) == 1

    assert (tunnel.remote_address, tunnel.remote_id) == ("192.0.2.30", "branch-2")
    assert (tunnel.settings, tunnel.description) == ({"psk": "P"}, None)


@pytest.mark.parametrize("raw", [False, True])
async def test_a_template_keeps_its_server_with_its_password(home: Any, raw: bool) -> None:
    """Fails on the old restore: the password was deleted, or, as a raw P-value, kept for the
    snapshot's server. What says nothing of the server is the snapshot's."""
    secret = {} if raw else {"sip_password": "Q"}
    template = await home.add(
        ConfigTemplate(
            site_id=home.site.id,
            name="t",
            vendor="grandstream",
            sip_settings={**secret, "server": "pbx.example", "expiry": 60},
            network_settings={"ntp_server": "ntp.example"},
            raw_overrides={"P34": "Q"} if raw else {},
        )
    )
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor)
    now = {**secret, "server": "new.example", "outbound_proxy": "p", "expiry": 90}
    template.sip_settings = now
    template.network_settings = {"ntp_server": "other.example"}

    assert await home.restore(contributor, data, template, moved=True) == 1

    assert template.sip_settings == {**now, "expiry": 60}
    assert template.raw_overrides == ({"P34": "Q"} if raw else {})
    assert template.network_settings == {"ntp_server": "ntp.example"}


async def test_another_address_in_the_settings_is_not_the_logins(home: Any) -> None:
    """Fails on the old restore: any changed key that ends in server, host or url cost a row
    its passwords: a trunk on the PBX, what a phone last reported, a plate reader."""

    def settings(server: str) -> tuple[dict[str, Any], ...]:
        return (
            {
                "api_password": "enc",
                "synced_cache": {"trunks": [{"name": "t", "sip_server": server}]},
            },
            {
                "web_password": "enc",
                "sip_registrar": server,
                "network_info": {"ntp_server": server},
            },
            {"stream_encryption_key": "enc", "lpr_config": {"api_url": server}},
        )

    then = settings("a.example")
    pbx = await home.add(
        PBX(
            site_id=home.site.id,
            name="pbx",
            ip_address="192.0.2.10",
            ami_secret_enc="enc",
            settings=then[0],
        )
    )
    phone = await home.add(Phone(site_id=home.site.id, name="p", settings=then[1]))
    camera = await _device(home, Camera, settings=then[2])
    voip, cameras = VoipBackupContributor(), CamerasBackupContributor()
    data, camera_data = await home.snapshot(voip), await home.snapshot(cameras)
    pbx.settings, phone.settings, camera.settings = settings("b.example")

    await home.restore(voip, data, pbx, phone)
    await home.restore(cameras, camera_data, camera)

    assert (pbx.settings, phone.settings, camera.settings) == settings("a.example")
    assert (pbx.ami_secret_enc, camera.password_encrypted) == ("enc", "enc")


# ── A vault, which has the logins ────────────────────────────────────────────

#: Per kind: a row's columns when the vault was made, and now: a login saved since at a
#: place the vault has nothing at.
IN_VAULT: dict[str, tuple[Any, str, dict[str, Any], dict[str, Any]]] = {
    "phone": (
        Phone,
        "phones",
        {
            "ip_address": "192.0.2.11",
            "admin_password_enc": "admin-then",
            "sip_password_enc": "sip-then",
            "settings": {"web_username": "then", "p_values": {"P47": "then.example"}},
        },
        {
            "ip_address": "198.51.100.7",
            "admin_password_enc": "admin-now",
            "sip_password_enc": "sip-now",
            "settings": {
                "web_username": "now",
                "web_password": "web-now",
                "p_values": {"P47": "now.example", "P34": "sip-now"},
            },
        },
    ),
    "pbx": (
        PBX,
        "pbx",
        {
            "ip_address": "192.0.2.10",
            "ami_secret_enc": "ami-then",
            "settings": {"ami_username": "then"},
        },
        {
            "ip_address": "198.51.100.7",
            "ami_secret_enc": "ami-now",
            "settings": {"ami_username": "now", "ami_secret": "ami-now"},
        },
    ),
    "template": (
        ConfigTemplate,
        "config_templates",
        {
            "vendor": "grandstream",
            "sip_settings": {"server": "then.example", "sip_password": "then"},
            "raw_overrides": {},
        },
        {
            "sip_settings": {"server": "now.example", "sip_password": "now"},
            "raw_overrides": {"P34": "now"},
        },
    ),
}


async def _vault_over(
    home: Any, kind: str, *left_out: list[str], says_so: bool = True
) -> tuple[Any, int]:
    """A row restored from a vault over what it is now, and how many warnings that gave.
    ``left_out`` are the paths of the secrets the vault does not have, and says so."""
    model, resource, then, now = IN_VAULT[kind]
    row = await home.add(model(site_id=home.site.id, name="then", **then))
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor, include_secrets=True)
    (record,) = data[resource]
    for column, *path in left_out:
        if says_so:
            record.setdefault("vault_left_out", []).append([column, *path])
        blob = record[column] if path else record
        blob.pop(path[0] if path else column, None)
    for column, value in {**now, "name": "now"}.items():
        setattr(row, column, value)
    return row, await home.restore(
        contributor, data, row, moved=bool(left_out), include_secrets=True
    )


def _columns(row: Any, names: Any) -> dict[str, Any]:
    """``names`` of the row, a password as it was typed in."""
    return {
        name: decrypt_credential(value) if is_encrypted(value) else value
        for name in names
        if (value := getattr(row, name)) is not None
    }


@pytest.mark.parametrize("kind", IN_VAULT)
async def test_a_vault_brings_back_its_own_addresses_and_logins(home: Any, kind: str) -> None:
    """E526. Fails on the old restore: what a vault does not have was not set, and was taken
    for left out: the row kept the address and the login of today, not the vault's."""
    row, warnings = await _vault_over(home, kind)

    then = IN_VAULT[kind][2]
    assert (_columns(row, then), row.name, warnings) == (then, "then", 0)


@pytest.mark.parametrize(
    ("kind", "secret", "stay"),
    [
        ("phone", ["admin_password_enc"], ("ip_address", "admin_password_enc")),
        ("phone", ["settings", "web_password"], ("ip_address", "admin_password_enc")),
        ("phone", ["sip_password_enc"], ("sip_password_enc",)),
        ("pbx", ["settings", "ami_secret"], ("ip_address", "ami_secret_enc", "settings")),
        ("template", ["sip_settings", "sip_password"], ("sip_settings", "raw_overrides")),
    ],
)
async def test_what_a_vault_says_it_left_out_stays_with_its_address(
    home: Any, kind: str, secret: list[str], stay: tuple[str, ...]
) -> None:
    """The one login a vault could not have is kept as by a config snapshot, and named."""
    row, warnings = await _vault_over(home, kind, secret)

    _model, _resource, then, now = IN_VAULT[kind]
    kept = {name: value for name, value in now.items() if name in stay}
    rest = [name for name in then if name not in stay and name != "settings"]
    assert (_columns(row, kept), row.name, warnings) == (kept, "then", 1)
    assert _columns(row, rest) == {name: then[name] for name in rest}


async def test_a_vault_without_a_login_does_not_bring_only_its_address(home: Any) -> None:
    """E526. Fails on the old restore: a vault from an older release has no such column and
    does not say so. Its address came back, and today's password was used there."""
    row, warnings = await _vault_over(home, "pbx", ["ami_secret_enc"], says_so=False)

    now = IN_VAULT["pbx"][3]
    assert (_columns(row, now), row.name, warnings) == (now, "then", 1)


async def test_a_vaults_other_logins_wait_for_its_address(home: Any) -> None:
    """E526. Fails on the old restore: the address stayed for the login the vault did not have,
    and the others came back from the vault: for the PBX at its other address."""
    IN_VAULT["pbx"][2]["web_password_enc"] = "web-then"
    IN_VAULT["pbx"][3]["web_password_enc"] = "web-now"
    try:
        row, warnings = await _vault_over(home, "pbx", ["ami_secret_enc"])
    finally:
        for columns in IN_VAULT["pbx"][2:]:
            del columns["web_password_enc"]

    assert _columns(row, ("ip_address", "web_password_enc", "ami_secret_enc")) == {
        "ip_address": "198.51.100.7",
        "web_password_enc": "web-now",
        "ami_secret_enc": "ami-now",
    }
    assert warnings == 1


async def test_a_vaults_other_password_of_one_login_waits_with_it(home: Any) -> None:
    """E526. A template with two passwords, of which the vault lacks one and says so. Fails
    where only that one stays: the vault's other one went to the server of today."""
    then = {"server": "then.example", "password": "then", "auth_password": "then-auth"}
    then = {k: v if k == "server" else encrypt_credential(v) for k, v in then.items()}
    template = await _template(home, "t", "", sip_settings=then)
    contributor = VoipBackupContributor()
    data = await home.snapshot(contributor, include_secrets=True)
    (record,) = data["config_templates"]
    record["vault_left_out"] = [["sip_settings", "password"]]
    record["sip_settings"].pop("password")
    now = {"server": "now.example", "password": "now", "auth_password": "now-auth"}
    now = {k: v if k == "server" else encrypt_credential(v) for k, v in now.items()}
    template.sip_settings = dict(now)

    assert await home.restore(contributor, data, template, moved=True, include_secrets=True) == 1

    assert template.sip_settings == now


@pytest.mark.parametrize("vault", [True, False])
@pytest.mark.parametrize(
    ("address", "web_port", "warnings"), [("192.0.2.9", 8443, 0), ("192.0.2.10", None, 1)]
)
async def test_a_web_port_the_backup_does_not_have_is_not_used_at_its_address(
    home: Any, vault: bool, address: str, web_port: int | None, warnings: int
) -> None:
    """E526. Fails on the old restore: today's web port, for the address in a backup made
    before that had a web port."""
    camera = await home.add(
        Camera(
            organization_id=home.org.id,
            site_id=home.site.id,
            name="c",
            ip_address=address,
            password_encrypted="then" if vault else None,
        )
    )
    contributor = CamerasBackupContributor()
    data = await home.snapshot(contributor, include_secrets=vault)
    del data["cameras"][0]["web_port"]
    camera.ip_address, camera.web_port = "192.0.2.9", 8443

    said = await home.restore(
        contributor, data, camera, moved=bool(warnings), include_secrets=vault
    )

    assert (camera.ip_address, camera.web_port, said) == (address, web_port, warnings)


# ── The rule itself ──────────────────────────────────────────────────────────


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items() if k != "pw" and "@" not in str(v)}
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


@pytest.mark.parametrize(
    ("stored", "archived", "restored"),
    [
        ({"pw": 1, "a": 1}, {"a": 2}, {"pw": 1, "a": 2}),
        ({"pw": 1, "a": 1}, {}, {"pw": 1}),
        # The part is not in the snapshot: it was not there, nor was its secret.
        ({"in": {"pw": 1}}, {}, {}),
        # Empty in the snapshot: something may have been left out of it.
        ({"in": {"pw": 1}}, {"in": {}}, {"in": {"pw": 1}}),
        # A list's entry that changed is not taken for another one.
        (
            [{"n": 1, "pw": 1}, {"n": 2, "pw": 2}],
            [{"n": 2}, {"n": 3}],
            [{"n": 2, "pw": 2}, {"n": 3}],
        ),
        # An older snapshot that still has the value: its own.
        ({"pw": 1}, {"pw": 0}, {"pw": 0}),
        (None, {"a": 1}, {"a": 1}),
        ({"pw": 1}, None, None),
        # An address in the settings is the snapshot's, unless a login is typed into it.
        ({"pw": 1, "url": "http://a"}, {"url": "http://b"}, {"pw": 1, "url": "http://b"}),
        ({"url": "http://u:p@a"}, {}, {"url": "http://u:p@a"}),
        ({"url": "http://u:p@a"}, {"url": "http://b"}, {"url": "http://u:p@a"}),
        ({"url": "http://a"}, {"url": "http://b"}, {"url": "http://b"}),
    ],
)
def test_only_what_the_snapshot_left_out_is_kept(stored: Any, archived: Any, restored: Any) -> None:
    # Here, so that the cases above can run on the code from before it.
    from app.services.backup_contributors.left_out_secrets import keep_left_out

    before = json.dumps([stored, archived])

    assert keep_left_out(stored, archived, _redact) == restored
    assert json.dumps([stored, archived]) == before
