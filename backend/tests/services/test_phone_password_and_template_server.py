# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E614: a phone's SIP password stays with the server its template sends it to.

Most phones have a password of their own and no server: that is in the config template. A
snapshot restored over both brought back the template of then, or its server of then, and the
next provisioning sent today's password there. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4
from xml.etree import ElementTree

import pytest
from sqlalchemy import select

from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.url_secrets import reply_text
from app.models.core import Organization, Site
from app.modules.voip.models import PBX, ConfigTemplate, Extension, Phone
from app.modules.voip.provisioning import ProvisioningService
from app.services.backup import BackupService, LocalStorageBackend
from tests.services import test_backup_empty_database_round_trip as trip
from tests.services import test_backup_secrets_left_out as lost
from tests.services.test_undo_puts_addresses_back import snapshot_before_a_restore

every_collector = lost.every_collector
source = trip.source

THEN, NOW = "then.example.test", "now.example.test"


async def _add(f: Any, row: Any) -> Any:
    f.db.add(row)
    await f.db.commit()
    return row


async def _template(f: Any, name: str, server: str, **fields: Any) -> ConfigTemplate:
    fields = {"sip_settings": _sip(server), "network_settings": {"vlan_id": 7}, **fields}
    site = f.sites["main"].id
    return await _add(f, ConfigTemplate(site_id=site, name=name, vendor="grandstream", **fields))


async def _phone(
    f: Any, template: ConfigTemplate | None, *, pbx: PBX | None = None, **fields: Any
) -> Phone:
    """A phone of extension 101, with a password of its own unless ``fields`` say otherwise."""
    site = f.sites["main"].id
    pbx = pbx or await _add(f, PBX(site_id=site, name="PBX", ip_address="192.0.2.10"))
    extension = Extension(pbx_id=pbx.id, extension_number="101", display_name="101")
    await _add(f, extension)
    own = {"name": "Desk", "sip_password_enc": encrypt_credential("today"), "settings": {}}
    fields = {**own, **fields}
    of = {"pbx_id": pbx.id, "extension_id": extension.id}
    template_id = template.id if template else None
    return await _add(f, Phone(site_id=site, config_template_id=template_id, **of, **fields))


async def _backup(f: Any, *, secrets: bool = False) -> Any:
    _, raw = await trip._write(f, secrets=secrets)
    return trip._open(raw, secrets=secrets)


async def _report(f: Any, archive: Any, **how: bool) -> list[str]:
    report = await trip._restore_archive(f, archive, users=False, **how)
    assert not [text for part in report["contributors"] for text in part["errors"]]
    if not how.get("dry_run"):
        await f.db.commit()
    said = [text for part in report["contributors"] for text in part["warnings"]]
    assert reply_text(said) == said
    return said


async def _restore(f: Any, archive: Any, **how: bool) -> list[str]:
    """What the report says of the templates and the phones."""
    said = await _report(f, archive, **how)
    return [text for text in said if "kept its present address and login" in text]


async def _now(f: Any, row: Any, **fields: Any) -> None:
    """What changed since the backup."""
    for name, value in fields.items():
        setattr(row, name, value)
    await f.db.commit()


def _sip(server: str) -> dict[str, Any]:
    return {"server": server, "port": 5060, "transport": "udp"}


async def _registers_at(f: Any, phone_id: UUID) -> tuple[str | None, str | None]:
    """The server and the password in the configuration that the phone gets."""
    phone = await f.db.get(Phone, phone_id, populate_existing=True)
    await f.db.refresh(phone, ["extension"])
    template = await f.db.get(ConfigTemplate, phone.config_template_id, populate_existing=True)
    xml = ProvisioningService(None)._generate_grandstream_xml(phone, template)  # type: ignore[arg-type]
    given = {element.tag: element.text for element in ElementTree.fromstring(xml).iter()}
    return given.get("P47"), given.get("P34")


@pytest.mark.parametrize("password", [True, False])
async def test_a_phone_keeps_its_template_with_its_password(source, password) -> None:
    """E614: the phone got the template of then, and that one's server today's password."""
    f = source
    then, now = await _template(f, "Then", THEN), await _template(f, "Now", NOW)
    phone = await _phone(f, then, **({} if password else {"sip_password_enc": None}))
    archive = await _backup(f)
    phone.config_template_id = now.id
    await f.db.commit()

    said = await _restore(f, archive)

    assert await _registers_at(f, phone.id) == ((NOW, "today") if password else (THEN, None))
    assert len(said) == int(password)


@pytest.mark.parametrize("password", ["column", "p_value", None])
async def test_a_template_keeps_its_server_for_the_phones_that_use_it(source, password) -> None:
    """E614: a template without a password of its own got the server of then, and its phones
    took today's password there. The rest of it is restored, and the preview says the same."""
    f = source
    template = await _template(f, "Desk phones", THEN)
    own = {
        "column": {},
        "p_value": {"sip_password_enc": None, "settings": {"p_values": {"P34": "today"}}},
        None: {"sip_password_enc": None},
    }[password]
    phone = await _phone(f, template, **own)
    archive = await _backup(f)
    template.sip_settings = {"server": NOW, "port": 5060, "transport": "tls"}
    template.network_settings = {}
    await f.db.commit()

    preview = await _restore(f, archive, dry_run=True)
    said = await _restore(f, archive)

    assert await _registers_at(f, phone.id) == ((NOW, "today") if password else (THEN, None))
    await f.db.refresh(template)
    assert template.sip_settings["transport"] == ("tls" if password else "udp")
    assert template.network_settings == {"vlan_id": 7}
    assert preview == said and len(said) == int(password is not None)
    assert not said or f"address {THEN}" in said[0]


@pytest.mark.parametrize("since", [False, True], ids=["in-the-backup", "added-since"])
async def test_a_full_backup_waits_only_for_a_phone_it_does_not_have(source, since) -> None:
    """E614: a full backup has the passwords for its servers, but not the one of a phone that
    was added since. The template's own password in the backup is for the other server too."""
    f = source
    raw = {"P47": THEN, "P34": "template then", "P64": "CET"}
    template = await _template(f, "Desk phones", "", sip_settings={}, raw_overrides=raw)
    old = {"sip_password_enc": encrypt_credential("then")}
    phone = None if since else await _phone(f, template, **old)
    archive = await _backup(f, secrets=True)
    now = {"P47": NOW, "P34": "template now", "P64": "UTC"}
    template.raw_overrides = now
    if phone is None:
        phone = await _phone(f, template)
    else:
        phone.sip_password_enc = encrypt_credential("today")
    await f.db.commit()

    said = await _restore(f, archive, secrets=True)

    assert await _registers_at(f, phone.id) == ((NOW, "today") if since else (THEN, "then"))
    await f.db.refresh(template)
    assert template.raw_overrides == ({**now, "P64": "CET"} if since else raw)
    assert len(said) == int(since)


@pytest.mark.parametrize("same", [True, False])
async def test_the_undo_puts_the_server_back_for_the_same_passwords(
    source, monkeypatch, same
) -> None:
    """E614: the snapshot taken before a restore knows that the phones' passwords are still
    those of then, so the server that the restore changed goes back."""
    f = source
    template = await _template(f, "Desk phones", THEN)
    phone = await _phone(f, template)
    _, archive = await snapshot_before_a_restore(f, monkeypatch)
    template.sip_settings = {"server": NOW, "port": 5060, "transport": "udp"}
    phone.sip_password_enc = encrypt_credential("today" if same else "restored")
    await f.db.commit()

    said = await _restore(f, archive)

    assert await _registers_at(f, phone.id) == ((THEN, "today") if same else (NOW, "restored"))
    assert len(said) == int(not same)


@pytest.mark.parametrize("why", ["added since", "password lost", "template's own lost"])
async def test_every_phone_stays_with_the_template_that_stays(source, why) -> None:
    """E614: one phone kept its password, so the template kept its server. The other phones on
    it got the passwords of the backup, and the next provisioning sent them to that server.
    The report named the template only, and said that the backup has no password."""
    f = source
    raw = {"P406": lost._lost()} if why == "template's own lost" else {}
    template = await _template(f, "Desk phones", THEN, raw_overrides={"P402": THEN, **raw})
    then = {"sip_password_enc": encrypt_credential("then")}
    phones = [await _phone(f, template, name=f"Desk {n}", **then) for n in (1, 2, 3)]
    if why == "password lost":
        await _now(f, phones[2], sip_password_enc=lost._lost())
    archive = await _backup(f, secrets=True)
    now = {"P402": NOW, **({"P406": encrypt_credential("own")} if raw else {})}
    await _now(f, template, sip_settings=_sip(NOW), raw_overrides=now)
    for phone in phones:
        await _now(f, phone, sip_password_enc=encrypt_credential("today"), location="Hall")
    if why == "added since":
        phones.append(await _phone(f, template, name="Desk 4"))

    preview = await _report(f, archive, secrets=True, dry_run=True)
    said = await _report(f, archive, secrets=True)

    assert {(await f.db.get(Phone, phone.id)).location for phone in phones[:2]} == {None}
    assert preview == said
    [of_template] = [text for text in said if text.startswith("config_templates")]
    if why == "template's own lost":  # that one is for the second account, theirs for the first
        assert {await _registers_at(f, phone.id) for phone in phones} == {(THEN, "then")}
        assert template.raw_overrides["P402"] == NOW and "not the password" in of_template
        assert not any("Desk" in text for text in said if text != of_template)
        return
    assert {await _registers_at(f, phone.id) for phone in phones} == {(NOW, "today")}
    [of_phones] = [text for text in said if "phones keep the address" in text and "Desk 1" in text]
    reason = {"added since": "(Desk 4)", "password lost": "(Desk 3)"}
    assert reason[why] in of_template and "but not the password" not in of_template
    assert "Desk 1, Desk 2" in of_phones and "keeps its present server" in of_phones
    assert not any("Desk 1" in text for text in said if text != of_phones)


@pytest.mark.parametrize("overwrite", [True, False])
async def test_a_phone_that_comes_back_does_not_bring_its_password_to_another_server(
    source, overwrite
) -> None:
    """E614: the same for a phone that only the backup still has. Without overwriting, the
    template stays as it is for that reason alone."""
    f = source
    template = await _template(f, "Desk phones", THEN)
    then = {"sip_password_enc": encrypt_credential("then")}
    settings = {"p_values": {"P406": "second then", "P270": "Reception"}}
    gone = await _phone(f, template, name="Gone", settings=settings, **then)
    deleted = await _phone(f, template, name="Deleted", **then)
    archive = await _backup(f, secrets=True)
    gone_id = gone.id
    await f.db.delete(gone)
    deleted.deleted_at = datetime.now(UTC)
    await _now(f, template, sip_settings=_sip(NOW))
    new = await _phone(f, template, name="New")

    said = await _report(f, archive, secrets=True, overwrite=overwrite)

    assert await _registers_at(f, new.id) == (NOW, "today")
    assert await _registers_at(f, gone_id) == (NOW, None)
    # The template has no server for the second account, now nor then.
    assert (await f.db.get(Phone, gone_id)).settings == settings
    [text] = [text for text in said if "Gone" in text]
    assert "came back incomplete: Gone." in text and "enter the password" in text
    assert deleted.deleted_at is not None and not any("Deleted" in text for text in said)


async def test_a_phone_that_stays_holds_the_template_it_uses_now(source) -> None:
    """E614: a phone that stays for one template can use another one by now. That one stays
    then too, and so do the phones that the backup has on it."""
    f = source
    first, second = await _template(f, "First", THEN), await _template(f, "Second", THEN)
    free = await _template(f, "Free", THEN)
    then = {"sip_password_enc": encrypt_credential("then")}
    moved = await _phone(f, first, name="Moved", **then)
    other = await _phone(f, second, name="Other", **then)
    apart = await _phone(f, free, name="Apart", **then)
    archive = await _backup(f, secrets=True)
    for template in (first, second, free):
        await _now(f, template, sip_settings=_sip(NOW))
    for phone in (moved, other, apart):
        await _now(f, phone, sip_password_enc=encrypt_credential("today"))
    await _now(f, moved, config_template_id=second.id)
    new = await _phone(f, first, name="New")

    said = await _restore(f, archive, secrets=True)

    for phone in (moved, other, new):
        assert await _registers_at(f, phone.id) == (NOW, "today")
    assert (await f.db.get(Phone, moved.id)).config_template_id == second.id
    # Nothing holds this one, so the backup wins whole.
    assert await _registers_at(f, apart.id) == (THEN, "then")
    assert sorted(text.partition("(")[2].partition(")")[0] for text in said) == ["Moved", "New"]


async def test_a_password_that_does_not_open_holds_no_server(source) -> None:
    """E614: a dead password of one phone kept the good ones of the backup out."""
    f = source
    template = await _template(f, "Desk phones", THEN)
    then = {"sip_password_enc": encrypt_credential("then")}
    phones = [await _phone(f, template, name=f"Desk {n}", **then) for n in (1, 2)]
    archive = await _backup(f, secrets=True)
    await _now(f, template, sip_settings=_sip(NOW))
    await _phone(f, template, name="Dead", sip_password_enc=lost._lost())

    said = await _restore(f, archive, secrets=True)

    assert {await _registers_at(f, phone.id) for phone in phones} == {(THEN, "then")}
    assert said == []


@pytest.mark.parametrize("added", [False, True])
async def test_the_undo_moves_a_phone_back_with_its_server(source, monkeypatch, added) -> None:
    """E614: a restore gave a phone another template, with the password of before. The undo
    gave it the template of before, and left the other one at the restored server. And where
    a phone that the restore added holds the template of before at its new server, this
    phone's password went there."""
    f = source
    before, other = await _template(f, "Before", THEN), await _template(f, "Other", THEN)
    moved = await _phone(f, before, name="Moved")
    same = await _phone(f, before, name="Same")
    _, archive = await snapshot_before_a_restore(f, monkeypatch)
    for template in (before, other):
        await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, moved, config_template_id=other.id)
    if added:
        fields = {"sip_password_enc": encrypt_credential("restored")}
        new = await _phone(f, before, name="Added", **fields)

    said = await _report(f, archive)

    for template in (before, other):
        await f.db.refresh(template)
        assert template.sip_settings["server"] == (NOW if added else THEN), template.name
    assert (await f.db.get(Phone, moved.id)).config_template_id == (
        other.id if added else before.id
    )
    if not added:
        assert said == []
        assert await _registers_at(f, moved.id) == (THEN, "today")
        return
    assert await _registers_at(f, new.id) == (NOW, "restored")
    assert await _registers_at(f, same.id) == (NOW, "today")
    of_templates = [text for text in said if text.startswith("config_templates")]
    assert ["(Added)" in "".join(of_templates), "(Moved)" in "".join(of_templates)] == [True, True]
    [text] = [text for text in said if text not in of_templates]
    assert "on this system: Moved." in text and "keeps its present server" in text


BEFORE, AFTER = "192.0.2.10", "192.0.2.99"


async def _freepbx(f: Any, address: str = BEFORE, name: str = "FreePBX") -> PBX:
    """A phone system that Provision reads the passwords of its phones from."""
    login = {"api_client_id": "app", "api_client_secret_enc": encrypt_credential(f"at {address}")}
    of = {"site_id": f.sites["main"].id, "pbx_type": "freepbx"}
    return await _add(f, PBX(name=name, ip_address=address, **of, **login))


async def _reads_and_sends(f: Any, phone_id: UUID) -> tuple[str, str, str | None]:
    """Where Provision reads this phone's password, with which login, and where it sends it."""
    phone = await f.db.get(Phone, phone_id, populate_existing=True)
    extension = await f.db.get(Extension, phone.extension_id, populate_existing=True)
    pbx = await f.db.get(PBX, extension.pbx_id, populate_existing=True)
    login = decrypt_credential(pbx.api_client_secret_enc)
    server, own = await _registers_at(f, phone_id)
    assert own is None
    return pbx.ip_address, login, server


async def _move(f: Any, pbx: PBX, template: ConfigTemplate) -> None:
    """The phone system got another address, and the template follows it."""
    login = encrypt_credential(f"at {AFTER}")
    await _now(f, pbx, ip_address=AFTER, api_client_secret_enc=login)
    await _now(f, template, sip_settings=_sip(AFTER))


NO_PASSWORD = {"sip_password_enc": None}


@pytest.mark.parametrize("secrets", [False, True], ids=["snapshot", "full"])
async def test_a_phone_system_that_moved_takes_its_template_along(source, secrets) -> None:
    """E614: most phones have no password in FreeSDN: Provision reads it from FreePBX. A
    snapshot has no login of the phone system, so that kept its address, but the template went
    back: the next Provision sent the passwords of today's server to the one of then."""
    f = source
    pbx, template = await _freepbx(f), await _template(f, "Desk phones", BEFORE)
    phones = [await _phone(f, template, pbx=pbx, name="Desk 1", **NO_PASSWORD)]
    archive = await _backup(f, secrets=secrets)
    await _move(f, pbx, template)

    preview = await _report(f, archive, secrets=secrets, dry_run=True)
    said = await _report(f, archive, secrets=secrets)

    at = BEFORE if secrets else AFTER
    assert await _reads_and_sends(f, phones[0].id) == (at, f"at {at}", at)
    assert preview == said
    if secrets:
        assert said == []
        return
    [of_template] = [text for text in said if text.startswith("config_templates")]
    assert f"address {BEFORE}" in of_template and "(Desk 1)" in of_template


async def test_a_phone_that_holds_the_template_holds_the_phone_system(source) -> None:
    """E614: the other way round. One phone has a password of its own since the backup, so the
    template kept its server, but the phone system went back: Provision read the passwords of
    the others there and sent them to the server of today."""
    f = source
    pbx, template = await _freepbx(f), await _template(f, "Desk phones", BEFORE)
    away, apart = await _freepbx(f, name="Apart"), await _template(f, "Apart", BEFORE)
    desk = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
    other = await _phone(f, apart, pbx=away, name="Other", **NO_PASSWORD)
    archive = await _backup(f, secrets=True)
    await _move(f, pbx, template)
    await _move(f, away, apart)
    new = await _phone(f, template, pbx=pbx, name="New")

    said = await _restore(f, archive, secrets=True)

    assert await _registers_at(f, new.id) == (AFTER, "today")
    assert await _reads_and_sends(f, desk.id) == (AFTER, f"at {AFTER}", AFTER)
    # Nothing holds these two, so the backup wins whole.
    assert await _reads_and_sends(f, other.id) == (BEFORE, f"at {BEFORE}", BEFORE)
    [of_system, of_template] = said
    assert of_system.startswith("pbx") and "(Desk)" in of_system and f"{BEFORE}" in of_system
    assert of_template.startswith("config_templates") and "(New)" in of_template


@pytest.mark.parametrize(
    "why", ["its template", "its P-value", "its phone system", "another phone system", None]
)
async def test_a_phone_added_since_keeps_its_phone_system_and_server_on_one_side(
    source, why
) -> None:
    """E614: a phone without a password that the backup does not have. What it uses goes back
    whole, or stays whole where one part of it is not in the backup, or was for the phones of
    another phone system then."""
    f = source
    old, template = await _freepbx(f), await _template(f, "Desk phones", BEFORE)
    second = await _freepbx(f, AFTER, name="Second")
    await _phone(f, template, pbx=old, name="Desk", **NO_PASSWORD)
    archive = await _backup(f, secrets=True)
    await _move(f, old, template)
    pbx, use, own = old, template, {}
    if why == "its template":
        use = await _template(f, "New", AFTER)
    elif why == "its P-value":
        own = {"settings": {"p_values": {"P47": AFTER}}}
    elif why == "its phone system":
        pbx = await _freepbx(f, AFTER, name="New")
    elif why == "another phone system":
        pbx = second
    new = await _phone(f, use, pbx=pbx, name="Added", **NO_PASSWORD, **own)

    said = await _restore(f, archive, secrets=True)

    at = AFTER if why else BEFORE
    assert await _reads_and_sends(f, new.id) == (at, f"at {at}", at)
    assert await _reads_and_sends(f, (await _named(f, "Desk")).id) == (at, f"at {at}", at)
    assert ["(Added)" in "".join(said), bool(said)] == [bool(why)] * 2


async def test_a_phone_with_the_server_in_its_own_settings_keeps_it(source) -> None:
    """E614: the same for a phone that has the server in its own P-values. The phone system
    kept its login and address, and the snapshot gave the phone the server of then."""
    f = source
    pbx, template = await _freepbx(f), await _template(f, "Desk phones", "")
    settings = {"p_values": {"P47": BEFORE, "P270": "Reception"}}
    desk = await _phone(f, template, pbx=pbx, name="Desk", settings=settings, **NO_PASSWORD)
    archive = await _backup(f)
    await _now(f, pbx, ip_address=AFTER, api_client_secret_enc=encrypt_credential("today"))
    await _now(f, desk, settings={"p_values": {"P47": AFTER}})

    said = await _report(f, archive)

    assert await _reads_and_sends(f, desk.id) == (AFTER, "today", AFTER)
    assert (await f.db.get(Phone, desk.id)).settings["p_values"]["P270"] == "Reception"
    assert any("on this system: Desk." in text for text in said)


async def _named(f: Any, name: str) -> Phone:
    return (await f.db.scalars(select(Phone).where(Phone.name == name))).one()


@pytest.mark.parametrize("password", ["its own", "FreePBX"])
@pytest.mark.parametrize("secrets", [False, True], ids=["snapshot", "full"])
async def test_a_phone_whose_template_was_deleted_keeps_the_one_it_has(
    source, password, secrets
) -> None:
    """E614: the backup has the phone on a template that was deleted since. A restore brings
    no deleted template back, so the phone lost the one it works with now, and a full backup
    gave it the password of then."""
    f = source
    pbx, first = await _freepbx(f), await _template(f, "First", BEFORE)
    second = await _template(f, "Second", AFTER)
    own = {"sip_password_enc": encrypt_credential("then")} if password == "its own" else NO_PASSWORD
    phone = await _phone(f, first, pbx=pbx, name="Desk", **own)
    gone = await _phone(f, first, pbx=pbx, name="Gone", **own)
    archive = await _backup(f, secrets=secrets)
    gone_id = gone.id
    await f.db.delete(gone)
    await _now(f, first, deleted_at=datetime.now(UTC))
    today = {"sip_password_enc": encrypt_credential("today")} if password == "its own" else {}
    await _now(f, phone, config_template_id=second.id, location="Hall", **today)

    preview = await _report(f, archive, secrets=secrets, dry_run=True)
    said = await _report(f, archive, secrets=secrets)

    given = "today" if password == "its own" else None
    assert await _registers_at(f, phone.id) == (AFTER, given)
    assert (await f.db.get(Phone, phone.id)).location is None
    back = await f.db.get(Phone, gone_id)
    assert (back.config_template_id, back.sip_password_enc) == (None, None)
    assert preview == said
    assert any("Desk" in text for text in said)
    # Its template is gone, so there is no server that the password of FreePBX is for.
    assert back.extension_id is None
    [text] = [text for text in said if "came back incomplete: Gone." in text]
    # E712: it had a password of its own in the full backup, and that was left out as well.
    assert ("enter it again" in text) == (secrets and password == "its own")


async def _moved_with_a_new_template(f: Any, desk: dict[str, Any], *, secrets: bool) -> Any:
    """FreePBX moved, and a new template has its new server. The old one is as it was, so
    nothing in it can stay. A full backup keeps FreePBX there for a phone added since."""
    pbx, old = await _freepbx(f), await _template(f, "Old", BEFORE)
    phone = await _phone(f, old, pbx=pbx, name="Desk", **{**NO_PASSWORD, **desk})
    archive = await _backup(f, secrets=secrets)
    login = encrypt_credential(f"at {AFTER}")
    await _now(f, pbx, ip_address=AFTER, api_client_secret_enc=login)
    new = await _template(f, "New", AFTER)
    await _now(f, phone, config_template_id=new.id)
    if secrets:
        await _phone(f, new, pbx=pbx, name="Added", **NO_PASSWORD)
    return phone, archive


FULL = pytest.mark.parametrize("secrets", [False, True], ids=["snapshot", "full"])


@FULL
async def test_a_phone_keeps_the_template_that_fits_its_phone_system(source, secrets) -> None:
    """E698: the phone system kept its new address, and the phone went back to a template with
    the old one, which had not changed. So Provision sent the password of one to the other."""
    f = source
    phone, archive = await _moved_with_a_new_template(f, {}, secrets=secrets)

    preview = await _report(f, archive, secrets=secrets, dry_run=True)
    said = await _report(f, archive, secrets=secrets)

    assert await _reads_and_sends(f, phone.id) == (AFTER, f"at {AFTER}", AFTER)
    assert preview == said
    assert any("on this system: Desk." in text for text in said)


@FULL
@pytest.mark.parametrize("now", ["gone", "no extension", "its own server then"])
async def test_a_phone_that_cannot_stay_comes_back_without_its_extension(
    source, now, secrets
) -> None:
    """E698: the same for a phone that has no phone system here to stay with."""
    f = source
    desk = {"settings": {"p_values": {"P47": BEFORE}}} if now == "its own server then" else {}
    phone, archive = await _moved_with_a_new_template(f, desk, secrets=secrets)
    phone_id = phone.id
    if now == "gone":
        await f.db.delete(phone)
        await f.db.commit()
    else:
        await _now(f, phone, extension_id=None, settings={})

    said = await _report(f, archive, secrets=secrets)

    back = await f.db.get(Phone, phone_id, populate_existing=True)
    assert back.extension_id is None
    assert await _registers_at(f, phone_id) == (BEFORE, None)
    assert len([text for text in said if "came back incomplete: Desk." in text]) == 1


async def test_a_phone_keeps_its_own_password_where_the_other_does_not_fit(source) -> None:
    """E698: the phone has a password of its own by now. A full backup takes that out, and what
    it would get instead is for another server."""
    f = source
    phone, archive = await _moved_with_a_new_template(f, {}, secrets=True)
    await _now(f, phone, sip_password_enc=encrypt_credential("today"))

    said = await _report(f, archive, secrets=True)

    assert await _registers_at(f, phone.id) == (AFTER, "today")
    assert any("on this system: Desk." in text for text in said)


@FULL
@pytest.mark.parametrize("extension", ["another one", "moved"])
async def test_a_phone_stays_on_the_phone_system_its_template_is_for(
    source, extension, secrets
) -> None:
    """E698: the template is for a second phone system by now, and a phone added since keeps it
    there. The other phone went back to its extension on the first one, which had not changed:
    the password of that went to the server of the second."""
    f = source
    first, second = await _freepbx(f), await _freepbx(f, AFTER, name="Second")
    template = await _template(f, "Desk phones", BEFORE)
    desk = await _phone(f, template, pbx=first, name="Desk", **NO_PASSWORD)
    archive = await _backup(f, secrets=secrets)
    await _now(f, template, sip_settings=_sip(AFTER))
    if extension == "moved":
        await _now(f, await f.db.get(Extension, desk.extension_id), pbx_id=second.id)
    else:
        new = Extension(pbx_id=second.id, extension_number="201", display_name="201")
        await _now(f, desk, extension_id=(await _add(f, new)).id)
    added = await _phone(f, template, pbx=second, name="Added", **NO_PASSWORD)

    said = await _report(f, archive, secrets=secrets)

    for phone in (desk, added):
        assert await _reads_and_sends(f, phone.id) == (AFTER, f"at {AFTER}", AFTER)
    assert any("Desk" in text for text in said) and any("(Added" in text for text in said)


@FULL
@pytest.mark.parametrize("deleted", ["extension", "phone system"])
async def test_a_phone_keeps_the_extension_that_works_here(source, deleted, secrets) -> None:
    """E699: the extension that the backup has for the phone was deleted since, and a restore
    does not bring it back. The phone lost the one it has now, and nothing said so."""
    f = source
    pbx, template = await _freepbx(f), await _template(f, "Desk phones", BEFORE)
    phone = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
    archive = await _backup(f, secrets=secrets)
    if deleted == "extension":
        gone = await f.db.get(Extension, phone.extension_id)
    else:
        gone, pbx = pbx, await _freepbx(f, name="New")
    await _now(f, gone, deleted_at=datetime.now(UTC))
    new = Extension(pbx_id=pbx.id, extension_number="201", display_name="201")
    await _now(f, phone, extension_id=(await _add(f, new)).id)

    said = await _report(f, archive, secrets=secrets)

    assert (await f.db.get(Phone, phone.id, populate_existing=True)).extension_id == new.id
    assert await _reads_and_sends(f, phone.id) == (BEFORE, f"at {BEFORE}", BEFORE)
    assert any("on this system: Desk." in text for text in said)


@FULL
@pytest.mark.parametrize("kind", ["Yealink", "no API application", "its own"])
async def test_a_phone_keeps_its_extension_wherever_its_password_is_from(
    source, kind, secrets
) -> None:
    """E711: the same for a phone whose password FreeSDN does not read from FreePBX. It lost
    the extension it has now, and the report did not name it."""
    f = source
    site, template = f.sites["main"].id, await _template(f, "Desk phones", BEFORE)
    plain = PBX(site_id=site, name="PBX", ip_address=BEFORE)
    pbx = await (_add(f, plain) if kind == "no API application" else _freepbx(f))
    then, today = ({"sip_password_enc": encrypt_credential(one)} for one in ("then", "today"))
    of = {"Yealink": {"vendor": "yealink", **NO_PASSWORD}, "its own": then}.get(kind, NO_PASSWORD)
    phone = await _phone(f, template, pbx=pbx, name="Desk", **of)
    archive = await _backup(f, secrets=secrets)
    gone = await f.db.get(Extension, phone.extension_id)
    await _now(f, gone, deleted_at=datetime.now(UTC))
    new = Extension(pbx_id=pbx.id, extension_number="201", display_name="201")
    now = {"extension_id": (await _add(f, new)).id, "location": "Hall"}
    await _now(f, phone, **now, **(today if kind == "its own" else {}))
    await _now(f, template, sip_settings=_sip(AFTER))

    preview = await _report(f, archive, secrets=secrets, dry_run=True)
    said = await _report(f, archive, secrets=secrets)

    back = await f.db.get(Phone, phone.id, populate_existing=True)
    assert (back.extension_id, back.location) == (new.id, None)
    # E739: it stays as it is, so its server does too, wherever its password is from.
    given = "today" if kind == "its own" else None
    assert await _registers_at(f, phone.id) == (AFTER, given)
    assert preview == said
    assert any("(Desk)" in text for text in said if text.startswith("config_templates"))
    of_phones = [text for text in said if not text.startswith("config_templates")]
    assert len([text for text in of_phones if "Desk" in text]) == 1


@FULL
@pytest.mark.parametrize("kind", ["Yealink", "no API application"])
async def test_a_phone_keeps_its_extension_where_the_other_does_not_fit(
    source, kind, secrets
) -> None:
    """E711: the extension of then comes back, but not with a server that it fits. The phone
    came back without one, although it has another one here."""
    f = source
    phone, archive = await _moved_with_a_new_template(f, {}, secrets=secrets)
    pbx = await _add(f, PBX(site_id=f.sites["main"].id, name="PBX", ip_address=AFTER))
    new = Extension(pbx_id=pbx.id, extension_number="201", display_name="201")
    if kind == "Yealink":
        new.pbx_id = (await f.db.get(Extension, phone.extension_id)).pbx_id
        await _now(f, phone, vendor="yealink")
    await _now(f, phone, extension_id=(await _add(f, new)).id)

    said = await _report(f, archive, secrets=secrets)

    assert (await f.db.get(Phone, phone.id, populate_existing=True)).extension_id == new.id
    assert await _registers_at(f, phone.id) == (AFTER, None)
    assert len([text for text in said if "on this system: Desk." in text]) == 1


@FULL
@pytest.mark.parametrize("wrong", ["now", "in the backup", "before the second one"])
async def test_no_phone_follows_a_wrong_one_to_another_phone_system(source, wrong, secrets) -> None:
    """E710: one phone had its extension on the first phone system and its template at the
    address of the second. So the first one's password counted as one for that address, and
    another phone sent it there after the restore, without a name in the report. E737: the
    same where the second phone system was added there after the backup."""
    f = source
    first, new = await _freepbx(f), wrong == "before the second one"
    second = None if new else await _freepbx(f, AFTER, name="Second")
    template, other = await _template(f, "Main", BEFORE), await _template(f, "Other", AFTER)
    desk = await _phone(f, template, pbx=first, name="Desk", **NO_PASSWORD)
    if wrong != "now":
        phone = await _phone(f, other, pbx=first, name="Wrong", **NO_PASSWORD)
    archive = await _backup(f, secrets=secrets)
    if wrong != "now":
        await f.db.delete(phone)
    else:
        await _phone(f, other, pbx=first, name="Wrong", **NO_PASSWORD)
    second = second or await _freepbx(f, AFTER, name="Second")
    await _now(f, template, sip_settings=_sip(AFTER))
    new = Extension(pbx_id=second.id, extension_number="201", display_name="201")
    await _now(f, desk, extension_id=(await _add(f, new)).id)
    added = await _phone(f, template, pbx=second, name="Added", **NO_PASSWORD)

    said = await _report(f, archive, secrets=secrets)

    for phone in (desk, added):
        assert await _reads_and_sends(f, phone.id) == (AFTER, f"at {AFTER}", AFTER)
    assert any("on this system: Desk." in text for text in said)
    left = [text for text in said if "came back incomplete: Wrong." in text]
    assert len(left) == int(wrong != "now")


async def test_a_phone_system_that_no_phone_uses_counts_too(source) -> None:
    """E710: the same where the second phone system is new and has no phones. The phone has
    the right server in its own settings by now, and a full backup takes that out."""
    f = source
    pbx, template = await _freepbx(f), await _template(f, "Main", BEFORE)
    desk = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
    archive = await _backup(f, secrets=True)
    await _freepbx(f, AFTER, name="Second")
    await _now(f, template, sip_settings=_sip(AFTER))
    await _now(f, desk, settings={"p_values": {"P47": BEFORE}})
    await _phone(f, template, pbx=pbx, name="Wrong", **NO_PASSWORD)
    await _phone(f, template, pbx=pbx, name="New")

    said = await _report(f, archive, secrets=True)

    assert await _reads_and_sends(f, desk.id) == (BEFORE, f"at {BEFORE}", BEFORE)
    assert any("on this system: Desk." in text for text in said)


@pytest.mark.parametrize("why", ["another template", "the template stays", None])
async def test_a_password_typed_since_a_snapshot_is_not_lost_without_a_word(source, why) -> None:
    """E712: a snapshot without P-values says that the phone had no password there. So the one
    typed since was taken out, and the report did not say so. Where the one of FreePBX is for
    another server than the phone gets, the phone lost its extension as well."""
    f = source
    if why == "another template":
        phone, archive = await _moved_with_a_new_template(f, {}, secrets=False)
    else:
        pbx, template = await _freepbx(f), await _template(f, "Main", BEFORE)
        phone = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
        archive = await _backup(f)
    extension = phone.extension_id
    await _now(f, phone, settings={"p_values": {"P34": "today"}})
    if why == "the template stays":
        await _now(f, template, sip_settings=_sip(AFTER))
        await _phone(f, template, pbx=pbx, name="New")

    said = await _report(f, archive)

    assert await _registers_at(f, phone.id) == ((AFTER, "today") if why else (BEFORE, None))
    assert (await f.db.get(Phone, phone.id)).extension_id == extension
    text = {
        "another template": "on this system: Desk.",
        "the template stays": "(Desk, New)",
        None: "came back as in the backup: Desk.",
    }[why]
    assert len([one for one in said if text in one and "Desk" in one]) == 1


@pytest.mark.parametrize("changed", [None, "since", "at that time"])
async def test_a_snapshot_does_not_miss_the_raw_server_of_a_template(source, changed) -> None:
    """E712: no snapshot has the raw P-values of a template. A phone that was deleted since came
    back without its extension, as if its server was another one now. That is so only where the
    template changed. E740: also shortly before the snapshot, as there are two clocks."""
    f = source
    raw = {"sip_settings": {}, "raw_overrides": {"P47": THEN}}
    pbx, template = await _freepbx(f), await _template(f, "Main", "", **raw)
    phone = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
    # The times are set here, as the clock of the database stands still in this fixture.
    await _now(f, template, updated_at=datetime.now(UTC) - timedelta(hours=1))
    archive, phone_id, extension = await _backup(f), phone.id, phone.extension_id
    await f.db.delete(phone)
    await f.db.commit()
    if changed:
        at = datetime.now(UTC) - timedelta(minutes=0 if changed == "since" else 1)
        await _now(f, template, raw_overrides={"P47": NOW}, updated_at=at)

    said = await _report(f, archive)

    back = await f.db.get(Phone, phone_id)
    assert back.extension_id == (None if changed else extension)
    assert await _registers_at(f, phone_id) == (NOW if changed else THEN, None)
    assert len([one for one in said if "incomplete: Desk." in one]) == int(bool(changed))


async def test_a_snapshot_with_an_unreadable_time_is_restored(source) -> None:
    """E740: a snapshot that somebody edited. The restore of all phones failed."""
    f = source
    phone = await _phone(f, await _template(f, "Main", BEFORE), pbx=await _freepbx(f))
    archive = await _backup(f)
    for part in archive.manifest.contributors:
        part.metadata["captured_at"] = "yesterday"
    await _now(f, phone, location="Hall")

    await _report(f, archive)

    assert (await f.db.get(Phone, phone.id, populate_existing=True)).location is None


@FULL
@pytest.mark.parametrize("there", [False, True], ids=["phone is gone", "template changed"])
@pytest.mark.parametrize("server", [BEFORE, THEN])
async def test_a_proxy_at_another_phone_system_is_no_mistake(
    source, server, there, secrets
) -> None:
    """E736: the phones register at their own phone system, through the one of the head office.
    A phone that is created came back without its extension, as if its server was wrong.
    E768: also where that server is a host name. The phones that were there kept the template
    of now."""
    f = source
    pbx = await _freepbx(f)
    await _freepbx(f, AFTER, name="Head office")
    sip = {**_sip(server), "outbound_proxy": AFTER}
    template = await _template(f, "Main", "", sip_settings=sip)
    phone = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
    archive, phone_id = await _backup(f, secrets=secrets), phone.id
    if there:
        await _now(f, template, sip_settings={**sip, "server": NOW})
    else:
        await f.db.delete(phone)
        await f.db.commit()

    said = await _report(f, archive, secrets=secrets)

    assert (await f.db.get(Phone, phone_id)).extension_id is not None
    assert await _reads_and_sends(f, phone_id) == (BEFORE, f"at {BEFORE}", server)
    assert not any("Desk" in text for text in said)


@FULL
async def test_the_proxy_counts_where_the_name_is_of_its_phone_system(source, secrets) -> None:
    """E768: a phone on the template of the second phone system, which has a host name and the
    proxy there, was a mistake in the backup. It does not get its extension on the first."""
    f = source
    first, second = await _freepbx(f), await _freepbx(f, AFTER, name="Second")
    sip = {**_sip(NOW), "outbound_proxy": AFTER}
    template = await _template(f, "Second", "", sip_settings=sip)
    right = await _phone(f, template, pbx=second, name="Right", **NO_PASSWORD)
    wrong = await _phone(f, template, pbx=first, name="Wrong", **NO_PASSWORD)
    archive, ids = await _backup(f, secrets=secrets), (right.id, wrong.id)
    for phone in (right, wrong):
        await f.db.delete(phone)
    await f.db.commit()

    await _report(f, archive, secrets=secrets)

    back = [(await f.db.get(Phone, i)).extension_id for i in ids]
    assert [extension is None for extension in back] == [False, True]


@FULL
async def test_a_mistake_in_the_backup_says_nothing_of_the_phones_of_now(source, secrets) -> None:
    """E799: in the backup a phone of the first system used the name and the proxy of the
    second, and no phone of the second was there to show it. The template of another phone has
    both by now, for the second system: that phone got its extension on the first back, and
    the password of that went to the server of the second."""
    f = source
    first, second = await _freepbx(f), await _freepbx(f, AFTER, name="Second")
    away = {**_sip(NOW), "outbound_proxy": AFTER}
    main, odd = await _template(f, "Main", BEFORE), await _template(f, "Odd", "", sip_settings=away)
    desk = await _phone(f, main, pbx=first, name="Desk", **NO_PASSWORD)
    await _phone(f, odd, pbx=first, name="Wrong", **NO_PASSWORD)
    archive = await _backup(f, secrets=secrets)
    await _now(f, main, sip_settings=away)
    new = Extension(pbx_id=second.id, extension_number="201", display_name="201")
    await _now(f, desk, extension_id=(await _add(f, new)).id)
    added = await _phone(f, main, pbx=second, name="Added", **NO_PASSWORD)

    said = await _report(f, archive, secrets=secrets)

    for phone in (desk, added):
        assert await _reads_and_sends(f, phone.id) == (AFTER, f"at {AFTER}", NOW)
    assert any("on this system: Desk." in text for text in said)


async def test_a_deleted_extension_holds_nothing(source) -> None:
    """E769: the extension of one phone was deleted since, which leaves the phone's reference to
    it. For that the template kept its server and the phone system its address, for all."""
    f = source
    pbx, template = await _freepbx(f), await _template(f, "Main", BEFORE)
    desk = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
    other = await _phone(f, template, pbx=pbx, name="Other", **NO_PASSWORD)
    archive = await _backup(f, secrets=True)
    await _now(f, await f.db.get(Extension, desk.extension_id), deleted_at=datetime.now(UTC))
    await _move(f, pbx, template)

    said = await _report(f, archive, secrets=True)

    assert await _reads_and_sends(f, other.id) == (BEFORE, f"at {BEFORE}", BEFORE)
    assert (await f.db.get(Phone, desk.id, populate_existing=True)).extension_id is None
    [of_phone, of_extension] = said
    assert of_extension.startswith("extensions") and "deleted on this system" in of_extension
    assert "came back incomplete: Desk." in of_phone and "does not come back" in of_phone


async def test_a_phone_with_another_phone_system_only_holds_nothing(source) -> None:
    """E769: the phone system of a phone without an extension was deleted since, and the phone
    has another one now. For that alone its template and its login stayed as they are now."""
    f = source
    first, second = await _freepbx(f), await _freepbx(f, name="Second")
    template = await _template(f, "Main", THEN)
    then = {"sip_password_enc": encrypt_credential("then")}
    desk = await _phone(f, template, pbx=first, name="Desk", **then)
    await _now(f, desk, extension_id=None)
    archive = await _backup(f, secrets=True)
    await _now(f, first, deleted_at=datetime.now(UTC))
    await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, desk, pbx_id=second.id, sip_password_enc=encrypt_credential("today"))

    said = await _report(f, archive, secrets=True)

    back = await f.db.get(Phone, desk.id, populate_existing=True)
    assert (await _registers_at(f, desk.id))[0] == THEN
    assert decrypt_credential(back.sip_password_enc) == "then" and back.pbx_id == second.id
    assert not any("Desk" in text for text in said)


async def test_a_phone_without_its_phone_system_only_holds_nothing(source) -> None:
    """E769: the same where the phone has no other one, and got a password since. The template
    goes back, and the report says both of the phone: what it lacks and what was taken out."""
    f = source
    pbx, template = await _freepbx(f), await _template(f, "Main", THEN)
    desk = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
    await _now(f, desk, extension_id=None)
    archive = await _backup(f, secrets=True)
    await _now(f, pbx, deleted_at=datetime.now(UTC))
    await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, desk, sip_password_enc=encrypt_credential("today"))

    said = await _report(f, archive, secrets=True)

    back = await f.db.get(Phone, desk.id, populate_existing=True)
    assert (await _registers_at(f, desk.id))[0] == THEN and back.sip_password_enc is None
    [of_reference] = [text for text in said if "came back incomplete: Desk." in text]
    [of_login] = [text for text in said if "came back as in the backup: Desk." in text]
    assert "does not come back" in of_reference and "was taken out" in of_login


async def _of_one_site(f: Any, *, secrets: bool) -> Any:
    """A backup of the main site alone."""
    backup = await BackupService(f.db).create_backup(
        name="One site",
        organization_id=f.org_id,
        site_id=f.sites["main"].id,
        include_secrets=secrets,
        passphrase=trip.PHRASE if secrets else None,
        storage_location_id=f.storage.id,
        is_encrypted=True,
    )
    raw = await LocalStorageBackend({"path": str(f.root)}).load(backup.storage_path)
    return trip._open(raw, secrets=secrets)


@FULL
async def test_a_backup_of_one_site_restores_the_server_of_its_template(source, secrets) -> None:
    """E769: the phone system is at another site, so it is not in the backup. Its phones seemed
    to have lost it, and for that the template kept the server of now."""
    f = source
    branch = f.sites["branch"].id
    pbx = await _freepbx(f)
    await _now(f, pbx, site_id=branch)
    template = await _template(f, "Main", BEFORE)
    desk = await _phone(f, template, pbx=pbx, name="Desk", **NO_PASSWORD)
    archive, extension = await _of_one_site(f, secrets=secrets), desk.extension_id
    assert not archive.contributors["voip"]["pbx"] and archive.contributors["voip"]["phones"]
    await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, desk, location="Hall")

    said = await _report(f, archive, secrets=secrets)

    back = await f.db.get(Phone, desk.id, populate_existing=True)
    assert (back.pbx_id, back.extension_id, back.location) == (pbx.id, extension, None)
    assert await _reads_and_sends(f, desk.id) == (BEFORE, f"at {BEFORE}", BEFORE)
    assert not any("Desk" in text for text in said)


async def test_a_template_of_another_site_does_not_get_the_password_of_then(source) -> None:
    """E769: the template is not in the backup of one site, so the server that the password in
    it was for is not known. The phone keeps the password of now, and the template."""
    f = source
    template = await _template(f, "Shared", THEN)
    await _now(f, template, site_id=f.sites["branch"].id)
    desk = await _phone(f, template, name="Desk", sip_password_enc=encrypt_credential("then"))
    archive = await _of_one_site(f, secrets=True)
    await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, desk, sip_password_enc=encrypt_credential("today"), location="Hall")

    said = await _report(f, archive, secrets=True)

    assert await _registers_at(f, desk.id) == (NOW, "today")
    assert (await f.db.get(Phone, desk.id)).location is None
    assert len([text for text in said if "on this system: Desk." in text]) == 1


@FULL
@pytest.mark.parametrize("changed", ["nothing", "its extension"])
async def test_only_a_phone_that_stays_different_is_said_to_keep_its_login(
    source, changed, secrets
) -> None:
    """E800: with the template at another site, each phone with a password of its own was
    listed as one that keeps its address and login, also where the backup has the same."""
    f = source
    template = await _template(f, "Shared", THEN)
    await _now(f, template, site_id=f.sites["branch"].id)
    pbx = await _freepbx(f)
    login = {"sip_password_enc": encrypt_credential("then")}
    desk = await _phone(f, template, pbx=pbx, name="Desk", **login)
    archive, extension_id = await _of_one_site(f, secrets=secrets), desk.extension_id
    # The same password, encrypted another time.
    await _now(f, desk, sip_password_enc=encrypt_credential("then"), location="Hall")
    if changed == "its extension":
        new = Extension(pbx_id=pbx.id, extension_number="201", display_name="201")
        extension_id = (await _add(f, new)).id
        await _now(f, desk, extension_id=extension_id)

    said = await _report(f, archive, secrets=secrets)

    back = await f.db.get(Phone, desk.id, populate_existing=True)
    assert (back.extension_id, back.location) == (extension_id, None)
    assert await _registers_at(f, desk.id) == (THEN, "then")
    assert len([text for text in said if "Desk" in text]) == (changed != "nothing")


@pytest.mark.parametrize("template_at", ["branch", "main"])
async def test_a_password_that_does_not_open_does_not_hide_the_other(source, template_at) -> None:
    """E807: a phone here has one password that no longer opens and a working one that was
    entered since; the full backup has none. With the template at another site the phone was
    taken for unchanged and lost the working one. With it at the same site the backup takes
    it out, as any login entered since, and the report did not say so."""
    f = source
    template = await _template(f, "Desk phones", THEN)
    await _now(f, template, site_id=f.sites[template_at].id)
    desk = await _phone(f, template, name="Desk", sip_password_enc=None)
    archive = await _of_one_site(f, secrets=True)
    typed = {"p_values": {"P34": encrypt_credential("typed")}}
    await _now(f, desk, sip_password_enc=lost._lost(), settings=typed)

    said = await _report(f, archive, secrets=True)

    [text] = [text for text in said if "Desk." in text]
    back = await f.db.get(Phone, desk.id, populate_existing=True)
    if template_at == "branch":
        assert back.settings == typed
        assert "on this system: Desk." in text
    else:
        assert "P34" not in str(back.settings)
        assert "came back as in the backup: Desk." in text and "was taken out" in text


@FULL
@pytest.mark.parametrize("now", ["gone", "its own", "the same"])
async def test_an_edited_backup_gives_no_phone_of_another_organization(
    source, now, secrets
) -> None:
    """E769: a reference that stays because it is here has to be of this organization, also
    where the phone has it already."""
    f = source
    tag = uuid4().hex
    org = await _add(f, Organization(name="Other", slug=f"other-{tag}"))
    site = await _add(f, Site(name="Other", slug=f"site-{tag}", organization_id=org.id))
    pbx = await _add(f, PBX(site_id=site.id, name="Theirs", ip_address=AFTER))
    their_extension = Extension(pbx_id=pbx.id, extension_number="900", display_name="900")
    template = ConfigTemplate(
        site_id=site.id, name="Theirs", vendor="grandstream", sip_settings=_sip(AFTER)
    )
    theirs = {
        "pbx_id": pbx.id,
        "extension_id": (await _add(f, their_extension)).id,
        "config_template_id": (await _add(f, template)).id,
    }
    phone = await _phone(f, await _template(f, "Main", BEFORE), name="Desk", **NO_PASSWORD)
    phone_id, own = phone.id, {name: getattr(phone, name) for name in theirs}
    archive = await _backup(f, secrets=secrets)
    [record] = archive.contributors["voip"]["phones"]
    record |= {name: str(value) for name, value in theirs.items()}
    if now == "gone":
        await f.db.delete(phone)
        await f.db.commit()
    elif now == "the same":
        await _now(f, phone, **theirs)

    said = await _report(f, archive, secrets=secrets)

    back = await f.db.get(Phone, phone_id, populate_existing=True)
    kept = own if now == "its own" else dict.fromkeys(own)
    assert {name: getattr(back, name) for name in theirs} == kept
    assert len([text for text in said if "Desk" in text]) == 1


async def test_a_second_line_taken_out_of_a_template_is_named(source) -> None:
    """E770: the template keeps its server for a phone added since, and was named for that
    only. The second line entered in it since was taken out, and nothing said so."""
    f = source
    template = await _template(f, "Main", THEN)
    archive = await _backup(f, secrets=True)
    line = {"P402": NOW, "P406": "second"}
    await _now(f, template, sip_settings=_sip(NOW), raw_overrides=line)
    added = await _phone(f, template, name="Added")

    said = await _report(f, archive, secrets=True)

    assert await _registers_at(f, added.id) == (NOW, "today")
    assert not template.raw_overrides
    assert any("(Added)" in text and "kept its present address" in text for text in said)
    [text] = [text for text in said if "was taken out" in text]
    assert "came back as in the backup: Main." in text


@FULL
async def test_the_server_name_of_a_new_phone_system_is_not_for_the_old_one(
    source, secrets
) -> None:
    """E737: a new phone system replaced the first, and the template has its host name. One phone
    still has its extension on the old one, so the name counted as one for both: another phone
    went back to its extension there, and that password went to the new phone system."""
    f = source
    first, template = await _freepbx(f), await _template(f, "Main", THEN)
    desk = await _phone(f, template, pbx=first, name="Desk", **NO_PASSWORD)
    await _phone(f, template, pbx=first, name="Old", **NO_PASSWORD)
    archive = await _backup(f, secrets=secrets)
    second = await _freepbx(f, AFTER, name="Second")
    await _now(f, template, sip_settings=_sip(NOW))
    new = Extension(pbx_id=second.id, extension_number="201", display_name="201")
    await _now(f, desk, extension_id=(await _add(f, new)).id)
    added = await _phone(f, template, pbx=second, name="Added", **NO_PASSWORD)

    said = await _report(f, archive, secrets=secrets)

    for phone in (desk, added):
        assert await _reads_and_sends(f, phone.id) == (AFTER, f"at {AFTER}", NOW)
    assert len([text for text in said if "on this system: Desk" in text]) == 1


@FULL
async def test_the_phones_of_another_phone_system_count_wherever_they_are(source, secrets) -> None:
    """E737: the same where nothing of the new phone system is in the backup: its phones have a
    template of their own."""
    f = source
    first, template = await _freepbx(f), await _template(f, "Main", THEN)
    desk = await _phone(f, template, pbx=first, name="Desk", **NO_PASSWORD)
    archive = await _backup(f, secrets=secrets)
    second, own = await _freepbx(f, AFTER, name="Second"), await _template(f, "Own", NOW)
    await _phone(f, own, pbx=second, name="Other", **NO_PASSWORD)
    await _phone(f, own, pbx=first, name="Old", **NO_PASSWORD)
    await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, desk, settings={"p_values": {"P47": THEN}})
    await _phone(f, template, pbx=first, name="New")

    said = await _report(f, archive, secrets=secrets)

    assert await _reads_and_sends(f, desk.id) == (BEFORE, f"at {BEFORE}", THEN)
    assert any("on this system: Desk" in text for text in said)


@FULL
@pytest.mark.parametrize("second", ["no phones", "none", "at another organization"])
async def test_a_name_that_may_be_of_a_new_phone_system_is_said(source, second, secrets) -> None:
    """E767: the template has another host name by now, and a phone of the first phone system
    uses it. A phone that was deleted since comes back to both. The name can be of the first
    one, or of a new one that no phone uses yet: then the report says so."""
    f = source
    first, template = await _freepbx(f), await _template(f, "Main", THEN)
    desk = await _phone(f, template, pbx=first, name="Desk", **NO_PASSWORD)
    archive, desk_id = await _backup(f, secrets=secrets), desk.id
    await f.db.delete(desk)
    await _now(f, template, sip_settings=_sip(NOW))
    if second == "no phones":
        await _freepbx(f, AFTER, name="Second")
    elif second == "at another organization":
        other = await _add(f, Organization(name="Other", slug=f"other-{uuid4().hex[:8]}"))
        site = await _add(f, Site(organization_id=other.id, name="There", slug="there"))
        await _add(f, PBX(site_id=site.id, name="Second", ip_address=AFTER, pbx_type="freepbx"))
    old = await _phone(f, template, pbx=first, name="Old", **NO_PASSWORD)
    await _phone(f, template, pbx=first, name="Own password")  # it holds the template

    preview = await _report(f, archive, secrets=secrets, dry_run=True)
    said = await _report(f, archive, secrets=secrets)

    for phone_id in (desk_id, old.id):
        assert await _reads_and_sends(f, phone_id) == (BEFORE, f"at {BEFORE}", NOW)
    assert preview == said
    told = [text for text in said if "Second" in text]
    assert len(told) == int(second == "no phones")
    for text in told:
        assert "provision them: Desk. They will register at now.example.test." in text


@FULL
@pytest.mark.parametrize("kind", ["Yealink", "no API application", "raw server"])
async def test_a_phone_keeps_its_template_where_the_other_was_deleted(
    source, kind, secrets
) -> None:
    """E738: the template that the backup has for the phone was deleted since. The phone lost
    the one it has now, and nothing said so."""
    f = source
    raw = {"sip_settings": {}, "raw_overrides": {"P47": BEFORE}} if kind == "raw server" else {}
    first, second = await _template(f, "First", BEFORE, **raw), await _template(f, "Second", AFTER)
    plain = PBX(site_id=f.sites["main"].id, name="PBX", ip_address=BEFORE)
    pbx = await (_add(f, plain) if kind == "no API application" else _freepbx(f))
    vendor = {"vendor": "yealink"} if kind == "Yealink" else {}
    phone = await _phone(f, first, pbx=pbx, name="Desk", **NO_PASSWORD, **vendor)
    archive, extension = await _backup(f, secrets=secrets), phone.extension_id
    await _now(f, first, deleted_at=datetime.now(UTC), updated_at=datetime.now(UTC))
    await _now(f, phone, config_template_id=second.id, location="Hall")

    said = await _report(f, archive, secrets=secrets)

    back = await f.db.get(Phone, phone.id, populate_existing=True)
    assert (back.config_template_id, back.extension_id) == (second.id, extension)
    assert back.location is None
    assert await _registers_at(f, phone.id) == (AFTER, None)
    assert len([text for text in said if "on this system: Desk." in text]) == 1


@FULL
@pytest.mark.parametrize("part", ["extension", "template"])
async def test_a_phone_that_comes_back_without_a_part_is_named(source, part, secrets) -> None:
    """E740: the phone was deleted since, and so was its extension or its template. It came back
    without that, and nothing said so."""
    f = source
    pbx, template = await _freepbx(f), await _template(f, "Main", BEFORE)
    of = {"vendor": "yealink", **NO_PASSWORD}
    phone = await _phone(f, template, pbx=pbx, name="Desk", **of)
    archive, phone_id = await _backup(f, secrets=secrets), phone.id
    extension = await f.db.get(Extension, phone.extension_id)
    await f.db.delete(phone)
    await _now(f, extension if part == "extension" else template, deleted_at=datetime.now(UTC))

    said = await _report(f, archive, secrets=secrets)

    back = await f.db.get(Phone, phone_id)
    assert [back.extension_id is None, back.config_template_id is None] == [
        part == "extension",
        part == "template",
    ]
    [text] = [text for text in said if "Desk" in text]
    assert "came back incomplete: Desk." in text and "does not come back" in text


@pytest.mark.parametrize(
    "why",
    ["its extension was deleted", "its own password stays", "its page has another address"],
)
async def test_the_report_names_a_phone_once(source, why) -> None:
    """E740: the phone keeps something it has here, and it has a second line since the snapshot,
    or it misses something. The report named it for each, with another reason."""
    f = source
    template = await _template(f, "Main", THEN, raw_overrides={"P402": THEN})
    own = {} if why == "its own password stays" else NO_PASSWORD
    phone = await _phone(f, template, pbx=await _freepbx(f), name="Desk", **own)
    archive = await _backup(f)
    then = await f.db.get(Extension, phone.extension_id)
    if why != "its own password stays":
        await _now(f, then, deleted_at=datetime.now(UTC))
    new, page = None, {"admin_password_enc": encrypt_credential("page"), "ip_address": AFTER}
    if why != "its page has another address":
        row = Extension(pbx_id=then.pbx_id, extension_number="201", display_name="201")
        new, page = (await _add(f, row)).id, {}
    line = {"p_values": {"P402": NOW, "P406": "second"}}
    await _now(f, phone, extension_id=new, settings=line, **page)

    said = await _report(f, archive)

    back = await f.db.get(Phone, phone.id, populate_existing=True)
    assert (back.extension_id, back.settings) == (new, line)
    [text] = [text for text in said if "Desk" in text]
    reason = {
        "its extension was deleted": "does not come back",
        "its own password stays": "but not the password",
        "its page has another address": "does not come back",
    }[why]
    assert reason in text


@pytest.mark.parametrize("login", ["SIP", "web page", "phone system"])
async def test_a_full_backup_names_whose_login_it_takes_out(source, login) -> None:
    """E740: a full backup says that there was no login then. So the one entered since was taken
    out, and nothing said so."""
    f = source
    pbx = PBX(site_id=f.sites["main"].id, name="Exchange", ip_address=BEFORE)
    await _add(f, pbx)
    phone = await _phone(f, await _template(f, "Main", BEFORE), pbx=pbx, name="Desk", **NO_PASSWORD)
    archive = await _backup(f, secrets=True)
    row, column = {
        "SIP": (phone, "sip_password_enc"),
        "web page": (phone, "admin_password_enc"),
        "phone system": (pbx, "api_client_secret_enc"),
    }[login]
    await _now(f, row, **{column: encrypt_credential("since")})

    said = await _report(f, archive, secrets=True)

    await f.db.refresh(row)
    assert getattr(row, column) is None
    [text] = said
    assert f"came back as in the backup: {row.name}." in text and "was taken out" in text


async def test_an_account_with_a_server_of_its_own_holds_nothing(source) -> None:
    """E614: each account of a phone counts by itself. A second line with its own server and
    password held the template's main server for all phones, and a phone that came back
    lost a password whose server was in its own settings."""
    f = source
    template = await _template(f, "Desk phones", THEN)
    second = {"P402": "line2.example.test", "P404": "7", "P405": "7", "P406": "second"}
    then = {"sip_password_enc": encrypt_credential("then")}
    desk = await _phone(f, template, name="Desk", **then)
    gone = await _phone(f, template, name="Gone", settings={"p_values": second}, **then)
    archive = await _backup(f, secrets=True)
    gone_id = gone.id
    await f.db.delete(gone)
    await _now(f, template, sip_settings=_sip(NOW))
    line = await _phone(f, template, name="Line", settings={"p_values": second}, **NO_PASSWORD)

    assert await _restore(f, archive, secrets=True) == []
    assert await _registers_at(f, desk.id) == (THEN, "then")
    assert (await f.db.get(Phone, line.id)).settings == {"p_values": second}

    # With a first line of its own too, the phone holds the server of that one only.
    await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, line, sip_password_enc=encrypt_credential("today"))
    await f.db.delete(await f.db.get(Phone, gone_id))
    await f.db.commit()

    said = await _report(f, archive, secrets=True)

    assert await _registers_at(f, line.id) == (NOW, "today")
    assert await _registers_at(f, gone_id) == (NOW, None)
    assert (await f.db.get(Phone, gone_id)).settings == {"p_values": second}
    assert any("came back incomplete: Gone." in text for text in said)


@pytest.mark.parametrize("password", ["P406", "P734"])
async def test_every_account_password_goes_with_its_server(source, password) -> None:
    """E614: a model that numbers its accounts the other way (P734 beside P747) has its
    passwords where nobody looked, so today's one went to the server of then."""
    f = source
    server = {"P406": "P402", "P734": "P747"}[password]
    template = await _template(f, "Desk phones", THEN, raw_overrides={server: THEN})
    settings = {"p_values": {password: "then"}}
    desk = await _phone(f, template, name="Desk", settings=settings, **NO_PASSWORD)
    archive = await _backup(f, secrets=True)
    await _now(f, template, raw_overrides={server: NOW})
    await _now(f, desk, settings={"p_values": {password: "today"}})
    new = {"p_values": {password: "new"}}
    await _phone(f, template, name="New", settings=new, **NO_PASSWORD)

    said = await _report(f, archive, secrets=True)

    await f.db.refresh(template)
    assert template.raw_overrides == {server: NOW}
    assert (await f.db.get(Phone, desk.id)).settings == {"p_values": {password: "today"}}
    assert any("(New)" in text for text in said) and any("Desk" in text for text in said)


async def test_the_undo_does_not_hold_a_server_for_a_password_it_takes_out(
    source, monkeypatch
) -> None:
    """E614: a restore gave a phone its second line. The undo took that out again, and still
    left the template at the restored server for it, and named the phone as one that keeps it.
    E712: it says that the password was taken out."""
    f = source
    template = await _template(f, "Desk phones", THEN, raw_overrides={"P402": THEN})
    phone = await _phone(f, template, name="Desk", **NO_PASSWORD)
    _, archive = await snapshot_before_a_restore(f, monkeypatch)
    await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, phone, settings={"p_values": {"P406": "restored"}})

    said = await _report(f, archive)

    assert (await f.db.get(Phone, phone.id)).settings == {}
    assert await _registers_at(f, phone.id) == (THEN, None)
    [text] = said
    assert "came back as in the backup: Desk." in text and "was taken out" in text
