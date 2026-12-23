# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E614: a phone's SIP password stays with the server its template sends it to.

Most phones have a password of their own and no server: that is in the config template. A
snapshot restored over both brought back the template of then, or its server of then, and the
next provisioning sent today's password there. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID
from xml.etree import ElementTree

import pytest
from sqlalchemy import select

from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.url_secrets import reply_text
from app.modules.voip.models import PBX, ConfigTemplate, Extension, Phone
from app.modules.voip.provisioning import ProvisioningService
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
    assert len([text for text in said if "came back incomplete: Gone." in text]) == 1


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
    left the template at the restored server for it, and named the phone."""
    f = source
    template = await _template(f, "Desk phones", THEN, raw_overrides={"P402": THEN})
    phone = await _phone(f, template, name="Desk", **NO_PASSWORD)
    _, archive = await snapshot_before_a_restore(f, monkeypatch)
    await _now(f, template, sip_settings=_sip(NOW))
    await _now(f, phone, settings={"p_values": {"P406": "restored"}})

    said = await _report(f, archive)

    assert (await f.db.get(Phone, phone.id)).settings == {}
    assert await _registers_at(f, phone.id) == (THEN, None)
    assert said == []
