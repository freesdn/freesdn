# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a slow read or a phone that says nothing may write to FreeSDN's own records.

A PBX's and a phone's ``settings`` hold logins beside the state FreeSDN keeps there. A
call import, a health check or a connection test read the row first, talked to the device
for seconds or minutes, and then wrote the whole column back as it had read it: a login
saved in between was undone (E181, E182). Every such write now names only its own keys.

The records next to it: a phone that did not answer is not "online" (E188), an address
taken over by another phone is not that phone (E189), and what a request leaves out is
kept (E197). Real PostgreSQL; no device is contacted.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.base import AdapterResult
from app.core.crypto import encrypt_credential
from app.db.session import CelerySessionLocal
from app.models.core import Organization, Site
from app.modules.voip import api as voip_api
from app.modules.voip import tasks
from app.modules.voip.models import PBX, ConfigTemplate, FirmwareTrack, Phone
from app.modules.voip.provisioning import ProvisioningService
from app.modules.voip.schemas import (
    BulkConnectRequest,
    PhoneConnectionTestRequest,
    PhoneOnboardRequest,
)
from app.modules.voip.service import VoIPService

MAC = "00:0b:82:aa:bb:01"
OTHER_MAC = "00:0b:82:aa:bb:02"


async def _site(db: AsyncSession, org_id: Any = None) -> Site:
    if org_id is None:
        org = Organization(name="settings writes", slug=uuid4().hex)
        db.add(org)
        await db.flush()
        org_id = org.id
    site = Site(name="s", slug=uuid4().hex, organization_id=org_id)
    db.add(site)
    await db.flush()
    return site


async def _phone(db: AsyncSession, site: Site, **fields: Any) -> Phone:
    values: dict[str, Any] = {
        "name": "desk",
        "ip_address": "192.0.2.77",
        "mac_address": MAC,
        "vendor": "grandstream",
        "status": "offline",
        "lifecycle_state": "managed",
        "sip_registered": False,
        "settings": {},
        "tags": [],
    }
    phone = Phone(site_id=site.id, **{**values, **fields})
    db.add(phone)
    await db.flush()
    return phone


async def _pbx(db: AsyncSession, site: Site, settings: dict[str, Any]) -> PBX:
    pbx = PBX(
        site_id=site.id,
        name="pbx",
        pbx_type="freepbx",
        ip_address="192.0.2.30",
        settings=settings,
    )
    db.add(pbx)
    await db.flush()
    return pbx


async def _saved_elsewhere(db: AsyncSession, row: Any, settings: dict[str, Any]) -> None:
    """Another request saves ``settings``; ``row`` was loaded before and does not know."""
    model = type(row)
    await db.execute(
        update(model)
        .where(model.id == row.id)
        .values(settings=settings)
        .execution_options(synchronize_session=False)
    )
    assert row.settings != settings


async def _stored(db: AsyncSession, row: Any) -> dict[str, Any]:
    model = type(row)
    return dict((await db.execute(select(model.settings).where(model.id == row.id))).scalar_one())


# ── E181: only the keys a write is about ─────────────────────────────────────


async def test_a_connection_test_keeps_a_login_saved_while_it_ran(db_session) -> None:
    """E181: the test's result was written back with the settings read before it."""
    phone = await _phone(db_session, await _site(db_session), settings={"web_password": "old"})
    await _saved_elsewhere(db_session, phone, {"web_password": "new"})

    await voip_api._persist_connection_result(
        phone,
        {"authenticated": True, "status": "connected", "network": {"dhcp": True}},
        "192.0.2.77",
        db_session,
    )

    stored = await _stored(db_session, phone)
    assert stored["web_password"] == "new"
    assert stored["authenticated"] is True
    assert phone.settings == stored, "the loaded phone shows what is stored"


async def test_saving_a_phone_login_keeps_what_another_write_stored(db_session) -> None:
    """E181: the login was saved together with a copy of everything else."""
    phone = await _phone(db_session, await _site(db_session))
    await _saved_elsewhere(db_session, phone, {"reported_mac": OTHER_MAC})

    await VoIPService(db_session).save_phone_credentials(phone.id, "ops", "pw")

    stored = await _stored(db_session, phone)
    assert stored["reported_mac"] == OTHER_MAC
    assert stored["web_username"] == "ops" and stored["web_password"]


@pytest.mark.parametrize("before", [True, False])
async def test_the_apply_config_flag_keeps_a_login_saved_meanwhile(db_session, before) -> None:
    """E181: raising or clearing "Apply Config" wrote the PBX's old login back."""
    pbx = await _pbx(db_session, await _site(db_session), {"ami_secret": "old"})
    await _saved_elsewhere(db_session, pbx, {"ami_secret": "new", "needs_reload": before})

    await VoIPService(db_session).set_needs_reload(pbx.id, not before)

    assert await _stored(db_session, pbx) == {"ami_secret": "new", "needs_reload": not before}


async def test_refreshing_the_inbound_routes_keeps_everything_else(db_session, monkeypatch) -> None:
    """E181: the routes were re-read from the PBX, then the old settings came back."""
    before = {"ami_secret": "old", "synced_cache": {"dids": [], "trunks": [{"name": "old"}]}}
    pbx = await _pbx(db_session, await _site(db_session), before)

    class _Adapter:
        async def connect(self) -> bool:
            return True

        async def disconnect(self) -> None:
            return None

        async def list_dids(self) -> AdapterResult:
            saved = {"ami_secret": "new", "synced_cache": {"trunks": [{"name": "new"}]}}
            await _saved_elsewhere(db_session, pbx, saved)
            return AdapterResult.ok([{"extension": "15551234"}])

    async def _turn(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr("app.modules.voip.service.take_device_turn", _turn)
    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Adapter())

    await VoIPService(db_session)._refresh_dids_cache(pbx.id)
    await db_session.commit()

    stored = await _stored(db_session, pbx)
    assert stored["ami_secret"] == "new"
    assert stored["synced_cache"]["trunks"] == [{"name": "new"}]
    assert stored["synced_cache"]["dids"] == [{"extension": "15551234"}]


# ── E182: the health check ───────────────────────────────────────────────────


@pytest.mark.parametrize("answers", [False, True])
def test_a_health_check_keeps_a_login_saved_while_it_polled(monkeypatch, answers) -> None:
    """E182: the failure count was written with the settings read before the polls, so a
    login saved while the phones answered was undone (and a cleared one came back)."""
    org, site, phone_id = uuid4(), uuid4(), uuid4()
    old, new = encrypt_credential("old"), encrypt_credential("new")

    async def _run(work: Any) -> Any:
        async with CelerySessionLocal() as db:
            result = await work(db)
            await db.commit()
            return result

    async def _create(db: AsyncSession) -> None:
        db.add(Organization(id=org, name="E182 fixture", slug="e182-" + org.hex))
        await db.flush()
        db.add(Site(id=site, name="E182 site", slug="e182-" + site.hex, organization_id=org))
        await db.flush()
        phone = await _phone(
            db,
            SimpleNamespace(id=site),  # type: ignore[arg-type]
            id=phone_id,
            settings={"web_password": old, "_health_fail_count": 1},
            status="online",
            last_seen=datetime.now(UTC),
        )
        assert phone.id == phone_id

    async def _drop(db: AsyncSession) -> None:
        await db.execute(delete(Phone).where(Phone.id == phone_id))
        await db.execute(delete(Site).where(Site.id == site))
        await db.execute(delete(Organization).where(Organization.id == org))

    async def _save_login(db: AsyncSession) -> None:
        await db.execute(
            update(Phone)
            .where(Phone.id == phone_id)
            .values(settings={"web_password": new, "_health_fail_count": 1})
        )

    async def _settings(db: AsyncSession) -> dict[str, Any]:
        return dict(
            (await db.execute(select(Phone.settings).where(Phone.id == phone_id))).scalar_one()
        )

    class _PolledPhone:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _PolledPhone:
            return self

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

        async def get_device_status(self, _mac: str) -> dict[str, Any]:
            await _run(_save_login)  # the operator saves a new login now
            if not answers:
                raise ConnectionError("no answer")
            return {"data": {"sip_registered": True, "uptime": 42}}

    monkeypatch.setattr(tasks, "_get_adapter", lambda _vendor, **kw: _PolledPhone(**kw))
    asyncio.run(_run(_create))
    try:
        tasks.health_check(str(site))
        stored = asyncio.run(_run(_settings))
    finally:
        asyncio.run(_run(_drop))

    assert stored["web_password"] == new
    assert stored["_health_fail_count"] == (0 if answers else 2)


# ── E188: a phone that did not answer ────────────────────────────────────────

SEEN = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)


@pytest.mark.parametrize("status", ["unreachable", "blocked", "error"])
async def test_a_phone_that_did_not_answer_is_not_marked_online(db_session, status) -> None:
    """E188: any connection test set the phone online and seen just now."""
    phone = await _phone(
        db_session, await _site(db_session), last_seen=SEEN, sip_registered=True, settings={"a": 1}
    )

    await voip_api._persist_connection_result(
        phone, {"status": status, "authenticated": False, "error": "x"}, "192.0.2.77", db_session
    )

    await db_session.refresh(phone)
    assert (phone.status, phone.last_seen, phone.sip_registered) == ("offline", SEEN, True)
    assert phone.settings == {"a": 1}


async def test_a_phone_that_refused_the_login_did_answer(db_session) -> None:
    """E188: a wrong password still proves the phone is there."""
    phone = await _phone(db_session, await _site(db_session), last_seen=SEEN)

    await voip_api._persist_connection_result(
        phone, {"status": "reachable", "authenticated": False}, "192.0.2.77", db_session
    )

    assert phone.status == "online" and phone.last_seen > SEEN


async def test_bulk_connect_counts_an_unreachable_phone_as_failed(db_session, monkeypatch) -> None:
    """E188: the phone was counted as connected."""
    phone = await _phone(db_session, await _site(db_session))

    async def _no_answer(**_kwargs: Any) -> dict[str, Any]:
        return {"status": "unreachable", "authenticated": False, "error": "Connection timed out"}

    monkeypatch.setattr("app.modules.voip.discovery.test_phone_connection", _no_answer)
    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)

    reply = await voip_api.bulk_connect_phones(
        BulkConnectRequest(phone_ids=[phone.id], username="admin", password="pw"),
        SimpleNamespace(),  # type: ignore[arg-type]
        db_session,
    )

    shown = reply if isinstance(reply, dict) else reply.model_dump(mode="json")
    assert (shown["succeeded"], shown["failed"]) == (0, 1)
    assert [e["phone_id"] for e in shown["errors"]] == [str(phone.id)]
    assert shown["results"][0]["status"] == "unreachable"


async def test_a_refused_login_says_nothing_about_the_sip_account(db_session) -> None:
    """E440: the result's default of "not registered" was stored for every wrong password."""
    phone = await _phone(db_session, await _site(db_session), sip_registered=True)
    refused = {"status": "identified", "authenticated": False, "sip_registered": False}

    await voip_api._persist_connection_result(phone, refused, "192.0.2.77", db_session)
    assert phone.sip_registered is True and phone.status == "online"

    signed_in = {**refused, "status": "connected", "authenticated": True}
    await voip_api._persist_connection_result(phone, signed_in, "192.0.2.77", db_session)
    assert phone.sip_registered is False


@pytest.mark.parametrize("authenticated", [True, False])
@pytest.mark.parametrize("reported", [None, OTHER_MAC])
async def test_another_device_at_another_address_is_not_this_phone(
    db_session, reported, authenticated
) -> None:
    """E440: a test of another address marked this phone online whatever answered there."""
    phone = await _phone(db_session, await _site(db_session), last_seen=SEEN, settings={"a": 1})

    await voip_api._persist_connection_result(
        phone,
        {
            "status": "connected" if authenticated else "reachable",
            "authenticated": authenticated,
            "mac_address": reported,
            "model": "GXP1625",
            "sip_registered": True,
        },
        "192.0.2.99",
        db_session,
    )

    assert (phone.status, phone.last_seen, phone.model) == ("offline", SEEN, None)
    assert phone.sip_registered is False
    assert (await _stored(db_session, phone)) == {"a": 1}


@pytest.mark.parametrize("save", [True, False])
@pytest.mark.parametrize("address", [None, "192.0.2.77"])
async def test_a_phone_without_a_mac_address_is_told_what_is_missing(
    db_session, monkeypatch, address, save
) -> None:
    """E440: nothing of the test is recorded, and the answer was a plain success, or named a
    MAC address FreeSDN does not have."""
    site = await _site(db_session)
    phone = await _phone(db_session, site, ip_address=address, mac_address=None)

    async def _answers(**_kwargs: Any) -> dict[str, Any]:
        return {
            "success": True,
            "status": "connected",
            "ip_address": "192.0.2.99",
            "authenticated": True,
            "mac_address": OTHER_MAC,
        }

    monkeypatch.setattr("app.modules.voip.discovery.test_phone_connection", _answers)
    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)
    request = PhoneConnectionTestRequest(
        ip_address="192.0.2.99", username="admin", password="pw", save_credentials=save
    )

    reply = await voip_api.test_phone_connection(
        phone.id,
        request,
        SimpleNamespace(),  # type: ignore[arg-type]
        db_session,
    )

    assert "Enter the phone's MAC address" in (reply.auth_note or "")
    await db_session.refresh(phone)
    assert (phone.ip_address, phone.mac_address, phone.status) == (address, None, "offline")


async def test_this_phone_at_another_address_is_online(db_session) -> None:
    phone = await _phone(db_session, await _site(db_session), last_seen=SEEN)
    found = {"status": "connected", "authenticated": True, "mac_address": MAC}

    await voip_api._persist_connection_result(phone, found, "192.0.2.99", db_session)

    assert phone.status == "online" and phone.last_seen > SEEN


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ({"status": "identified"}, "The phone did not accept the login"),
        ({"status": "reachable", "auth_note": "plain HTTP only"}, "plain HTTP only"),
        ({"status": "locked_out", "error": "Phone is locked out: 5"}, "Phone is locked out: 5"),
    ],
)
async def test_bulk_connect_says_why_a_phone_was_not_connected(
    db_session, monkeypatch, answer, reason
) -> None:
    """E440: a phone that refused the login was counted as connected."""
    phone = await _phone(db_session, await _site(db_session))

    async def _refused(**_kwargs: Any) -> dict[str, Any]:
        return {"authenticated": False, "error": None, "auth_note": None, **answer}

    monkeypatch.setattr("app.modules.voip.discovery.test_phone_connection", _refused)
    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)

    reply = await voip_api.bulk_connect_phones(
        BulkConnectRequest(phone_ids=[phone.id], username="admin", password="pw"),
        SimpleNamespace(),  # type: ignore[arg-type]
        db_session,
    )

    shown = reply.model_dump(mode="json")
    assert (shown["succeeded"], shown["failed"]) == (0, 1)
    assert shown["errors"] == [{"phone_id": str(phone.id), "error": reason}]
    assert (shown["results"][0]["status"], shown["results"][0]["error"]) == (
        answer["status"],
        reason,
    )


# ── E189: an address another phone took over ─────────────────────────────────


async def test_a_scan_does_not_write_a_new_phone_into_another_ones_record(db_session) -> None:
    """E189: the phone found at a recorded address had another MAC, and its model, SIP
    account and status were written to the phone recorded there before."""
    site = await _site(db_session)
    old = await _phone(db_session, site, name="lobby", model="GXP2170", sip_server="pbx-a")

    seen, created = await VoIPService(db_session).upsert_discovered_phone(
        site_id=site.id,
        ip_address=old.ip_address,
        mac_address=OTHER_MAC,
        vendor="grandstream",
        model="GRP2602",
        sip_registrar="pbx-b",
    )

    assert created and seen.id != old.id
    assert (seen.mac_address, seen.model) == (OTHER_MAC, "GRP2602")
    await db_session.refresh(old)
    assert (old.model, old.sip_server, old.status) == ("GXP2170", "pbx-a", "offline")


@pytest.mark.parametrize("known", [None, ""])
async def test_a_scan_still_completes_a_phone_recorded_without_a_mac(db_session, known) -> None:
    """E189: a phone added by its address alone is the one found there."""
    site = await _site(db_session)
    phone = await _phone(db_session, site, mac_address=known)

    seen, created = await VoIPService(db_session).upsert_discovered_phone(
        site_id=site.id, ip_address=phone.ip_address, mac_address=MAC, vendor="grandstream"
    )

    assert not created and seen.id == phone.id and seen.mac_address == MAC


async def test_two_records_at_one_address_do_not_stop_the_scan(db_session) -> None:
    """E189: the scan failed there ("multiple rows"); it takes the one seen last."""
    site = await _site(db_session)
    now = datetime.now(UTC)
    await _phone(db_session, site, last_seen=now - timedelta(days=9))
    latest = await _phone(db_session, site, mac_address=OTHER_MAC, last_seen=now)
    await _phone(db_session, site, mac_address=None, last_seen=None)

    seen, created = await VoIPService(db_session).upsert_discovered_phone(
        site_id=site.id, ip_address="192.0.2.77", mac_address=None, vendor="grandstream"
    )

    assert not created and seen.id == latest.id


# ── E197, E199, E207: what was not said, and whose it is ─────────────────────


@pytest.mark.parametrize(("body", "tags"), [({}, ["lobby"]), ({"tags": []}, [])])
async def test_onboarding_clears_the_tags_only_when_asked(
    db_session, monkeypatch, body, tags
) -> None:
    """E197: the phone list's dialog sends no tags, and the phone lost its own."""
    phone = await _phone(
        db_session, await _site(db_session), lifecycle_state="discovered", tags=["lobby"]
    )
    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)

    await voip_api.onboard_phone(
        phone.id,
        PhoneOnboardRequest(name="front desk", auto_provision=False, **body),
        SimpleNamespace(has_permission=lambda _name: True),  # type: ignore[arg-type]
        VoIPService(db_session),
    )

    await db_session.refresh(phone)
    assert (phone.name, phone.tags) == ("front desk", tags)


async def test_a_phone_is_measured_against_its_own_sites_firmware(db_session) -> None:
    """E199: one site's recommended version was used for every site's phones."""
    a = await _site(db_session)
    b = await _site(db_session, a.organization_id)
    foreign = await _site(db_session)
    for site, version in ((a, "1.0.11.106"), (b, "1.0.11.88"), (foreign, "9.9.9.9")):
        db_session.add(
            FirmwareTrack(
                site_id=site.id,
                vendor="grandstream",
                model="GXP2170",
                version=version,
                is_recommended=True,
            )
        )
    for n, (site, version) in enumerate(((a, "1.0.11.106"), (b, "1.0.11.88"), (b, "1.0.11.106"))):
        await _phone(
            db_session,
            site,
            mac_address=f"00:0b:82:00:00:0{n}",
            model="GXP2170",
            firmware_version=version,
        )

    report = await VoIPService(
        db_session, organization_id=a.organization_id
    ).get_firmware_compliance()

    found = {
        r["recommended_version"]: (r["total_phones"], r["compliant"], r["non_compliant"])
        for r in report
    }
    assert found == {"1.0.11.106": (1, 1, 0), "1.0.11.88": (2, 1, 1)}


async def test_sites_that_agree_on_a_firmware_share_one_entry(db_session) -> None:
    """E199: the report stays one entry for a model where the sites agree."""
    a = await _site(db_session)
    b = await _site(db_session, a.organization_id)
    for n, site in enumerate((a, b)):
        db_session.add(
            FirmwareTrack(
                site_id=site.id,
                vendor="grandstream",
                model="GXP2170",
                version="1.0.11.106",
                is_recommended=True,
            )
        )
        await _phone(
            db_session,
            site,
            mac_address=f"00:0b:82:00:00:0{n}",
            model="GXP2170",
            firmware_version="1.0.11.106",
        )

    (entry,) = await VoIPService(
        db_session, organization_id=a.organization_id
    ).get_firmware_compliance()

    assert (entry["total_phones"], entry["compliant"]) == (2, 2)
    assert entry["versions"] == {"1.0.11.106": 2}


async def test_the_preview_does_not_use_a_deleted_template(db_session) -> None:
    """E207: the preview showed a deleted template's values; Provision leaves them out."""
    site = await _site(db_session)
    template = ConfigTemplate(
        site_id=site.id,
        name="old",
        vendor="grandstream",
        raw_overrides={"P271": "1"},
        deleted_at=datetime.now(UTC),
    )
    db_session.add(template)
    await db_session.flush()
    phone = await _phone(db_session, site, config_template_id=template.id)

    assert "P271" not in await ProvisioningService(db_session).generate_config_preview(phone.id)
