# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Who may write an SLA report schedule gets the names of the providers it may name.

A site administrator may choose the provider of a schedule, but the list of all providers is
for organization administrators only: the choice on the page was empty. The names have a read
of their own, and what it does not give is not accepted in a schedule either. Real PostgreSQL
and HTTP routes; no mail is sent.
"""

import re
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from inspect import getsource
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.api.v1.endpoints import sla_reports
from app.core.dependencies import CurrentUser, _load_user_permissions, get_current_active_user
from app.core.middleware import TrailingSlashNormalizeMiddleware
from app.core.url_secrets import reply_text
from app.db import get_session
from app.models.core import Organization, Site, User, UserSiteAccess
from app.models.notification import NotificationProviderRecord
from app.models.sla import SLAPolicy, SLAReportSchedule
from app.services import sla_report_delivery as mail

NAMES = "/sla/report-schedules/email-providers/"
SCHEDULES = "/sla/report-schedules"
# Everything a schedule may not name, by the name its provider has below.
NOT_FOR_A_REPORT = ["another organization", "platform", "off", "unverified", "not smtp", "chat"]


@pytest.fixture
async def place(db_session, monkeypatch):
    """An organization with one site, its people, and providers of every kind."""
    delivery = "app.services.sla_report_delivery.settings."
    monkeypatch.setattr(delivery + "SLA_REPORT_DELIVERY_EPOCH", str(uuid4()))
    monkeypatch.setattr(delivery + "FRONTEND_URL", "https://console.example.test")
    org, other = [Organization(name=name, slug=uuid4().hex) for name in ("Own", "Other")]
    db_session.add_all([org, other])
    await db_session.flush()
    site = Site(organization_id=org.id, name="Site", slug=uuid4().hex)
    people = {
        role: User(
            organization_id=org.id,
            username=uuid4().hex,
            email=uuid4().hex + "@example.test",
            hashed_password="not-a-login",
            role=role,
            is_active=True,
        )
        for role in ("org_admin", "site_admin", "viewer")
    }
    db_session.add_all([site, *people.values()])
    await db_session.flush()
    policy = SLAPolicy(organization_id=org.id, name="Site SLA", scope="site", scope_id=site.id)
    now = datetime.now(UTC)

    def provider(name: str, age: int, **changed) -> NotificationProviderRecord:
        values = {
            "organization_id": org.id,
            "channel": "email",
            "provider_type": "smtp",
            "is_enabled": True,
            "is_verified": True,
            "config": {
                "host": "mail.example.test",
                "port": 587,
                "use_tls": True,
                "from_email": "sender@example.test",
            },
        }
        return NotificationProviderRecord(
            name=name, created_at=now - timedelta(days=age), **(values | changed)
        )

    providers = [
        provider("older", 3),
        provider("default", 4, is_default=True),
        provider("newer", 2, provider_type="gmail_smtp"),
        provider("another organization", 1, organization_id=other.id),
        provider("platform", 1, organization_id=None),
        provider("off", 1, is_enabled=False),
        provider("unverified", 1, is_verified=False),
        provider("not smtp", 1, provider_type="sendgrid"),
        provider("chat", 1, channel="slack", provider_type="slack_webhook"),
    ]
    db_session.add_all([policy, *providers])
    db_session.add_all(
        UserSiteAccess(user_id=people[role].id, site_id=site.id, access_level="admin")
        for role in ("site_admin", "viewer")
    )
    await db_session.commit()

    principals = {
        role: CurrentUser(
            user,
            await _load_user_permissions(user),
            accessible_site_ids=set() if role == "org_admin" else {site.id},
            site_access_levels={} if role == "org_admin" else {site.id: "admin"},
        )
        for role, user in people.items()
    }
    # An API key of the organization administrator that was given less than its owner has.
    for name, scopes in (("reading key", ["config:read"]), ("writing key", ["config:write"])):
        principals[name] = CurrentUser(people["org_admin"], scopes, scoped=True)

    who = SimpleNamespace(name="site_admin")
    app = FastAPI(redirect_slashes=False)
    app.add_middleware(TrailingSlashNormalizeMiddleware)
    app.include_router(sla_reports.router, prefix="/sla")

    async def principal() -> CurrentUser:
        current = principals[who.name]
        await db_session.refresh(current.user)  # a refused request before it rolled back
        return current

    async def session() -> AsyncGenerator:
        try:
            yield db_session
        except BaseException:
            await db_session.rollback()
            raise

    app.dependency_overrides[get_current_active_user] = principal
    app.dependency_overrides[get_session] = session
    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test"
    ) as client:
        yield SimpleNamespace(
            client=client,
            who=who,
            org_id=org.id,
            ids={record.name: record.id for record in providers},
            body={
                "name": "Monthly",
                "sla_policy_ids": [str(policy.id)],
                "recipients": [people["site_admin"].email],
            },
        )


async def _stored(db, org_id: UUID) -> list[UUID | None]:
    """The provider of each schedule of the organization, as it is in the database."""
    rows = await db.execute(
        select(SLAReportSchedule.delivery_provider_id).where(
            SLAReportSchedule.organization_id == org_id
        )
    )
    return list(rows.scalars().all())


@pytest.mark.parametrize("who", ["site_admin", "org_admin", "writing key"])
async def test_who_writes_a_schedule_gets_the_names(place, who):
    """The names in the order the organization's mail tries them, and nothing else of them."""
    place.who.name = who
    reply = await place.client.get(NAMES)
    assert reply.status_code == 200, reply.text
    assert reply.json() == [
        {"id": str(place.ids["default"]), "name": "default", "is_default": True},
        {"id": str(place.ids["newer"]), "name": "newer", "is_default": False},
        {"id": str(place.ids["older"]), "name": "older", "is_default": False},
    ]
    assert (await place.client.get(NAMES.rstrip("/"))).json() == reply.json()


@pytest.mark.parametrize("who", ["viewer", "reading key"])
async def test_who_may_not_write_one_gets_none(place, who):
    """Also not through a key that was given less than its owner may do."""
    place.who.name = who
    reply = await place.client.get(NAMES)
    assert reply.status_code == 403
    assert "default" not in reply.text


@pytest.mark.parametrize("name", [*NOT_FOR_A_REPORT, "unknown"])
async def test_a_new_schedule_names_one_of_them(place, db_session, name):
    """Also with its mail off: the provider was looked at only when a schedule mails, so the
    id of another organization's was stored (and an unknown one ended in a database error)."""
    body = {**place.body, "delivery_provider_id": str(place.ids.get(name, uuid4()))}
    reply = await place.client.post(SCHEDULES, json=body)
    assert reply.status_code == 422, reply.text
    assert reply.json() == {"detail": mail.REFUSALS["verified_smtp_provider_required"]}
    assert await _stored(db_session, place.org_id) == []


async def test_mail_that_is_not_set_up_names_the_setting(place, monkeypatch):
    """The page showed "delivery_epoch_required" to who ticked "send by email" (E1761)."""
    monkeypatch.setattr(mail.settings, "SLA_REPORT_DELIVERY_EPOCH", "")
    body = {
        **place.body,
        "delivery_enabled": True,
        "recipients": ["who@example.com"],
        "delivery_provider_id": str(place.ids["default"]),
    }
    reply = await place.client.post(SCHEDULES, json=body)
    assert reply.status_code == 422, reply.text
    assert "Set SLA_REPORT_DELIVERY_EPOCH in the env file" in reply.json()["detail"]


def test_every_refusal_of_a_schedule_has_a_sentence():
    """A code added to what saving a schedule asks gets one too."""
    asked = (
        mail.require_delivery_epoch,
        mail.report_origin,
        mail.require_report_provider,
        mail.approved_provider,
        mail.capture_delivery_approval,
    )
    codes = {c for f in asked for c in re.findall(r'DeliveryError\("(\w+)"\)', getsource(f))}
    assert codes == set(mail.REFUSALS)
    for text in mail.REFUSALS.values():
        assert " " in text and "_required" not in text
        assert reply_text(text) == text  # nothing in it is taken for a login


@pytest.mark.parametrize("name", [*NOT_FOR_A_REPORT, "unknown"])
async def test_a_changed_schedule_names_one_of_them(place, db_session, name):
    """The same for an edit; what was stored before stays."""
    chosen = place.ids["default"]
    made = await place.client.post(
        SCHEDULES, json={**place.body, "delivery_provider_id": str(chosen)}
    )
    assert made.status_code == 201, made.text
    reply = await place.client.put(
        f"{SCHEDULES}/{made.json()['id']}",
        json={"delivery_provider_id": str(place.ids.get(name, uuid4()))},
    )
    assert reply.status_code == 422, reply.text
    assert reply.json() == {"detail": mail.REFUSALS["verified_smtp_provider_required"]}
    assert await _stored(db_session, place.org_id) == [chosen]


async def test_every_one_of_the_names_is_accepted(place):
    """What the read gives can be chosen, for a schedule that mails."""
    offered = [provider["id"] for provider in (await place.client.get(NAMES)).json()]
    assert len(offered) == 3
    for provider_id in offered:
        body = {**place.body, "delivery_enabled": True, "delivery_provider_id": provider_id}
        reply = await place.client.post(SCHEDULES, json=body)
        assert reply.status_code == 201, reply.text
        assert reply.json()["delivery_provider_id"] == provider_id


async def test_a_schedule_whose_provider_was_switched_off_can_stop_its_mail(place, db_session):
    """The page sends the whole form, the stored provider with it: that one stands in the way
    of a schedule that mails, not of one whose mail is turned off."""
    chosen = str(place.ids["default"])
    body = {**place.body, "delivery_enabled": True, "delivery_provider_id": chosen}
    made = await place.client.post(SCHEDULES, json=body)
    assert made.status_code == 201, made.text
    record = await db_session.get(NotificationProviderRecord, place.ids["default"])
    record.is_enabled = False
    await db_session.commit()

    path = f"{SCHEDULES}/{made.json()['id']}"
    assert (await place.client.put(path, json=body)).status_code == 422
    reply = await place.client.put(path, json={**body, "delivery_enabled": False})
    assert reply.status_code == 200, reply.text
    assert reply.json()["delivery_enabled"] is False
