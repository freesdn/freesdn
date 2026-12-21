# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A webhook's URL is sealed at rest, and replies show only where it goes (SORT row 93).

For most receivers (Slack, Teams, Discord, n8n) the URL is the credential: whoever has
it can post. ``core.webhooks.url`` kept it as written, so a database dump or backup
carried it, and every reply returned it whole. A URL is now sealed when it is saved;
replies show its scheme, host and port; an update that sends that shown value back
keeps the stored URL; and every send opens it, a URL stored before included.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.db.session import CelerySessionLocal
from app.models.webhooks import Webhook
from app.schemas.webhooks import WebhookResponse
from app.services.webhooks import PersistentWebhookService, open_url, shown_url
from tests.services.test_webhook_event_delivery import (  # noqa: F401
    _create_webhook,
    orgs,
)

HOST = "198.51.100.7"  # on the deploy owner's list (no DNS)
URL = f"https://{HOST}:8443/services/T01/B02/k3y-5521?token=hook-9931"
SHOWN = f"https://{HOST}:8443/***REDACTED***"


@pytest.fixture(autouse=True)
def _allowed(monkeypatch):
    monkeypatch.setattr(settings, "WEBHOOK_ALLOWED_HOSTS", HOST)


async def _stored(webhook_id) -> str:
    async with CelerySessionLocal() as db:
        return (await db.execute(select(Webhook.url).where(Webhook.id == webhook_id))).scalar_one()


async def test_a_webhook_url_is_stored_sealed(orgs) -> None:  # noqa: F811
    webhook_id = await _create_webhook(orgs[0], URL, ["alert.*"])

    stored = await _stored(webhook_id)
    assert stored.startswith("fernet:")
    assert "k3y-5521" not in stored and "hook-9931" not in stored
    assert open_url(stored) == URL


async def test_replies_show_where_it_goes_not_its_path_or_query(orgs) -> None:  # noqa: F811
    webhook_id = await _create_webhook(orgs[0], URL, ["alert.*"])
    async with CelerySessionLocal() as db:
        wh = await PersistentWebhookService.get_webhook(db, webhook_id)
        reply = json.dumps(WebhookResponse.model_validate(wh).model_dump(mode="json"))

    assert json.loads(reply)["url"] == SHOWN
    assert "k3y-5521" not in reply and "hook-9931" not in reply and "fernet:" not in reply


@pytest.mark.parametrize(
    ("stored", "shown"),
    [
        ("https://h.example", "https://h.example"),
        ("https://h.example/", "https://h.example/"),
        ("http://h.example:8080/x", "http://h.example:8080/***REDACTED***"),
        ("https://h.example/?k=v", "https://h.example/***REDACTED***"),
        ("https://h.example/#k", "https://h.example/***REDACTED***"),
        ("https://user:pw@h.example/", "https://h.example/***REDACTED***"),
        ("https://[2001:db8::1]/hook", "https://[2001:db8::1]/***REDACTED***"),
        ("https://h.example:99999/x", "***REDACTED***"),
        ("not a url", "***REDACTED***"),
        ("fernet:not-a-token", "***REDACTED***"),
        ("", ""),
    ],
)
def test_what_a_reply_shows(stored, shown) -> None:
    assert shown_url(stored) == shown


async def test_an_update_sending_the_shown_url_back_keeps_the_stored_one(orgs) -> None:  # noqa: F811
    webhook_id = await _create_webhook(orgs[0], URL, ["alert.*"])
    before = await _stored(webhook_id)

    async with CelerySessionLocal() as db:
        wh = await PersistentWebhookService.update_webhook(
            db, webhook_id, {"url": SHOWN, "name": "renamed"}
        )
        await db.commit()

    assert wh.name == "renamed"
    assert await _stored(webhook_id) == before
    assert open_url(before) == URL


async def test_a_new_url_is_checked_and_sealed(orgs) -> None:  # noqa: F811
    webhook_id = await _create_webhook(orgs[0], URL, ["alert.*"])
    new = f"https://{HOST}/other/hook-7713"

    async with CelerySessionLocal() as db:
        await PersistentWebhookService.update_webhook(db, webhook_id, {"url": new})
        await db.commit()
    stored = await _stored(webhook_id)
    assert stored.startswith("fernet:") and "hook-7713" not in stored
    assert open_url(stored) == new

    async with CelerySessionLocal() as db:
        with pytest.raises(ValueError):
            await PersistentWebhookService.update_webhook(
                db, webhook_id, {"url": "https://169.254.169.254/latest/meta-data/"}
            )
        await db.rollback()
    assert open_url(await _stored(webhook_id)) == new


async def test_every_send_goes_to_the_url_as_written(orgs, monkeypatch) -> None:  # noqa: F811
    """A sealed URL, and one stored before URLs were sealed, are both opened to send."""
    sent: list[str] = []

    async def _capture(method, url, **_kw):
        sent.append(url)
        return SimpleNamespace(status_code=204, text="", headers={})

    monkeypatch.setattr("app.core.security_utils.safe_http_request", _capture)
    sealed = await _create_webhook(orgs[0], URL, [])
    plain = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            Webhook(
                id=plain,
                name="stored before",
                url=f"https://{HOST}/before/hook-31",
                event_types=[],
                organization_id=orgs[0],
            )
        )
        await db.commit()

    for webhook_id in (sealed, plain):
        async with CelerySessionLocal() as db:
            await PersistentWebhookService.dispatch_webhook(db, webhook_id, "test.ping", {"a": 1})
            await db.commit()

    assert sent == [URL, f"https://{HOST}/before/hook-31"]


async def test_a_shown_url_of_a_url_changed_meanwhile_is_not_saved_as_one(
    orgs,  # noqa: F811
) -> None:
    """12-18 recheck: an edit opened before another admin changed the URL sends the old
    shown value back; it no longer matched, and became the stored destination."""
    webhook_id = await _create_webhook(orgs[0], URL, ["alert.*"])
    new = f"https://{HOST}/other/hook-7713"
    async with CelerySessionLocal() as db:
        await PersistentWebhookService.update_webhook(db, webhook_id, {"url": new})
        await db.commit()

    async with CelerySessionLocal() as db:
        with pytest.raises(ValueError, match="changed since this form was opened"):
            await PersistentWebhookService.update_webhook(
                db, webhook_id, {"url": SHOWN, "name": "renamed"}
            )
        await db.rollback()

    assert open_url(await _stored(webhook_id)) == new


def test_the_hidden_value_of_an_unreadable_url_may_be_sent_back() -> None:
    """12-18 recheck (Low): a URL that cannot be opened shows whole as the hidden
    marker; the edit form sending it back unchanged was refused as not http(s)."""
    from app.schemas.webhooks import WebhookUpdate
    from app.services.webhooks import URL_HIDDEN

    assert WebhookUpdate(url=URL_HIDDEN).url == URL_HIDDEN
    assert shown_url("fernet:sealed-with-another-key") == URL_HIDDEN
    with pytest.raises(ValueError):
        WebhookUpdate(url="ftp://198.51.100.7/hook")
