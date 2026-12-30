# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An automation rule's "Send webhook" posts to the address typed in it (E1622).

The address was handed on as the recipient, which a webhook provider does not read: the
message went to the organization's webhook, and the run said it was sent. Real PostgreSQL.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.api.v1.endpoints.automation import AutomationRuleCreate, AutomationRuleUpdate
from app.api.v1.endpoints.notifications import ProviderCreateRequest, ProviderUpdateRequest
from app.core.channel_secrets import seal_value
from app.services import notification as nt
from app.services.automation import ActionType, AutomationEngine
from tests.services.test_automation_durable_runs import world
from tests.services.test_automation_message_text import place

__all__ = ["place", "world"]

TYPED = "https://typed.example.invalid/in/e1622"
PROVIDER = "https://provider.example.invalid/hook"
KEY, SIGNS_WITH = "header-of-the-provider", "signs-for-the-provider"


@pytest.fixture
def posts(monkeypatch: pytest.MonkeyPatch) -> list[SimpleNamespace]:
    """What went out, in place of the network."""
    made: list[SimpleNamespace] = []

    async def _post(method: str, url: str, **kw: Any) -> Any:
        made.append(SimpleNamespace(url=url, headers=kw["headers"], body=kw["content"]))
        return SimpleNamespace(status_code=200, raise_for_status=lambda: None)

    monkeypatch.setattr(nt, "_provider_request", _post)
    return made


async def _run(place: Any, **params: Any) -> dict[str, Any]:
    context = {
        "organization_id": str(place.org.id),
        "rule_id": str(uuid4()),
        "rule_name": "Link watch",
        "event_type": "device.status.changed",
        "trigger_data": {},
    }
    handler = AutomationEngine()._action_handlers[ActionType.NOTIFY_WEBHOOK]
    return await handler({"title": "Down", "body": "x", **params, "__context__": context})


async def _with_provider(db: Any, place: Any) -> None:
    config = {"url": PROVIDER, "headers": {"X-Api-Key": KEY}, "secret": SIGNS_WITH}
    await nt.NotificationService(db).create_provider(
        name="hook",
        provider_type="generic_webhook",
        config=config,
        organization_id=place.org.id,
    )
    await db.flush()


@pytest.mark.parametrize("key", ["url", "recipient"])
@pytest.mark.parametrize("stored", [TYPED, seal_value(TYPED)], ids=["plain", "sealed"])
async def test_the_typed_address_gets_the_message(
    db_session,
    place,  # noqa: F811
    posts,
    key,
    stored,
) -> None:
    await _with_provider(db_session, place)
    assert (await _run(place, **{key: stored}))["success"] is True

    (post,) = posts
    assert post.url == TYPED
    # The provider's own headers and signature are for the provider's address only.
    assert post.headers == {"Content-Type": "application/json"}
    assert KEY not in str(post) and "x-signature" not in str(post).lower()


async def test_it_needs_no_provider(place, posts) -> None:  # noqa: F811
    assert (await _run(place, url=TYPED))["success"] is True
    assert [post.url for post in posts] == [TYPED]


@pytest.mark.parametrize("params", [{}, {"url": ""}, {"url": " "}, {"recipient": "ops"}])
async def test_without_one_the_provider_is_used(
    db_session,
    place,  # noqa: F811
    posts,
    params,
) -> None:
    await _with_provider(db_session, place)
    assert (await _run(place, **params))["success"] is True

    (post,) = posts
    assert (post.url, post.headers["X-Api-Key"]) == (PROVIDER, KEY)
    assert "X-Signature" in post.headers


async def test_an_address_inside_the_network_is_still_refused(place) -> None:  # noqa: F811
    """The guard of every webhook holds for the typed one as well."""
    done = await _run(place, url="http://127.0.0.1:8000/api/v1/health")
    assert done["success"] is False
    assert done["error"].startswith("Webhook URL blocked (SSRF): ")
    assert "NOTIFICATION_ALLOWED_HOSTS" in done["error"]


RULE = {
    "trigger_type": "event",
    "trigger_config": {"event_pattern": "device.*"},
    "actions": [{"action_type": "notify.webhook", "params": {}}],
}


def test_a_rule_needs_a_name() -> None:
    """E1623: one of spaces only was taken."""
    with pytest.raises(ValidationError, match="needs a name"):
        AutomationRuleCreate(name="   ", **RULE)
    with pytest.raises(ValidationError, match="needs a name"):
        AutomationRuleUpdate(name=" ")
    assert AutomationRuleCreate(name=" Link watch ", **RULE).name == "Link watch"
    assert AutomationRuleUpdate(priority=1).model_dump(exclude_unset=True) == {"priority": 1}


@pytest.mark.parametrize("headers", ["X-Api-Key: 1", ["X-Api-Key"], {"X-Api-Key": 1}, 5])
def test_headers_that_are_none_are_refused(headers) -> None:
    """E1623: they were stored, and every message failed for them."""
    config = {"url": PROVIDER, "headers": headers}
    with pytest.raises(ValidationError, match="headers must be an object"):
        ProviderCreateRequest(name="hook", provider_type="generic_webhook", config=config)
    with pytest.raises(ValidationError, match="headers must be an object"):
        ProviderUpdateRequest(config=config)


@pytest.mark.parametrize("headers", [None, {}, {"X-Api-Key": "1"}])
def test_headers_that_are_some_or_none_are_taken(headers) -> None:
    config = {"url": PROVIDER, "headers": headers}
    assert ProviderUpdateRequest(config=config).config == config
    assert nt.WebhookProvider(config).headers == (headers or {})
