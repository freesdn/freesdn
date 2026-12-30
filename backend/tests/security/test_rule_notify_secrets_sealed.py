# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""R20: an alert rule's notification channels and an automation rule's webhook address
were stored as typed, so a database dump or backup carried every webhook and Teams URL,
signing secret, routing key and header in them. They are stored sealed with the field
key, as outbound webhooks' URLs are (066), and opened where a notification is sent.
Replies still show them masked, with the very masks a reader was shown before they were
sealed, so an editor opened before the upgrade keeps them by sending its masks back."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints import alert_rules as alert_ep
from app.api.v1.endpoints import automation as automation_ep
from app.core.channel_secrets import is_mask, mask_of
from app.core.security_utils import decrypt_field, encrypt_field
from app.schemas.alert_rules import AlertRuleCreate, AlertRuleResponse, AlertRuleUpdate
from app.services import notification_helpers
from app.services.automation import ActionType, AutomationEngine, AutomationRule, TriggerType
from app.services.notification import DeliveryResult, DeliveryStatus, NotificationChannel
from app.services.notification_helpers import recipient_key

HOOK = "https://hooks.example.invalid/services/T01/B02/r20-hidden"
TEAMS = "https://teams.example.invalid/webhookb2/r20/IncomingWebhook/k"
PLAIN: dict[str, Any] = {
    "email": {"enabled": True, "recipients": "ops@example.invalid", "min_severity": "warning"},
    "slack": {"enabled": True, "channel": "#noc"},
    "webhook": {
        "enabled": True,
        "url": HOOK,
        "method": "POST",
        "secret": "r20-signing",
        "headers": {"Authorization": "Bearer r20-token"},
    },
    "teams": {"enabled": False, "webhook_url": TEAMS},
    "pager": {"enabled": True, "routing_key": 4242},
}
SECRETS = ("hooks.example.invalid", "teams.example.invalid", "r20-signing", "r20-token")
CONDITIONS = {"metric": "device.cpu_usage", "operator": ">", "value": 90}


def _sealed(value: Any) -> str:
    """Sealed as the runtime seals a hidden setting (written out here)."""
    return encrypt_field(json.dumps(value, separators=(",", ":")))


def _opened(value: Any) -> Any:
    if isinstance(value, str) and value.startswith("fernet:"):
        return json.loads(decrypt_field(value))
    if isinstance(value, dict):
        return {k: _opened(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_opened(v) for v in value]
    return value


def _stored() -> dict[str, Any]:
    """``PLAIN`` as stored now: each hidden setting sealed."""
    return {
        "email": PLAIN["email"],
        "slack": PLAIN["slack"],
        "webhook": {
            "enabled": True,
            "url": _sealed(HOOK),
            "method": "POST",
            "secret": _sealed("r20-signing"),
            "headers": {"Authorization": _sealed("Bearer r20-token")},
        },
        "teams": {"enabled": False, "webhook_url": _sealed(TEAMS)},
        "pager": {"enabled": True, "routing_key": _sealed(4242)},
    }


def _leaks(value: Any) -> list[str]:
    text = json.dumps(value, default=str)
    return [s for s in SECRETS if s in text]


async def _nothing(*_args: Any, **_kwargs: Any) -> None:
    return None


@pytest.fixture
def alert_service(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The alert-rule endpoint's service and checks replaced; what it stores is kept."""
    kept: dict[str, Any] = {}

    class _Service:
        def __init__(self, _db: Any) -> None:
            pass

        async def create_rule(self, _org: Any, data: dict[str, Any], **_k: Any) -> Any:
            kept["data"] = data
            return SimpleNamespace(id=uuid4())

        async def update_rule(self, _rule_id: Any, data: dict[str, Any], **_k: Any) -> Any:
            kept["data"] = data
            return kept["rule"]

    monkeypatch.setattr(alert_ep, "AlertRuleService", _Service)
    monkeypatch.setattr(alert_ep, "_verify_scope_ids", _nothing)
    monkeypatch.setattr(alert_ep, "_shown", _nothing)
    return kept


def _user() -> SimpleNamespace:
    return SimpleNamespace(id=uuid4(), organization_id=uuid4(), is_site_limited=False)


async def test_a_new_alert_rule_stores_its_hidden_settings_sealed(alert_service) -> None:
    body = AlertRuleCreate(
        name="r20",
        rule_type="threshold",
        severity="warning",
        conditions=CONDITIONS,
        notification_channels=PLAIN,
    )
    await alert_ep.create_alert_rule(body, db=SimpleNamespace(commit=_nothing), user=_user())

    stored = alert_service["data"]["notification_channels"]
    assert _leaks(stored) == []
    assert _opened(stored) == PLAIN
    assert (stored["email"], stored["slack"]) == (PLAIN["email"], PLAIN["slack"])
    assert (stored["webhook"]["enabled"], stored["webhook"]["method"]) == (True, "POST")


async def test_an_edit_keeps_what_its_reader_was_shown_and_stores_it_sealed(
    alert_service, monkeypatch
) -> None:
    rule = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        rule_type="threshold",
        status="active",
        scope="organization",
        scope_ids=None,
        conditions=CONDITIONS,
        for_duration_seconds=0,
        notification_channels=_stored(),
    )
    alert_service["rule"] = rule

    async def _held(*_args: Any) -> Any:
        return rule

    monkeypatch.setattr(alert_ep, "_held_rule", _held)
    # What a reader was shown before the settings were sealed: masks of the values as
    # written. Sent back with the Slack channel changed.
    opened = alert_ep._stored(
        SimpleNamespace(id=rule.id, notification_channels=PLAIN), "notification_channels"
    )
    sent = {**opened, "slack": {**opened["slack"], "channel": "#alerts"}}
    await alert_ep.update_alert_rule(
        rule.id,
        AlertRuleUpdate(notification_channels=sent),
        db=SimpleNamespace(commit=_nothing),
        user=_user(),
    )

    stored = alert_service["data"]["notification_channels"]
    assert _leaks(stored) == []
    assert _opened(stored) == {**PLAIN, "slack": {**PLAIN["slack"], "channel": "#alerts"}}


def _response_fields(rule_id: Any) -> dict[str, Any]:
    return {
        "id": rule_id,
        "organization_id": uuid4(),
        "name": "r20",
        "description": None,
        "rule_type": "threshold",
        "status": "active",
        "severity": "warning",
        "conditions": CONDITIONS,
        "scope": "organization",
        "scope_ids": None,
        "device_types": None,
        "check_interval_seconds": 300,
        "for_duration_seconds": 0,
        "cooldown_seconds": 300,
        "auto_resolve": False,
        "auto_resolve_after_seconds": None,
        "notify_on_resolve": True,
        "dedupe_window_seconds": 300,
        "tags": [],
        "extra_metadata": {},
        "last_evaluated_at": None,
        "last_fired_at": None,
        "fire_count": 0,
        "is_system": False,
        "created_at": datetime.now(UTC),
        "updated_at": None,
    }


def test_a_reply_masks_a_sealed_setting_as_it_masked_it_plain() -> None:
    rule_id = uuid4()
    fields = _response_fields(rule_id)
    plain = AlertRuleResponse.model_validate({**fields, "notification_channels": PLAIN})
    sealed = AlertRuleResponse.model_validate({**fields, "notification_channels": _stored()})

    assert sealed.notification_channels == plain.notification_channels
    assert _leaks(sealed.model_dump()) == []
    assert is_mask(sealed.notification_channels["webhook"]["url"])
    # The editor's conflict check compares with the same masks.
    rule = SimpleNamespace(id=rule_id, notification_channels=_stored())
    assert alert_ep._stored(rule, "notification_channels") == plain.notification_channels


async def test_a_notification_is_sent_to_the_opened_address(monkeypatch) -> None:
    sent: list[tuple[Any, Any]] = []

    class _Service:
        def __init__(self, _db: Any) -> None:
            pass

        async def load_providers_from_db(self, **_k: Any) -> None:
            return None

        async def send(self, **values: Any) -> Any:
            sent.append((values["channel"], values["recipient"]))
            return SimpleNamespace(success=True, status="sent", delivery_id=None)

    monkeypatch.setattr(notification_helpers, "NotificationService", _Service)
    channels = {
        "webhook": {"enabled": True, "url": _sealed(HOOK)},
        "teams": {"enabled": True, "webhook_url": _sealed(TEAMS)},
    }
    told: dict[str, str] = {}

    await notification_helpers.dispatch_notifications(
        None,  # type: ignore[arg-type]
        channels,
        "Device down",
        "r20",
        organization_id=uuid4(),
        outcomes=told,
    )

    assert sorted(recipient for _channel, recipient in sent) == sorted([HOOK, TEAMS])
    # Kept as before: a recipient's key is that of its address as written.
    assert set(told) == {recipient_key("webhook", HOOK), recipient_key("teams", TEAMS)}
    assert channels["webhook"]["url"] != HOOK, "the caller's settings stay sealed"


@pytest.fixture
def automation_service(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    kept: dict[str, Any] = {}

    class _Service:
        def __init__(self, db: Any = None, engine: Any = None) -> None:
            pass

        async def create_rule(self, **values: Any) -> AutomationRule:
            kept["created"] = values
            return _engine_rule(uuid4(), values["actions"])

        async def update_rule(self, rule_id: Any, **values: Any) -> AutomationRule:
            kept["updated"] = values
            return _engine_rule(rule_id, values["actions"])

    monkeypatch.setattr(automation_ep, "AutomationService", _Service)
    monkeypatch.setattr(automation_ep, "_require_admin", lambda _user: None)
    monkeypatch.setattr(
        automation_ep,
        "automation_engine",
        SimpleNamespace(implemented_action_types=lambda: set(ActionType)),
    )
    return kept


def _engine_rule(rule_id: Any, actions: list[dict[str, Any]]) -> AutomationRule:
    from app.services.automation import Action

    return AutomationRule(
        id=rule_id,
        name="r20",
        description=None,
        organization_id=uuid4(),
        trigger_type=TriggerType.EVENT,
        trigger_config={"event_pattern": "device.offline"},
        conditions=None,
        actions=[Action.from_dict(a) for a in actions],
    )


def _webhook(url: Any) -> dict[str, Any]:
    return {
        "action_type": "notify.webhook",
        "params": {"url": url, "title": "Device down"},
        "delay_seconds": 0,
        "continue_on_error": True,
    }


async def test_an_automation_webhook_address_is_stored_sealed(automation_service) -> None:
    body = automation_ep.AutomationRuleCreate(
        name="r20",
        trigger_type=TriggerType.EVENT,
        trigger_config={"event_pattern": "device.offline"},
        actions=[_webhook(HOOK)],
    )
    reply = await automation_ep.create_automation_rule(
        body, session=SimpleNamespace(), current_user=_user()
    )

    stored = automation_service["created"]["actions"][0]["params"]
    assert stored["url"].startswith("fernet:") and _opened(stored["url"]) == HOOK
    assert stored["title"] == "Device down"
    # The reply's mask is that of the address as written.
    shown = reply.actions[0]["params"]["url"]
    assert shown == mask_of(HOOK, path=(0, "params", "url"), context=reply.id)


async def test_an_automation_edit_keeps_the_sealed_address_it_was_shown(
    automation_service,
) -> None:
    rule_id = uuid4()
    held = [_webhook(_sealed(HOOK))]
    shown = mask_of(HOOK, path=(0, "params", "url"), context=str(rule_id))

    class _Session:
        async def execute(self, _statement: Any) -> Any:
            return SimpleNamespace(scalar_one_or_none=lambda: held)

    reply = await automation_ep.update_automation_rule(
        rule_id,
        automation_ep.AutomationRuleUpdate(actions=[_webhook(shown)]),
        session=_Session(),
        current_user=_user(),
    )

    kept = automation_service["updated"]["actions"][0]["params"]["url"]
    assert kept == held[0]["params"]["url"], "the stored seal is kept as it is"
    assert reply.actions[0]["params"]["url"] == shown


async def test_a_webhook_action_posts_to_the_opened_address(monkeypatch) -> None:
    sent: dict[str, Any] = {}

    class _Notifications:
        def __init__(self, _db: Any) -> None:
            pass

        async def load_providers_from_db(self, **_k: Any) -> None:
            return None

        def register_provider(self, _channel: Any, provider: Any) -> None:
            sent["posts_to"] = provider.url

        async def send(self, **values: Any) -> Any:
            sent.update(values)
            return DeliveryResult(True, NotificationChannel.WEBHOOK, DeliveryStatus.SENT)

    class _Session:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            return None

        async def commit(self) -> None:
            return None

    monkeypatch.setattr("app.services.notification.NotificationService", _Notifications)
    monkeypatch.setattr("app.db.async_session_factory", _Session)
    handler = AutomationEngine()._action_handlers[ActionType.NOTIFY_WEBHOOK]

    answer = await handler(
        {"url": _sealed(HOOK), "title": "t", "__context__": {"organization_id": str(uuid4())}}
    )

    assert answer["success"] is True
    assert sent["posts_to"] == HOOK


def test_settings_are_sealed_where_they_are_masked_and_open_as_written() -> None:
    from app.core.channel_secrets import (
        is_sealed,
        mask_channels,
        open_channels,
        open_value,
        seal_channels,
        seal_value,
    )

    sealed = seal_channels(PLAIN)
    assert _leaks(sealed) == []
    assert open_channels(sealed) == PLAIN
    assert mask_channels(open_channels(sealed), context="r") == mask_channels(PLAIN, context="r")
    # Each value the reply masks is the one sealed, and nothing else.
    shown = mask_channels(PLAIN, context="r")

    def _places(value: Any, test: Any, path: tuple[Any, ...] = ()) -> set[tuple[Any, ...]]:
        if isinstance(value, dict):
            return {p for k, v in value.items() for p in _places(v, test, (*path, k))}
        return {path} if test(value) else set()

    assert _places(sealed, is_sealed) == _places(shown, is_mask)
    # Sealed once: a value sealed already, or text typed with the prefix, is kept.
    assert seal_channels(sealed) == sealed
    assert seal_value("fernet:typed") == "fernet:typed"
    assert open_value("fernet:typed") == "fernet:typed"
    # A value another key sealed is kept as it is, and shown only masked.
    from cryptography.fernet import Fernet

    foreign = "fernet:" + Fernet(Fernet.generate_key()).encrypt(b'"x"').decode()
    assert open_value(foreign) == foreign
    # Too deep to walk: the container is sealed whole, as it is masked whole.
    deep: Any = HOOK
    for _ in range(14):
        deep = {"next": deep}
    assert open_channels(seal_channels(deep)) == deep
    assert "hooks.example.invalid" not in json.dumps(seal_channels(deep))
