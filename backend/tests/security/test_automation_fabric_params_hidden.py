# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""R23: an automation rule's fabric.operation action runs a catalogue operation with
its ``operation_params``: fabric.webhook's name the URL it posts to and its request
headers, fabric.notify's the notification channels. Every reply returned them whole and
they were stored as written. Replies now show each value the alert-rule channels would
hide as its mask, the stored value is sealed and opened only where the operation runs,
and an edit sending a mask back at the very place it was shown, under the same
operation, keeps the stored value. A mask anywhere else, under another operation or
with a new rule, is refused and never stored."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import sqlalchemy as sa
from fastapi import HTTPException

from app.api.v1.endpoints import automation as ep
from app.core.channel_secrets import (
    HIDDEN_SETTING_MOVED,
    HIDDEN_SETTING_UNKNOWN,
    MASK,
    is_sealed,
    mask_of,
    open_channels,
    open_value,
    seal_channels,
)
from app.core.fabric.execution import OperationResult
from app.core.fabric.operations import Operation, OperationTier
from app.services.automation import Action, ActionType, AutomationRule, TriggerType

HOOK = "https://hooks.example.invalid/in/r23-hidden"
TYPED = "https://typed.example.invalid/in/r23-new"
BEARER = "Bearer r23-header-hidden-value"
NOTIFY_HOOK = "https://notify.example.invalid/in/r23-channel"
ORG = uuid4()


def _webhook_op(url: Any = HOOK, **extra: Any) -> dict[str, Any]:
    return {
        "action_type": "fabric.operation",
        "params": {
            "operation_id": "fabric.webhook",
            "operation_params": {
                "url": url,
                "method": "POST",
                "headers": {"Authorization": BEARER},
                "payload": {"note": "device down"},
                **extra,
            },
        },
        "delay_seconds": 0,
        "continue_on_error": True,
    }


def _notify_op() -> dict[str, Any]:
    return {
        "action_type": "fabric.operation",
        "params": {
            "operation_id": "fabric.notify",
            "operation_params": {
                "channels": {
                    "webhook": {"enabled": True, "url": NOTIFY_HOOK},
                    "email": {"enabled": True, "recipients": "ops@example.invalid"},
                },
                "title": "Down",
            },
        },
        "delay_seconds": 0,
        "continue_on_error": True,
    }


def _record(rule_id: Any, actions: list[dict[str, Any]]) -> SimpleNamespace:
    return SimpleNamespace(
        id=rule_id,
        name="r23",
        description=None,
        trigger_type="event",
        trigger_config={"event_pattern": "device.offline"},
        conditions=None,
        actions=actions,
        status="active",
        priority=0,
        cooldown_seconds=60,
        max_triggers_per_hour=100,
        created_at=datetime.now(UTC),
        updated_at=None,
        last_triggered=None,
        trigger_count=0,
    )


def _engine_rule(rule_id: Any, actions: list[dict[str, Any]]) -> AutomationRule:
    return AutomationRule(
        id=rule_id,
        name="r23",
        description=None,
        organization_id=ORG,
        trigger_type=TriggerType.EVENT,
        trigger_config={"event_pattern": "device.offline"},
        conditions=None,
        actions=[Action.from_dict(a) for a in actions],
    )


def _answer(value: Any = None, rows: Any = ()) -> SimpleNamespace:
    return SimpleNamespace(
        scalar_one_or_none=lambda: value,
        scalar=lambda: value,
        scalars=lambda: SimpleNamespace(all=lambda: list(rows)),
    )


class _Session:
    """Answers each statement with the next of ``answers``."""

    def __init__(self, *answers: SimpleNamespace) -> None:
        self.answers = list(answers)

    async def execute(self, _statement: Any) -> SimpleNamespace:
        return self.answers.pop(0)


@pytest.fixture
def stored(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The endpoint's service, engine and admin check replaced; what the service is
    handed is kept in the returned dict."""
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

        async def paused_rule_ids(self, ids: Any) -> set[Any]:
            return set()

    monkeypatch.setattr(ep, "AutomationService", _Service)
    monkeypatch.setattr(ep, "_require_admin", lambda _user: None)
    monkeypatch.setattr(
        ep, "automation_engine", SimpleNamespace(implemented_action_types=lambda: set(ActionType))
    )
    monkeypatch.setattr(ep, "tenant_filter", lambda *_a: sa.true(), raising=False)
    return kept


def _user() -> SimpleNamespace:
    return SimpleNamespace(id=uuid4(), organization_id=ORG)


def _mask(value: Any, rule_id: Any, index: int, *keys: Any) -> str:
    return mask_of(value, path=(index, "params", "operation_params", *keys), context=str(rule_id))


def _shown(rule_id: Any) -> list[dict[str, Any]]:
    """What a reply showed for ``[_webhook_op(), _notify_op()]`` of the rule."""
    webhook = _webhook_op(_mask(HOOK, rule_id, 0, "url"))
    webhook["params"]["operation_params"]["headers"] = {
        "Authorization": _mask(BEARER, rule_id, 0, "headers", "Authorization")
    }
    notify = _notify_op()
    notify["params"]["operation_params"]["channels"]["webhook"]["url"] = _mask(
        NOTIFY_HOOK, rule_id, 1, "channels", "webhook", "url"
    )
    return [webhook, notify]


@pytest.mark.parametrize("sealed", [False, True], ids=["written plain", "sealed"])
async def test_a_rule_read_shows_its_operation_params_masked(stored, sealed) -> None:
    rule_id = uuid4()
    actions = [_webhook_op(), _notify_op()]
    if sealed:
        for action in actions:
            inner = action["params"]["operation_params"]
            action["params"]["operation_params"] = seal_channels(inner)
    record = _record(rule_id, actions)

    one = await ep.get_automation_rule(
        rule_id, session=_Session(_answer(record)), current_user=_user()
    )
    listed = await ep.list_automation_rules(
        session=_Session(_answer(1), _answer(rows=[record])),
        current_user=_user(),
        trigger_type=None,
        status_filter=None,
        page=1,
        per_page=50,
    )

    for reply in (one, listed["items"][0]):
        text = repr(reply.model_dump())
        assert "hooks.example.invalid" not in text and "notify.example.invalid" not in text
        assert BEARER not in text and "fernet:" not in text
        assert reply.actions == _shown(rule_id)


async def test_a_new_rule_seals_its_operation_params_and_cannot_send_a_mask(stored) -> None:
    body = ep.AutomationRuleCreate(
        name="r23",
        trigger_type=TriggerType.EVENT,
        trigger_config={"event_pattern": "device.offline"},
        actions=[_webhook_op(TYPED)],
    )
    reply = await ep.create_automation_rule(body, session=_Session(), current_user=_user())

    inner = stored["created"]["actions"][0]["params"]["operation_params"]
    assert is_sealed(inner["url"]) and is_sealed(inner["headers"]["Authorization"])
    assert inner["method"] == "POST" and inner["payload"] == {"note": "device down"}
    assert open_channels(inner) == _webhook_op(TYPED)["params"]["operation_params"]
    shown = reply.actions[0]["params"]["operation_params"]
    assert shown["url"] == _mask(TYPED, reply.id, 0, "url")
    assert "example.invalid" not in repr(reply.model_dump())

    stored.clear()
    for sent in (MASK, _mask(HOOK, uuid4(), 0, "url")):
        body = ep.AutomationRuleCreate(
            name="r23",
            trigger_type=TriggerType.EVENT,
            trigger_config={"event_pattern": "device.offline"},
            actions=[_webhook_op(sent)],
        )
        with pytest.raises(HTTPException) as refused:
            await ep.create_automation_rule(body, session=_Session(), current_user=_user())
        assert (refused.value.status_code, refused.value.detail) == (422, HIDDEN_SETTING_UNKNOWN)
    assert "created" not in stored, "nothing was created"


async def _edit(rule_id: Any, held: Any, sent: list[dict[str, Any]]) -> Any:
    return await ep.update_automation_rule(
        rule_id,
        ep.AutomationRuleUpdate(actions=sent),
        session=_Session(_answer(held)),
        current_user=_user(),
    )


@pytest.mark.parametrize("sealed", [False, True], ids=["written plain", "sealed"])
async def test_an_edit_sending_the_masks_back_keeps_the_stored_values(stored, sealed) -> None:
    rule_id = uuid4()
    held = [_webhook_op(), _notify_op()]
    if sealed:
        held = json.loads(json.dumps(held))
        for action in held:
            inner = action["params"]["operation_params"]
            action["params"]["operation_params"] = seal_channels(inner)
    opened = _shown(rule_id)
    opened[0]["params"]["operation_params"]["method"] = "PUT"

    reply = await _edit(rule_id, held, opened)

    sent = stored["updated"]["actions"]
    webhook = open_channels(sent[0]["params"]["operation_params"])
    assert webhook == {**_webhook_op()["params"]["operation_params"], "method": "PUT"}
    notify = _notify_op()["params"]["operation_params"]
    assert open_channels(sent[1]["params"]["operation_params"]) == notify
    assert is_sealed(sent[0]["params"]["operation_params"]["url"]), "stored sealed"
    assert is_sealed(sent[1]["params"]["operation_params"]["channels"]["webhook"]["url"])
    assert "example.invalid/in" not in json.dumps(sent)
    assert reply.actions[0]["params"]["operation_params"]["url"] == _mask(HOOK, rule_id, 0, "url")


async def test_a_new_value_typed_in_an_edit_is_taken(stored) -> None:
    rule_id = uuid4()
    reply = await _edit(rule_id, [_webhook_op()], [_webhook_op(TYPED)])

    inner = open_channels(stored["updated"]["actions"][0]["params"]["operation_params"])
    assert inner["url"] == TYPED
    assert reply.actions[0]["params"]["operation_params"]["url"] == _mask(TYPED, rule_id, 0, "url")


def _to(url: Any, rule_id: Any, **changed: Any) -> dict[str, Any]:
    """The webhook operation as the reply showed it, with ``url`` as its address."""
    webhook = _shown(rule_id)[0]
    webhook["params"]["operation_params"].update({"url": url, **changed})
    return webhook


@pytest.mark.parametrize("sealed", [False, True], ids=["written plain", "sealed"])
async def test_a_hidden_header_does_not_follow_a_changed_address(stored, sealed) -> None:
    """E1575: the edit kept the stored Authorization header by its mask and named another
    host, which the rule's next run then sent the header to."""
    rule_id = uuid4()
    held = _webhook_op()
    if sealed:
        inner = held["params"]["operation_params"]
        held["params"]["operation_params"] = seal_channels(inner)

    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, [held], [_to(TYPED, rule_id)])

    assert refused.value.status_code == 409
    assert refused.value.detail == (
        "Changing this webhook's url needs its headers.Authorization again in the same "
        "request; a stored secret is never sent to a new address."
    )
    assert "updated" not in stored, "nothing was stored"


async def test_a_slash_at_the_end_of_the_path_is_another_receiver(stored) -> None:
    """A server can answer ``/in/`` and ``/in`` in two places (review of 2026-12-29)."""
    rule_id = uuid4()

    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, [_webhook_op(HOOK)], [_to(HOOK + "/", rule_id)])

    assert refused.value.status_code == 409


@pytest.mark.parametrize(
    ("new", "old", "same"),
    [
        ("https://h.example", "https://H.example/", True),
        ("https://h.example/in", "https://h.example/in", True),
        ("https://h.example/in", "https://h.example/in/", False),
        ("https://h.example/in/?a=1", "https://h.example/in?a=1", False),
        ("https://h.example/In", "https://h.example/in", False),
    ],
)
def test_when_a_webhook_address_is_the_same(new: str, old: str, same: bool) -> None:
    from app.core import kept_secrets

    assert kept_secrets.same_receiver(new, old) is same


async def test_a_hidden_value_of_the_payload_does_not_follow_either(stored) -> None:
    """E1575: the payload is sent to the address too."""
    rule_id = uuid4()
    payload = {"api_token": "r23-payload-hidden"}
    masked = {"api_token": _mask("r23-payload-hidden", rule_id, 0, "payload", "api_token")}
    sent = _to(TYPED, rule_id, headers={"Authorization": "Bearer typed"}, payload=masked)

    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, [_webhook_op(payload=payload)], [sent])

    assert refused.value.status_code == 409
    assert "needs its payload.api_token again" in refused.value.detail


async def test_an_address_taken_away_first_does_not_free_the_header(stored) -> None:
    """E1575: a rule saved without its address, then given another one."""
    rule_id = uuid4()

    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, [_webhook_op("")], [_to(TYPED, rule_id)])

    assert refused.value.status_code == 409


@pytest.mark.parametrize(
    ("url", "headers"),
    [
        (HOOK, None),
        (HOOK.replace("https://hooks", "HTTPS://Hooks"), None),
        (TYPED, {"Authorization": "Bearer typed"}),
        (TYPED, {}),
    ],
    ids=["typed as it is", "another spelling", "header again", "header removed"],
)
async def test_an_edit_that_sends_no_kept_header_elsewhere_goes(stored, url, headers) -> None:
    """E1575."""
    rule_id = uuid4()
    changed = {} if headers is None else {"headers": headers}

    await _edit(rule_id, [_webhook_op()], [_to(url, rule_id, **changed)])

    inner = open_channels(stored["updated"]["actions"][0]["params"]["operation_params"])
    assert inner["url"] == url
    assert inner["headers"] == ({"Authorization": BEARER} if headers is None else headers)


async def test_a_mask_sent_under_another_operation_is_refused(stored) -> None:
    """An editor that swaps only the operation sends the masked parameters back: the
    other operation may send the hidden value elsewhere."""
    rule_id = uuid4()
    swapped = _shown(rule_id)[0]
    swapped["params"]["operation_id"] = "fabric.log"

    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, [_webhook_op()], [swapped])

    assert (refused.value.status_code, refused.value.detail) == (422, ep.OPERATION_SETTING_STAYS)
    assert "updated" not in stored


def _swapped(rule_id: Any) -> list[dict[str, Any]]:
    """The two hooks' masks exchanged between the actions."""
    webhook, notify = _shown(rule_id)
    url = webhook["params"]["operation_params"]["url"]
    channel = notify["params"]["operation_params"]["channels"]["webhook"]
    webhook["params"]["operation_params"]["url"], channel["url"] = channel["url"], url
    return [webhook, notify]


def _copied(rule_id: Any) -> list[dict[str, Any]]:
    """The URL's mask copied into the payload, shown as it is."""
    webhook, notify = _shown(rule_id)
    webhook["params"]["operation_params"]["payload"] = {"note": _mask(HOOK, rule_id, 0, "url")}
    return [webhook, notify]


def _into_webhook_action(rule_id: Any) -> list[dict[str, Any]]:
    """The URL's mask sent as the address of the same action turned into a webhook
    action: the new type reads it."""
    webhook, notify = _shown(rule_id)
    address = webhook["params"]["operation_params"]["url"]
    return [{"action_type": "notify.webhook", "params": {"url": address}}, notify]


def _other_rules(_rule_id: Any) -> list[dict[str, Any]]:
    webhook, notify = _shown(uuid4())
    return [webhook, notify]


def _untagged(rule_id: Any) -> list[dict[str, Any]]:
    webhook, notify = _shown(rule_id)
    webhook["params"]["operation_params"]["url"] = MASK
    return [webhook, notify]


@pytest.mark.parametrize(
    ("sent", "detail"),
    [
        (_swapped, HIDDEN_SETTING_MOVED),
        (_copied, HIDDEN_SETTING_MOVED),
        (_into_webhook_action, ep.OPERATION_SETTING_TYPE_STAYS),
        (_other_rules, HIDDEN_SETTING_UNKNOWN),
        (_untagged, HIDDEN_SETTING_UNKNOWN),
    ],
    ids=[
        "swapped",
        "copied into the payload",
        "into a webhook action",
        "another rule's",
        "untagged",
    ],
)
async def test_a_mask_hiding_nothing_at_its_place_is_refused(stored, sent, detail) -> None:
    rule_id = uuid4()
    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, [_webhook_op(), _notify_op()], sent(rule_id))

    assert (refused.value.status_code, refused.value.detail) == (422, detail)
    assert "updated" not in stored, "nothing was stored"


def _as_type(action: dict[str, Any], action_type: str, **extra: Any) -> dict[str, Any]:
    """``action`` turned into an ``action_type`` action, its parameters sent back as they
    were (the edit form keeps them when the type changes) with ``extra`` typed in."""
    return {**action, "action_type": action_type, "params": {**action["params"], **extra}}


@pytest.mark.parametrize(
    ("action_type", "typed"),
    [("notify.webhook", {"url": TYPED}), ("notify.email", {"to": "ops@example.invalid"})],
    ids=["into a webhook action", "into an email action"],
)
async def test_a_type_change_drops_the_operation_params(stored, action_type, typed) -> None:
    """No other action reads operation_params: changing a fabric.operation action's type
    drops them with their masks, and nothing stored holds a mask."""
    rule_id = uuid4()
    webhook, notify = _shown(rule_id)

    await _edit(
        rule_id,
        [_webhook_op(), _notify_op()],
        [_as_type(webhook, action_type, **typed), notify],
    )

    sent = stored["updated"]["actions"]
    assert sent[0]["action_type"] == action_type
    params = {key: open_value(value) for key, value in sent[0]["params"].items()}
    assert params == {"operation_id": "fabric.webhook", **typed}, "operation_params dropped"
    notify_params = _notify_op()["params"]["operation_params"]
    assert open_channels(sent[1]["params"]["operation_params"]) == notify_params
    assert "REDACTED" not in json.dumps(sent), "no mask is stored"
    assert "hooks.example.invalid" not in json.dumps(sent)


@pytest.mark.parametrize(
    ("action_type", "key", "value", "where"),
    [
        ("notify.webhook", "url", HOOK, ("url",)),
        ("notify.slack", "message", BEARER, ("headers", "Authorization")),
    ],
    ids=["its URL as the webhook address", "its header as the Slack message"],
)
async def test_a_type_change_carrying_a_hidden_setting_where_it_is_read_is_refused(
    stored, action_type, key, value, where
) -> None:
    """The new type reads the key the edit form carried the mask into: refused, since
    the new action would send the hidden value elsewhere. Nothing is stored."""
    rule_id = uuid4()
    webhook, notify = _shown(rule_id)
    carried = {key: _mask(value, rule_id, 0, *where)}

    with pytest.raises(HTTPException) as refused:
        await _edit(
            rule_id,
            [_webhook_op(), _notify_op()],
            [_as_type(webhook, action_type, **carried), notify],
        )

    assert refused.value.status_code == 422
    assert refused.value.detail == getattr(ep, "OPERATION_SETTING_TYPE_STAYS", None)
    assert "updated" not in stored, "nothing was stored"


async def test_a_type_change_sending_another_actions_mask_is_refused(stored) -> None:
    """operation_params under the new type holding a mask shown at another action:
    moved, refused, nothing stored."""
    rule_id = uuid4()
    webhook, notify = _shown(rule_id)
    channel = notify["params"]["operation_params"]["channels"]["webhook"]["url"]
    moved = _as_type(webhook, "notify.email", to="ops@example.invalid")
    moved["params"]["operation_params"] = {"url": channel}

    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, [_webhook_op(), _notify_op()], [moved, notify])

    assert (refused.value.status_code, refused.value.detail) == (422, HIDDEN_SETTING_MOVED)
    assert "updated" not in stored


async def test_the_operation_runs_with_its_params_opened(monkeypatch) -> None:
    import app.core.fabric.executor as executor
    import app.core.site_access as site_access
    import app.db as appdb
    from app.core.fabric.registry import fabric_registry
    from app.services.automation import automation_engine

    op = Operation(
        id="fabric.webhook",
        title="webhook",
        handler=lambda _c: None,
        tier=OperationTier.NATIVE,
        provider_id="fabric",
    )
    monkeypatch.setattr(fabric_registry, "get_operation", lambda _i: op)
    seen: dict[str, Any] = {}

    async def _execute(_op: Any, ctx: Any) -> OperationResult:
        seen["params"] = ctx.params
        return OperationResult.ok(output={"sent": True})

    monkeypatch.setattr(executor.operation_executor, "execute", _execute)

    class _Factory:
        async def __aenter__(self) -> Any:
            return SimpleNamespace()

        async def __aexit__(self, *_a: Any) -> bool:
            return False

    monkeypatch.setattr(appdb, "async_session_factory", lambda: _Factory())

    async def _unrestricted(_db: Any, _actor: Any, *, need: str) -> None:
        return None

    monkeypatch.setattr(site_access, "resolve_actor_site_grants", _unrestricted)
    plain = _webhook_op()["params"]["operation_params"]
    handler = automation_engine._action_handlers[ActionType.FABRIC_OPERATION]

    answer = await handler(
        {
            "operation_id": "fabric.webhook",
            "operation_params": seal_channels(plain),
            "__context__": {"organization_id": str(ORG)},
        }
    )

    assert answer["success"] is True
    assert seen["params"] == plain
