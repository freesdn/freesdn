# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""R19: an automation rule's notify.webhook action posts to the URL in its parameters,
and every reply returned that URL whole: the list, one rule, and the replies of a
create and an edit. For most receivers (Slack, Teams, Discord, n8n) the URL is itself
the credential. Replies show it as a mask, as alert-rule channels do; an edit that
sends the mask back at the very place it was shown keeps the stored URL. A mask sent
anywhere else, or with a new rule, is refused and never stored; under another action
type (the editor swaps only the type) a URL's mask is dropped."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.dialects import postgresql

from app.api.v1.endpoints import automation as ep
from app.core.channel_secrets import (
    HIDDEN_SETTING_MOVED,
    HIDDEN_SETTING_UNKNOWN,
    MASK,
    is_mask,
    mask_of,
    open_value,
)
from app.services.automation import Action, ActionType, AutomationRule, TriggerType

HOOK = "https://hooks.example.invalid/services/T01/B02/r19-hidden"
SECOND = "https://second.example.invalid/in/r19-also-hidden"
TYPED = "https://typed.example.invalid/in/r19-new"
ORG = uuid4()


def _webhook(url: Any = HOOK, **extra: Any) -> dict[str, Any]:
    return {
        "action_type": "notify.webhook",
        "params": {"url": url, "title": "Device down", **extra},
        "delay_seconds": 0,
        "continue_on_error": True,
    }


def _in_app() -> dict[str, Any]:
    return {
        "action_type": "notify.in_app",
        "params": {"title": "Device down"},
        "delay_seconds": 0,
        "continue_on_error": True,
    }


def _record(rule_id: Any, actions: list[dict[str, Any]]) -> SimpleNamespace:
    return SimpleNamespace(
        id=rule_id,
        name="r19",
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
        name="r19",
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
    """Answers each statement with the next of ``answers``; keeps the statements."""

    def __init__(self, *answers: SimpleNamespace) -> None:
        self.answers = list(answers)
        self.statements: list[Any] = []

    async def execute(self, statement: Any) -> SimpleNamespace:
        self.statements.append(statement)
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


def _mask(url: str, rule_id: Any, index: int = 0, key: str = "url") -> str:
    return mask_of(url, path=(index, "params", key), context=str(rule_id))


async def test_a_rule_read_shows_its_webhook_address_masked(stored) -> None:
    rule_id = uuid4()
    record = _record(rule_id, [_webhook(), _in_app(), _webhook(SECOND)])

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
        assert "example.invalid" not in text, "no webhook address is returned"
        assert reply.actions[0]["params"] == {"url": _mask(HOOK, rule_id), "title": "Device down"}
        assert reply.actions[1] == _in_app()
        assert reply.actions[2]["params"]["url"] == _mask(SECOND, rule_id, index=2)
    assert record.actions[0]["params"]["url"] == HOOK, "the stored rule is not changed"


async def test_a_new_rule_is_shown_masked_and_cannot_send_a_mask(stored) -> None:
    body = ep.AutomationRuleCreate(
        name="r19",
        trigger_type=TriggerType.EVENT,
        trigger_config={"event_pattern": "device.offline"},
        actions=[_webhook(TYPED)],
    )
    reply = await ep.create_automation_rule(body, session=_Session(), current_user=_user())
    assert reply.actions[0]["params"]["url"] == _mask(TYPED, reply.id)
    assert "example.invalid" not in repr(reply.model_dump())

    stored.clear()
    for sent in (MASK, _mask(HOOK, uuid4())):
        body = ep.AutomationRuleCreate(
            name="r19",
            trigger_type=TriggerType.EVENT,
            trigger_config={"event_pattern": "device.offline"},
            actions=[_webhook(sent)],
        )
        with pytest.raises(HTTPException) as refused:
            await ep.create_automation_rule(body, session=_Session(), current_user=_user())
        assert (refused.value.status_code, refused.value.detail) == (422, HIDDEN_SETTING_UNKNOWN)
    assert "created" not in stored, "nothing was created"


async def _edit(rule_id: Any, held: list[dict[str, Any]], sent: list[dict[str, Any]]) -> Any:
    session = _Session(_answer(held))
    reply = await ep.update_automation_rule(
        rule_id,
        ep.AutomationRuleUpdate(actions=sent),
        session=session,
        current_user=_user(),
    )
    return reply, session


async def test_an_edit_sending_the_mask_back_keeps_the_stored_address(stored) -> None:
    rule_id = uuid4()
    held = [_webhook(), _webhook(SECOND)]
    opened = [_webhook(_mask(HOOK, rule_id)), _webhook(_mask(SECOND, rule_id, index=1))]
    opened[0]["params"]["title"] = "Device lost"

    reply, session = await _edit(rule_id, held, opened)

    sent = stored["updated"]["actions"]
    assert [open_value(a["params"]["url"]) for a in sent] == [HOOK, SECOND]
    assert sent[0]["params"]["title"] == "Device lost"
    assert [a["params"]["url"] for a in reply.actions] == [
        _mask(HOOK, rule_id),
        _mask(SECOND, rule_id, index=1),
    ]
    # Read with the row held as the save holds it: a run's key-share lock goes on.
    statement = str(session.statements[0].compile(dialect=postgresql.dialect()))
    assert statement.rstrip().endswith("FOR NO KEY UPDATE")


async def test_a_new_address_typed_in_an_edit_is_taken(stored) -> None:
    rule_id = uuid4()
    reply, _session = await _edit(rule_id, [_webhook()], [_webhook(TYPED)])

    assert open_value(stored["updated"]["actions"][0]["params"]["url"]) == TYPED
    assert reply.actions[0]["params"]["url"] == _mask(TYPED, rule_id)


async def test_a_masked_url_under_another_action_type_is_dropped(stored) -> None:
    """The editor swaps only actions[0].action_type and sends the parameters back."""
    rule_id = uuid4()
    swapped = {**_webhook(_mask(HOOK, rule_id)), "action_type": "notify.in_app"}

    await _edit(rule_id, [_webhook()], [swapped])

    sent = stored["updated"]["actions"][0]
    assert sent["action_type"] == "notify.in_app"
    assert sent["params"] == {"title": "Device down"}, "neither the mask nor the URL is kept"


async def test_a_masked_recipient_under_another_action_type_is_refused(stored) -> None:
    """An email, Slack or in-app action reads ``recipient``: never the hidden URL."""
    rule_id = uuid4()
    held = [{**_webhook(), "params": {"recipient": HOOK}}]
    swapped = {**held[0], "action_type": "notify.email"}
    swapped["params"] = {"recipient": _mask(HOOK, rule_id, key="recipient")}

    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, held, [swapped])

    assert (refused.value.status_code, refused.value.detail) == (
        422,
        ep.WEBHOOK_TARGET_STAYS,
    )
    assert "add the new action" in refused.value.detail
    assert "updated" not in stored


def _swapped(rule_id: Any) -> list[dict[str, Any]]:
    return [_webhook(_mask(SECOND, rule_id, index=1)), _webhook(_mask(HOOK, rule_id))]


def _copied(rule_id: Any) -> list[dict[str, Any]]:
    return [_webhook(_mask(HOOK, rule_id), body=_mask(HOOK, rule_id)), _webhook(SECOND)]


@pytest.mark.parametrize(
    ("sent", "detail"),
    [
        (_swapped, HIDDEN_SETTING_MOVED),
        (_copied, HIDDEN_SETTING_MOVED),
        (lambda _r: [_webhook(_mask(HOOK, uuid4())), _webhook(SECOND)], HIDDEN_SETTING_UNKNOWN),
        (lambda r: [_webhook(_mask(TYPED, r)), _webhook(SECOND)], HIDDEN_SETTING_UNKNOWN),
        (lambda _r: [_webhook(MASK), _webhook(SECOND)], HIDDEN_SETTING_UNKNOWN),
        (lambda r: [_in_app(), _webhook(_mask(HOOK, r))], HIDDEN_SETTING_MOVED),
    ],
    ids=[
        "other index",
        "copied into another parameter",
        "another rule's",
        "wrong hash",
        "untagged",
        "after a removed action",
    ],
)
async def test_a_mask_hiding_nothing_at_its_place_is_refused(stored, sent, detail) -> None:
    rule_id = uuid4()
    with pytest.raises(HTTPException) as refused:
        await _edit(rule_id, [_webhook(), _webhook(SECOND)], sent(rule_id))

    assert (refused.value.status_code, refused.value.detail) == (422, detail)
    assert "updated" not in stored, "nothing was stored"


async def test_an_edit_of_a_rule_not_found_stores_nothing(stored) -> None:
    with pytest.raises(HTTPException) as missing:
        await _edit(uuid4(), None, [_webhook(TYPED)])  # type: ignore[arg-type]
    assert missing.value.status_code == 404
    assert "updated" not in stored


def test_only_a_webhook_action_hides_its_address() -> None:
    rule_id = uuid4()
    email = {"action_type": "notify.email", "params": {"to": "ops@example.invalid"}}
    empty = _webhook("")
    shown = ep._shown_actions([email, empty, _webhook()], rule_id)
    assert shown[:2] == [email, empty]
    assert is_mask(shown[2]["params"]["url"])
    assert json.dumps(shown).count("***REDACTED:") == 1
