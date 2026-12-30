# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E61 (12-19 review): text a request sends that starts like a sealed value is refused.

Notification settings and automation actions are stored sealed with the field key, the
key that also seals MFA seeds, SSO secrets and bind passwords. A value already sealed
was stored as it was and opened on every read and every send. A sealed secret copied
from a database dump and typed into a rule came back in plain text in the reply, or
went out in a webhook header to an address of the sender's choosing. Without a
database: the storage helper the SLA, correlation, agent and schedule edits store
through, and the alert rule and automation endpoints."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import automation as automation_ep
from app.core.channel_secrets import (
    SEALED_TEXT_REFUSED,
    SealedText,
    channels_for_storage,
    channels_to_store,
    holds_sealed_text,
    mask_channels,
    open_channels,
    seal_channels,
)
from app.core.security_utils import encrypt_field
from app.schemas.alert_rules import AlertRuleCreate
from app.services.automation import TriggerType
from tests.security.test_automation_fabric_params_hidden import (  # noqa: F401
    _answer,
    _Session,
    _user,
    _webhook_op,
    stored,
)

#: A secret sealed elsewhere with the field key (as a user's MFA seed is), as a
#: database dump holds it.
ELSEWHERE = "e61-seed-sealed-elsewhere"


def _copied() -> str:
    return encrypt_field(ELSEWHERE)


def test_a_copy_that_was_stored_before_stays_sealed_and_is_shown_masked() -> None:
    """E1549: versions before 27.01 took it. After the update it opened to the secret it
    seals: shown to every reader in a field like a note, and sent in a header."""
    copied = _copied()
    kept = {"note": copied, "webhook": {"headers": {"X-Copy": copied}}, "list": [copied]}

    opened = open_channels(kept)
    shown = str(mask_channels(opened, context="rule"))

    assert opened == kept
    assert ELSEWHERE not in shown and copied not in shown
    assert shown.count("***REDACTED:") == 3


@pytest.mark.parametrize("value", ["https://hooks.example.invalid/e61", 42, ["a", 1], {"k": "v"}])
def test_what_a_channel_seals_itself_opens_as_it_was(value: Any) -> None:
    plain = {"webhook": {"headers": value}}
    sealed = seal_channels(plain)
    assert sealed != plain
    assert open_channels(sealed) == plain


@pytest.mark.parametrize(
    "where",
    [
        lambda c: {"email": {"enabled": True, "note": c}},
        lambda c: {"webhook": {"enabled": True, "headers": {"X-Copy": c}}},
        lambda c: {"webhook": {"url": c}},
        lambda c: {"list": [{"x": [c]}]},
        lambda c: {"deep": _nest({"x": c}, 20)},
    ],
    ids=["shown key", "header", "url", "in a list", "past the walk"],
)
def test_a_new_record_refuses_copied_sealed_text(where) -> None:
    sent = where(_copied())
    assert holds_sealed_text(sent)
    with pytest.raises(SealedText):
        channels_to_store(sent, None)
    with pytest.raises(HTTPException) as refused:
        channels_for_storage(sent, None)
    assert (refused.value.status_code, refused.value.detail) == (422, SEALED_TEXT_REFUSED)


def test_an_edit_refuses_it_beside_the_masks_it_sends_back() -> None:
    record = str(uuid4())
    plain = {"webhook": {"enabled": True, "url": "https://hooks.example.invalid/e61"}}
    shown = mask_channels(plain, context=record)
    sent = {**shown, "email": {"enabled": True, "note": _copied()}}

    with pytest.raises(HTTPException) as refused:
        channels_for_storage(sent, seal_channels(plain), context=record)
    assert (refused.value.status_code, refused.value.detail) == (422, SEALED_TEXT_REFUSED)

    # What the reader was shown, sent back unchanged, is kept: no false refusal.
    kept = channels_for_storage(shown, seal_channels(plain), context=record)
    assert open_channels(kept) == plain


def test_text_that_only_mentions_the_prefix_is_taken() -> None:
    sent = {"email": {"enabled": True, "note": "keys look like fernet:..."}}
    assert not holds_sealed_text(sent)
    assert open_channels(channels_for_storage(sent, None)) == sent


async def test_a_new_alert_rule_refuses_it() -> None:
    from app.api.v1.endpoints import alert_rules as ep

    body = AlertRuleCreate(
        name="e61",
        rule_type="threshold",
        severity="warning",
        conditions={"metric": "device.cpu_usage", "operator": ">", "value": 90},
        notification_channels={"webhook": {"enabled": True, "headers": {"X": _copied()}}},
    )
    user = SimpleNamespace(id=None, organization_id=uuid4(), is_site_limited=False)
    with pytest.raises(HTTPException) as refused:
        await ep.create_alert_rule(body, db=None, user=user)
    assert (refused.value.status_code, refused.value.detail) == (422, SEALED_TEXT_REFUSED)


def _rule(actions: list[dict[str, Any]]) -> automation_ep.AutomationRuleCreate:
    return automation_ep.AutomationRuleCreate(
        name="e61",
        trigger_type=TriggerType.EVENT,
        trigger_config={"event_pattern": "device.offline"},
        actions=actions,
    )


def _email(recipient: str) -> dict[str, Any]:
    return {
        "action_type": "notify.email",
        "params": {"recipient": recipient, "subject": "down"},
        "delay_seconds": 0,
        "continue_on_error": True,
    }


@pytest.mark.parametrize(
    "action",
    [
        lambda c: _webhook_op(c),
        lambda c: _webhook_op(headers={"Authorization": c}),
        lambda c: _email(c),
    ],
    ids=["operation url", "operation header", "email recipient"],
)
async def test_an_automation_rule_refuses_it_new_and_edited(stored, action) -> None:  # noqa: F811
    with pytest.raises(HTTPException) as refused:
        await automation_ep.create_automation_rule(
            _rule([action(_copied())]), session=_Session(), current_user=_user()
        )
    assert (refused.value.status_code, refused.value.detail) == (422, SEALED_TEXT_REFUSED)
    assert "created" not in stored

    rule_id = uuid4()
    with pytest.raises(HTTPException) as refused:
        await automation_ep.update_automation_rule(
            rule_id,
            automation_ep.AutomationRuleUpdate(actions=[action(_copied())]),
            session=_Session(_answer([_email("ops@example.invalid")])),
            current_user=_user(),
        )
    assert (refused.value.status_code, refused.value.detail) == (422, SEALED_TEXT_REFUSED)
    assert "updated" not in stored


def _nest(value: Any, levels: int) -> Any:
    for _ in range(levels):
        value = {"n": value}
    return value
