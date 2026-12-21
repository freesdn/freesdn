"""S9 (gate 05): an alert rule's notification channels
were returned as stored to anyone holding ``alert:read`` (a viewer), webhook and Teams
URLs, signing secrets and authorization headers included. The reply hides them; an
edit that sends back what it opened keeps them; the placeholder is never stored."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.core.channel_secrets import (
    MASK,
    MAX_STORED_BYTES,
    ChannelsTooLarge,
    MaskMoved,
    MaskStale,
    MaskWithoutValue,
    channels_to_store,
    holds_mask,
    is_mask,
    mask_channels,
    mask_of,
    open_channels,
    restore_masked,
)
from app.db.session import CelerySessionLocal
from app.models.alert_rules import AlertRule
from app.schemas.alert_rules import (
    HIDDEN_SETTING_UNKNOWN,
    RULE_CHANGED,
    AlertRuleCreate,
    AlertRuleListResponse,
    AlertRuleResponse,
    AlertRuleUpdate,
)
from tests.services.test_threshold_rules_read_metrics import fleet  # noqa: F401

SLACK_HOOK = "https://hooks.slack.com/services/T000/B000/abcdefghijklmnop"
TEAMS_HOOK = "https://example.webhook.office.com/webhookb2/aaaa@bbbb/IncomingWebhook/cc/dd"
CHANNELS = {
    "email": {"enabled": True, "recipients": "ops@example.com", "min_severity": "warning"},
    "slack": {"enabled": True, "channel": "#noc", "mention": "@oncall"},
    "webhook": {
        "enabled": True,
        "url": SLACK_HOOK,
        "method": "POST",
        "secret": "s3cr3t-signing",
        "headers": '{"Authorization": "Bearer tok-123"}',
    },
    "teams": {"enabled": False, "webhook_url": TEAMS_HOOK},
    "pager": {"enabled": True, "routing_key": "rk-999", "targets": [{"url": SLACK_HOOK}]},
    "legacy": "https://alerts.example.com/in?token=abc",
}
SECRETS = ("hooks.slack.com", "s3cr3t", "tok-123", "webhook.office.com", "rk-999", "token=abc")


def _leaks(value: object) -> list[str]:
    text = repr(value)
    return [s for s in SECRETS if s in text]


def test_the_reply_hides_every_secret_setting_and_keeps_the_rest() -> None:
    shown = mask_channels(CHANNELS)

    def _hidden(section: dict) -> dict:
        return {k: is_mask(v) for k, v in section.items()}

    assert _leaks(shown) == []
    assert _hidden(shown["webhook"]) == {
        "enabled": False,
        "url": True,
        "method": False,
        "secret": True,
        "headers": True,
    }
    assert (shown["webhook"]["enabled"], shown["webhook"]["method"]) == (True, "POST")
    assert _hidden(shown["teams"]) == {"enabled": False, "webhook_url": True}
    assert shown["email"] == CHANNELS["email"]
    assert shown["slack"] == CHANNELS["slack"]
    assert _hidden(shown["pager"]) == {"enabled": False, "routing_key": True, "targets": False}
    assert is_mask(shown["pager"]["targets"][0]["url"])
    assert is_mask(shown["legacy"]) and shown["legacy"] != MASK
    # A mask tells nothing of its value, yet two different values mask differently.
    assert mask_of(SLACK_HOOK) != mask_of(SLACK_HOOK + "x")
    # The same value elsewhere masks differently: a guess typed into another field, or
    # another record, cannot be compared with it.
    assert shown["webhook"]["url"] != shown["pager"]["targets"][0]["url"]
    assert mask_channels(CHANNELS, context="another rule")["webhook"]["url"] != (
        shown["webhook"]["url"]
    )
    # Empty settings hide nothing and read as empty.
    assert mask_channels({"webhook": {"url": "", "secret": None}}) == {
        "webhook": {"url": "", "secret": None}
    }
    # Headers stored as an object: every value under them is hidden.
    headers = mask_channels({"webhook": {"headers": {"X-Team": "ops", "Authorization": "B"}}})
    assert _hidden(headers["webhook"]["headers"]) == {"X-Team": True, "Authorization": True}


def test_what_an_edit_sends_back_hidden_is_kept_as_stored() -> None:
    opened = mask_channels(CHANNELS)
    sent = {**opened, "slack": {**opened["slack"], "channel": "#alerts"}}

    kept = restore_masked(sent, CHANNELS)

    assert kept == {**CHANNELS, "slack": {**CHANNELS["slack"], "channel": "#alerts"}}
    # A setting typed anew replaces the stored one.
    typed = {**opened, "webhook": {**opened["webhook"], "url": "https://new.example.com/x"}}
    assert restore_masked(typed, CHANNELS)["webhook"]["url"] == "https://new.example.com/x"
    # The placeholder with nothing stored behind it is refused, never stored.
    for sent_back in (
        {"webhook": {"url": MASK}},
        {"teams": {"enabled": True, "webhook_url": MASK, "extra": MASK}},
        {"pager": {"targets": [{"url": MASK}, {"url": MASK}]}},
    ):
        with pytest.raises(MaskWithoutValue):
            restore_masked(sent_back, {"teams": CHANNELS["teams"], "pager": CHANNELS["pager"]})


ONE = "https://one.example.com/hook/a"
TWO = "https://two.example.com/hook/b"


def test_a_hidden_setting_comes_back_only_where_it_was_shown() -> None:
    """masks were put back by position, so removing the first
    of two targets gave the second the first one's URL.
    put back wherever it was sent, a mask copied into a field shown as it is
    carried its secret there, into the reply. A mask is put back only at its own place;
    anywhere else it is refused, never another value put in its place."""
    stored = {
        "pager": {"targets": [{"url": ONE}, {"url": TWO}]},
        "slack": {"channel": "#ops"},
        "webhook": {"headers": {"Authorization": "Bearer tok-123"}},
    }
    shown = mask_channels(stored)
    one, two = shown["pager"]["targets"]
    auth = shown["webhook"]["headers"]["Authorization"]

    # Left where it was shown: kept, and a target after it may go.
    assert restore_masked({**shown, "pager": {"targets": [one]}}, stored) == {
        **stored,
        "pager": {"targets": [{"url": ONE}]},
    }
    for moved in (
        {"pager": {"targets": [two]}},  # after a removed target
        {"pager": {"targets": [two, one]}},  # reordered
        {"pager": {"targets": [one, one]}},  # copied to another target
        {"slack": {"channel": auth}},  # copied into a field shown as it is
        {"webhook": {"headers": {"X-Auth": auth}}},  # under another name
    ):
        with pytest.raises(MaskMoved):
            restore_masked(moved, stored)
    # A mask of a value stored no more: changed since it was opened.
    with pytest.raises(MaskStale):
        restore_masked({"pager": {"targets": [one]}}, {"pager": {"targets": [{"url": TWO}]}})


def test_what_an_edit_stores_is_held_to_the_size_limit() -> None:
    """the size limit was checked on what was sent, masks and all;
    the hidden values put back can make it larger."""
    big = {"a": {"url": "https://a.example.com/" + "x" * 40_000}}
    sent = {"a": {"url": mask_channels(big)["a"]["url"]}, "b": {"note": "y" * 40_000}}
    assert len(repr(sent)) < MAX_STORED_BYTES
    with pytest.raises(ChannelsTooLarge):
        channels_to_store(sent, big)


def test_a_mask_too_deep_to_walk_still_counts() -> None:
    """past the depth it walks, a mask was taken for no mask and
    could be stored as typed."""
    deep: object = {"url": mask_of(SLACK_HOOK)}
    for _ in range(30):
        deep = {"nested": deep}
    assert holds_mask({"webhook": deep})
    with pytest.raises(MaskWithoutValue):
        restore_masked({"webhook": deep}, {"webhook": {}})


async def _stored_rule(fleet) -> AlertRule:  # noqa: F811
    async with CelerySessionLocal() as db:
        rule = AlertRule(
            organization_id=fleet["org"],
            name=f"s9-{uuid4().hex[:6]}",
            rule_type="threshold",
            severity="critical",
            conditions={"metric": "device.cpu_usage", "operator": ">", "value": 90},
            notification_channels=CHANNELS,
            created_at=datetime.now(UTC) - timedelta(days=1),
        )
        db.add(rule)
        await db.commit()
        await db.refresh(rule)
        return rule


async def test_a_reader_sees_no_secret_and_an_edit_keeps_them(fleet) -> None:  # noqa: F811
    from app.api.v1.endpoints import alert_rules as ep

    rule = await _stored_rule(fleet)
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)

    async with CelerySessionLocal() as db:
        read = await ep.get_alert_rule(rule.id, db=db, user=user)
        reply = AlertRuleResponse.model_validate(read)
        listed = AlertRuleListResponse(rules=[read], total=1)
        assert read.notification_channels == CHANNELS, "the stored settings stay as they are"
    assert _leaks(reply.model_dump()) == []
    assert _leaks(listed.model_dump()) == []

    # The editor sends every channel back as it opened it, the Slack channel changed,
    # with what it opened as ``expected``: no conflict, every secret kept.
    opened = reply.notification_channels
    sent = {**opened, "slack": {**opened["slack"], "channel": "#alerts"}}
    async with CelerySessionLocal() as db:
        updated = await ep.update_alert_rule(
            rule.id,
            AlertRuleUpdate(notification_channels=sent, expected={"notification_channels": opened}),
            db=db,
            user=user,
        )
        assert _leaks(AlertRuleResponse.model_validate(updated).model_dump()) == []
    async with CelerySessionLocal() as db:
        stored = (await db.get(AlertRule, rule.id)).notification_channels
    # Stored sealed (R20): no secret in the row, each opened as it was.
    assert _leaks(stored) == []
    assert open_channels(stored) == {
        **CHANNELS,
        "slack": {**CHANNELS["slack"], "channel": "#alerts"},
    }
    assert MASK not in repr(stored)

    # A placeholder for a setting the rule does not have is refused; nothing changes.
    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.update_alert_rule(
                rule.id,
                AlertRuleUpdate(notification_channels={**sent, "sms": {"to": MASK}}),
                db=db,
                user=user,
            )
    assert (refused.value.status_code, refused.value.detail) == (422, HIDDEN_SETTING_UNKNOWN)
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).notification_channels == stored


async def test_two_editors_replacing_one_hidden_setting_conflict(fleet) -> None:  # noqa: F811
    """both editors opened the same rule and each typed a new
    webhook URL; masked alike, the second save silently replaced the first. The first
    one's new URL masks differently, so the second is a conflict."""
    from app.api.v1.endpoints import alert_rules as ep

    rule = await _stored_rule(fleet)
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    async with CelerySessionLocal() as db:
        opened = AlertRuleResponse.model_validate(
            await ep.get_alert_rule(rule.id, db=db, user=user)
        ).notification_channels

    def _typed(url: str) -> AlertRuleUpdate:
        return AlertRuleUpdate(
            notification_channels={**opened, "webhook": {**opened["webhook"], "url": url}},
            expected={"notification_channels": opened},
        )

    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(
            rule.id, _typed("https://first.example.com/in"), db=db, user=user
        )
    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.update_alert_rule(
                rule.id, _typed("https://second.example.com/in"), db=db, user=user
            )
    assert (refused.value.status_code, refused.value.detail) == (409, RULE_CHANGED)
    async with CelerySessionLocal() as db:
        kept = (await db.get(AlertRule, rule.id)).notification_channels
    assert open_channels(kept)["webhook"]["url"] == "https://first.example.com/in"


async def test_a_new_rule_cannot_store_the_placeholder(fleet) -> None:  # noqa: F811
    from app.api.v1.endpoints import alert_rules as ep

    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    body = AlertRuleCreate(
        name=f"s9-new-{uuid4().hex[:6]}",
        rule_type="threshold",
        severity="warning",
        conditions={"metric": "device.cpu_usage", "operator": ">", "value": 90},
        notification_channels={"webhook": {"enabled": True, "url": MASK}},
    )
    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.create_alert_rule(body, db=db, user=user)
    assert (refused.value.status_code, refused.value.detail) == (422, HIDDEN_SETTING_UNKNOWN)
