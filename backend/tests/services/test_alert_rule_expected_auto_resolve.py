# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An edit's expected auto-resolve timeout is the one the reply showed (gate 05).

The reply shows the timeout in effect: the default when the rule has none of its own,
two checks when its own is shorter, none when Auto-resolve is off. An editor sends that
back in ``expected``; it was compared with the stored value, so an edit of a rule with
no timeout of its own answered 409 though nothing had changed.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints import alert_rules as endpoint
from app.api.v1.endpoints.alert_rules import _same, _stored
from app.schemas.alert_rules import AlertRuleResponse, AlertRuleUpdate
from app.services.alert_rules import CHECKED_RULE_TYPES, effective_auto_resolve_seconds


def _rule(**fields: Any) -> Any:
    base: dict[str, Any] = {
        "id": uuid4(),
        "auto_resolve": True,
        "auto_resolve_after_seconds": None,
        "check_interval_seconds": 300,
        "is_system": False,
        "rule_type": CHECKED_RULE_TYPES[0],
    }
    base.update(fields)
    return SimpleNamespace(**base)


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param({}, id="no timeout of its own: the default"),
        pytest.param({"auto_resolve_after_seconds": 60}, id="shorter than two checks"),
        pytest.param({"auto_resolve_after_seconds": 7200}, id="its own"),
        pytest.param({"auto_resolve": False, "auto_resolve_after_seconds": 600}, id="off"),
    ],
)
def test_the_timeout_the_reply_showed_is_still_the_stored_one(fields: dict[str, Any]) -> None:
    rule = _rule(**fields)
    shown = effective_auto_resolve_seconds(rule)
    assert _same(_stored(rule, "auto_resolve_after_seconds"), shown)


def test_a_rule_with_no_timeout_of_its_own_is_not_taken_as_changed() -> None:
    """The case that answered 409: stored None, shown the default."""
    rule = _rule()
    shown = effective_auto_resolve_seconds(rule)
    assert shown is not None
    assert _stored(rule, "auto_resolve_after_seconds") == shown


def test_another_editor_s_interval_change_is_still_a_change() -> None:
    """An interval saved since the editor opened changes the timeout in effect: the
    stale-edit check still sees it."""
    opened = effective_auto_resolve_seconds(_rule())
    now = _rule(check_interval_seconds=3600)
    assert not _same(_stored(now, "auto_resolve_after_seconds"), opened)


# 12-17 evening logic review (Medium): stored timeouts the reply showed alike were not
# told apart, so a second editor's timeout silently replaced the first's.


def _saved(rule: Any, edit: dict[str, Any]) -> Any:
    """``rule`` after ``edit``, with the timeout the endpoint stores."""
    data = dict(edit)
    data["auto_resolve_after_seconds"] = endpoint._timeout_to_store(rule, data)
    fields = {**vars(rule), **data}
    return _rule(**{k: v for k, v in fields.items() if k != "id"})


def test_a_timeout_while_auto_resolve_stays_off_is_refused() -> None:
    rule = _rule(auto_resolve=False)

    with pytest.raises(ValueError, match="only while Auto-resolve is on"):
        endpoint._timeout_to_store(rule, {"auto_resolve_after_seconds": 600})
    with pytest.raises(ValueError, match="only while Auto-resolve is on"):
        endpoint._timeout_to_store(
            _rule(), {"auto_resolve": False, "auto_resolve_after_seconds": 600}
        )


def test_two_editors_turning_auto_resolve_on_do_not_both_land() -> None:
    """Turned on with a timeout, the second editor's opened Auto-resolve (off) no
    longer matches, and its timeout is no longer one the reply hid."""
    opened = _rule(auto_resolve=False)
    first = _saved(opened, {"auto_resolve": True, "auto_resolve_after_seconds": 1200})

    assert first.auto_resolve_after_seconds == 1200
    assert not _same(_stored(first, "auto_resolve"), False)
    assert not _same(
        _stored(first, "auto_resolve_after_seconds"),
        effective_auto_resolve_seconds(opened),
    )


@pytest.mark.parametrize("sent", [45, 120, 599])
def test_a_timeout_shorter_than_two_checks_is_stored_as_it_takes_effect(sent: int) -> None:
    rule = _rule(auto_resolve_after_seconds=30)

    saved = _saved(rule, {"auto_resolve_after_seconds": sent})

    assert saved.auto_resolve_after_seconds == 600 == effective_auto_resolve_seconds(saved)


def test_the_edits_own_interval_sets_the_two_checks() -> None:
    saved = _saved(_rule(), {"check_interval_seconds": 900, "auto_resolve_after_seconds": 1200})

    assert saved.auto_resolve_after_seconds == 1800


@pytest.mark.parametrize("sent", [None, 0])
def test_a_cleared_timeout_is_stored_as_sent(sent: Any) -> None:
    assert (
        endpoint._timeout_to_store(_rule(auto_resolve=False), {"auto_resolve_after_seconds": sent})
        == sent
    )


# ── 12-18 review (Medium): an own timeout and the default of the same length ──
# The reply showed only the timeout in effect, so a stale edit's expected 900 passed
# after another editor cleared the rule's own 900 s (the default is 900 s too).


def test_an_own_timeout_is_told_from_the_default_of_the_same_length() -> None:
    default = _rule()
    shown = effective_auto_resolve_seconds(default)
    own = _rule(auto_resolve_after_seconds=shown)

    assert _same(_stored(own, "auto_resolve_after_seconds"), shown)  # alike in effect
    assert _stored(own, "auto_resolve_after_seconds_own") == shown
    assert _stored(default, "auto_resolve_after_seconds_own") is None
    assert not _same(_stored(default, "auto_resolve_after_seconds_own"), shown)


def test_an_edit_may_name_the_own_timeout_in_expected() -> None:
    body = AlertRuleUpdate(name="n", expected={"auto_resolve_after_seconds_own": 900})
    assert body.expected == {"auto_resolve_after_seconds_own": 900}
    with pytest.raises(ValueError, match="cannot change"):
        AlertRuleUpdate(name="n", expected={"fire_count": 1})


def _stored_rule(**fields: Any) -> Any:
    now = datetime.now(UTC)
    base: dict[str, Any] = {
        "organization_id": uuid4(),
        "name": "r",
        "description": None,
        "status": "active",
        "severity": "warning",
        "conditions": {},
        "scope": "organization",
        "scope_ids": None,
        "device_types": None,
        "for_duration_seconds": 0,
        "cooldown_seconds": 0,
        "notification_channels": {},
        "notify_on_resolve": False,
        "dedupe_window_seconds": 3600,
        "tags": [],
        "extra_metadata": {},
        "last_evaluated_at": None,
        "last_fired_at": None,
        "fire_count": 0,
        "created_at": now,
        "updated_at": now,
    }
    base.update(fields)
    return _rule(**base)


@pytest.mark.parametrize(("own", "after"), [(None, None), (900, 900), (60, 60)])
def test_the_reply_carries_the_own_timeout_as_stored(own: int | None, after: Any) -> None:
    rule = _stored_rule(auto_resolve_after_seconds=own)
    reply = AlertRuleResponse.model_validate(rule)

    assert reply.auto_resolve_after_seconds == effective_auto_resolve_seconds(rule)
    assert reply.auto_resolve_after_seconds_own == after
    # A reply validated again keeps the stored one, not the one in effect.
    again = AlertRuleResponse.model_validate(reply.model_dump())
    assert again.auto_resolve_after_seconds_own == after
