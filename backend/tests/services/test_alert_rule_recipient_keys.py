# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An alert rule's email and SMS recipients are shown and saved under the editor's key
(gate 04 follow-up). A rule stored with ``to`` showed an empty Recipients field, and an
address typed there was not sent to while ``to`` held one: delivery reads ``to`` first.
The reply and every save now use ``recipients`` (email) and ``phone_numbers`` (SMS),
holding what delivery sends to; delivery itself is unchanged."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.schemas.alert_rules import AlertRuleUpdate
from app.services.notification_helpers import _extract_recipients, editor_recipient_keys

CASES = [
    pytest.param(
        {"email": {"enabled": True, "to": ["a@example.test"]}},
        {"email": {"enabled": True, "recipients": ["a@example.test"]}},
        id="to only",
    ),
    pytest.param(
        {"email": {"to": ["a@example.test"], "recipients": "b@example.test"}},
        {"email": {"recipients": ["a@example.test"]}},
        id="both: the one delivery uses",
    ),
    pytest.param(
        {"email": {"to": [], "recipients": "b@example.test"}},
        {"email": {"recipients": "b@example.test"}},
        id="an empty to",
    ),
    pytest.param(
        {"email": {"recipients": "", "emails": ["c@example.test"]}},
        {"email": {"recipients": ["c@example.test"]}},
        id="emails",
    ),
    pytest.param(
        {"email": {"to": []}},
        {"email": {"recipients": []}},
        id="nobody",
    ),
    pytest.param(
        {"sms": {"to": ["+15550100"], "enabled": True}},
        {"sms": {"phone_numbers": ["+15550100"], "enabled": True}},
        id="sms",
    ),
    pytest.param(
        {"email": {"recipients": "a@example.test"}, "slack": {"channel": "#ops"}},
        {"email": {"recipients": "a@example.test"}, "slack": {"channel": "#ops"}},
        id="already the editor's",
    ),
]


@pytest.mark.parametrize(("stored", "shown"), CASES)
def test_recipients_are_under_the_editor_s_key_with_what_is_sent(
    stored: dict[str, Any], shown: dict[str, Any]
) -> None:
    assert editor_recipient_keys(stored) == shown
    for channel in stored:
        assert _extract_recipients(channel, shown[channel]) == _extract_recipients(
            channel, stored[channel]
        )


def test_a_save_and_its_expected_values_use_the_editor_s_key() -> None:
    edit = AlertRuleUpdate.model_validate(
        {
            "notification_channels": {"email": {"to": ["a@example.test"]}},
            "expected": {"notification_channels": {"email": {"to": ["b@example.test"]}}},
        }
    )
    assert edit.notification_channels == {"email": {"recipients": ["a@example.test"]}}
    assert edit.expected == {"notification_channels": {"email": {"recipients": ["b@example.test"]}}}


def test_the_stored_channels_are_compared_as_the_reply_shows_them() -> None:
    from app.api.v1.endpoints.alert_rules import _stored

    rule = SimpleNamespace(id=uuid4(), notification_channels={"email": {"to": ["a@example.test"]}})
    assert _stored(rule, "notification_channels") == {"email": {"recipients": ["a@example.test"]}}
