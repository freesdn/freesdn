# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An organization settings PATCH merges; it no longer replaces.

The Organizations page sends only the settings it shows. The endpoint replaced
the whole JSON object, so every edit dropped setup_completed (the setup
wizard's double-finalization guard) and, when a super admin edited, the tier
that drives the quotas.
"""

from __future__ import annotations

from app.api.v1.endpoints.organizations import _merged_settings

CURRENT = {"tier": "professional", "setup_completed": True, "setup_completed_at": "t", "plan": "x"}


def test_an_edit_keeps_what_it_does_not_send() -> None:
    merged = _merged_settings(CURRENT, {"plan": "y"}, may_set_tier=True)
    assert merged == {**CURRENT, "plan": "y"}


def test_setup_keys_never_come_from_the_request() -> None:
    sent = {"setup_completed": False, "setup_completed_at": None}
    assert _merged_settings(CURRENT, sent, may_set_tier=True) == CURRENT
    assert _merged_settings({}, {"setup_completed": True}, may_set_tier=True) == {}


def test_only_a_super_admin_changes_the_tier() -> None:
    assert _merged_settings(CURRENT, {"tier": "unlimited"}, may_set_tier=False) == CURRENT
    assert _merged_settings(CURRENT, {"tier": "enterprise"}, may_set_tier=True)["tier"] == (
        "enterprise"
    )


def test_a_key_sent_as_null_is_removed() -> None:
    merged = _merged_settings(CURRENT, {"plan": None}, may_set_tier=True)
    assert "plan" not in merged and merged["tier"] == "professional"


def test_the_stored_settings_are_not_mutated() -> None:
    current = dict(CURRENT)
    _merged_settings(current, {"plan": "z"}, may_set_tier=True)
    assert current == CURRENT
