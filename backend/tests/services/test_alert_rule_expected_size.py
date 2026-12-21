# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An edit's ``expected`` is held to the cap of each field it mirrors (gate 04
follow-up): it was capped as a whole at the size of one field, so a conditions object
near its cap plus the rule type answered 422, and the rule could not be edited."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from app.schemas.alert_rules import _JSONB_MAX_BYTES, AlertRuleUpdate


def _conditions(size: int) -> dict[str, str]:
    """A conditions object of exactly ``size`` bytes as the server measures it."""
    pad = size - len(json.dumps({"note": ""}).encode("utf-8"))
    out = {"note": "x" * pad}
    assert len(json.dumps(out).encode("utf-8")) == size
    return out


def test_conditions_at_their_cap_can_be_expected_with_the_rule_type() -> None:
    near = _conditions(_JSONB_MAX_BYTES)
    edit = AlertRuleUpdate.model_validate(
        {
            "conditions": near,
            "expected": {"conditions": near, "rule_type": "threshold", "name": "lobby"},
        }
    )
    assert edit.expected == {"conditions": near, "rule_type": "threshold", "name": "lobby"}


def test_one_expected_value_past_the_cap_is_still_refused() -> None:
    with pytest.raises(ValidationError) as refused:
        AlertRuleUpdate.model_validate(
            {"expected": {"conditions": _conditions(_JSONB_MAX_BYTES + 1)}}
        )
    assert "expected.conditions exceeds" in str(refused.value)
