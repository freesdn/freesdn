# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An alert rule edit clears only the fields a rule may leave empty (G05-9).

``PATCH {"conditions": null}`` was stored as JSON null and every later check of the
rule failed; a null for any other field the rule holds was
stored the same way or failed its save. Such an edit is now a 422; leaving a field out
keeps it, and the fields a rule may leave empty can still be cleared.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas.alert_rules import _CLEARABLE, AlertRuleUpdate

_HELD = sorted(set(AlertRuleUpdate.model_fields) - _CLEARABLE)


def test_every_field_is_held_or_clearable() -> None:
    assert "conditions" in _HELD and "notification_channels" in _HELD
    assert set(AlertRuleUpdate.model_fields) >= _CLEARABLE


@pytest.mark.parametrize("field", _HELD)
def test_a_null_for_a_value_the_rule_holds_is_refused(field: str) -> None:
    with pytest.raises(ValidationError) as refused:
        AlertRuleUpdate.model_validate({field: None})

    assert f"{field} cannot be null" in str(refused.value)


@pytest.mark.parametrize("field", sorted(_CLEARABLE))
def test_a_field_a_rule_may_leave_empty_is_cleared(field: str) -> None:
    edit = AlertRuleUpdate.model_validate({field: None})

    assert edit.model_dump(exclude_unset=True) == {field: None}


def test_a_field_left_out_is_kept() -> None:
    edit = AlertRuleUpdate.model_validate({"name": "renamed"})

    assert edit.model_dump(exclude_unset=True) == {"name": "renamed"}
