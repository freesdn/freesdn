# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""R24: a notification delivery's recorded retry (``retry_payload``, G11-1) kept the
address it sends to as it was opened from the rule's settings, a webhook URL that is its
own credential included, so a database dump or backup carried it even where those
settings are sealed. It is kept sealed with the field key and opened where the sweep
rebuilds the retry; a retry recorded before (plain) is still sent."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet

from app.core.channel_secrets import is_sealed, open_value, seal_value
from app.tasks import notification_retry as retry

HOOK = "https://hooks.example.invalid/services/T01/B02/r24-retry"


def _values(**changes: Any) -> dict[str, Any]:
    return {
        "provider_id": None,
        "recipient": HOOK,
        "body": "CPU above 90% for 5 minutes",
        "body_html": None,
        "max_retries": 5,
        "organization_id": None,
        **changes,
    }


def _row(payload: dict[str, Any]) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=None,
        channel="webhook",
        subject="CPU high on core-1",
        attempt=1,
        retry_payload=payload,
    )


def test_a_recorded_retry_keeps_its_address_sealed() -> None:
    payload = retry.retry_payload(**_values())

    assert is_sealed(payload["recipient"])
    assert "hooks.example.invalid" not in json.dumps(payload)
    assert open_value(payload["recipient"]) == HOOK
    assert {**payload, "recipient": HOOK} == _values(), "the rest is kept as it was"


@pytest.mark.parametrize("stored", ["sealed", "plain"])
def test_the_sweep_sends_a_lost_retry_to_the_opened_address(stored: str) -> None:
    """A retry recorded before the upgrade holds its address plain: still sent."""
    recipient = seal_value(HOOK) if stored == "sealed" else HOOK

    kwargs = retry._swept_kwargs(_row(_values(recipient=recipient)))

    assert kwargs is not None
    assert kwargs["recipient"] == HOOK
    assert kwargs["attempt"] == 2


def test_a_lost_retry_whose_address_this_key_cannot_open_is_not_rebuilt() -> None:
    foreign = "fernet:" + Fernet(Fernet.generate_key()).encrypt(b'"x"').decode()

    assert retry._swept_kwargs(_row(_values(recipient=foreign))) is None


def test_a_reopened_claim_keeps_the_address_sealed() -> None:
    payload = {**retry.retry_payload(**_values()), retry.CLAIMED: 2}
    row = SimpleNamespace(**{**vars(_row(payload)), "attempt": 2})

    reopened = retry._reopened(row)

    assert reopened["retry_payload"]["recipient"] == payload["recipient"]
    assert is_sealed(reopened["retry_payload"]["recipient"])
