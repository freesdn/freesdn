# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a request sent, masked in a device's error always, and in its answer only when
it is long enough that no name holds it."""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.exceptions import AdapterError
from app.adapters.sent_secrets import without_sent_secrets
from app.core.redaction import REDACTED_MARK

KEY = "aGVsbG9Xb3JsZFByaXZhdGVLZXlCYXNlNjQrLz0x"


async def _answer(value: Any) -> Any:
    return value


async def _raises(text: str) -> Any:
    raise AdapterError(text, adapter_id="test")


async def test_an_answer_keeps_a_password_that_is_part_of_a_name() -> None:
    """A pfSense Basic password inside an alias name: masked, the alias read as gone,
    and a removal deleted nothing and said done."""
    listing = {"data": [{"name": "aliaspass_hosts", "descr": "s2s-aliaspass"}]}

    answer = await without_sent_secrets(_answer(listing), frozenset({"aliaspass"}), "pfSense")

    assert answer == listing


async def test_an_answer_never_keeps_a_long_key() -> None:
    answer = await without_sent_secrets(
        _answer({"id": 3, "note": f"took {KEY}"}), frozenset({KEY, "aliaspass"}), "pfSense"
    )

    assert answer == {"id": 3, "note": f"took {REDACTED_MARK}"}


@pytest.mark.parametrize(
    ("secret", "shown"),
    [
        pytest.param(KEY, f"bad key {REDACTED_MARK}", id="long"),
        pytest.param("x7q", "pfSense's answer is not shown", id="short"),
    ],
)
async def test_an_error_never_keeps_a_secret_of_any_length(secret: str, shown: str) -> None:
    with pytest.raises(AdapterError) as raised:
        await without_sent_secrets(_raises(f"bad key {secret}"), frozenset({secret}), "pfSense")

    assert secret not in f"{raised.value} {raised.value.message} {raised.value.args}"
    assert shown in raised.value.message
    assert "did not take" not in raised.value.message
