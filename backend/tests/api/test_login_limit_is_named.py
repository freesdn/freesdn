# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A controller that takes no more logins for now is told as that (E1883).

The Storage page said "Storage controller communication error" in the minute in which a
TrueNAS had taken its 20 logins, and the pages of access points, switches and devices
"Controller error" for a UniFi console. The words were in the server's log only.
"""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.truenas.client import TrueNASLoginLimitError
from app.adapters.unifi.exceptions import UniFiRateLimitError
from app.api.v1.endpoints import controllers
from app.core.adapter_result import controller_unread
from app.core.login_backoff import LOGIN_LIMIT_WORDS

ENDPOINTS = Path(controllers.__file__).parent


class _Limited:
    """A controller that refuses the login as one too many."""

    async def __aenter__(self) -> None:
        raise TrueNASLoginLimitError

    async def __aexit__(self, *_: Any) -> None:
        return None


async def test_the_storage_page_names_it(monkeypatch: pytest.MonkeyPatch) -> None:
    ctrl = SimpleNamespace(id=uuid4(), type="truenas", name="nas", host="nas.lab")
    monkeypatch.setattr(
        controllers, "_get_controller_and_adapter", AsyncMock(return_value=(ctrl, _Limited()))
    )
    with pytest.raises(HTTPException) as answered:
        await controllers.get_controller_storage(ctrl.id, None, None)  # type: ignore[arg-type]
    assert answered.value.status_code == 429
    assert "TrueNAS takes only 20 logins in a minute" in answered.value.detail


def test_only_the_fixed_words_are_told() -> None:
    limited = controller_unread(
        UniFiRateLimitError(f"UniFi login to https://192.0.2.10: {LOGIN_LIMIT_WORDS}")
    )
    assert (limited.status_code, limited.detail) == (429, LOGIN_LIMIT_WORDS)
    other = controller_unread(RuntimeError("private text"), "Controller communication error")
    assert (other.status_code, other.detail) == (502, "Controller communication error")


def test_no_route_hides_it_behind_a_fixed_text() -> None:
    hidden = re.compile(r'detail="(?:Storage c|C)ontroller (?:communication )?error"')
    assert [
        f"{path.name}:{number}"
        for path in sorted(ENDPOINTS.glob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if hidden.search(line)
    ] == []
