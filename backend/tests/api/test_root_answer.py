# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E561: the root answer names the API docs only where they are on."""

from __future__ import annotations

import pytest

from app import main
from app.core.config import settings


@pytest.mark.parametrize(
    ("environment", "enabled", "docs"),
    [
        ("production", True, None),
        ("staging", True, None),
        ("development", True, "/api/v1/docs"),
        ("development", False, None),
    ],
)
async def test_the_docs_are_named_only_where_they_are(
    monkeypatch: pytest.MonkeyPatch, environment, enabled, docs
) -> None:
    monkeypatch.setattr(settings, "ENVIRONMENT", environment)
    monkeypatch.setattr(settings, "ENABLE_DOCS", enabled)
    monkeypatch.setattr(main, "app", main.create_application())
    assert (await main.root())["docs"] == docs
