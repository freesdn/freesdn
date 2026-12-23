# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A controller's sync interval is shown as it applies (E560).

The scheduled sync keeps a floor of 600 seconds. An interval of 300, which was also the
default, was saved and shown while the controller was synced every 600.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.core.config import settings
from app.schemas.core import ControllerCreate, ControllerResponse, ControllerUpdate


@pytest.fixture(autouse=True)
def floor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "CONTROLLER_SYNC_MIN_INTERVAL_SECONDS", 600)


def _create(**fields: Any) -> ControllerCreate:
    return ControllerCreate(
        name="c",
        controller_type="omada",
        host="192.0.2.1",
        port=8043,
        username="reader",
        password="x",
        site_id=uuid4(),
        **fields,
    )


@pytest.mark.parametrize(("asked", "applies"), [(60, 600), (300, 600), (600, 600), (3600, 3600)])
def test_an_interval_is_saved_as_it_applies(asked: int, applies: int) -> None:
    """E560: raised to the floor, not refused: clients send the old default of 300."""
    assert _create(sync_interval_seconds=asked).sync_interval_seconds == applies
    assert ControllerUpdate(sync_interval_seconds=asked).sync_interval_seconds == applies


def test_the_default_is_what_applies() -> None:
    """E560: a controller made without an interval read 300."""
    assert _create().sync_interval_seconds == 600


def test_an_update_without_an_interval_changes_none() -> None:
    assert "sync_interval_seconds" not in ControllerUpdate(name="x").model_dump(exclude_unset=True)


def test_a_controller_saved_before_is_shown_as_it_is_synced() -> None:
    """E560: the row keeps its 300 and stays readable."""
    now = datetime.now(UTC)
    row = SimpleNamespace(**dict.fromkeys(ControllerResponse.model_fields))
    vars(row).update(
        id=uuid4(),
        site_id=uuid4(),
        name="c",
        controller_type="omada",
        host="192.0.2.1",
        port=8043,
        use_ssl=True,
        verify_ssl=True,
        status="connected",
        device_count=0,
        online_device_count=0,
        unknown_device_count=0,
        config={},
        sync_enabled=True,
        sync_interval_seconds=300,
        is_active=True,
        connection_mode="local",
        site_mappings={},
        created_at=now,
        updated_at=now,
    )

    assert ControllerResponse.model_validate(row).sync_interval_seconds == 600
