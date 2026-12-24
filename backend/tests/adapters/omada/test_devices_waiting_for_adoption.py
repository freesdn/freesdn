# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An Omada device that is not adopted yet is stored as that (E583).

Its controller lists it with ``statusCategory`` 2, "pending". FreeSDN stored "degraded", so
a new access point looked like a broken one, and its status said nothing of the adoption.
"""

from __future__ import annotations

import pytest

from app.adapters.omada.adapter import OmadaAdapter, _resolve_device_status
from app.models.devices import normalize_device_status


@pytest.mark.parametrize(
    ("status", "category", "word"),
    [
        (20, 2, "adopting"),
        (22, 2, "adopting"),
        (24, 2, "adoption_failed"),
        (25, 2, "adoption_failed"),
        (26, 2, "adopting"),
        (None, 2, "adopting"),
        (14, 1, "online"),
        (0, 0, "offline"),
    ],
)
def test_the_word_for_what_the_controller_says(
    status: int | None, category: int, word: str
) -> None:
    """E583: in FreeSDN's own words, as the device's row takes them."""
    said = _resolve_device_status({"status": status, "statusCategory": category})

    assert (said, str(normalize_device_status(said))) == (word, word)


@pytest.mark.parametrize(
    ("raw", "waits", "may_wait"),
    [
        ({"status": 20, "statusCategory": 2}, True, None),
        ({"status": 21, "statusCategory": 2}, True, None),
        ({"status": 2}, None, True),  # an older controller's "pending"
        ({"statusCategory": 2}, None, True),
        ({"status": 22, "statusCategory": 2}, None, None),
        ({"status": 26, "statusCategory": 2}, None, None),
        ({"status": 14, "statusCategory": 1}, None, None),
        ({"status": 1}, None, None),
        ({"status": 0}, None, None),
    ],
)
def test_the_status_says_whether_a_device_waits(
    raw: dict[str, int], waits: bool | None, may_wait: bool | None
) -> None:
    """E833: of a device on an older controller it said nothing. That one has one number for
    all that is pending, so it is not known whether the device is being adopted now."""
    adapter = OmadaAdapter(host="192.0.2.1", username="u", password="p")
    device = adapter._normalize_to_discovered({"mac": "02-00-00-00-00-01", "type": "ap", **raw})

    said = adapter._status_of(device)

    assert (said.get("waits_for_adoption"), said.get("may_wait_for_adoption")) == (waits, may_wait)
