# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An Omada device that is not adopted yet is stored as that (E583).

Its controller lists it with ``statusCategory`` 2, "pending". FreeSDN stored "degraded", so
a new access point looked like a broken one, and its status said nothing of the adoption.
"""

from __future__ import annotations

import pytest

from app.adapters.omada.adapter import _resolve_device_status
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
