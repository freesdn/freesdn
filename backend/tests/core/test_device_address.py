# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The parts of a host that was typed as an address (E553).

What the pages do with them: ``tests/api/test_controller_host_address.py``.
"""

from __future__ import annotations

import pytest

from app.core.device_address import Address, saved_address, split_address


@pytest.mark.parametrize(
    ("typed", "parts"),
    [
        ("10.0.0.5", Address("10.0.0.5")),
        ("fd00::5", Address("fd00::5")),
        ("[fd00::5]:8443", Address("fd00::5", 8443)),
        ("nas.lan:8443", Address("nas.lan", 8443)),
        ("HTTPS://nas.lan/", Address("nas.lan", None, True)),
        ("http://nas.lan:8080", Address("nas.lan", 8080, False)),
    ],
)
def test_the_parts_of_an_address(typed: str, parts: Address) -> None:
    """E553."""
    assert split_address(typed) == parts


@pytest.mark.parametrize("typed", ["https://nas.lan:0", "nas.lan:99999", "https://nas.lan:x"])
def test_a_port_that_is_none_is_refused(typed: str) -> None:
    """E553."""
    with pytest.raises(ValueError, match="port"):
        saved_address("truenas", typed)
