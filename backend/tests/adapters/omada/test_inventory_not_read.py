# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An Omada inventory that could not be read is a failure, not an empty network (E231).

A failed read of the sites or of a site's devices was logged and answered with an empty
list. Discovery reported success with no devices, and the status pass wrote "unknown" over
every device of the controller.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.omada.adapter import OmadaAdapter


class _Client:
    """Two sites with one switch each; ``down`` are the reads that fail."""

    def __init__(self, *down: str) -> None:
        self.down = set(down)

    async def get_sites(self) -> list[dict[str, Any]]:
        if "sites" in self.down:
            raise TimeoutError("the controller did not answer")
        return [{"siteId": "s1", "name": "HQ"}, {"siteId": "s2", "name": "Branch"}]

    async def get_devices(self, site_id: str) -> list[dict[str, Any]]:
        if site_id in self.down:
            raise TimeoutError("the site did not answer")
        return [
            {
                "mac": f"AA-BB-CC-00-00-0{site_id[1]}",
                "name": f"sw-{site_id}",
                "type": "switch",
                "status": 1,
                "serialNumber": f"SN-{site_id}",
            }
        ]


def _adapter(*down: str) -> OmadaAdapter:
    adapter = OmadaAdapter("192.0.2.50", "reader", "x")
    adapter._client = _Client(*down)  # type: ignore[assignment]
    return adapter


@pytest.mark.parametrize("down", [("sites",), ("s1", "s2")])
async def test_a_discovery_that_read_nothing_fails(down: tuple[str, ...]) -> None:
    with pytest.raises(TimeoutError):
        await _adapter(*down).discover_devices()


async def test_one_site_that_fails_leaves_the_others_devices() -> None:
    found = await _adapter("s2").discover_devices()
    assert [d.name for d in found] == ["sw-s1"]


async def test_the_status_of_a_device_that_was_not_read_is_left_out() -> None:
    """The device may be on the site that did not answer: "unknown" for it was a guess."""
    here, there = "AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"

    statuses = await _adapter("s2").get_device_statuses([here, there])

    assert statuses[here]["status"] == "online"
    assert there not in statuses


async def test_a_status_pass_that_read_nothing_fails() -> None:
    with pytest.raises(TimeoutError):
        await _adapter("sites").get_device_statuses(["AA:BB:CC:00:00:01"])


async def test_a_single_status_that_was_not_read_fails() -> None:
    with pytest.raises(TimeoutError):
        await _adapter("s2").get_device_status("AA:BB:CC:00:00:02")


async def test_a_device_the_controller_does_not_list_is_still_unknown() -> None:
    adapter = _adapter()
    assert await adapter.get_device_status("AA:BB:CC:00:00:09") == {"status": "unknown"}
    assert await adapter.get_device_info("AA:BB:CC:00:00:09") is None
