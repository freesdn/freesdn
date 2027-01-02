# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A hidden adapter is kept in the code and offered nowhere.

UniFi Protect is off the list for 27.01 until there is real gear to record it on (project
decision, 2026-12-15): discovery does not list, detail or match its driver, the setup
wizard does not offer it, and the maturity list has no badge for it. The registry still
loads it.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.adapters.maturity import ADAPTER_MATURITY, HIDDEN_ADAPTERS
from app.adapters.registry import get_adapter_registry
from app.api.v1.endpoints.adapters import get_adapter_maturity
from app.api.v1.endpoints.discovery import (
    _auto_pick_driver,
    _score_drivers,
    get_driver_details,
    list_drivers,
)
from app.setup.service import SetupService


def test_unifi_protect_is_hidden_and_its_code_kept() -> None:
    assert "unifi_protect" in HIDDEN_ADAPTERS
    assert "unifi_protect" in get_adapter_registry().list_adapters()
    assert "unifi_protect" in ADAPTER_MATURITY


async def test_discovery_does_not_list_or_detail_its_driver() -> None:
    drivers = await list_drivers(current_user=SimpleNamespace())
    assert not [d for d in drivers if d.adapter_type in HIDDEN_ADAPTERS]

    with pytest.raises(HTTPException) as missing:
        await get_driver_details("unifi_protect", current_user=SimpleNamespace())
    assert missing.value.status_code == 404


def test_discovery_never_matches_a_host_to_it() -> None:
    host = {
        "vendor": "Ubiquiti",
        "device_type": "camera",
        "open_ports": [7443, 7447],
        "fingerprint_data": {"vendor": "Ubiquiti"},
    }
    assert "unifi_protect" not in [m["driver_id"] for m in _score_drivers(**host)]
    assert _auto_pick_driver(**host) == "generic"


def test_the_setup_wizard_does_not_offer_it() -> None:
    offered = SetupService.__new__(SetupService).get_available_controller_types()
    assert offered and not [t for t in offered if t.adapter_id in HIDDEN_ADAPTERS]
    # From the registry, not the one-entry fallback the wizard keeps for a broken registry.
    assert {"opnsense", "unifi", "proxmox"} <= {t.adapter_id for t in offered}


async def test_the_maturity_list_has_no_badge_for_it() -> None:
    badges = await get_adapter_maturity(current_user=SimpleNamespace())
    assert "omada" in badges and not set(badges) & HIDDEN_ADAPTERS
