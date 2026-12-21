# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A drift seen again stays one open event.

The drift beat checks every site each 15 minutes, and each run stored a new event for
every drift it saw, so a VLAN that stayed missing collected a new open copy each run
(the lab FreeSDN held 8 for one VLAN, 2026-12-10). An event still open for the same
device, kind and resource now covers the drift; one that was resolved does not (the
query asks for open events only).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.modules.gateway.models import DriftEvent, DriftSeverity, DriftType
from app.modules.gateway.services.drift_service import DriftService


class _Result:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def all(self) -> list[Any]:
        return list(self._rows)


class _DB:
    def __init__(self, role_map: Any, open_events: list[Any]) -> None:
        self._results = [[role_map], open_events]
        self.added: list[Any] = []

    async def execute(self, _stmt: Any) -> _Result:
        return _Result(self._results.pop(0) if self._results else [])

    def add(self, row: Any) -> None:
        self.added.append(row)

    async def flush(self) -> None:
        return None


SITE, BRAIN = uuid4(), uuid4()
VLAN_ID, SCOPE_ID = uuid4(), uuid4()


def _missing(resource_type: str, resource_id, message: str) -> DriftEvent:
    return DriftEvent(
        organization_id=uuid4(),
        site_id=SITE,
        device_id=BRAIN,
        drift_type=DriftType.RESOURCE_MISSING,
        resource_type=resource_type,
        resource_id=resource_id,
        severity=DriftSeverity.WARNING,
        message=message,
    )


def _suppression(interface: str) -> DriftEvent:
    return DriftEvent(
        organization_id=uuid4(),
        site_id=SITE,
        device_id=BRAIN,
        drift_type=DriftType.SUPPRESSION_VIOLATED,
        resource_type="dhcp",
        severity=DriftSeverity.WARNING,
        message=f"DHCP still active on {interface} despite suppression rule",
    )


def _open(event: DriftEvent) -> SimpleNamespace:
    """An open event as the database returns it: drift_type as its stored string."""
    return SimpleNamespace(
        device_id=event.device_id,
        drift_type=str(event.drift_type),
        resource_type=event.resource_type,
        resource_id=event.resource_id,
        message=event.message,
    )


@pytest.fixture
def seen(monkeypatch):
    found: list[DriftEvent] = []

    async def check(_self, _role_map):
        return list(found)

    async def nothing(_self, _role_map):
        return []

    async def no_sweep(_self, *, site_id=None):
        return 0

    monkeypatch.setattr(DriftService, "close_obsolete_events", no_sweep)
    monkeypatch.setattr(DriftService, "_check_brain_vlans", check)
    for name in ("_check_brain_dhcp", "_check_brain_dns", "_check_suppressions"):
        monkeypatch.setattr(DriftService, name, nothing)
    return found


def _role_map() -> SimpleNamespace:
    return SimpleNamespace(site_id=SITE, organization_id=uuid4(), assignments=[])


async def test_a_vlan_still_missing_is_not_stored_again(seen) -> None:
    seen.append(_missing("vlan", VLAN_ID, "VLAN 377 (fsdn-dist-377) missing on brain device"))
    db = _DB(_role_map(), [_open(seen[0])])
    assert await DriftService(db).check_site(SITE) == []
    assert db.added == []


async def test_a_new_drift_beside_an_open_one_is_stored(seen) -> None:
    old = _missing("vlan", VLAN_ID, "VLAN 377 (fsdn-dist-377) missing on brain device")
    scope = _missing("dhcp_scope", SCOPE_ID, "DHCP scope for vlan377 missing on brain device")
    seen.extend([old, scope])
    db = _DB(_role_map(), [_open(old)])
    assert await DriftService(db).check_site(SITE) == [scope]
    assert db.added == [scope]


async def test_the_same_drift_twice_in_one_run_is_one_event(seen) -> None:
    seen.extend([_suppression("opt1"), _suppression("opt1"), _suppression("lan")])
    db = _DB(_role_map(), [])
    stored = await DriftService(db).check_site(SITE)
    assert [e.message for e in stored] == [
        "DHCP still active on opt1 despite suppression rule",
        "DHCP still active on lan despite suppression rule",
    ]


async def test_a_drift_with_no_resource_is_known_by_its_message(seen) -> None:
    seen.extend([_suppression("opt1"), _suppression("lan")])
    db = _DB(_role_map(), [_open(_suppression("opt1"))])
    [stored] = await DriftService(db).check_site(SITE)
    assert stored.message == "DHCP still active on lan despite suppression rule"
