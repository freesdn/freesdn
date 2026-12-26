# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""PoE values in the metadata of a device or a port, whichever way they are spelled.

A controller sync stores FreeSDN's own names (``poe_supported``,
``poe_budget_watts``); the PoE page stores what an operator set under the
controller's names (``poeMode``, ``poePowerLimit``), and so did older syncs. A
reader that knew one spelling showed no PoE port and a budget of 0 for a switch
that has both.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from fastapi import HTTPException

#: The names a value is stored under. What the PoE page saved comes first for the
#: mode and the limit: the next sync replaces the port's metadata with the switch's.
_NAMES: dict[str, tuple[str, ...]] = {
    "supported": ("poe_supported", "poeSupported"),
    "mode": ("poeMode", "poe_mode"),
    "power_limit": ("poePowerLimit", "poe_max_power"),
    "fault": ("poe_fault", "poeFault"),
    "voltage": ("poe_voltage", "poeVoltage"),
    "current": ("poe_current", "poeCurrent"),
    "budget": (
        "poe_budget_watts",
        "poeBudget",
        "poe_total_power",
        "poeTotalPower",
        "poe_budget",
    ),
}


def poe_value(metadata: dict[str, Any] | None, name: str) -> Any:
    """The stored PoE value ``name``, or None. A zero or empty value does not hide one
    stored under another spelling."""
    meta = metadata or {}
    return next((meta[key] for key in _NAMES[name] if meta.get(key)), None)


def poe_power_draw(port: Any) -> float | None:
    """What a port gives in watts, or None when that was not read. The sync leaves the
    column empty for a 0, and the port's metadata has it."""
    if port.poe_power_watts is not None:
        return float(port.poe_power_watts)
    draw: float | None = (port.port_metadata or {}).get("poe_power")
    return draw


def poe_power_used(poe_ports: Iterable[Any]) -> float | None:
    """What the PoE ports of a switch take together, or None when no port's draw was read."""
    draws = [
        draw if p.is_poe_enabled else 0.0
        for p in poe_ports
        if (draw := poe_power_draw(p)) is not None
    ]
    return sum(draws) if draws else None


def refuse_unwritable_poe(
    port: Any, *, mode: str | None, power_limit: float | None, priority: int | None = None
) -> None:
    """501 when a request changes a port's PoE mode, power limit or priority.

    FreeSDN can switch a port's PoE on and off. The mode went out as text where Omada's
    modes are numbers for off and on, the limit under a name nothing reads, the priority
    nowhere, and all three were shown as saved (E460). The dialogs send them with every
    save, so what they start with, or were shown, is not a change.
    """
    meta = port.port_metadata or {}
    asked = {
        "mode": mode not in (None, "auto", poe_value(meta, "mode")),
        "power limit": power_limit not in (None, 30, poe_value(meta, "power_limit")),
        "priority": priority not in (None, 3, meta.get("poePriority")),
    }
    if names := [name for name, changed in asked.items() if changed]:
        raise HTTPException(
            501,
            detail=(
                f"FreeSDN can switch PoE on and off on a port, but cannot write its PoE "
                f"{' or '.join(names)}. Nothing was sent. Set it on the controller."
            ),
        )


def is_poe_port(port: Any) -> bool:
    """True for a port that gives PoE, or can: its switch says so."""
    return bool(port.is_poe_enabled or poe_value(port.port_metadata, "supported"))
