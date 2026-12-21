# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense gateway health in the shape FreeSDN's gateway health view reads.

pfREST v2 spreads it over three reads: ``/status/gateways`` (the dpinger
monitor: status, substatus, loss, delay, stddev, monitor address),
``/routing/gateways`` (the configured gateways: interface and gateway address)
and ``/routing/gateway/default`` (``defaultgw4`` / ``defaultgw6``). A gateway
pfSense made by itself (``WAN_DHCP``) is monitored but not configured, so it
keeps only what the monitor says. A missing measurement stays missing, never 0.
"""

from __future__ import annotations

import math
from typing import Any

# The monitor's status, and its substatus while the gateway is still up.
_STATES = {
    "online": "online",
    "down": "offline",
    "force_down": "offline",
    "offline": "offline",
    "pending": "pending",
    "unknown": "unknown",
    "loss": "loss",
    "highloss": "loss",
    "delay": "delay",
    "highdelay": "delay",
}
_DEGRADED = {"loss": "loss", "highloss": "loss", "delay": "delay", "highdelay": "delay"}


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("Invalid gateway field")
    return str(value).strip()


def _name(row: Any) -> str:
    if not isinstance(row, dict):
        raise ValueError("Invalid gateway row")
    name = row.get("name")
    if not isinstance(name, str) or not name.strip() or name != name.strip():
        raise ValueError("Ambiguous gateway identity")
    return name


def _measurement(value: Any, *, maximum: float | None = None) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("Invalid gateway measurement")
    raw: Any = value
    if isinstance(value, str):
        raw = value.strip()
        for unit in ("ms", "%"):
            raw = raw.removesuffix(unit).strip()
    number = float(raw)
    if not math.isfinite(number) or number < 0 or (maximum is not None and number > maximum):
        raise ValueError("Invalid gateway measurement")
    return number


def _state(status: str, substatus: str, measured: bool) -> str:
    if status in ("online", "none"):
        degraded = _DEGRADED.get(substatus)
        if degraded:
            return degraded
        # "none" with samples is a monitored gateway with no alarm; without
        # samples nothing watches it.
        return "online" if status == "online" or measured else "none"
    return _STATES.get(status, "unknown")


def _defaults(default: Any) -> set[str]:
    if not isinstance(default, dict):
        raise ValueError("Default gateway is unavailable")
    names = set()
    for key in ("defaultgw4", "defaultgw6"):
        name = _text(default.get(key))
        # "" is automatic and "-" is none: neither names a gateway.
        if name and name != "-":
            names.add(name)
    return names


def gateway_health(status_rows: Any, routing_rows: Any, default: Any) -> dict[str, Any]:
    """``{"gateways": [...], "count": n}`` from the three pfREST answers."""
    if not isinstance(status_rows, list) or not isinstance(routing_rows, list):
        raise ValueError("Gateway status is unavailable")
    configured: dict[str, dict[str, str]] = {}
    for row in routing_rows:
        name = _name(row)
        if name in configured:
            raise ValueError("Ambiguous gateway identity")
        configured[name] = {
            "interface": _text(row.get("interface")),
            "address": _text(row.get("gateway")),
        }
    defaults = _defaults(default)
    gateways: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in status_rows:
        name = _name(row)
        if name in seen:
            raise ValueError("Ambiguous gateway identity")
        seen.add(name)
        status = _text(row.get("status")).lower()
        if not status:
            raise ValueError("Gateway monitor state is unavailable")
        substatus = _text(row.get("substatus")).lower()
        values = {
            "loss_pct": _measurement(row.get("loss"), maximum=100),
            "delay_ms": _measurement(row.get("delay")),
            "stddev_ms": _measurement(row.get("stddev")),
        }
        gateway: dict[str, Any] = {"name": name, **configured.get(name, {})}
        monitor = _text(row.get("monitorip"))
        if monitor and monitor != "none":
            gateway["monitor_ip"] = monitor
        gateway["status"] = _state(status, substatus, any(v is not None for v in values.values()))
        gateway["status_text"] = status if substatus in ("", "none") else f"{status} ({substatus})"
        if defaults:
            gateway["default_gateway"] = name in defaults
        gateway.update(values)
        gateways.append(gateway)
    return {"gateways": gateways, "count": len(gateways)}
