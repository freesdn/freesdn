# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN Storage — health rollup (single source of truth).

Pure, dependency-light summary of a TrueNAS appliance's health from its pools,
active alerts, and disk temperatures. Shared by the ``storage.health`` Fabric
read operation and the ``storage.poll_health`` monitoring task so the catalog
read and the emitted ``storage.*`` events agree on what "degraded" means.
"""

from __future__ import annotations

import hashlib
from typing import Any

# ZFS pool status classification; every other word but ONLINE is a warning.
_POOL_ERROR = {"FAULTED", "OFFLINE", "REMOVED", "UNAVAIL"}

#: TrueNAS's alert levels from ERROR up. One set for the Storage page, ``storage.health``
#: and the monitor's events: each had its own, none knew EMERGENCY (the highest), and an
#: ALERT was critical on the page and sent no event.
CRITICAL_ALERT_LEVELS = frozenset({"ERROR", "CRITICAL", "ALERT", "EMERGENCY"})

_ORDER = {"ok": 0, "unknown": 1, "warning": 2, "error": 3}

#: The reasons (``status_code``) that only say a rebuild, or the check after one, is under
#: way. TrueNAS's py-libzfs calls a pool healthy for OK, RESILVERING and three notes about
#: features, and unhealthy for every other reason, the other two here included. A scrub
#: has no reason of its own: a pool that is unhealthy during one has another.
_REBUILDING = frozenset({"RESILVERING", "REBUILDING", "REBUILD_SCRUB"})


def _worse(a: str, b: str) -> str:
    return a if _ORDER.get(a, 0) >= _ORDER.get(b, 0) else b


def pool_state(status: Any, healthy: Any = None) -> str:
    """``ok``, ``warning`` or ``error`` for a pool's ZFS status word and TrueNAS's own
    ``healthy`` flag (None: the vendor has none).

    Only an ONLINE pool the appliance does not call unhealthy is ok: a word not listed
    here (SUSPENDED, UNKNOWN) and an ONLINE pool with ``healthy`` false read as ok (E512).
    """
    word = str(status or "").upper()
    if word in _POOL_ERROR:
        return "error"
    return "ok" if word == "ONLINE" and healthy is not False else "warning"


def with_alerts_read(status: str, alerts: Any) -> tuple[str, str | None]:
    """``status``, or ``unknown`` and why when the appliance did not give its alerts
    (None) and nothing else is wrong: a failing disk shows there first, on a pool that is
    still ONLINE. Such an appliance read as ok (E265)."""
    if alerts is None and status == "ok":
        return "unknown", (
            "The appliance did not give its alerts, so FreeSDN cannot tell whether one is active"
        )
    return status, None


def _being_rebuilt(pool: Any) -> bool:
    """Whether an ONLINE pool reads as unhealthy for a rebuild that is under way. An
    appliance that does not say why (``status_code``) is taken at its running resilver;
    the other scan, a scrub, makes no pool unhealthy."""
    if str(getattr(pool, "status", "") or "").upper() != "ONLINE":
        return False
    why = str(getattr(pool, "status_code", "") or "").upper()
    if why:
        return why in _REBUILDING
    scan = getattr(pool, "scan", None)
    return isinstance(scan, dict) and (
        str(scan.get("function") or "").upper(),
        str(scan.get("state") or "").upper(),
    ) == ("RESILVER", "SCANNING")


def is_critical_alert(alert: Any) -> bool:
    return str((alert or {}).get("level", "")).upper() in CRITICAL_ALERT_LEVELS


def _alert_id(alert: dict[str, Any]) -> str:
    """What stays the same about an alert while it is active: its class and when it was
    raised (its text where the appliance gives no time)."""
    since = alert.get("at_ms")
    text = f"{alert.get('klass')}|{since if since is not None else alert.get('message')}"
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def pool_space(pool: Any, datasets: list[Any]) -> tuple[int, int, int]:
    """A pool's size, used and free bytes as its data sees them.

    ``pool.query`` gives the raw numbers of the disks, on a RAIDZ pool with the parity
    in them: three 4 TB disks in RAIDZ1 read as 12 TB, with 12 TB free (E900). The pool's
    root dataset, which has the pool's name, gives what can be stored. The raw numbers
    stand when it was not read.
    """
    root = next((d.usage for d in datasets if d.name == pool.name), None)
    if root is None or root.used_bytes + root.available_bytes <= 0:
        return pool.usage.size, pool.usage.allocated, pool.usage.free
    return root.used_bytes + root.available_bytes, root.used_bytes, root.available_bytes


def summarize_health(
    pools: list[Any],
    alerts: list[dict[str, Any]] | None,
    disk_temps: dict[str, Any] | None,
    *,
    capacity_warn_pct: float = 85.0,
) -> dict[str, Any]:
    """Roll up appliance health to a normalized dict.

    Returns ``{status, status_reason, pools[], degraded_pools[], rebuilding_pools[],
    over_capacity_pools[], critical_alerts, critical_alert_ids, max_temp_c}`` where
    ``status`` is ``ok|unknown|warning|error``. ``rebuilding_pools`` are those of the
    degraded ones that only a rebuild under way makes unhealthy. ``alerts`` None: the
    appliance did not give them; there is no ``critical_alert_ids`` then, the count says
    nothing, and an appliance with nothing else wrong is ``unknown`` (``status_reason``).
    """
    overall = "ok"
    pool_rows: list[dict[str, Any]] = []
    degraded: list[str] = []
    rebuilding: list[str] = []
    over_cap: list[str] = []

    for p in pools or []:
        name = getattr(p, "name", None)
        st = str(getattr(p, "status", "") or "").upper()
        usage = getattr(p, "usage", None)
        size = int(getattr(usage, "size", 0) or 0)
        alloc = int(getattr(usage, "allocated", 0) or 0)
        cap = round(alloc / size * 100, 1) if size > 0 else 0.0
        pool_rows.append({"name": name, "status": st or None, "capacity_pct": cap})
        state = pool_state(st, getattr(p, "healthy", None))
        if state != "ok":
            if name:
                degraded.append(name)
                if _being_rebuilt(p):
                    rebuilding.append(name)
            overall = _worse(overall, state)
        if cap >= capacity_warn_pct and name:
            over_cap.append(name)
            overall = _worse(overall, "warning")

    critical = [a for a in alerts or [] if is_critical_alert(a)]
    if critical:
        overall = _worse(overall, "warning")

    overall, why = with_alerts_read(overall, alerts)

    temps = [float(v) for v in (disk_temps or {}).values() if isinstance(v, (int, float))]
    return {
        "status": overall,
        "status_reason": why,
        "pools": pool_rows,
        "degraded_pools": degraded,
        "rebuilding_pools": rebuilding,
        "over_capacity_pools": over_cap,
        "critical_alerts": len(critical),
        **({} if alerts is None else {"critical_alert_ids": [_alert_id(a) for a in critical]}),
        "max_temp_c": max(temps) if temps else None,
    }
