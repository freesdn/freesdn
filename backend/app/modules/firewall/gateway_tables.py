# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""One row shape per gateway table, whatever the vendor's adapter hands over.

OPNsense and OpenWrt return ``{"aliases": [...], "count": n}``-style envelopes;
pfSense and MikroTik mostly return the device's own list (pfSense REST API v2
rows, RouterOS rows), and OPNsense's NDP read is its ``getNdp`` list. The gateway
service used to read only the envelope key, so every list came back as an empty
table. These helpers accept both, and fill the field names the gateway pages read
from the vendor's names (``descr`` for ``description`` everywhere; per-table
fallbacks below). Every other field of a row is kept.
"""

from __future__ import annotations

from typing import Any

from app.adapters.pfsense.refs import row_ref

# Page field <- vendor fields, per table (pfSense REST API v2 names; OPNsense's
# source NAT search rows and normalized port forwards carry ``source_net`` /
# ``destination_net``, which the NAT tab showed as "any").
_FALLBACKS: dict[str, dict[str, tuple[str, ...]]] = {
    "aliases": {"content": ("address",)},
    "nat_rules": {"source": ("source_net",), "destination": ("destination_net",)},
    "port_forwards": {"source": ("source_net",)},
    "vlans": {"device": ("vlanif",), "parent": ("if",), "priority": ("pcp",)},
}


def _first(row: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return value
    return ""


def _table(data: Any, *keys: str) -> list[dict[str, Any]]:
    rows = data
    if isinstance(data, dict):
        rows = next((data[key] for key in keys if isinstance(data.get(key), list)), [])
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict)]


#: pfSense's counters of an interface under the names the interfaces table reads.
_INTERFACE_COUNTERS = {
    "rx_bytes": "inbytes",
    "tx_bytes": "outbytes",
    "rx_packets": "inpkts",
    "tx_packets": "outpkts",
    "rx_errors": "inerrs",
    "tx_errors": "outerrs",
    "collisions": "collisions",
}


def with_interface_state(rows: Any, data: Any) -> Any:
    """``get_interfaces``' rows with what pfSense says of them in a second list.

    pfSense's ``/interfaces`` is the configuration (``id``, ``if``, ``descr``); the
    state, MAC address and counters are in ``/status/interfaces`` (``statistics`` here,
    whose ``name`` is the interface's ``id``). Nobody joined the two, so each of its
    interfaces was imported as down and without a name or MAC, and the live table had
    none of it (E530). An interface the second list leaves out has an unknown state. The
    other vendors have no such list, and their rows stay as they are."""
    if not isinstance(data, dict) or "statistics" not in data or not isinstance(rows, list):
        return rows
    seen = {str(stat.get("name")): stat for stat in _table(data["statistics"])}
    joined = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        stat = seen.get(str(row.get("id")), {})
        counters = {ours: stat[key] for ours, key in _INTERFACE_COUNTERS.items() if key in stat}
        joined.append(
            {
                **row,
                "name": _first(row, "name", "descr", "id"),
                "status": _first(stat, "status") or "unknown",
                "mac_address": _first(stat, "macaddr") or None,
                "mtu": _first(row, "mtu") or _first(stat, "mtu") or None,
                **counters,
                "statistics": counters,
            }
        )
    return joined


def table_rows(data: Any, key: str, *, vendor: Any = None) -> list[dict[str, Any]]:
    """The rows of table ``key``: from ``{key: [...]}``, an OPNsense search reply
    (``{"rows": [...]}``) or a bare list.

    pfSense rows get a stable ``uuid`` (``refs.row_ref``): their REST API v2 ``id``
    is a list position, and the gateway pages edit and delete by ``uuid || id``.
    """
    fallbacks = {"description": ("descr",), **_FALLBACKS.get(key, {})}
    pfsense = str(vendor or "").lower() == "pfsense"
    rows = []
    for row in _table(data, key, "rows"):
        filled = dict(row)
        for field, sources in fallbacks.items():
            if filled.get(field) in (None, ""):
                value = _first(row, *sources)
                if value != "":
                    filled[field] = value
        if pfsense and key == "port_forwards" and filled.get("enabled") is None:
            # pfSense says ``disabled``. Without this the edit dialog took a port forward
            # that is off for one that is on, and saving it switched it on (E111).
            filled["enabled"] = not row.get("disabled")
        if pfsense and not filled.get("uuid"):
            ref = row_ref(key, row)
            if ref is not None:
                filled["uuid"] = ref
        rows.append(filled)
    return rows


def pfsense_rule_refs(rules: list[Any]) -> list[Any]:
    """pfSense rules addressed by their ``tracker`` (the page's rule id). pfSense
    makes a tracker from the clock in seconds, so rules made in one second share
    it (two EasyRule rules on the lab's 2.8.1): those rows get ``rule_ref``, the
    tracker plus the fields that tell them apart, which the page sends instead."""
    counts: dict[Any, int] = {}
    for rule in rules:
        if isinstance(rule, dict) and rule.get("tracker") not in (None, ""):
            counts[str(rule["tracker"])] = counts.get(str(rule["tracker"]), 0) + 1
    out: list[Any] = []
    for rule in rules:
        if isinstance(rule, dict) and counts.get(str(rule.get("tracker")), 0) > 1:
            ref = row_ref("firewall_rules", rule)
            rule = {**rule, "rule_ref": ref} if ref else rule
        out.append(rule)
    return out


def table_count(data: Any, key: str) -> int:
    """The adapter's own count when it gives one (a paged total), else the rows."""
    if isinstance(data, dict) and type(data.get("count")) is int:
        return int(data["count"])
    return len(table_rows(data, key))


def _permanent(row: dict[str, Any]) -> bool:
    value = row.get("permanent")
    if isinstance(value, bool):
        return value
    if str(row.get("dynamic", "")).lower() == "false":  # MikroTik static entry
        return True
    return "permanent" in f"{row.get('type', '')} {row.get('expires', '')}".lower()


def arp_rows(data: Any) -> list[dict[str, Any]]:
    """ARP rows with ``ip_address``, ``mac_address``, ``hostname``, ``interface``."""
    return [
        {
            **row,
            "ip_address": _first(row, "ip_address", "ip", "address", "ipaddr"),
            "mac_address": _first(row, "mac_address", "mac", "mac-address", "macaddr"),
            "hostname": _first(row, "hostname", "host-name"),
            "interface": _first(row, "interface", "intf", "device"),
            "permanent": _permanent(row),
        }
        for row in _table(data, "arp_entries", "entries", "arp", "rows")
    ]


def ndp_rows(data: Any) -> list[dict[str, Any]]:
    """NDP rows with ``ipv6``, ``mac``, ``interface``, ``expire``."""
    return [
        {
            **row,
            "ipv6": _first(row, "ipv6", "ip", "ip_address", "address"),
            "mac": _first(row, "mac", "mac_address", "mac-address", "macaddr"),
            "interface": _first(row, "interface", "intf_description", "intf", "device"),
            "expire": _first(row, "expire", "expires"),
        }
        for row in _table(data, "ndp_entries", "entries", "ndp", "rows")
    ]
