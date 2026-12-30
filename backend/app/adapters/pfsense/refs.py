# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Stable row references for pfSense objects that REST API v2 numbers by position.

pfREST v2 gives aliases, host and domain overrides, DHCP static mappings, port
forwards and static routes an ``id`` that is their position in the list: it
shifts whenever an earlier object is removed, so it can not name a row between
a read and a later edit or delete. The gateway pages addressed pfSense rows by
that position. The client resolves these objects by their own fields instead
(``_resolve``); a row reference carries those fields from the table the
operator saw to the write, as one opaque, URL-safe string::

    pfref.<base64url of {"host": "nas", "domain": "lab.invalid"}>
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from typing import Any

PREFIX = "pfref."
_MAX_LEN = 1024

# The fields that identify a row, per gateway table (the client's lookup keys).
ROW_KEYS: dict[str, tuple[str, ...]] = {
    "aliases": ("name",),
    "overrides": ("host", "domain"),
    "domain_overrides": ("domain", "ip"),
    "static_mappings": ("mac", "parent_id"),
    # All that decides what a forward does: two that differ in their source or their
    # destination alone are two forwards, and each has to be addressable (E1600).
    "port_forwards": (
        "interface",
        "ipprotocol",
        "protocol",
        "source",
        "source_port",
        "destination",
        "destination_port",
        "target",
        "local_port",
    ),
    "routes": ("network", "gateway"),
    # A WireGuard peer by its tunnel and public key (a tunnel is its device,
    # ``tun_wg0``, which pfSense never renumbers).
    "wireguard_peers": ("tun", "publickey"),
    # A rule is addressed by its ``tracker``; only rules whose tracker another
    # rule shares get a reference (``rule_ref``), with the fields that tell them
    # apart (pfSense makes the tracker from the clock in seconds, so two EasyRule
    # rules made in one second share it; seen on the lab's 2.8.1).
    "firewall_rules": (
        "tracker",
        "interface",
        "type",
        "ipprotocol",
        "protocol",
        "source",
        "destination",
        "destination_port",
    ),
}
# What a reference to a port forward carried up to 27.01.0-beta.8: a change staged before the
# upgrade, and a page open since then, still have it. It has to fit one row, as any other.
_EARLIER_KEYS: dict[str, tuple[str, ...]] = {
    "port_forwards": ("interface", "protocol", "destination_port", "target", "local_port"),
}

_MAX_FIELDS = max(len(keys) for keys in ROW_KEYS.values())

# What a listed row carries beside the object itself: its place in the list, FreeSDN's own
# way to address it, and when and by whom it was saved. pfREST gives a rule pfSense keeps no
# such record of (EasyRule's, the default ones) the time of the read, a new one each time:
# read as a change, no edit of such a rule was ever taken (E1598).
NOT_THE_OBJECT = frozenset(
    {"id", "rule_ref", "created_time", "created_by", "updated_time", "updated_by"}
)


class RefError(ValueError):
    """A row reference that is not one FreeSDN made."""


def scalar(value: Any) -> str | int | None:
    """A field value as a reference carries it (a one-entry list as its entry)."""
    if value is None or (isinstance(value, (str, int)) and not isinstance(value, bool)):
        return value
    if isinstance(value, (list, tuple)) and len(value) == 1:
        return scalar(value[0])
    return str(value)


def encode(fields: Mapping[str, Any]) -> str:
    raw = json.dumps(
        {str(k): scalar(v) for k, v in fields.items()}, sort_keys=True, separators=(",", ":")
    )
    return PREFIX + base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def row_ref(table: str, row: Mapping[str, Any]) -> str | None:
    """The reference for ``row`` of gateway table ``table`` (None: not addressable)."""
    keys = ROW_KEYS.get(table)
    if keys is None or not any(row.get(k) not in (None, "") for k in keys):
        return None
    return encode({k: row.get(k) for k in keys})


def is_ref(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def decode(value: Any, table: str | None = None) -> dict[str, Any]:
    """The fields a reference carries; refuses anything FreeSDN did not make.

    With ``table``, the reference must carry exactly that table's keys (or its earlier ones)."""
    if not is_ref(value) or len(value) > _MAX_LEN:
        raise RefError("not a pfSense row reference")
    body = value[len(PREFIX) :]
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        fields = json.loads(raw)
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise RefError("not a pfSense row reference") from exc
    if (
        not isinstance(fields, dict)
        or not fields
        or len(fields) > _MAX_FIELDS
        or "id" in fields
        or not all(
            (isinstance(v, (str, int)) and not isinstance(v, bool)) or v is None
            for v in fields.values()
        )
    ):
        raise RefError("not a pfSense row reference")
    known = [set(keys[table]) for keys in (ROW_KEYS, _EARLIER_KEYS) if table in keys]
    if table is not None and set(fields) not in known:
        raise RefError(f"not a reference to a pfSense {table.replace('_', ' ')} row")
    return fields
