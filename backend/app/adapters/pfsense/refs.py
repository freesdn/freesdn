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
_MAX_FIELDS = 8

# The fields that identify a row, per gateway table (the client's lookup keys).
ROW_KEYS: dict[str, tuple[str, ...]] = {
    "aliases": ("name",),
    "overrides": ("host", "domain"),
    "domain_overrides": ("domain", "ip"),
    "static_mappings": ("mac", "parent_id"),
    "port_forwards": ("interface", "protocol", "destination_port", "target", "local_port"),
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

    With ``table``, the reference must carry exactly that table's keys."""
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
    if table is not None and set(fields) != set(ROW_KEYS[table]):
        raise RefError(f"not a reference to a pfSense {table.replace('_', ' ')} row")
    return fields
