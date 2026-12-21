# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — stable keys for staged pfSense deletes
=================================================

pfSense REST API v2 (pfrest) object ids are positions in a config array:
deleting or reordering an earlier object shifts every later id. A staged
delete is applied minutes or days after it was staged, so a position recorded
then can name a different object by the time it runs. The pfSense client
therefore resolves every delete from a stable key right before it writes, and
refuses a bare number for DHCP static mappings, DNS host overrides and port
forwards.

These helpers turn a staged change (``target_id`` + ``payload``) into that
key. Each pfSense service calls them twice: when the delete is staged (a change
that could never apply is refused at once, and the stored row carries only the
key) and again in the applier (a stored row is re-validated, never trusted).

Staged delete shapes::

    pfsense.dhcp.static_mapping   target_id = the mapping's MAC address (or
                                  payload.mac); payload.interface = the DHCP
                                  server's interface id, e.g. "lan" (optional:
                                  without it the MAC must be unique across
                                  every DHCP server)
    pfsense.dns.override          payload = {"host": "www", "domain":
                                  "example.com"} (host may be ""); target_id
                                  optional, and when given the FQDN
    pfsense.nat.port_forward      payload = identifying v2 fields: interface
                                  plus at least one more (destination_port,
                                  target, local_port, ...); target_id an
                                  optional label, never a number

A key that matches nothing or several objects on the firewall writes nothing:
the client refuses it (404 / 409) at apply time.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from fastapi import HTTPException, status

from app.adapters.validation import validate_id

__all__ = [
    "PORT_FORWARD_MATCH_KEYS",
    "host_override_key",
    "host_override_label",
    "port_forward_key",
    "static_mapping_key",
]

_POSITION_NOTE = "pfSense REST API v2 ids are list positions that shift, so they are refused"

_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([-:][0-9A-Fa-f]{2}){5}$")
# Host and domain of a DNS resolver host override. Matched against the
# firewall's list, never put in a URL; the shape check catches typos and junk.
_DNS_LABELS_RE = re.compile(r"^[A-Za-z0-9_.-]*$")
_DNS_MAX = 253
_VALUE_MAX = 255

#: The PortForward fields (REST API v2 names) a staged delete may match on.
PORT_FORWARD_MATCH_KEYS: frozenset[str] = frozenset(
    {
        "interface",
        "ipprotocol",
        "protocol",
        "source",
        "source_port",
        "destination",
        "destination_port",
        "target",
        "local_port",
        "descr",
        "disabled",
    }
)


def _bad(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_400_BAD_REQUEST, detail=detail)


def _payload(feature: str, payload: Any) -> Mapping[str, Any]:
    if payload is None:
        return {}
    if not isinstance(payload, Mapping):
        raise _bad(f"delete on {feature} needs an object payload")
    if "id" in payload:
        raise _bad(f"delete on {feature} must not carry 'id': {_POSITION_NOTE}")
    return payload


def _refuse_extra(feature: str, payload: Mapping[str, Any], allowed: frozenset[str]) -> None:
    extra = sorted(str(k) for k in payload if k not in allowed)
    if extra:
        raise _bad(
            f"delete on {feature} does not accept payload keys {extra!r} "
            f"(allowed: {sorted(allowed)!r})"
        )


def _is_position(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, str) and value.strip().isdigit()


# ── DHCP static mappings ────────────────────────────────────────────────

_STATIC_MAPPING_KEYS: frozenset[str] = frozenset({"mac", "interface", "parent_id"})


def static_mapping_key(target_id: Any, payload: Any) -> tuple[str, str | None]:
    """``(MAC, interface or None)`` for a staged static-mapping delete.

    The MAC comes from ``target_id`` or ``payload.mac`` (both must agree when
    both are given); the DHCP server interface from ``payload.interface`` or
    ``payload.parent_id``. The MAC is returned lower-case with colons.
    """
    feature = "pfsense.dhcp.static_mapping"
    body = _payload(feature, payload)
    _refuse_extra(feature, body, _STATIC_MAPPING_KEYS)

    given = [v for v in (target_id, body.get("mac")) if v not in (None, "")]
    if not given:
        raise _bad(
            f"delete on {feature} needs the mapping's MAC address (target_id or "
            f"payload.mac); {_POSITION_NOTE}"
        )
    macs: set[str] = set()
    for value in given:
        if not isinstance(value, str) or not _MAC_RE.match(value.strip()):
            raise _bad(
                f"{feature} is addressed by its MAC address (e.g. aa:bb:cc:dd:ee:ff), "
                f"not a number; {_POSITION_NOTE}"
            )
        macs.add(value.strip().lower().replace("-", ":"))
    if len(macs) > 1:
        raise _bad(f"delete on {feature}: target_id and payload.mac name different MACs")

    interfaces: list[str] = []
    for value in (body.get("interface"), body.get("parent_id")):
        if value in (None, ""):
            continue
        if not isinstance(value, str):
            raise _bad(f"delete on {feature}: the interface must be a string such as 'lan'")
        validate_id(value.strip(), label="interface")
        interfaces.append(value.strip())
    if len({i.lower() for i in interfaces}) > 1:
        raise _bad(f"delete on {feature}: interface and parent_id name different interfaces")
    # payload.interface wins over parent_id when both name it (any case).
    return macs.pop(), (interfaces[0] if interfaces else None)


# ── DNS resolver host overrides ─────────────────────────────────────────

_HOST_OVERRIDE_KEYS: frozenset[str] = frozenset({"host", "domain"})


def host_override_label(host: str, domain: str) -> str:
    """The override's FQDN (``domain`` alone when ``host`` is empty)."""
    return f"{host}.{domain}" if host else domain


def host_override_key(target_id: Any, payload: Any) -> tuple[str, str]:
    """``(host, domain)`` for a staged host-override delete.

    Both come from the payload (``host`` may be empty for a domain-level
    override). ``target_id`` is optional; when present it must be the
    override's FQDN, so a stale numeric id is refused instead of ignored.
    """
    feature = "pfsense.dns.override"
    body = _payload(feature, payload)
    _refuse_extra(feature, body, _HOST_OVERRIDE_KEYS)

    host, domain = body.get("host"), body.get("domain")
    if not isinstance(host, str) or not isinstance(domain, str) or not domain.strip():
        raise _bad(
            f"delete on {feature} needs payload.host and payload.domain, e.g. "
            "{'host': 'www', 'domain': 'example.com'}; " + _POSITION_NOTE
        )
    host, domain = host.strip(), domain.strip()
    for label, value in (("host", host), ("domain", domain)):
        if len(value) > _DNS_MAX or ".." in value or not _DNS_LABELS_RE.match(value):
            raise _bad(f"delete on {feature}: invalid {label} {value[:64]!r}")

    if target_id not in (None, ""):
        if _is_position(target_id):
            raise _bad(f"{feature} target_id must not be a number: {_POSITION_NOTE}")
        if str(target_id).strip().lower() != host_override_label(host, domain).lower():
            raise _bad(
                f"delete on {feature}: target_id does not match payload.host and payload.domain"
            )
    return host, domain


# ── NAT port forwards ───────────────────────────────────────────────────


def port_forward_key(target_id: Any, payload: Any) -> dict[str, Any]:
    """The field match for a staged port-forward delete.

    A port forward has no stable scalar key in REST API v2, so it is addressed
    by its fields (v2 names): ``interface`` plus at least one more. Values are
    scalars; ``None`` matches a field that is unset (e.g. any source port).
    """
    feature = "pfsense.nat.port_forward"
    body = _payload(feature, payload)
    _refuse_extra(feature, body, PORT_FORWARD_MATCH_KEYS)

    interface = body.get("interface")
    if not isinstance(interface, str) or not interface.strip() or len(body) < 2:
        raise _bad(
            f"delete on {feature} needs payload.interface and at least one more "
            "identifying field, e.g. {'interface': 'wan', 'protocol': 'tcp', "
            "'destination_port': '443'}; " + _POSITION_NOTE
        )
    validate_id(interface.strip(), label="interface")

    key: dict[str, Any] = {}
    for name, value in body.items():
        if isinstance(value, str):
            if len(value) > _VALUE_MAX:
                raise _bad(f"delete on {feature}: payload.{name} is too long")
            value = value.strip()
        elif value is not None and not isinstance(value, (bool, int)):
            raise _bad(f"delete on {feature}: payload.{name} must be a string, number or bool")
        key[str(name)] = value

    if target_id not in (None, "") and _is_position(target_id):
        raise _bad(f"{feature} target_id must not be a number: {_POSITION_NOTE}")
    return key
