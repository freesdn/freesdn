# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a saved row may hold, judged where a request changes it (E1703, E1706).

The rows are older than these rules. In a request's schema a rule would refuse an edit
that sends an old value back beside the one it changes, and such a row could not be
edited any more. So a route judges only what differs from the stored row, and a row is
never judged when it is read.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from typing import Any

from fastapi import HTTPException

#: Says what is wrong with a value ("must ..."), or None.
Check = Callable[[Any], str | None]

_HOST_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_HOST_NAME_RE = re.compile(rf"(?=.{{1,253}}\Z){_HOST_LABEL}(?:\.{_HOST_LABEL})*\.?")


def refuse_bad_values(
    checks: Mapping[str, Check], values: Mapping[str, Any], stored: Any = None
) -> None:
    """422 for a field of ``values`` that its check refuses. A null is no value, and what
    ``stored``, the row an edit is for, already holds is let through (a list: each entry)."""
    for field, check in checks.items():
        value = values.get(field)
        old = getattr(stored, field, None)
        if isinstance(value, list):
            value = [entry for entry in value if entry not in (old or [])]
        if value is None or value == old:
            continue
        if fault := check(value):
            raise HTTPException(422, detail=f"{field} {fault}")


def bad_name(value: Any) -> str | None:
    return None if str(value).strip() else "must not be empty"


def bad_port(value: Any) -> str | None:
    return None if 1 <= value <= 65535 else "must be a number from 1 to 65535"


def bad_networks(value: Any) -> str | None:
    """Each entry a network or a single address, as text: a bare 5 reads as 0.0.0.5."""
    for entry in value:
        try:
            if not isinstance(entry, str):
                raise ValueError
            ipaddress.ip_network(entry.strip(), strict=False)
        except ValueError:
            return f"must list networks such as 192.0.2.0/24, and {str(entry)[:80]!r} is none"
    return None


def bad_address(value: Any) -> str | None:
    """An IP address; an empty text, which clears the field, is none."""
    if not str(value).strip():
        return None
    try:
        ipaddress.ip_address(str(value).strip())
    except ValueError:
        return f"must be an IP address, and {str(value)[:80]!r} is none"
    return None


def bad_netmask(value: Any) -> str | None:
    """A netmask or a prefix length; an empty text is none."""
    mask = str(value).strip().removeprefix("/")
    if not mask or (mask.isdecimal() and int(mask) <= 128):
        return None
    try:
        # A wildcard such as 0.0.0.255 is read as well, and means the opposite.
        if str(ipaddress.ip_network(f"0.0.0.0/{mask}").netmask) == mask:
            return None
    except ValueError:
        pass
    return f"must be a netmask such as 255.255.255.0, and {str(value)[:80]!r} is none"


def bad_range(first: Any, last: Any) -> str | None:
    """What is wrong with ``last`` as the end of a range from ``first``. Without two
    readable addresses there is no range to judge."""
    try:
        start, end = (ipaddress.ip_address(str(value or "").strip()) for value in (first, last))
    except ValueError:
        return None
    if start.version != end.version or int(end) < int(start):
        return f"must not come before the first address of the range, {start}"
    return None


def bad_host(value: Any) -> str | None:
    """A host name or an IP address, without a port; an empty text is none."""
    host = str(value).strip()
    if not host:
        return None
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        # Digits and dots alone are an address with a mistake in it, not a name.
        if bare != host or not _HOST_NAME_RE.fullmatch(host) or not host.strip("0123456789."):
            return "must be a host name or an IP address, without a port"
    return None
