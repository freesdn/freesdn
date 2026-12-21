# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device host as it goes into a URL or a Host header.

Device clients build their base URL as ``f"{scheme}://{host}:{port}"``. With a bare
IPv6 address (``fd00::10``) that is a URL nothing can parse: the address's colons
read as a port. RFC 3986 puts an IPv6 literal in brackets, so every client passes
its host through :func:`url_host` first.
"""

from __future__ import annotations

import ipaddress


def url_host(host: str) -> str:
    """``fd00::10`` becomes ``[fd00::10]``; anything else comes back unchanged.

    A host name, an IPv4 address and an IPv6 literal already in brackets are left
    as they are, so the helper is safe to apply twice.
    """
    text = host.strip()
    if not text or text.startswith("["):
        return host
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return host
    return f"[{text}]" if address.version == 6 else host
