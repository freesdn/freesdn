# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which of a router's IP services FreeSDN itself comes in through."""

from __future__ import annotations

from typing import Any


def is_own_service(client: Any, row: dict[str, Any]) -> bool:
    """Whether ``row`` (of ``/ip/service``) is the service ``client`` talks to: the REST
    API's by its name (``www-ssl`` over HTTPS, ``www`` over HTTP), or whichever listens on
    the port the client connects to. Switched off, only the router's console or Winbox
    brings FreeSDN back."""
    if row.get("name") == ("www-ssl" if getattr(client, "use_ssl", True) else "www"):
        return True
    port = str(row.get("port") or "")
    return bool(port) and port == str(getattr(client, "port", ""))
