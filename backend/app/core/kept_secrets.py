# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""When a stored secret may be kept through an edit: only while its address stays.

An editor sees a stored secret as a mask and sends the mask back to keep it. Someone who
cannot read the secret could then change only the address it is sent to, and the next use
would hand it to a server of their own. So a change of the address needs the secret again
in the same request (gate S4). The callers say which setting is the address and which
secrets go there; this says whether two addresses are the same place.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit


def _address_key(value: Any) -> str:
    """An address as compared for a move: the scheme and host without case, the rest
    as written. The whole URL was lowercased, so an issuer under ``/Realm`` took a
    discovery URL under ``/realm``, which can be another resource, as its own (12-18
    review, Medium). A host's trailing dot is kept: with a DNS search suffix,
    ``directory`` and ``directory.`` can be two directories (Medium)."""
    text = str(value if value is not None else "").strip().rstrip("/")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return text
    if not parts.scheme or not parts.netloc:
        # A bare directory host (``dir.example.test:389``, which sign-in gives its
        # scheme): its case is not the address (12-18 recheck, Low).
        return text if "/" in text else text.lower()
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    login = parts.netloc.rpartition("@")[0]
    where = f"{login}@{host}" if login else host
    if port is not None:
        where = f"{where}:{port}"
    # Only a slash that ends the whole address is let go (above): one before a query
    # is the path's own (/discovery/?tenant=A is not /discovery?tenant=A; 12-18 recheck).
    rest = parts.path
    rest += f"?{parts.query}" if parts.query else ""
    rest += f"#{parts.fragment}" if parts.fragment else ""
    return f"{parts.scheme.lower()}://{where}{rest}"


def same_address(new: Any, old: Any) -> bool:
    """Whether two spellings of an address name the same place."""
    return _address_key(new) == _address_key(old)


def same_receiver(new: Any, old: Any) -> bool:
    """As :func:`same_address`, for an address that is asked just as it is written, like a
    webhook's: ``/in/`` and ``/in`` can be two receivers. Behind the host alone the slash says
    nothing."""
    return same_address(new, old) and _slash_at_the_end(new) == _slash_at_the_end(old)


def _slash_at_the_end(value: Any) -> bool:
    text = str(value if value is not None else "").strip()
    return text.endswith("/") and "/" in text.rpartition("://")[2].rstrip("/")


def secret_would_move(whose: str, moved: list[str], held: list[str]) -> str:
    """The answer (409) to a change of ``whose`` address that keeps a stored secret."""
    return (
        f"Changing this {whose}'s {', '.join(moved)} needs its {', '.join(held)} again in "
        "the same request; a stored secret is never sent to a new address."
    )
