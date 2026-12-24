# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The question before a login goes to a public address.

A mistyped address sent a login to a stranger's host. A controller, a gateway, a PBX or a
phone may be on the internet (a remote site), so a save or a test that would send its login
there asks first: 409 ``confirmation_required``, nothing sent or stored, and the same request
with ``confirm_public_host=true`` does it and is logged. A camera or a recorder may not
(``app/modules/cameras/host_guard.py``).

A request looks its host up once (:func:`look_up`) and hands the answer to every check of
it: whether it may be reached at all, whether it is another record's box, and this question.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Iterable, Sequence
from typing import Any

from fastapi.exceptions import RequestValidationError

from app.adapters.exceptions import AdapterConnectionError
from app.core.device_address import (
    address_with_host,
    host_addresses,
    pinned_device_host,
    public_addresses,
    split_address,
)
from app.core.url_secrets import exception_text, reply_text
from app.services.adapter_preflight_common import confirmation_required

logger = logging.getLogger(__name__)

__all__ = [
    "CONFIRM_PUBLIC_HOST",
    "ask_about_a_public_host",
    "judged_host",
    "judged_hosts",
    "look_up",
    "refuse_a_blocked_name",
    "tested_address",
]

#: What the API description says of the query parameter.
CONFIRM_PUBLIC_HOST = (
    "Acknowledge that the host is a PUBLIC address and that its credentials may be sent there."
)

#: How many addresses the question about several devices names.
_NAMED = 5


async def look_up(host: str | None) -> list[str]:
    """The addresses behind a typed host (:func:`host_addresses`), looked up in a thread: a
    slow name server held up every other request (E830)."""
    return await asyncio.to_thread(host_addresses, host)


async def refuse_a_blocked_name(field: str, check: Callable[[Any], Any], value: Any) -> None:
    """422, as from the request's own check, for a name that resolves to a blocked address.
    That check looks no name up: it runs in the event loop, where a slow name server held
    every other request up (E830). ``check`` does, in a thread."""
    try:
        await asyncio.to_thread(check, value)
    except ValueError as exc:
        said = reply_text(f"Value error, {exception_text(exc)}")
        raise RequestValidationError(
            [{"type": "value_error", "loc": ("body", field), "msg": said}]
        ) from None


def ask_about_a_public_host(
    kind: str,
    addresses: Iterable[str],
    *,
    purpose: str,
    confirmed: bool,
    current_user: Any = None,
    several: bool = False,
) -> None:
    """Raise the question when one of ``addresses`` is public and nobody said yes; log a yes.

    ``addresses`` are those a login may go to. ``kind`` is what is there ("controller"),
    ``purpose`` what the login goes there for: it stands in the log alone. The question names
    no login, and an address only when it is about ``several`` devices at once: they are
    saved ones, and one has to be found among them.
    """
    public = public_addresses(addresses)
    if not public:
        return
    if not confirmed:
        asked = (
            f"This {kind}'s host resolves to a PUBLIC address; its credentials would be sent there."
        )
        if several:
            named = ", ".join(public[:_NAMED])
            if len(public) > _NAMED:
                named += f" and {len(public) - _NAMED} more"
            asked = (
                f"Some of these {kind}s are at a PUBLIC address ({named}); the login would be "
                "sent there."
            )
        raise confirmation_required(
            f"{asked} Nothing was sent or stored. Resubmit with confirm_public_host=true to "
            f"allow {f'public-internet {kind}s' if several else f'a public-internet {kind}'}.",
            confirm_with="confirm_public_host",
        )
    logger.warning(
        "AUDIT: credentials of a %s go to PUBLIC host %s (%s; confirmed by %s)",
        kind,
        ", ".join(public),
        purpose,
        getattr(getattr(current_user, "user", None), "email", None) or "?",
    )


async def tested_address(
    kind: str,
    host: str,
    *,
    verified: bool,
    purpose: str,
    confirmed: bool,
    current_user: Any = None,
    addresses: Sequence[str] | None = None,
) -> str:
    """Where a test before saving sends the typed login, asked about first (E778, E789).

    The login goes to the address judged here: a second lookup of the name could answer
    otherwise. Only ``verified`` TLS keeps the name, for its certificate. ``addresses``:
    those of ``host``, for a caller that has looked it up.

    Raises AdapterConnectionError for a name without an address.
    """
    if addresses is None:
        addresses = await look_up(host)
    try:
        typed = split_address(host)
        pinned = pinned_device_host(host, addresses)
    except ValueError:
        raise AdapterConnectionError("the host's name has no address") from None
    # "pbx.lan:8443" stays as typed: a PBX is saved with it and cannot be reached so, which
    # its test has to say.
    port_typed_alone = typed.port is not None and typed.use_ssl is None
    if not verified and not port_typed_alone:
        host, addresses = address_with_host(host, pinned), [pinned]
    ask_about_a_public_host(
        kind, addresses, purpose=purpose, confirmed=confirmed, current_user=current_user
    )
    return host


def judged_host(host: str, addresses: Sequence[str]) -> str:
    """Where a channel without a certificate goes in a test that keeps the name for the one
    with verified TLS: to an address judged, not to what a second lookup says. A host typed
    with a port, a scheme or a path stays as it is: nothing is reached so."""
    typed = split_address(host)
    if typed.port is not None or typed.use_ssl is not None or "/" in host:
        return host
    return pinned_device_host(host, addresses)


def judged_hosts(host: str, addresses: Sequence[str]) -> list[str]:
    """:func:`judged_host`, with the name's other addresses after it: the saved device is
    looked for at each. An address stands for itself: where a test keeps no name, nobody
    was asked about the others (:func:`tested_address`)."""
    first = judged_host(host, addresses)
    if first in (host, split_address(host).host.strip("[]")):
        return [first]
    return list(dict.fromkeys([first, *addresses]))
