# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device's answer and its errors without the secrets the request sent.

A controller can quote what it was sent: OPNsense's refusal text, a pfSense error, an
Omada ``msg``, a success answer that echoes the body. Each client masks every value its
request sent under a secret's name (``secret_values``), and its own credentials
(``own_secrets``), in the error it raises, before an adapter logs it or staging stores
it.

A successful answer is the device's data, and adapters compare it: a name, a
description, a key. It is masked only by a value of ``ANSWER_SECRET`` characters or
more, longer than any name these devices answer with (pfSense alias names hold 31
characters, OPNsense's 32, the tunnel descriptions FreeSDN makes 20): a generated key or
API secret. A shorter one, a password a person chose, can be part of an alias name or a
tunnel's description: masked there, a removal found nothing to remove and said done.
Staging masks every secret the change sent in
the answer it stores (``adapter_staging``), a direct write's included.
"""

from __future__ import annotations

from typing import Any

from app.adapters.exceptions import AdapterError
from app.core.redaction import REDACTED_MARK, SHORT_SECRET, without_values

#: A secret this long is masked in a successful answer too (see the module's text).
ANSWER_SECRET = 33


def own_secrets(*values: Any) -> frozenset[str]:
    """A client's own credentials (an API secret, a password, a key), sent in a header
    and so in no request body: each of ``SHORT_SECRET`` characters or more. A shorter
    one would be masked out of every text that holds it, a word in a description
    included; the controllers make their API secrets long (OPNsense 80 characters)."""
    found: set[str] = set()
    for value in values:
        text = value.strip() if isinstance(value, str) else ""
        if len(text) >= SHORT_SECRET:
            # As ``repr`` shows it, too: so the HTTP library quotes a header that it refuses,
            # for a key with a line break inside.
            found |= {text, repr(text)[1:-1]}
    return frozenset(found)


async def without_sent_secrets(send: Any, secrets: frozenset[str], device: str) -> Any:
    """``send``'s answer, and an error it raises, with ``secrets`` masked: in the error
    every one (``without_values``; a text holding a short one is masked whole, and is
    replaced by a note that says so, in ``device``'s name), in the answer only those of
    ``ANSWER_SECRET`` characters or more."""
    if not secrets:
        return await send
    # Neither a refusal nor a success: the error's class says which it is.
    quoted = (
        f"{device}'s answer is not shown, as it quotes a secret the request sent; "
        "see the device for what it did"
    )
    in_answers = frozenset(secret for secret in secrets if len(secret) >= ANSWER_SECRET)

    def clean(text: Any) -> Any:
        masked = without_values(text, secrets)
        return quoted if isinstance(text, str) and masked == REDACTED_MARK else masked

    try:
        answer = await send
    except AdapterError as exc:
        exc.message = clean(exc.message)
        exc.args = tuple(clean(arg) for arg in exc.args)
        if isinstance(getattr(exc, "response", None), (dict, list)):
            exc.response = without_values(exc.response, secrets)  # type: ignore[attr-defined]
        raise
    return without_values(answer, in_answers) if in_answers else answer
