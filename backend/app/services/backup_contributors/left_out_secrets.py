# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a config snapshot left out stays when it is restored over a row that exists.

A config snapshot (``.fsdn``) drops the secrets in a row's JSON settings, and a restore with
overwrite wrote that JSON back whole: a camera's stream key, a VPN tunnel's pre-shared key
and a phone template's passwords were deleted by restoring a backup of the same system
(E526). The snapshot does not say that it left something out, so the restore finds out:
whatever the contributor's own redaction takes out of the stored value was never in the
snapshot, and is kept.

Everything else is as in the snapshot, also a setting added after it, which goes. So does a
secret in a part the snapshot does not have at all: redaction keeps the empty part, so the
secret was not set then.

Where a secret goes, and what else stays with it, the contributor says (``StoredLogin``). An
address with a login typed into it says so itself, and stays whole.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


def keep_left_out(stored: Any, archived: Any, redact: Callable[[Any], Any]) -> Any:
    """``archived`` (a JSON value of a config snapshot) with what ``redact`` takes out of
    ``stored``, the same value of the live row. Neither is changed."""
    if redact(stored) == archived:
        return stored
    if isinstance(stored, dict) and isinstance(archived, dict):
        in_snapshot, no_secret = redact(stored), redact(archived)
        return {
            **{
                k: keep_left_out(stored[k], v, redact) if k in stored else v
                for k, v in archived.items()
            },
            # A secret the snapshot does have is its own: it is from before that name was left
            # out. An address in it without a login is not.
            **{
                k: v
                for k, v in stored.items()
                if k not in in_snapshot and (k not in archived or k in no_secret)
            },
        }
    if isinstance(stored, list) and isinstance(archived, list):
        # A list has no names to go by: an entry gets the secret of the stored entry that
        # is otherwise the same, never that of whichever has its place now.
        left = list(stored)
        kept = []
        for entry in archived:
            same = next((i for i, own in enumerate(left) if redact(own) == entry), None)
            kept.append(entry if same is None else left.pop(same))
        return kept
    if isinstance(stored, str) and redact(stored) != stored and redact(archived) == archived:
        return stored  # an address with a login typed into it; the snapshot's has none
    return archived


__all__ = ["keep_left_out"]
