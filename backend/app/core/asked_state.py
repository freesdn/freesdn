# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The state a switch route is asked for, in its address or in its body (E1715).

These routes read their flag from the address alone, with "on" as what a call means that
names none. Most other routes take theirs in the body, and a call that did so here with
``{"enabled": false}`` was answered as done and had switched the rule on.
"""

from __future__ import annotations

from fastapi import HTTPException
from pydantic import BaseModel, Field


class EnabledBody(BaseModel):
    """The state in the body, for a caller that does not put it in the address."""

    enabled: bool | None = Field(default=None, description="As ``enabled`` in the address")


class LockedBody(BaseModel):
    """The state in the body, for a caller that does not put it in the address."""

    locked: bool | None = Field(default=None, description="As ``locked`` in the address")


def asked_state(name: str, address: bool | None, body: bool | None) -> bool | None:
    """The state a call asks for, wherever it says so; None when it names none. 422 for a
    call whose address and body do not agree."""
    if address is not None and body is not None and address != body:
        raise HTTPException(
            status_code=422,
            detail=(
                f"{name} is {str(address).lower()} in the address and {str(body).lower()} in "
                "the body; nothing was changed. Send it once"
            ),
        )
    return body if address is None else address
