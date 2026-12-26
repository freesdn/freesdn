# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Shared helpers for the per-vendor catastrophic-op preflight gates."""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException, status

if TYPE_CHECKING:
    from app.adapters.exceptions import ConfirmWith


class ConfirmationRequiredError(HTTPException):
    """409: allowed, but only with ``confirmed=true`` in the request.

    Its own class so ``app.core.middleware`` answers it as it does the adapters'
    AdapterConfirmationRequiredError, with ``type: "confirmation_required"``: the page
    asks the operator and sends the same request again, confirmed.
    """

    def __init__(self, text: str, confirm_with: ConfirmWith | None = None) -> None:
        super().__init__(status.HTTP_409_CONFLICT, detail=text)
        self.confirm_with = confirm_with


def confirmation_required(text: str, *, confirm_with: ConfirmWith | None = None) -> HTTPException:
    """The answer of a check that asks for ``confirmed=true``, or for the flag ``text``
    names; ``text`` is what it asks. ``confirm_with`` is that flag, by which the page
    answers this question: a route can take two. Every caller names it (a test holds them
    to it), but where no single parameter answers.

    For a staged change, raise it before the change is claimed: refused there it stays
    pending and is applied again, refused in its applier it has failed.
    """
    return ConfirmationRequiredError(text, confirm_with)


def payload_confirmed(payload: dict[str, Any] | None) -> bool:
    """Strict affirmative check for a staged change's ``confirmed`` flag.

    The historical ``bool(payload.get("confirmed"))`` was unsafe: in Python every
    non-empty string is truthy, so ``bool("false")`` is ``True`` — an operator (or
    attacker) could bypass the catastrophic-op confirmation gate by sending the
    STRING ``"false"`` instead of the boolean ``false``. Accept ONLY a genuine
    affirmative: boolean ``True`` or the canonical truthy string/number forms a
    JSON client might send. Everything else (``False``, ``"false"``, ``""``, ``0``,
    ``None``, arbitrary strings) is treated as NOT confirmed.
    """
    return affirmative((payload or {}).get("confirmed"))


def payload_flag(payload: dict[str, Any], key: str, default: bool) -> bool:
    """A yes or no of a staged change's payload, as the applier passes it on.

    ``bool("false")`` is True: a remote migration sent with ``delete_source: "false"``
    deleted its source guest. A JSON boolean, 1 and 0, and the texts "true" and "false"
    are taken; anything else is refused before the device is asked.
    """
    value = payload.get(key)
    if value is None:
        return default
    known = {"true": True, "1": True, "false": False, "0": False}
    text = str(value).strip().lower() if isinstance(value, (bool, int, str)) else ""
    if text not in known:
        raise HTTPException(400, detail=f'"{key}" has to be true or false; nothing was written')
    return known[text]


def change_requires_confirmation(
    feature: str | None,
    operation: str | None,
    payload: dict[str, Any] | None,
    target_id: str | None = None,
) -> bool:
    """Whether a staged change is applied only with ``confirmed=true`` in the apply request.

    The apply path and the pending change's reply both ask here, so the page asks the
    operator for the confirmation exactly when the apply needs it. The page had a list of
    its own, and a Proxmox restore or prune, missing from it, could never be applied.
    """
    feature, operation = feature or "", operation or ""
    if operation.lower() == "delete":
        return True  # every delete, also of a vendor without rules of its own
    if feature.removeprefix("truenas.") == "storage.pool":
        return True  # it erases its disks (E1390)
    vendor = feature.partition(".")[0]
    if vendor == "proxmox":
        from app.services import adapter_proxmox_preflight as proxmox

        return proxmox.requires_confirmation(feature, operation, payload, target_id)
    if vendor == "unifi":
        from app.services import adapter_unifi_preflight as unifi

        return unifi._requires_confirmation(feature, operation)
    from app.services import adapter_mikrotik_preflight as mikrotik
    from app.services import adapter_omada_preflight as omada
    from app.services import adapter_opnsense_preflight as opnsense
    from app.services import adapter_pfsense_preflight as pfsense

    rules: dict[str, Callable[[str, str], StrEnum]] = {
        "mikrotik": mikrotik.classify,
        "opnsense": opnsense.classify,
        "pfsense": pfsense.classify,
    }
    # Omada's features carry no vendor name: what no other vendor claims is asked there.
    return rules.get(vendor, omada.classify)(feature, operation).value == "catastrophic"


def affirmative(v: Any) -> bool:
    """The strict rule above, over a single value.

    Split out so a caller whose flag is spelled differently -- ``device_control``
    uses ``confirm`` rather than ``confirmed`` -- shares this implementation
    instead of writing a second, weaker copy of it. That is exactly how the
    ``bool("false") is True`` bypass ends up in a codebase twice.
    """
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in {"true", "1", "yes", "on"}
    return isinstance(v, (int, float)) and v == 1
