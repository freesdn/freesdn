# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A staged pfSense edit or delete is for the object as it was when it was staged (E1598).

A change may wait for days before somebody applies it. By then the alias, rule or port
forward it names may hold something else: changed on pfSense itself, or by another staged
change. The apply wrote over that without a word, and a delete took away what nobody had
looked at. So the object is read when the change is staged, goes along with the change as
``_opened`` (what the MikroTik tab's rule edits carry), and is read again right before the
write. If it differs, or is gone, nothing is written and the change says why.

A change without that note is applied as before: one staged by an older FreeSDN, and one
that a plugin stages without these services.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any

from fastapi import HTTPException

from app.adapters.pfsense.client import PfSenseRefusedError
from app.adapters.pfsense.refs import NOT_THE_OBJECT
from app.core.stale_rows import changed_keys
from app.core.url_secrets import reply_text
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_mikrotik_firewall import OPENED_FIELD
from app.services.adapter_redaction import redact_secrets

#: A DHCP server's row lists its static mappings, which are objects of their own.
_NOT_COMPARED = NOT_THE_OBJECT | {"staticmap"}


def _as_noted(row: dict[str, Any]) -> dict[str, Any]:
    noted: dict[str, Any] = redact_secrets(
        {key: value for key, value in row.items() if key not in _NOT_COMPARED}
    )
    return noted


class PfsenseStagedService(GatewayServiceBase):
    """The staged writes of the pfSense services that change an object already there."""

    SUPPORTED_CONTROLLER_TYPE = "pfsense"

    async def staged_object(
        self, client: Any, feature: str, operation: str, target_id: Any, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """The object on pfSense that an edit or a delete is for, found as its write does."""
        raise NotImplementedError

    async def note_opened(
        self,
        ctrl: Any,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        target_id: str | None,
    ) -> dict[str, Any]:
        """``payload`` with the object an edit or a delete is for, as pfSense has it now. One
        that is not there, or cannot be read, is refused here: nothing is staged."""
        payload = {key: value for key, value in (payload or {}).items() if key != OPENED_FIELD}
        if operation == "create":
            return payload
        client = await self._get_client(ctrl)
        row = await self.staged_object(client, feature, operation, target_id, payload)
        return {**payload, OPENED_FIELD: _as_noted(row)}

    def unless_changed(self, apply: Callable[[Any], Awaitable[Any]]) -> Callable[..., Any]:
        """``apply`` for a change whose object is still what it was when it was staged."""

        async def _apply(c: Any) -> Any:
            payload = c.payload or {}
            if OPENED_FIELD not in payload:
                return await apply(c)
            sent = {key: value for key, value in payload.items() if key != OPENED_FIELD}
            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            try:
                row = await self.staged_object(client, c.feature, c.operation, c.target_id, sent)
            except PfSenseRefusedError as exc:
                raise HTTPException(
                    409,
                    detail=(
                        "What this change was staged for is not there any more: "
                        f"{reply_text(exc)}; nothing was written. Discard this change"
                    ),
                ) from exc
            if changed := changed_keys(payload[OPENED_FIELD], _as_noted(row)):
                raise HTTPException(
                    409,
                    detail=(
                        f"This changed on pfSense since it was staged ({', '.join(changed)}); "
                        "nothing was written. Discard this change and stage it again"
                    ),
                )
            # The row of the change stays as it is: only the write goes without the note.
            return await apply(
                SimpleNamespace(
                    feature=c.feature,
                    operation=c.operation,
                    controller_id=c.controller_id,
                    organization_id=c.organization_id,
                    target_id=c.target_id,
                    payload=sent,
                )
            )

        return _apply
