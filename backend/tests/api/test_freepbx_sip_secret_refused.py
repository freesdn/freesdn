# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An extension's SIP secret is FreePBX's: a staged change cannot set it.

FreePBX 17's addExtensionInput has no ``extPassword`` (GraphQL refused the whole create,
with a message hidden because it repeats the input), and ``updateExtension`` answers
success but keeps FreePBX's own secret (lab PBX, 2026-12-08: the stored secret was the
same before and after). A staged create or update carrying one used to be reviewed and
then fail at apply, or report the secret as set when it was not. It is refused before
anything is recorded; a phone gets FreePBX's own secret (push-sip-config without one).
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.services.adapter_freepbx_extensions import FreePBXExtensionsService


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize("key", ["extPassword", "extpassword", "EXTPASSWORD"])
async def test_a_staged_sip_secret_is_refused(operation: str, key: str) -> None:
    with pytest.raises(HTTPException) as caught:
        # db=None: anything recorded would crash, so the refusal comes first.
        await FreePBXExtensionsService(db=None).stage_change(  # type: ignore[arg-type]
            feature=f"pbx.extension.{operation}",
            operation=operation,
            payload={"name": "Lobby", key: "sip-s3cret"},
            controller_id="11111111-1111-1111-1111-111111111111",  # type: ignore[arg-type]
            organization_id="22222222-2222-2222-2222-222222222222",  # type: ignore[arg-type]
            target_id="7921",
        )
    assert caught.value.status_code == 400
    assert "does not set an extension's SIP secret" in caught.value.detail
    assert "sip-s3cret" not in caught.value.detail


async def test_a_change_without_a_secret_still_reaches_staging(monkeypatch) -> None:
    recorded: dict = {}

    async def _stage(self, **kwargs):
        recorded.update(kwargs)
        return "staged"

    monkeypatch.setattr(FreePBXExtensionsService, "_stage", _stage)
    out = await FreePBXExtensionsService(db=None).stage_change(  # type: ignore[arg-type]
        feature="pbx.extension.create",
        operation="create",
        payload={"name": "Lobby", "vmPassword": "1234"},
        controller_id="11111111-1111-1111-1111-111111111111",  # type: ignore[arg-type]
        organization_id="22222222-2222-2222-2222-222222222222",  # type: ignore[arg-type]
        target_id="7921",
    )
    assert out == "staged"
    assert recorded["payload"] == {"name": "Lobby", "vmPassword": "1234"}
