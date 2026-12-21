# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Secrets in a staged change's payload are encrypted in the database.

``core.adapter_pending_changes.payload`` kept a staged write's secrets in plain text:
a FreePBX extension's SIP secret (``extPassword``), a device user's password, a
pre-shared key. The API redacted them, the row did not, so a database dump or backup
carried them (found 2026-12-08, KNOWN-ISSUES-26.12.0.md). The column now seals every
value under a secret-named key and opens it on load; a value that cannot be opened is
never applied.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, text

from app.core.crypto import encrypt_credential
from app.core.staged_secrets import (
    SEALED,
    SEALED_JSON,
    has_unopened_secrets,
    open_secrets,
    seal_secrets,
)
from app.models.core import Organization
from app.models.staging import AdapterPendingChange
from app.services import adapter_staging
from app.services.adapter_staging import AdapterStagingService

SIP = "sip-secret-7920-xyz"
PAYLOAD = {
    "name": "fsdn phone 7920",
    "extPassword": SIP,
    "vmid": "101",
    "peers": [{"name": "branch", "pre_shared_key": "psk-abc-123"}],
    "credentials": {"user": "admin", "pass": "x"},
    "password_set": True,
    "enable_secret": None,
}


def test_secret_values_are_sealed_and_open_again() -> None:
    sealed = seal_secrets(PAYLOAD)
    assert sealed["extPassword"].startswith(SEALED)
    assert SIP not in str(sealed)
    assert sealed["peers"][0]["pre_shared_key"].startswith(SEALED)
    assert "psk-abc-123" not in str(sealed)
    # A secret-named key holding a structure is sealed whole, as JSON.
    assert sealed["credentials"].startswith(SEALED_JSON)
    # Names, ids, flags and empty values are left alone.
    assert sealed["name"] == PAYLOAD["name"] and sealed["vmid"] == "101"
    assert sealed["password_set"] is True and sealed["enable_secret"] is None
    assert open_secrets(sealed) == PAYLOAD
    assert not has_unopened_secrets(open_secrets(sealed))


def test_values_already_protected_are_not_sealed_again() -> None:
    fernet = encrypt_credential("root-pass")  # the Proxmox creation plan's own encryption
    payload = {"password": fernet, "secret": "***", "token": ""}
    assert seal_secrets(payload) == payload
    twice = seal_secrets(seal_secrets({"psk": "a"}))
    assert open_secrets(twice) == {"psk": "a"}


def test_a_payload_deeper_than_the_walk_is_sealed_below_it() -> None:
    """Security review (Low): past 16 levels a payload was stored as it came, a secret
    in it included. The rest is sealed whole there now, and opens again."""
    deep: dict[str, object] = {"psk": "deep-s3cret", "name": "x", "empty": {}}
    for level in range(20):
        deep = {"level": level, "next": deep}

    sealed = seal_secrets(deep)

    assert "deep-s3cret" not in str(sealed)
    assert open_secrets(sealed) == deep
    assert not has_unopened_secrets(open_secrets(sealed))
    assert seal_secrets(sealed) == sealed


def test_a_deep_value_that_cannot_be_opened_stays_sealed() -> None:
    broken: object = SEALED_JSON + "gAAAAA-not-a-token"
    for _ in range(16):  # the depth where seal_secrets seals whole
        broken = {"next": broken}
    assert open_secrets(broken) == broken
    assert has_unopened_secrets(broken)


def test_a_value_that_cannot_be_opened_stays_sealed() -> None:
    broken = {"extPassword": SEALED + "gAAAAA-not-a-token"}
    assert open_secrets(broken) == broken
    assert has_unopened_secrets(broken)


async def test_the_row_holds_ciphertext_and_the_model_plaintext(db_session) -> None:
    org = Organization(name="sealed secrets", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    change = AdapterPendingChange(
        organization_id=org.id,
        feature="pbx.extension.create",
        operation="create",
        target_id="7920",
        payload=dict(PAYLOAD),
        status="pending",
    )
    db_session.add(change)
    await db_session.commit()
    change_id = change.id

    raw = await db_session.scalar(
        text("SELECT payload::text FROM core.adapter_pending_changes WHERE id = :id"),
        {"id": change_id},
    )
    assert SIP not in raw and "psk-abc-123" not in raw
    assert SEALED in raw

    db_session.expire_all()
    loaded = await db_session.get(AdapterPendingChange, change_id)
    assert loaded.payload == PAYLOAD

    # A JSONB key query on the payload still works (the guest-change lock uses one).
    found = await db_session.scalar(
        select(AdapterPendingChange.id).where(
            AdapterPendingChange.payload["vmid"].astext == "101",
            AdapterPendingChange.id == change_id,
        )
    )
    assert found == change_id


async def test_apply_refuses_a_secret_that_cannot_be_opened(monkeypatch) -> None:
    monkeypatch.setattr(
        adapter_staging.AdapterStagingService, "is_read_only", staticmethod(lambda: False)
    )
    from tests.services.gateway._audit_session import make_audit_session

    session = make_audit_session("freepbx")
    change = AdapterPendingChange(
        id=uuid4(),
        organization_id=uuid4(),
        controller_id=uuid4(),
        feature="pbx.extension.update",
        operation="update",
        target_id="7920",
        payload={"name": "x", "extPassword": SEALED + "gAAAAA-not-a-token"},
        status="pending",
    )
    session.execute.return_value = MagicMock(scalar_one_or_none=MagicMock(return_value=change))
    applier = AsyncMock(return_value=SimpleNamespace(success=True))
    with pytest.raises(HTTPException) as caught:
        await AdapterStagingService(session).apply_change(change.id, force=True, applier=applier)
    assert caught.value.status_code == 409
    assert "can no longer be opened" in caught.value.detail
    applier.assert_not_awaited()
    assert change.status == "pending"


def test_a_remote_migrations_target_endpoint_is_sealed_and_masked() -> None:
    """Its value holds the target cluster's API token (found 2026-12-10)."""
    from app.core.redaction import redact_secrets

    endpoint = "apitoken=PVEAPIToken=root@pam!migrate=token-secret-9,host=pve-b.example.net"
    payload = {"node": "pve1", "vmid": 101, "target_endpoint": endpoint}
    sealed = seal_secrets(payload)
    assert sealed["target_endpoint"].startswith(SEALED)
    assert "token-secret-9" not in str(sealed)
    assert open_secrets(sealed) == payload
    masked = redact_secrets({**payload, "target-endpoint": endpoint})
    assert masked["target_endpoint"] == masked["target-endpoint"] == "***"


def test_an_omada_radius_secret_is_sealed() -> None:
    payload = {"name": "corp", "authServer": [{"radiusPwd": "auth-s3cret"}]}
    sealed = seal_secrets(payload)
    assert sealed["authServer"][0]["radiusPwd"].startswith(SEALED)
    assert "auth-s3cret" not in str(sealed)
    assert open_secrets(sealed) == payload
