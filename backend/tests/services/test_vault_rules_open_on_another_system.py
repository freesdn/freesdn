# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a rule holds sealed works after a restore on another system (E1327).

A webhook's address and an operation's parameters are sealed with the key of the system
that stored them. A vault carried them as they were: restored on another system, the rule
was there and every delivery failed, with nothing said in the report.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app.api.v1.endpoints.automation import _sealed_actions
from app.core import security_utils
from app.core.channel_secrets import is_sealed, open_value
from app.models.automation import AutomationRuleRecord
from app.services.backup import (
    BackupService,
    GoogleDriveStorageBackend,
    StorageConfigurationError,
    _google_service_account,
)
from tests.services.test_backup_empty_database_round_trip import (
    _empty,
    _open,
    _restore,
    _write,
)
from tests.services.test_backup_empty_database_round_trip import core_only as core_only
from tests.services.test_backup_empty_database_round_trip import source as source

ADDRESS = "https://hooks.example.test/T000/B000/part-that-posts"


@pytest.fixture
def key(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The field key of the system; calling it makes this another system."""
    held = {"key": Fernet(Fernet.generate_key())}
    monkeypatch.setattr(security_utils, "_get_fernet", lambda: held["key"])
    return lambda: held.update(key=Fernet(Fernet.generate_key()))


async def _rule(source: Any) -> None:
    actions = [{"action_type": "notify.webhook", "params": {"url": ADDRESS, "method": "POST"}}]
    source.db.add(
        AutomationRuleRecord(
            organization_id=source.org_id,
            name="tell the chat",
            trigger_type="event",
            trigger_config={},
            actions=_sealed_actions(actions),
        )
    )
    await source.db.flush()


async def _stored(source: Any) -> dict[str, Any]:
    rule = (await source.db.scalars(select(AutomationRuleRecord))).one()
    return dict(rule.actions[0]["params"])


async def test_a_vault_brings_the_webhooks_address_to_another_system(source, key) -> None:
    await _rule(source)
    assert is_sealed((await _stored(source))["url"])
    _, raw = await _write(source, secrets=True)

    await _empty(source)
    key()  # another system
    await _restore(source, raw, secrets=True)

    params = await _stored(source)
    assert is_sealed(params["url"]), "stored in plain text"
    assert open_value(params["url"]) == ADDRESS
    assert params["method"] == "POST"


async def test_a_config_snapshot_still_does_not_show_it(source, key) -> None:
    await _rule(source)
    _, raw = await _write(source, secrets=False)
    assert "part-that-posts" not in _open(raw, secrets=False).model_dump_json()


@pytest.mark.parametrize("address", [None, "https://192.0.2.9/token", "http://localhost/"])
async def test_a_service_account_signs_in_at_google_only(address) -> None:
    """E1331: Google's library posts to the ``token_uri`` in the file."""
    account = {"type": "service_account", "client_email": "a@b.example", "token_uri": address}
    with pytest.raises(StorageConfigurationError, match="token_uri"):
        _google_service_account(account)
    with pytest.raises(StorageConfigurationError, match="token_uri"):
        GoogleDriveStorageBackend({"credentials_json": account})._get_service()
    with pytest.raises(StorageConfigurationError, match="token_uri"):
        await BackupService(None).create_storage_location(  # type: ignore[arg-type]
            name="drive",
            storage_type="gdrive",
            config={},
            credentials={"credentials_json": account},
            organization_id=uuid4(),
        )


def test_googles_own_file_is_taken() -> None:
    account = {"token_uri": "https://oauth2.googleapis.com/token", "client_email": "a@b.example"}
    assert _google_service_account(account) is account
