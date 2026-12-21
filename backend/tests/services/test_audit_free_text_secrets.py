# SPDX-License-Identifier: AGPL-3.0-only
"""Free text in audit rows (N7).

The audit sanitizer hid a value only when its key had a secret's name (a short
substring list), and never read the text itself or the error message. A credential
that reached an audit row under any other name was stored as written, then shown on
the audit page and in its exports: a URL login, a credential parameter in a path, a
pre-shared key or SNMP community, an exception's text, or the truncated JSON head a
camera config write records for a large before/after state.

Every audit row is written through ``AuditService._sanitize_entry`` (``log`` and
``persist_record``), so that is where free text is now hidden whole when it may hold
a credential (``app/core/url_secrets.py`` through ``app/core/redaction.mask_config``).
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.models.security_audit import AuditLogRecord
from app.modules.cameras import config_write
from app.services.audit import AuditService

CANARY = "synthetic-canary-n7"
MASK = "[REDACTED]"
PAYLOADS = ("changes", "previous_state", "new_state", "extra_metadata")


@pytest.fixture
def stored(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Entries ``AuditService.log`` hands to storage (no database)."""
    entries: list[Any] = []

    async def _capture(self: AuditService, entry: Any, *, strict: bool = False) -> None:
        entries.append(entry)

    monkeypatch.setattr(AuditService, "_store_entry", _capture)
    return entries


async def _log(stored: list[Any], **fields: Any) -> Any:
    await AuditService(db=MagicMock()).log(action="n7_probe", resource_type="device", **fields)
    (entry,) = stored
    return entry


LEAKS: dict[str, dict[str, Any]] = {
    "url login": {"storage_path": f"sftp://backup:{CANARY}@192.0.2.10/backups"},
    "credential parameter": {"requested_path": f"/api/v2/sites?password={CANARY}"},
    "pre-shared key": {"psk": CANARY},
    "passphrase": {"passphrase": CANARY},
    "snmp community": {"community": CANARY},
    "login nested in a list": {"targets": [{"url": f"https://admin:{CANARY}@192.0.2.20/"}]},
    "truncated config head": {
        "after": {
            "_truncated": True,
            "len": 4096,
            "head": f'{{"enabled": true, "password": "{CANARY}", "grid_map": "ff',
        }
    },
}


@pytest.mark.parametrize("field", PAYLOADS)
@pytest.mark.parametrize("case", sorted(LEAKS))
async def test_credential_in_free_text_is_hidden(stored: list[Any], field: str, case: str) -> None:
    entry = await _log(stored, **{field: LEAKS[case]})
    assert CANARY not in json.dumps(getattr(entry, field))


ERRORS = (
    f"connect failed for rtsp://admin:{CANARY}@192.0.2.30:554/Streaming/Channels/101",
    f"device answered 401 for /cgi-bin/api.values.get?request=P2&password={CANARY}",
)


@pytest.mark.parametrize("message", ERRORS)
async def test_error_message_that_may_hold_a_credential_is_hidden(
    stored: list[Any], message: str
) -> None:
    entry = await _log(stored, status="failure", error_message=message)
    assert entry.error_message == MASK


KEPT: dict[str, Any] = {
    "name": "Lobby camera 2",
    "host": "192.0.2.40:8443",
    "source": "marketplace:netbox-sync",
    "start": "2026-12-19T10:00:00+00:00",
    "destination": "SIP/100@from-internal",
    "email": "admin@example.com",
    "requested_path": "/openapi/v1/sites?page=1&pageSize=10",
    "enabled": True,
    "count": 3,
    "event_ids": ["4a1c", "77e0"],
}


async def test_ordinary_free_text_is_kept(stored: list[Any]) -> None:
    entry = await _log(
        stored,
        extra_metadata=dict(KEPT),
        status="failure",
        error_message="Task timed out after 30 minutes",
    )
    assert entry.extra_metadata == KEPT
    assert entry.error_message == "Task timed out after 30 minutes"


async def test_secret_names_are_still_hidden_whole(stored: list[Any]) -> None:
    entry = await _log(
        stored,
        changes={"password": {"old": None, "new": CANARY}, "keys": [CANARY, CANARY]},
        extra_metadata={"items": [{"access_token": CANARY, "ok": True}]},
    )
    assert entry.changes == {"password": MASK, "keys": MASK}
    assert entry.extra_metadata == {"items": [{"access_token": MASK, "ok": True}]}


def test_persisted_rows_are_hidden_the_same_way() -> None:
    """``persist_record`` (the security-audit writer, device migration, setup) runs
    the same sanitizer on the transient row before it is signed."""
    record = AuditLogRecord(
        action="n7_probe",
        resource_type="device",
        status="failure",
        error_message=f"fetch https://admin:{CANARY}@192.0.2.50/backup failed",
        extra_metadata={"storage_path": f"sftp://backup:{CANARY}@192.0.2.10/x"},
        new_state={"psk": CANARY},
    )
    AuditService(db=MagicMock())._sanitize_entry(record)
    assert record.error_message == MASK
    assert CANARY not in json.dumps([record.extra_metadata, record.new_state])


async def test_camera_config_write_failure_audit_hides_the_credential(stored: list[Any]) -> None:
    """The camera config-write envelope records the exception's text and a large
    before-state as a truncated JSON head; neither may carry a credential."""
    camera = MagicMock(id=uuid4())
    camera.name = "Lobby camera 2"
    before = {"enabled": True, "password": CANARY, "grid_map": "f" * 3000}
    await config_write._audit(
        MagicMock(),
        uuid4(),
        uuid4(),
        camera,
        "motion_detection",
        "failure",
        before,
        None,
        error=f"PUT failed: rtsp://admin:{CANARY}@192.0.2.30:554/ refused",
        rolled_back=False,
    )
    (entry,) = stored
    assert entry.extra_metadata["config"] == "motion_detection"
    assert CANARY not in json.dumps(entry.extra_metadata)
