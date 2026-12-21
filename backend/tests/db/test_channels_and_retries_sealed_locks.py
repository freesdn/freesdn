# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 071 seals the hidden notification settings of SLA policies, correlation
rules, agents and agent schedules (R22) and the address of each recorded notification
retry (R24) saved before they were sealed, with every table held before the first read;
its downgrade opens them, changes nothing when one cannot be opened, and leaves a check
on each table that refuses a sealed value, which the upgrade drops first (as 066 and 070
do). Run here against a recorded connection;
tests/db/test_channels_and_retries_sealed_migration.py runs it on a database."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.core.security_utils import decrypt_field, encrypt_field

VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"
HOOK = "https://hooks.example.invalid/services/T01/B02/r22-migration"
CHANNELS = {
    "email": {"enabled": True, "recipients": "ops@example.invalid"},
    "webhook": {"enabled": True, "url": HOOK, "method": "POST", "secret": "r22-signing"},
}
CHANNEL_TABLES = (
    "core.sla_policies",
    "events.correlation_rules",
    "agents.remote_agents",
    "agents.agent_schedules",
)
DELIVERIES = "core.notification_deliveries"
RETRY = {
    "provider_id": None,
    "recipient": HOOK,
    "body": "Device down",
    "body_html": None,
    "max_retries": 5,
    "organization_id": None,
}


def _revision() -> Any:
    spec = importlib.util.spec_from_file_location(
        "seal_071", VERSIONS / "071_seal_channels_and_retries.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Bind:
    """Records each statement; a read of a table returns its next page (none left, no
    rows)."""

    def __init__(self, pages: dict[str, list[list[tuple[str, str]]]]) -> None:
        self.statements: list[str] = []
        self.writes: list[dict[str, Any]] = []
        self._pages = pages

    def execute(self, statement: Any, params: Any = None) -> Any:
        text = " ".join(str(statement).split())
        self.statements.append(text)
        rows: list[tuple[str, str]] = []
        if text.startswith("SELECT"):
            table = next(name for name in self._pages if f"FROM {name} " in text)
            pages = self._pages[table]
            rows = pages.pop(0) if pages else []
        elif text.startswith("UPDATE"):
            self.writes.append({"text": text, **(params or {})})
        return SimpleNamespace(all=lambda: rows)


def _wire(monkeypatch: pytest.MonkeyPatch, revision: Any, bind: _Bind) -> None:
    monkeypatch.setattr(revision, "context", SimpleNamespace(is_offline_mode=lambda: False))
    monkeypatch.setattr(revision, "op", SimpleNamespace(get_bind=lambda: bind))
    monkeypatch.setattr(
        revision.sa, "inspect", lambda _bind: SimpleNamespace(has_table=lambda *_a, **_k: True)
    )


def _pages(channels: Any, retry: Any) -> dict[str, list[list[tuple[str, str]]]]:
    pages = {name: [[(str(uuid4()), json.dumps(channels))]] for name in CHANNEL_TABLES}
    pages[DELIVERIES] = [[(str(uuid4()), json.dumps(retry))]]
    return pages


def _sealed(value: Any) -> str:
    return encrypt_field(json.dumps(value, separators=(",", ":")))


def _locks() -> list[str]:
    return [f"LOCK TABLE {name} IN ACCESS EXCLUSIVE MODE" for name in (*CHANNEL_TABLES, DELIVERIES)]


def test_the_upgrade_holds_every_table_then_seals_what_replies_hide(monkeypatch) -> None:
    revision = _revision()
    bind = _Bind(_pages(CHANNELS, RETRY))
    _wire(monkeypatch, revision, bind)

    revision.upgrade()

    assert bind.statements[:6] == [
        *_locks(),
        "ALTER TABLE core.sla_policies DROP CONSTRAINT IF EXISTS sla_policies_channels_open_071",
    ]
    *channels, retry = (json.loads(write["value"]) for write in bind.writes)
    assert len(channels) == len(CHANNEL_TABLES)
    for stored in channels:
        assert stored["email"] == CHANNELS["email"]
        assert stored["webhook"]["method"] == "POST"
        assert json.loads(decrypt_field(stored["webhook"]["url"])) == HOOK
        assert json.loads(decrypt_field(stored["webhook"]["secret"])) == "r22-signing"
    assert json.loads(decrypt_field(retry["recipient"])) == HOOK
    assert {**retry, "recipient": HOOK} == RETRY, "only a retry's address is sealed"
    assert "hooks.example.invalid" not in json.dumps([channels, retry])
    assert "r22-signing" not in json.dumps(channels)


def test_the_upgrade_writes_nothing_already_sealed(monkeypatch) -> None:
    revision = _revision()
    sealed_channels = {"webhook": {"enabled": True, "url": _sealed(HOOK)}}
    typed = {"slack": {"channel": "fernet:typed"}}
    pages = {
        name: [[(str(uuid4()), json.dumps(sealed_channels)), (str(uuid4()), json.dumps(typed))]]
        for name in CHANNEL_TABLES
    }
    pages[DELIVERIES] = [
        [
            (str(uuid4()), json.dumps({**RETRY, "recipient": _sealed(HOOK)})),
            (str(uuid4()), json.dumps({"claimed_attempt": 2})),
        ]
    ]
    bind = _Bind(pages)
    _wire(monkeypatch, revision, bind)

    revision.upgrade()

    assert bind.writes == []


def test_the_downgrade_holds_every_table_opens_them_and_leaves_the_checks(
    monkeypatch,
) -> None:
    revision = _revision()
    sealed_channels = {
        **CHANNELS,
        "webhook": {**CHANNELS["webhook"], "url": _sealed(HOOK), "secret": _sealed("r22-signing")},
    }
    bind = _Bind(_pages(sealed_channels, {**RETRY, "recipient": _sealed(HOOK)}))
    _wire(monkeypatch, revision, bind)

    revision.downgrade()

    assert bind.statements[:5] == _locks()
    assert [json.loads(write["value"]) for write in bind.writes] == [
        *(CHANNELS for _ in CHANNEL_TABLES),
        RETRY,
    ]
    checks = [
        ("core.sla_policies", "sla_policies_channels_open_071"),
        ("events.correlation_rules", "correlation_rules_channels_open_071"),
        ("agents.remote_agents", "remote_agents_channels_open_071"),
        ("agents.agent_schedules", "agent_schedules_channels_open_071"),
    ]
    expected: list[str] = []
    for table, check in checks:
        expected += [
            f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {check}",
            f"ALTER TABLE {table} ADD CONSTRAINT {check} "
            "CHECK (strpos(CAST(notification_channels AS text), '\"fernet:gAAAAA') = 0)",
        ]
    expected += [
        "ALTER TABLE core.notification_deliveries DROP CONSTRAINT IF EXISTS "
        "notification_deliveries_retry_open_071",
        "ALTER TABLE core.notification_deliveries ADD CONSTRAINT "
        "notification_deliveries_retry_open_071 CHECK (left(retry_payload ->> 'recipient', "
        "13) IS DISTINCT FROM 'fernet:gAAAAA')",
    ]
    assert bind.statements[-10:] == expected


def test_the_downgrade_opens_only_a_retry_s_address(monkeypatch) -> None:
    """A body is sent as written: one quoting what looks like a seal is left alone."""
    revision = _revision()
    quoted = {**RETRY, "body": "fernet:gAAAAA-quoted-by-a-webhook-answer"}
    bind = _Bind(_pages({}, quoted))
    _wire(monkeypatch, revision, bind)

    revision.downgrade()

    assert bind.writes == []


def test_a_downgrade_meeting_a_value_its_key_cannot_open_changes_nothing(monkeypatch) -> None:
    from cryptography.fernet import Fernet

    revision = _revision()
    foreign = "fernet:" + Fernet(Fernet.generate_key()).encrypt(b'"x"').decode()
    row = str(uuid4())
    pages: dict[str, list[list[tuple[str, str]]]] = {
        "core.sla_policies": [[(str(uuid4()), json.dumps({"webhook": {"url": _sealed(HOOK)}}))]],
        "events.correlation_rules": [],
        "agents.remote_agents": [],
        "agents.agent_schedules": [],
        DELIVERIES: [[(row, json.dumps({**RETRY, "recipient": foreign}))]],
    }
    bind = _Bind(pages)
    _wire(monkeypatch, revision, bind)

    with pytest.raises(RuntimeError) as refused:
        revision.downgrade()

    assert row in str(refused.value) and "nothing was changed" in str(refused.value)
    assert foreign not in str(refused.value)
    assert bind.writes == []
    assert not any(text.startswith("ALTER") for text in bind.statements)
