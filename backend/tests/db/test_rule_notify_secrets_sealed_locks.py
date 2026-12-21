# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 070 seals the alert rules' hidden notification settings and the automation
rules' webhook addresses saved before they were sealed (R20), with both tables held
before the first read; its downgrade opens them, changes nothing when one cannot be
opened, and leaves a check on each table that refuses a sealed value, which the upgrade
drops first (as 066 does). Run here against a recorded connection;
tests/db/test_rule_notify_secrets_sealed_migration.py runs it on a database."""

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
HOOK = "https://hooks.example.invalid/services/T01/B02/r20-migration"
CHANNELS = {
    "email": {"enabled": True, "recipients": "ops@example.invalid"},
    "webhook": {"enabled": True, "url": HOOK, "method": "POST"},
}
ACTIONS = [
    {"action_type": "notify.webhook", "params": {"url": HOOK, "title": "Down"}},
    {"action_type": "notify.email", "params": {"to": "ops@example.invalid"}},
]


def _revision() -> Any:
    spec = importlib.util.spec_from_file_location(
        "seal_070", VERSIONS / "070_seal_rule_notify_secrets.py"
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


def _pages(channels: Any, actions: Any) -> dict[str, list[list[tuple[str, str]]]]:
    return {
        "events.alert_rules": [[(str(uuid4()), json.dumps(channels))]],
        "core.automation_rules": [[(str(uuid4()), json.dumps(actions))]],
    }


def _sealed(value: Any) -> str:
    return encrypt_field(json.dumps(value, separators=(",", ":")))


def test_the_upgrade_holds_both_tables_then_seals_what_replies_hide(monkeypatch) -> None:
    revision = _revision()
    bind = _Bind(_pages(CHANNELS, ACTIONS))
    _wire(monkeypatch, revision, bind)

    revision.upgrade()

    assert bind.statements[:3] == [
        "LOCK TABLE events.alert_rules IN ACCESS EXCLUSIVE MODE",
        "LOCK TABLE core.automation_rules IN ACCESS EXCLUSIVE MODE",
        "ALTER TABLE events.alert_rules DROP CONSTRAINT IF EXISTS alert_rules_channels_open_070",
    ]
    channels, actions = (json.loads(write["value"]) for write in bind.writes)
    assert channels["email"] == CHANNELS["email"]
    assert channels["webhook"]["method"] == "POST"
    assert json.loads(decrypt_field(channels["webhook"]["url"])) == HOOK
    assert actions[1] == ACTIONS[1], "only a webhook action's address is sealed"
    assert json.loads(decrypt_field(actions[0]["params"]["url"])) == HOOK
    assert actions[0]["params"]["title"] == "Down"
    assert "hooks.example.invalid" not in json.dumps([channels, actions])


def test_the_upgrade_writes_nothing_already_sealed(monkeypatch) -> None:
    revision = _revision()
    sealed_channels = {"webhook": {"enabled": True, "url": _sealed(HOOK)}}
    sealed_actions = [{"action_type": "notify.webhook", "params": {"url": _sealed(HOOK)}}]
    typed = {"slack": {"channel": "fernet:typed"}}
    bind = _Bind(
        {
            "events.alert_rules": [
                [(str(uuid4()), json.dumps(sealed_channels)), (str(uuid4()), json.dumps(typed))]
            ],
            "core.automation_rules": [[(str(uuid4()), json.dumps(sealed_actions))]],
        }
    )
    _wire(monkeypatch, revision, bind)

    revision.upgrade()

    assert bind.writes == []


def test_the_downgrade_holds_both_tables_opens_them_and_leaves_the_checks(
    monkeypatch,
) -> None:
    revision = _revision()
    sealed_channels = {**CHANNELS, "webhook": {**CHANNELS["webhook"], "url": _sealed(HOOK)}}
    sealed_actions = [
        {**ACTIONS[0], "params": {**ACTIONS[0]["params"], "url": _sealed(HOOK)}},
        ACTIONS[1],
    ]
    bind = _Bind(_pages(sealed_channels, sealed_actions))
    _wire(monkeypatch, revision, bind)

    revision.downgrade()

    assert bind.statements[:2] == [
        "LOCK TABLE events.alert_rules IN ACCESS EXCLUSIVE MODE",
        "LOCK TABLE core.automation_rules IN ACCESS EXCLUSIVE MODE",
    ]
    assert [json.loads(write["value"]) for write in bind.writes] == [CHANNELS, ACTIONS]
    assert bind.statements[-4:] == [
        "ALTER TABLE events.alert_rules DROP CONSTRAINT IF EXISTS alert_rules_channels_open_070",
        "ALTER TABLE events.alert_rules ADD CONSTRAINT alert_rules_channels_open_070 "
        "CHECK (strpos(CAST(notification_channels AS text), '\"fernet:gAAAAA') = 0)",
        "ALTER TABLE core.automation_rules DROP CONSTRAINT IF EXISTS "
        "automation_rules_actions_open_070",
        "ALTER TABLE core.automation_rules ADD CONSTRAINT automation_rules_actions_open_070 "
        "CHECK (strpos(CAST(actions AS text), '\"fernet:gAAAAA') = 0)",
    ]


def test_a_downgrade_meeting_a_value_its_key_cannot_open_changes_nothing(monkeypatch) -> None:
    from cryptography.fernet import Fernet

    revision = _revision()
    foreign = "fernet:" + Fernet(Fernet.generate_key()).encrypt(b'"x"').decode()
    row = str(uuid4())
    bind = _Bind(
        {
            "events.alert_rules": [[(row, json.dumps({"webhook": {"url": foreign}}))]],
            "core.automation_rules": [],
        }
    )
    _wire(monkeypatch, revision, bind)

    with pytest.raises(RuntimeError) as refused:
        revision.downgrade()

    assert row in str(refused.value) and "nothing was changed" in str(refused.value)
    assert foreign not in str(refused.value)
    assert bind.writes == []
    assert not any(text.startswith("ALTER") for text in bind.statements)
