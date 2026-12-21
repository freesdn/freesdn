# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 073 seals the parameters of the automation rules' fabric.operation actions
saved before they were sealed (R23), with the table held before the first read; its
downgrade opens them, changes nothing when one cannot be opened, and leaves a check
that refuses a sealed value in those parameters, which the upgrade drops first (as 070
and 071 do). Run here against a recorded connection;
tests/db/test_fabric_op_params_sealed_migration.py runs it on a database."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.core.channel_secrets import open_channels, seal_channels
from app.core.security_utils import encrypt_field

VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"
HOOK = "https://hooks.example.invalid/in/r23-migration"
BEARER = "Bearer r23-migration-header"
WEBHOOK_PARAMS = {
    "url": HOOK,
    "method": "POST",
    "headers": {"Authorization": BEARER},
    "payload": {"note": "device down"},
}
NOTIFY_PARAMS = {
    "channels": {"webhook": {"enabled": True, "url": HOOK}, "email": {"enabled": True}},
    "title": "Down",
}
SEALED_ADDRESS = encrypt_field(json.dumps("https://hooks.example.invalid/in/070"))
ACTIONS = [
    {
        "action_type": "fabric.operation",
        "params": {"operation_id": "fabric.webhook", "operation_params": WEBHOOK_PARAMS},
    },
    {
        "action_type": "fabric.operation",
        "params": {"operation_id": "fabric.notify", "operation_params": NOTIFY_PARAMS},
    },
    {"action_type": "notify.webhook", "params": {"url": SEALED_ADDRESS, "title": "Down"}},
    {"action_type": "fabric.operation", "params": {"operation_id": "cameras.snapshot"}},
]
CHECK = (
    "ALTER TABLE core.automation_rules ADD CONSTRAINT automation_rules_fabric_params_open_073 "
    "CHECK (NOT jsonb_path_exists(actions, '$[*] ? (@.action_type == \"fabric.operation\")"
    ".params.operation_params.** ? (@ starts with \"fernet:gAAAAA\")'))"
)


def _revision() -> Any:
    spec = importlib.util.spec_from_file_location(
        "seal_073", VERSIONS / "073_seal_fabric_op_params.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Bind:
    """Records each statement; a read returns the next page (none left, no rows)."""

    def __init__(self, pages: list[list[tuple[str, str]]]) -> None:
        self.statements: list[str] = []
        self.writes: list[dict[str, Any]] = []
        self._pages = pages

    def execute(self, statement: Any, params: Any = None) -> Any:
        text = " ".join(str(statement).split())
        self.statements.append(text)
        rows: list[tuple[str, str]] = []
        if text.startswith("SELECT"):
            rows = self._pages.pop(0) if self._pages else []
        elif text.startswith("UPDATE"):
            self.writes.append({"text": text, **(params or {})})
        return SimpleNamespace(all=lambda: rows)


def _wire(monkeypatch: pytest.MonkeyPatch, revision: Any, bind: _Bind) -> None:
    monkeypatch.setattr(revision, "context", SimpleNamespace(is_offline_mode=lambda: False))
    monkeypatch.setattr(revision, "op", SimpleNamespace(get_bind=lambda: bind))
    monkeypatch.setattr(
        revision.sa, "inspect", lambda _bind: SimpleNamespace(has_table=lambda *_a, **_k: True)
    )


def _sealed_actions() -> list[dict[str, Any]]:
    sealed = json.loads(json.dumps(ACTIONS))
    for action in sealed[:2]:
        inner = action["params"]["operation_params"]
        action["params"]["operation_params"] = seal_channels(inner)
    return sealed


def test_the_upgrade_holds_the_table_then_seals_the_operation_params(monkeypatch) -> None:
    revision = _revision()
    bind = _Bind([[(str(uuid4()), json.dumps(ACTIONS))]])
    _wire(monkeypatch, revision, bind)

    revision.upgrade()

    assert bind.statements[:2] == [
        "LOCK TABLE core.automation_rules IN ACCESS EXCLUSIVE MODE",
        "ALTER TABLE core.automation_rules DROP CONSTRAINT IF EXISTS "
        "automation_rules_fabric_params_open_073",
    ]
    [write] = bind.writes
    actions = json.loads(write["value"])
    assert "hooks.example.invalid" not in json.dumps(actions[:2])
    assert BEARER not in json.dumps(actions)
    webhook = actions[0]["params"]["operation_params"]
    assert webhook["method"] == "POST" and webhook["payload"] == {"note": "device down"}
    assert open_channels(webhook) == WEBHOOK_PARAMS
    assert open_channels(actions[1]["params"]["operation_params"]) == NOTIFY_PARAMS
    assert actions[2:] == ACTIONS[2:], "a webhook action and a parameterless one stay"


def test_the_upgrade_writes_nothing_already_sealed(monkeypatch) -> None:
    revision = _revision()
    bind = _Bind([[(str(uuid4()), json.dumps(_sealed_actions()))]])
    _wire(monkeypatch, revision, bind)

    revision.upgrade()

    assert bind.writes == []


def test_the_downgrade_opens_only_the_operation_params_and_leaves_the_check(
    monkeypatch,
) -> None:
    revision = _revision()
    bind = _Bind([[(str(uuid4()), json.dumps(_sealed_actions()))]])
    _wire(monkeypatch, revision, bind)

    revision.downgrade()

    assert bind.statements[0] == "LOCK TABLE core.automation_rules IN ACCESS EXCLUSIVE MODE"
    [write] = bind.writes
    assert json.loads(write["value"]) == ACTIONS, "070's sealed address stays sealed"
    assert bind.statements[-2:] == [
        "ALTER TABLE core.automation_rules DROP CONSTRAINT IF EXISTS "
        "automation_rules_fabric_params_open_073",
        CHECK,
    ]


def test_a_downgrade_meeting_a_value_its_key_cannot_open_changes_nothing(monkeypatch) -> None:
    from cryptography.fernet import Fernet

    revision = _revision()
    foreign = "fernet:" + Fernet(Fernet.generate_key()).encrypt(b'"x"').decode()
    row = str(uuid4())
    held = [
        {
            "action_type": "fabric.operation",
            "params": {"operation_id": "fabric.webhook", "operation_params": {"url": foreign}},
        }
    ]
    bind = _Bind([[(row, json.dumps(held))]])
    _wire(monkeypatch, revision, bind)

    with pytest.raises(RuntimeError) as refused:
        revision.downgrade()

    assert row in str(refused.value) and "nothing was changed" in str(refused.value)
    assert foreign not in str(refused.value)
    assert bind.writes == []
    assert not any(text.startswith("ALTER") for text in bind.statements)
