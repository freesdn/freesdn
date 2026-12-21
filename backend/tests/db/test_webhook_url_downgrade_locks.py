# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""12-18 recheck: 066's downgrade reads every webhook URL and writes each back by id.
Unlocked, an admin's change made between the two was lost, and a webhook added meanwhile
stayed sealed, unreadable by the code before 066. The table is locked before the read.

12-18 a write that waited on that lock went in after the downgrade, sealed.
The downgrade now leaves a check that refuses a sealed URL, and the upgrade drops it
first (tests/db/test_webhook_url_downgrade_writers.py runs both on a database)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"


def _revision() -> Any:
    spec = importlib.util.spec_from_file_location(
        "seal_066_locks", VERSIONS / "066_seal_webhook_urls.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Bind:
    """Records each statement; each read returns the next of ``pages`` (none left,
    no rows)."""

    def __init__(self, *pages: list[tuple[str, str]]) -> None:
        self.statements: list[str] = []
        self._pages = list(pages)

    def execute(self, statement: Any, params: Any = None) -> Any:
        text = " ".join(str(statement).split())
        self.statements.append(text)
        rows = self._pages.pop(0) if text.startswith("SELECT") and self._pages else []
        return SimpleNamespace(all=lambda: rows)


def _wire(monkeypatch: pytest.MonkeyPatch, revision: Any, bind: _Bind) -> None:
    monkeypatch.setattr(revision, "context", SimpleNamespace(is_offline_mode=lambda: False))
    monkeypatch.setattr(
        revision,
        "op",
        SimpleNamespace(
            get_bind=lambda: bind,
            alter_column=lambda *_a, **_k: bind.statements.append("ALTER COLUMN url"),
        ),
    )
    monkeypatch.setattr(
        revision.sa, "inspect", lambda _bind: SimpleNamespace(has_table=lambda *_a, **_k: True)
    )


def test_the_downgrade_locks_the_table_before_it_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    revision = _revision()
    bind = _Bind()
    _wire(monkeypatch, revision, bind)

    revision.downgrade()

    # The strongest mode, taken first: the check the downgrade adds needs it.
    assert bind.statements[0] == "LOCK TABLE core.webhooks IN ACCESS EXCLUSIVE MODE"
    assert bind.statements[1].startswith("SELECT id::text, url FROM core.webhooks")


def test_the_downgrade_leaves_a_check_that_refuses_a_sealed_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.core.security_utils import encrypt_field

    revision = _revision()
    bind = _Bind([(str(uuid4()), encrypt_field("https://hooks.example.test/f20"))])
    _wire(monkeypatch, revision, bind)

    revision.downgrade()

    opened = [i for i, text in enumerate(bind.statements) if text.startswith("UPDATE")]
    check = bind.statements.index(
        "ALTER TABLE core.webhooks ADD CONSTRAINT webhooks_url_open_066 "
        "CHECK (left(url, 7) <> 'fernet:')"
    )
    assert len(opened) == 1 and opened[0] < check == len(bind.statements) - 1


def test_the_upgrade_drops_the_check_before_it_seals(monkeypatch: pytest.MonkeyPatch) -> None:
    revision = _revision()
    bind = _Bind([(str(uuid4()), "https://hooks.example.test/plain")])
    _wire(monkeypatch, revision, bind)

    revision.upgrade()

    assert bind.statements[:2] == [
        "ALTER TABLE core.webhooks DROP CONSTRAINT IF EXISTS webhooks_url_open_066",
        "ALTER COLUMN url",
    ]
    assert bind.statements[-1].startswith("UPDATE core.webhooks SET url")
