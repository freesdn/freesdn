# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The revisions that seal stored values refuse ``alembic upgrade --sql`` (12-18 review,
Medium): offline, 063 skipped its sealing, and the SQL written out went past it with
the providers' URLs and logins left in plain text, which no later revision seals."""

from __future__ import annotations

import importlib.util
import pathlib
from types import SimpleNamespace
from typing import Any

import pytest

VERSIONS = pathlib.Path(__file__).resolve().parents[2] / "alembic" / "versions"


def _revision(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"seal_{name}", VERSIONS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _NoDatabase:
    """Offline: any use of a connection is a failure of the test."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"op.{name} used offline")


@pytest.mark.parametrize(
    ("name", "step"),
    [
        ("041_seal_staged_secrets", "upgrade"),
        ("041_seal_staged_secrets", "downgrade"),
        ("061_seal_enterprise_config", "upgrade"),
        ("063_seal_notification_urls", "upgrade"),
        ("066_seal_webhook_urls", "upgrade"),
        ("066_seal_webhook_urls", "downgrade"),
        ("070_seal_rule_notify_secrets", "upgrade"),
        ("070_seal_rule_notify_secrets", "downgrade"),
        ("071_seal_channels_and_retries", "upgrade"),
        ("071_seal_channels_and_retries", "downgrade"),
        ("073_seal_fabric_op_params", "upgrade"),
        ("073_seal_fabric_op_params", "downgrade"),
        ("074_seal_provider_headers", "upgrade"),
        ("074_seal_provider_headers", "downgrade"),
    ],
)
def test_a_seal_revision_refuses_offline_sql(monkeypatch, name: str, step: str) -> None:
    revision = _revision(name)
    monkeypatch.setattr(revision, "context", SimpleNamespace(is_offline_mode=lambda: True))
    monkeypatch.setattr(revision, "op", _NoDatabase())

    with pytest.raises(RuntimeError, match="cannot be written out as SQL"):
        getattr(revision, step)()
