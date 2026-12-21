# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 041 seals the secrets that staged changes written before it keep in plain text.

Runs the real Alembic CLI against a scratch database upgraded from the frozen baseline
to 040, with staged changes written the way 26.12.0 wrote them (secrets in plain text),
and checks the upgrade seals every secret in place, pending and history alike, leaves a
row without secrets alone, can run again, and that a downgrade gives the older code its
plain values back.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import sqlalchemy as sa

from app.core.staged_secrets import SEALED, SEALED_JSON
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "041_seal_staged_secrets"
PREVIOUS = "040_camera_web_port"

ORG = str(uuid4())
PENDING = str(uuid4())
APPLIED = str(uuid4())
PLAIN = str(uuid4())
SIP = "sip-secret-7920-xyz"
PSK = "psk-branch-abc-123"

ROWS = {
    PENDING: (
        "pending",
        {"name": "fsdn phone 7920", "extPassword": SIP, "credentials": {"pass": "x"}},
    ),
    APPLIED: ("applied", {"tunnels": [{"name": "branch", "pre_shared_key": PSK}]}),
    PLAIN: ("pending", {"vmid": "101", "name": "web-01", "secret": "***"}),
}


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_staged_secrets_041"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.organizations (id, name, slug, is_active, settings) "
                    "VALUES (:id, 'Sealed fixture', 'sealed-fixture', true, '{}'::jsonb)"
                ),
                {"id": ORG},
            )
            for row_id, (status, payload) in ROWS.items():
                conn.execute(
                    sa.text(
                        "INSERT INTO core.adapter_pending_changes (id, organization_id, "
                        "feature, operation, target_id, payload, status, created_at, "
                        "updated_at) VALUES (:id, :org, 'pbx.extension.create', 'create', "
                        "'7920', CAST(:payload AS jsonb), :status, now(), now())"
                    ),
                    {"id": row_id, "org": ORG, "payload": json.dumps(payload), "status": status},
                )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _payloads(engine: sa.Engine) -> dict[str, dict]:
    with engine.connect() as conn:
        rows = conn.execute(
            sa.text("SELECT id::text, payload::text FROM core.adapter_pending_changes")
        ).all()
    return {row_id: json.loads(text) for row_id, text in rows}


def _updated_at(engine: sa.Engine) -> dict[str, object]:
    with engine.connect() as conn:
        rows = conn.execute(
            sa.text("SELECT id::text, updated_at FROM core.adapter_pending_changes")
        ).all()
    return dict(rows)


def test_upgrade_seals_every_staged_secret_and_downgrade_opens_them(at_previous) -> None:
    engine, url = at_previous
    times = _updated_at(engine)

    run_alembic(url, "upgrade", REVISION)

    sealed = _payloads(engine)
    raw = json.dumps(sealed)
    assert SIP not in raw and PSK not in raw
    assert sealed[PENDING]["extPassword"].startswith(SEALED)
    assert sealed[PENDING]["credentials"].startswith(SEALED_JSON)
    assert sealed[PENDING]["name"] == "fsdn phone 7920"
    # History rows are sealed too: an applied change's payload is kept.
    assert sealed[APPLIED]["tunnels"][0]["pre_shared_key"].startswith(SEALED)
    # A row without secrets (and the ledger's "***") is left as it was.
    assert sealed[PLAIN] == ROWS[PLAIN][1]
    # Only the payload changes; the history keeps its times.
    assert _updated_at(engine) == times

    # The runtime opens them with the same key.
    from app.core.staged_secrets import open_secrets

    assert open_secrets(sealed[PENDING]) == ROWS[PENDING][1]
    assert open_secrets(sealed[APPLIED]) == ROWS[APPLIED][1]

    # A downgrade gives the older code (plain JSONB) its plain values back, and the
    # next upgrade seals them again.
    run_alembic(url, "downgrade", PREVIOUS)
    assert _payloads(engine) == {row_id: payload for row_id, (_, payload) in ROWS.items()}
    run_alembic(url, "upgrade", REVISION)
    again = _payloads(engine)
    assert open_secrets(again[PENDING]) == ROWS[PENDING][1]
    assert again[PLAIN] == ROWS[PLAIN][1]
