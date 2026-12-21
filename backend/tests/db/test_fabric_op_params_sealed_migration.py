# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 073 seals the parameters of the automation rules' fabric.operation actions
saved before they were sealed (R23).

Runs the real Alembic CLI against a scratch database upgraded from the frozen baseline
to 072, with a rule written the way 26.12.0 wrote it (every parameter in plain text) next
to a webhook action whose address 070 sealed, and checks the upgrade seals the hidden
parameters in place and leaves the rest alone; that its downgrade opens them for the
older code and leaves a check that refuses a sealed value in them, and only in them,
which the upgrade takes away again; and that a downgrade meeting a value its key cannot
open changes nothing.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import sqlalchemy as sa
from cryptography.fernet import Fernet

from app.core.channel_secrets import open_channels
from app.core.security_utils import encrypt_field
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "073_seal_fabric_op_params"
PREVIOUS = "072_unrunnable_schedules_off"

HOOK = "https://hooks.example.invalid/in/r23-db"
BEARER = "Bearer r23-db-header"
WEBHOOK_PARAMS = {
    "url": HOOK,
    "method": "POST",
    "headers": {"Authorization": BEARER},
    "payload": {"note": "device down"},
}
SEALED_ADDRESS = encrypt_field(json.dumps("https://hooks.example.invalid/in/070-db"))
ACTIONS = [
    {
        "action_type": "fabric.operation",
        "params": {"operation_id": "fabric.webhook", "operation_params": WEBHOOK_PARAMS},
    },
    {"action_type": "notify.webhook", "params": {"url": SEALED_ADDRESS, "title": "Down"}},
]
ORG, RULE = (str(uuid4()) for _ in range(2))


def _set_actions(conn: sa.Connection, actions: list[dict]) -> None:
    conn.execute(
        sa.text(
            "UPDATE core.automation_rules SET actions = CAST(:actions AS jsonb) "
            "WHERE id = CAST(:id AS uuid)"
        ),
        {"actions": json.dumps(actions), "id": RULE},
    )


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_fabric_op_params_073"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.organizations (id, name, slug, settings, is_active) "
                    "VALUES (CAST(:id AS uuid), 'R23 org', :slug, '{}'::jsonb, true)"
                ),
                {"id": ORG, "slug": "r23-" + ORG[:8]},
            )
            conn.execute(
                sa.text(
                    "INSERT INTO core.automation_rules (id, organization_id, name, "
                    "trigger_type, trigger_config, actions, status, priority, "
                    "cooldown_seconds, max_triggers_per_hour, trigger_count) VALUES "
                    "(CAST(:id AS uuid), CAST(:org AS uuid), 'r23', 'event', "
                    "CAST('{}' AS jsonb), CAST(:actions AS jsonb), 'active', 0, 0, 100, 0)"
                ),
                {"id": RULE, "org": ORG, "actions": json.dumps(ACTIONS)},
            )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _stored(engine: sa.Engine) -> list[dict]:
    with engine.connect() as conn:
        text = conn.execute(
            sa.text(
                "SELECT CAST(actions AS text) FROM core.automation_rules "
                "WHERE id = CAST(:id AS uuid)"
            ),
            {"id": RULE},
        ).scalar_one()
    return json.loads(text)


def test_the_operation_params_are_sealed_in_place(at_previous) -> None:
    engine, url = at_previous

    run_alembic(url, "upgrade", REVISION)

    stored = _stored(engine)
    inner = stored[0]["params"]["operation_params"]
    assert "hooks.example.invalid" not in json.dumps(inner) and BEARER not in json.dumps(inner)
    assert inner["method"] == "POST" and inner["payload"] == {"note": "device down"}
    assert open_channels(inner) == WEBHOOK_PARAMS
    assert stored[1] == ACTIONS[1], "070's sealed address is left alone"


def test_the_downgrade_opens_them_and_the_upgrade_seals_them_again(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)

    run_alembic(url, "downgrade", PREVIOUS)
    assert _stored(engine) == ACTIONS
    # An API of 073 still running cannot write a sealed parameter the older code could
    # not open: the check the downgrade left refuses it. A webhook action's sealed
    # address, which the code of 072 opens, is still let in.
    sealed_hook = {**WEBHOOK_PARAMS, "url": encrypt_field(json.dumps(HOOK))}
    refused = [{**ACTIONS[0], "params": {**ACTIONS[0]["params"], "operation_params": sealed_hook}}]
    with pytest.raises(sa.exc.IntegrityError), engine.begin() as conn:
        _set_actions(conn, refused)
    with engine.begin() as conn:
        _set_actions(conn, ACTIONS)

    run_alembic(url, "upgrade", REVISION)
    again = _stored(engine)
    assert open_channels(again[0]["params"]["operation_params"]) == WEBHOOK_PARAMS
    assert "hooks.example.invalid/in/r23-db" not in json.dumps(again)


def test_a_downgrade_meeting_a_value_its_key_cannot_open_changes_nothing(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    foreign = "fernet:" + Fernet(Fernet.generate_key()).encrypt(b'"x"').decode()
    held = [
        {
            "action_type": "fabric.operation",
            "params": {"operation_id": "fabric.webhook", "operation_params": {"url": foreign}},
        }
    ]
    with engine.begin() as conn:
        _set_actions(conn, held)
    before = _stored(engine)

    refused = run_alembic(url, "downgrade", PREVIOUS, expect_success=False)

    assert refused.returncode != 0
    assert RULE in refused.stderr and "nothing was changed" in refused.stderr
    assert foreign not in refused.stderr
    assert _stored(engine) == before
