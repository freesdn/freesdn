# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 061 seals the secrets device configurations and controller answers keep.

Runs the real Alembic CLI against a scratch database upgraded from the frozen baseline
to 060, with a configuration template and a staged change's controller answer written
the way 26.12.0 wrote them (secrets in plain text), and checks the upgrade seals them
in place, leaves values without a secret alone, can run again, and that a downgrade
gives the older code its plain values back.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import sqlalchemy as sa

from app.core.staged_secrets import SEALED, SEALED_JSON, open_secrets
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "061_seal_enterprise_config"
PREVIOUS = "060_vlan_record_stamp"

ORG = str(uuid4())
TEMPLATE = str(uuid4())
PLAIN_TEMPLATE = str(uuid4())
CHANGE = str(uuid4())
PSK = "branch-wifi-psk-4471"
RADIUS = "radius-shared-9q2"
COMMUNITY = "snmp-ro-community-77"

CONFIG = {
    "wlans": [{"ssid": "branch", "x_passphrase": PSK}],
    "radius": {"server": "10.0.0.5", "secret": RADIUS},
    "snmp": {"community": COMMUNITY, "location": "rack 4"},
    "credentials": {"user": "x"},
}
PLAIN_CONFIG = {"ntp": ["pool.ntp.org"], "secret": "***"}
ANSWER = {"result": {"name": "branch", "psk": PSK}, "errorCode": 0}


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_enterprise_sealed_061"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.organizations (id, name, slug, is_active, settings) "
                    "VALUES (:id, 'Sealed config', 'sealed-config', true, '{}'::jsonb)"
                ),
                {"id": ORG},
            )
            for row_id, config in ((TEMPLATE, CONFIG), (PLAIN_TEMPLATE, PLAIN_CONFIG)):
                conn.execute(
                    sa.text(
                        "INSERT INTO core.config_templates (id, organization_id, name, scope, "
                        "config, priority, is_active) VALUES (:id, :org, :name, "
                        "'organization', CAST(:config AS jsonb), 100, true)"
                    ),
                    {"id": row_id, "org": ORG, "name": row_id[:8], "config": json.dumps(config)},
                )
            conn.execute(
                sa.text(
                    "INSERT INTO core.adapter_pending_changes (id, organization_id, feature, "
                    "operation, target_id, payload, status, applied_response, created_at, "
                    "updated_at) VALUES (:id, :org, 'omada.wlan.update', 'update', 'branch', "
                    "'{}'::jsonb, 'applied', CAST(:answer AS jsonb), now(), now())"
                ),
                {"id": CHANGE, "org": ORG, "answer": json.dumps(ANSWER)},
            )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _stored(engine: sa.Engine) -> tuple[dict[str, dict], dict]:
    with engine.connect() as conn:
        templates = conn.execute(
            sa.text("SELECT id::text, config::text FROM core.config_templates")
        ).all()
        (answer,) = conn.execute(
            sa.text("SELECT applied_response::text FROM core.adapter_pending_changes")
        ).one()
    return {row_id: json.loads(text) for row_id, text in templates}, json.loads(answer)


def test_upgrade_seals_the_secrets_and_downgrade_opens_them(at_previous) -> None:
    engine, url = at_previous

    run_alembic(url, "upgrade", REVISION)

    templates, answer = _stored(engine)
    raw = json.dumps([templates, answer])
    assert PSK not in raw and RADIUS not in raw and COMMUNITY not in raw
    sealed = templates[TEMPLATE]
    assert sealed["wlans"][0]["x_passphrase"].startswith(SEALED)
    assert sealed["radius"]["secret"].startswith(SEALED)
    assert sealed["snmp"]["community"].startswith(SEALED)
    assert sealed["credentials"].startswith(SEALED_JSON)
    assert sealed["snmp"]["location"] == "rack 4"
    assert answer["result"]["psk"].startswith(SEALED)
    # A value without a secret (and the ledger's "***") is left as it was.
    assert templates[PLAIN_TEMPLATE] == PLAIN_CONFIG
    # The runtime opens them with the same key.
    assert open_secrets(sealed) == CONFIG
    assert open_secrets(answer) == ANSWER

    # A downgrade gives the older code its plain values back; the next upgrade seals
    # them again.
    run_alembic(url, "downgrade", PREVIOUS)
    assert _stored(engine) == ({TEMPLATE: CONFIG, PLAIN_TEMPLATE: PLAIN_CONFIG}, ANSWER)
    run_alembic(url, "upgrade", REVISION)
    again, answer_again = _stored(engine)
    assert open_secrets(again[TEMPLATE]) == CONFIG
    assert open_secrets(answer_again) == ANSWER


def test_running_it_twice_changes_nothing_more(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    first = _stored(engine)

    run_alembic(url, "downgrade", PREVIOUS)
    run_alembic(url, "upgrade", REVISION)
    run_alembic(url, "stamp", PREVIOUS)
    before_replay = _stored(engine)
    run_alembic(url, "upgrade", REVISION)

    assert _stored(engine) == before_replay, "sealed values are not sealed again"
    assert open_secrets(first[0][TEMPLATE]) == CONFIG


def test_a_downgrade_that_cannot_open_a_value_changes_nothing(at_previous) -> None:
    """12-17 evening security review (SEAL-CONFIG, Medium): a value the key could not open
    stayed sealed and the downgrade completed, so the older code would push the sealed
    text to a device as the secret. The downgrade now stops and changes nothing."""
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "UPDATE core.config_templates SET config = CAST(:config AS jsonb) "
                "WHERE id = CAST(:id AS uuid)"
            ),
            {
                "config": json.dumps({"radius": {"secret": SEALED + "no-key-opens-this"}}),
                "id": PLAIN_TEMPLATE,
            },
        )
    before = _stored(engine)

    failed = run_alembic(url, "downgrade", PREVIOUS, expect_success=False)

    assert failed.returncode != 0
    assert "cannot open" in failed.stderr
    assert _stored(engine) == before
    with engine.connect() as conn:
        version = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
    assert version == REVISION
