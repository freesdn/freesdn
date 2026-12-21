# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 074 seals the custom header values of the notification providers saved
before they were sealed (SORT row N9).

Runs the real Alembic CLI against a scratch database upgraded from the frozen baseline
to 073, with a generic webhook written the way 26.12.0 wrote it (its header values in
plain text, its url sealed by 063), and checks the upgrade seals each header value in
place, keeps the names and leaves the rest alone, can run again, and that the runtime
opens what it sealed; that its downgrade opens them for the older code and leaves a
check that refuses a sealed header value, which the upgrade takes away again; and that
a downgrade meeting a value its key cannot open changes nothing.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import sqlalchemy as sa
from cryptography.fernet import Fernet

from app.core.crypto import encrypt_credential, is_encrypted
from app.services.notification import NotificationService
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "074_seal_provider_headers"
PREVIOUS = "073_seal_fabric_op_params"

HOOK = str(uuid4())
BEARER = "Bearer n9-db-header"
API_KEY = "n9-db-api-key"
SEALED_URL = encrypt_credential("https://hooks.example.invalid/in/n9-db")
CONFIG = {
    "url": SEALED_URL,
    "method": "POST",
    "headers": {"Authorization": BEARER, "X-Api-Key": API_KEY, "X-Empty": ""},
}


def _set_config(conn: sa.Connection, config: dict) -> None:
    conn.execute(
        sa.text(
            "UPDATE core.notification_providers SET config = CAST(:config AS jsonb) "
            "WHERE id = CAST(:id AS uuid)"
        ),
        {"config": json.dumps(config), "id": HOOK},
    )


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_provider_headers_074"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.notification_providers (id, organization_id, name, "
                    "provider_type, channel, is_enabled, is_default, is_verified, config, "
                    "rate_limit_per_hour, rate_limit_per_day, created_at, updated_at) "
                    "VALUES (CAST(:id AS uuid), NULL, 'n9', 'generic_webhook', 'webhook', "
                    "true, true, true, CAST(:config AS jsonb), 0, 0, now(), now())"
                ),
                {"id": HOOK, "config": json.dumps(CONFIG)},
            )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _stored(engine: sa.Engine) -> dict:
    with engine.connect() as conn:
        text = conn.execute(
            sa.text(
                "SELECT CAST(config AS text) FROM core.notification_providers "
                "WHERE id = CAST(:id AS uuid)"
            ),
            {"id": HOOK},
        ).scalar_one()
    return json.loads(text)


def test_the_header_values_are_sealed_in_place(at_previous) -> None:
    engine, url = at_previous

    run_alembic(url, "upgrade", REVISION)

    stored = _stored(engine)
    headers = stored["headers"]
    assert set(headers) == {"Authorization", "X-Api-Key", "X-Empty"}
    assert is_encrypted(headers["Authorization"]) and is_encrypted(headers["X-Api-Key"])
    assert headers["X-Empty"] == ""
    assert BEARER not in json.dumps(stored) and API_KEY not in json.dumps(stored)
    assert stored["url"] == SEALED_URL and stored["method"] == "POST"
    assert NotificationService._decrypt_sensitive_config(stored)["headers"] == CONFIG["headers"]

    # Run again (a replay after a partial failure), nothing is sealed twice.
    run_alembic(url, "downgrade", PREVIOUS)
    run_alembic(url, "upgrade", REVISION)
    again = _stored(engine)
    assert NotificationService._decrypt_sensitive_config(again)["headers"] == CONFIG["headers"]


def test_the_downgrade_opens_them_and_the_upgrade_seals_them_again(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)

    run_alembic(url, "downgrade", PREVIOUS)
    assert _stored(engine) == CONFIG, "063's sealed url stays sealed; the headers open"
    # An API of 074 still running cannot write a sealed header value the older code
    # would send as it is: the check the downgrade left refuses it.
    sealed = {**CONFIG, "headers": {"Authorization": encrypt_credential(BEARER)}}
    with pytest.raises(sa.exc.IntegrityError), engine.begin() as conn:
        _set_config(conn, sealed)
    with engine.begin() as conn:
        _set_config(conn, CONFIG)

    run_alembic(url, "upgrade", REVISION)
    with engine.begin() as conn:
        _set_config(conn, sealed)
    assert _stored(engine)["headers"]["Authorization"] == sealed["headers"]["Authorization"]


def test_a_downgrade_that_cannot_open_a_value_changes_nothing(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    foreign = Fernet(Fernet.generate_key()).encrypt(b"sealed-elsewhere").decode()
    other = {**CONFIG, "headers": {"Authorization": foreign}}
    with engine.begin() as conn:
        _set_config(conn, other)

    refused = run_alembic(url, "downgrade", PREVIOUS, expect_success=False)

    assert refused.returncode != 0
    assert HOOK in refused.stderr and "nothing was changed" in refused.stderr
    assert foreign not in refused.stderr
    assert _stored(engine) == other
