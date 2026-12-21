# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 066 seals the outbound webhooks' URLs saved before they were sealed.

Runs the real Alembic CLI against a scratch database upgraded from the frozen baseline
to 065, with webhooks written the way 26.12.0 wrote them (the URL in plain text, up to
the old 512 characters), and checks the upgrade widens the column and seals them in
place, leaves a sealed URL alone, can run again; that its downgrade opens them for the
older code; and that a downgrade meeting a URL its key cannot open changes nothing.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import sqlalchemy as sa

from app.core.security_utils import decrypt_field, encrypt_field
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "066_seal_webhook_urls"
PREVIOUS = "065_automation_run_action_count"

PLAIN = str(uuid4())
SEALED = str(uuid4())
URL = "https://hooks.example.test/services/T01/B02/" + "k" * 460  # 504 characters
SEALED_URL = encrypt_field("https://hooks.example.test/already/sealed-31")


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_webhook_urls_066"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            for row_id, hook_url in ((PLAIN, URL), (SEALED, SEALED_URL)):
                conn.execute(
                    sa.text(
                        "INSERT INTO core.webhooks (id, name, url, event_types, enabled, "
                        "verify_ssl, max_retries, retry_count, success_count, failure_count, "
                        "created_at, updated_at) VALUES (:id, 'n8n', :url, "
                        "CAST('[]' AS jsonb), true, true, 3, 0, 0, 0, now(), now())"
                    ),
                    {"id": row_id, "url": hook_url},
                )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _stored(engine: sa.Engine) -> dict[str, str]:
    with engine.connect() as conn:
        rows = conn.execute(sa.text("SELECT id::text, url FROM core.webhooks")).all()
    return dict(rows)


def test_plain_urls_are_sealed_in_place(at_previous) -> None:
    engine, url = at_previous
    assert len(URL) == 504

    run_alembic(url, "upgrade", REVISION)

    stored = _stored(engine)
    assert stored[PLAIN].startswith("fernet:") and len(stored[PLAIN]) > 512
    assert decrypt_field(stored[PLAIN]) == URL
    assert stored[SEALED] == SEALED_URL, "a sealed URL is not sealed twice"


def test_the_downgrade_opens_them_and_the_upgrade_seals_them_again(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)

    run_alembic(url, "downgrade", PREVIOUS)
    opened = _stored(engine)
    assert opened[PLAIN] == URL
    assert opened[SEALED] == "https://hooks.example.test/already/sealed-31"

    run_alembic(url, "upgrade", REVISION)
    again = _stored(engine)
    assert all(value.startswith("fernet:") for value in again.values())
    assert decrypt_field(again[PLAIN]) == URL


def test_a_downgrade_meeting_a_url_its_key_cannot_open_changes_nothing(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    with engine.begin() as conn:
        conn.execute(
            sa.text("UPDATE core.webhooks SET url = :url WHERE id = CAST(:id AS uuid)"),
            {"url": "fernet:sealed-with-another-key", "id": SEALED},
        )
    before = _stored(engine)

    refused = run_alembic(url, "downgrade", PREVIOUS, expect_success=False)

    assert refused.returncode != 0
    assert SEALED in refused.stderr and "nothing was changed" in refused.stderr
    assert "sealed-with-another-key" not in refused.stderr
    assert _stored(engine) == before


def test_a_webhook_with_the_nil_uuid_is_sealed_too(at_previous) -> None:
    """12-18 recheck (Low): the rows were paged from after the nil UUID."""
    engine, url = at_previous
    nil = "00000000-0000-0000-0000-000000000000"
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.webhooks (id, name, url, event_types, enabled, "
                "verify_ssl, max_retries, retry_count, success_count, failure_count, "
                "created_at, updated_at) VALUES (CAST(:id AS uuid), 'nil', :url, "
                "CAST('[]' AS jsonb), true, true, 3, 0, 0, 0, now(), now())"
            ),
            {"id": nil, "url": URL},
        )

    run_alembic(url, "upgrade", REVISION)

    stored = _stored(engine)[nil]
    assert stored.startswith("fernet:") and decrypt_field(stored) == URL
