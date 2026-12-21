# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 063 seals the notification provider secrets saved before they were sealed.

Runs the real Alembic CLI against a scratch database upgraded from the frozen baseline
to 062, with providers written the way 26.12.0 wrote them (a generic webhook's url in
plain text, an older SMTP password in plain text), and checks the upgrade seals them in
place, leaves sealed and non-secret values alone, can run again, and that the runtime
opens what it sealed.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import sqlalchemy as sa

from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "063_seal_notification_urls"
PREVIOUS = "062_staging_discarded_from"

HOOK = str(uuid4())
MAIL = str(uuid4())
URL = "https://hooks.example.test/in/7f3a?token=webhook-key-5521"
PASSWORD = "smtp-relay-pass-8812"
SEALED_TOKEN = encrypt_credential("already-sealed-token-31")

HOOK_CONFIG = {"url": URL, "method": "POST", "headers": {"X-Kind": "alert"}}
MAIL_CONFIG = {
    "host": "mail.example.test",
    "port": 587,
    "username": "alerts",
    "password": PASSWORD,
    "token": SEALED_TOKEN,
    "from_address": "alerts@example.test",
}


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_notification_urls_063"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            for row_id, kind, channel, config in (
                (HOOK, "generic_webhook", "webhook", HOOK_CONFIG),
                (MAIL, "smtp", "email", MAIL_CONFIG),
            ):
                conn.execute(
                    sa.text(
                        "INSERT INTO core.notification_providers (id, organization_id, name, "
                        "provider_type, channel, is_enabled, is_default, is_verified, config, "
                        "rate_limit_per_hour, rate_limit_per_day, created_at, updated_at) "
                        "VALUES (:id, NULL, :name, :kind, :channel, true, true, true, "
                        "CAST(:config AS jsonb), 0, 0, now(), now())"
                    ),
                    {
                        "id": row_id,
                        "name": kind,
                        "kind": kind,
                        "channel": channel,
                        "config": json.dumps(config),
                    },
                )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _stored(engine: sa.Engine) -> dict[str, dict]:
    with engine.connect() as conn:
        rows = conn.execute(
            sa.text("SELECT id::text, config::text FROM core.notification_providers")
        ).all()
    return {row_id: json.loads(text) for row_id, text in rows}


def test_plain_provider_secrets_are_sealed_in_place(at_previous) -> None:
    engine, url = at_previous

    run_alembic(url, "upgrade", REVISION)

    stored = _stored(engine)
    raw = json.dumps(stored)
    assert URL not in raw and PASSWORD not in raw
    hook, mail = stored[HOOK], stored[MAIL]
    assert is_encrypted(hook["url"]) and decrypt_credential(hook["url"]) == URL
    assert is_encrypted(mail["password"]) and decrypt_credential(mail["password"]) == PASSWORD
    # A sealed value is not sealed twice; what is no secret stays as it was.
    assert mail["token"] == SEALED_TOKEN
    assert hook["method"] == "POST" and hook["headers"] == {"X-Kind": "alert"}
    assert {k: v for k, v in mail.items() if k not in ("password",)} == {
        k: v for k, v in MAIL_CONFIG.items() if k not in ("password",)
    }


def test_running_it_twice_changes_nothing_more(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    first = _stored(engine)

    run_alembic(url, "downgrade", PREVIOUS)
    assert _stored(engine) == first, "a downgrade leaves the sealed values to the older code"
    run_alembic(url, "upgrade", REVISION)

    assert _stored(engine) == first, "sealed values are not sealed again"


def test_a_provider_saved_during_the_upgrade_keeps_its_save(at_previous) -> None:
    """12-18 review (High): the revision read each batch unlocked and wrote each config
    back whole, so a provider saved between that read and its write lost the save. The
    save here is held open until the revision waits on it, then committed."""
    import threading
    import time

    engine, url = at_previous
    new_url = "https://hooks.example.test/in/new-7731"
    ran: dict = {}
    with engine.connect() as editor, engine.connect() as watcher:
        edit = editor.begin()
        editor.execute(
            sa.text(
                "UPDATE core.notification_providers SET config = CAST(:c AS jsonb) "
                "WHERE id = CAST(:id AS uuid)"
            ),
            {"c": json.dumps({**HOOK_CONFIG, "url": new_url}), "id": HOOK},
        )
        worker = threading.Thread(
            target=lambda: ran.setdefault("result", run_alembic(url, "upgrade", REVISION))
        )
        worker.start()
        deadline = time.monotonic() + 120
        waiting = 0
        while not waiting and time.monotonic() < deadline and worker.is_alive():
            time.sleep(0.2)
            waiting = watcher.execute(
                sa.text(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                    "AND wait_event_type = 'Lock'"
                )
            ).scalar_one()
            watcher.commit()
        assert waiting, "the revision never reached the provider being saved"
        edit.commit()
    worker.join(120)
    assert not worker.is_alive() and "result" in ran

    hook = _stored(engine)[HOOK]
    assert decrypt_credential(hook["url"]) == new_url


def test_a_default_changed_during_the_upgrade_is_no_deadlock(at_previous) -> None:
    """12-18 recheck (Medium): the revision held the providers row by row in id order. A
    save promoting a provider demotes the default first, then writes the promoted row:
    holding the default, it waited for a row the revision had taken while the revision
    waited for the default, and one of the two was ended as a deadlock."""
    import threading
    import time

    engine, url = at_previous
    low = "00000000-0000-0000-0000-0000000000a1"
    high = "ffffffff-ffff-ffff-ffff-fffffffffff1"
    promoted = "https://hooks.example.test/in/promoted-4410"
    with engine.begin() as conn:
        for row_id in (low, high):
            conn.execute(
                sa.text(
                    "INSERT INTO core.notification_providers (id, organization_id, name, "
                    "provider_type, channel, is_enabled, is_default, is_verified, config, "
                    "rate_limit_per_hour, rate_limit_per_day, created_at, updated_at) "
                    "VALUES (CAST(:id AS uuid), NULL, :id, 'slack', 'slack', true, false, "
                    "true, CAST(:config AS jsonb), 0, 0, now(), now())"
                ),
                {"id": row_id, "config": json.dumps(HOOK_CONFIG)},
            )
    ran: dict = {}
    with engine.connect() as editor, engine.connect() as watcher:
        edit = editor.begin()
        # The default demoted first (``_demote_other_defaults``) ...
        editor.execute(
            sa.text(
                "UPDATE core.notification_providers SET updated_at = now() "
                "WHERE id = CAST(:id AS uuid)"
            ),
            {"id": high},
        )
        worker = threading.Thread(
            target=lambda: ran.setdefault("result", run_alembic(url, "upgrade", REVISION))
        )
        worker.start()
        deadline = time.monotonic() + 120
        waiting = 0
        while not waiting and time.monotonic() < deadline and worker.is_alive():
            time.sleep(0.2)
            waiting = watcher.execute(
                sa.text(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                    "AND wait_event_type = 'Lock'"
                )
            ).scalar_one()
            watcher.commit()
        assert waiting, "the revision never waited on the save"
        # ... then the promoted row, below every other in id order.
        editor.execute(
            sa.text(
                "UPDATE core.notification_providers SET config = CAST(:c AS jsonb) "
                "WHERE id = CAST(:id AS uuid)"
            ),
            {"c": json.dumps({**HOOK_CONFIG, "url": promoted}), "id": low},
        )
        edit.commit()
    worker.join(120)
    assert not worker.is_alive() and "result" in ran

    assert decrypt_credential(_stored(engine)[low]["url"]) == promoted


def test_it_seals_the_keys_the_runtime_seals() -> None:
    """The revision keeps its own copy of the keys; it must match the runtime's today."""
    import importlib.util
    from pathlib import Path

    from app.services.notification import NotificationService

    path = Path(__file__).parents[2] / "alembic" / "versions" / f"{REVISION}.py"
    spec = importlib.util.spec_from_file_location("seal_notification_urls_063", path)
    assert spec is not None and spec.loader is not None
    revision = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(revision)
    assert revision.SENSITIVE_KEYS == NotificationService._SENSITIVE_CONFIG_KEYS
