# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 070 seals the alert rules' hidden notification settings and the automation
rules' webhook addresses saved before they were sealed (R20).

Runs the real Alembic CLI against a scratch database upgraded from the frozen baseline
to 069, with rules written the way 26.12.0 wrote them (every setting in plain text),
and checks the upgrade seals the hidden ones in place and leaves the rest and a sealed
value alone; that its downgrade opens them for the older code and leaves a check that
refuses a sealed value, which the upgrade takes away again; and that a downgrade
meeting a value its key cannot open changes nothing.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import sqlalchemy as sa
from cryptography.fernet import Fernet

from app.core.channel_secrets import open_channels, open_value
from app.core.security_utils import encrypt_field
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "070_seal_rule_notify_secrets"
PREVIOUS = "069_distribution_lifecycle_owed"

HOOK = "https://hooks.example.invalid/services/T01/B02/r20-db"
CHANNELS = {
    "email": {"enabled": True, "recipients": "ops@example.invalid"},
    "webhook": {"enabled": True, "url": HOOK, "method": "POST", "secret": "r20-db-signing"},
}
ACTIONS = [
    {"action_type": "notify.webhook", "params": {"url": HOOK, "title": "Down"}},
    {"action_type": "notify.email", "params": {"to": "ops@example.invalid"}},
]
SEALED_HOOK = encrypt_field(json.dumps("https://hooks.example.invalid/already/sealed"))
ORG, ALERT, SEALED_ALERT, AUTOMATION = (str(uuid4()) for _ in range(4))


def _insert_alert_rule(conn: sa.Connection, row_id: str, channels: dict) -> None:
    conn.execute(
        sa.text(
            "INSERT INTO events.alert_rules (id, organization_id, name, rule_type, status, "
            "severity, conditions, scope, check_interval_seconds, for_duration_seconds, "
            "cooldown_seconds, auto_resolve, notification_channels, notify_on_resolve, "
            "dedupe_window_seconds, tags, extra_metadata, fire_count, is_system) VALUES "
            "(CAST(:id AS uuid), CAST(:org AS uuid), 'r20', 'threshold', 'active', "
            "'warning', CAST('{}' AS jsonb), 'organization', 300, 0, 300, false, "
            "CAST(:channels AS jsonb), true, 300, CAST('[]' AS jsonb), "
            "CAST('{}' AS jsonb), 0, false)"
        ),
        {"id": row_id, "org": ORG, "channels": json.dumps(channels)},
    )


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_rule_notify_secrets_070"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.organizations (id, name, slug, settings, is_active) "
                    "VALUES (CAST(:id AS uuid), 'R20 org', :slug, '{}'::jsonb, true)"
                ),
                {"id": ORG, "slug": "r20-" + ORG[:8]},
            )
            _insert_alert_rule(conn, ALERT, CHANNELS)
            _insert_alert_rule(conn, SEALED_ALERT, {"webhook": {"url": SEALED_HOOK}})
            conn.execute(
                sa.text(
                    "INSERT INTO core.automation_rules (id, organization_id, name, "
                    "trigger_type, trigger_config, actions, status, priority, "
                    "cooldown_seconds, max_triggers_per_hour, trigger_count) VALUES "
                    "(CAST(:id AS uuid), CAST(:org AS uuid), 'r20', 'event', "
                    "CAST('{}' AS jsonb), CAST(:actions AS jsonb), 'active', 0, 0, 100, 0)"
                ),
                {"id": AUTOMATION, "org": ORG, "actions": json.dumps(ACTIONS)},
            )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _stored(engine: sa.Engine) -> dict[str, object]:
    with engine.connect() as conn:
        alerts = conn.execute(
            sa.text("SELECT id::text, CAST(notification_channels AS text) FROM events.alert_rules")
        ).all()
        automations = conn.execute(
            sa.text("SELECT id::text, CAST(actions AS text) FROM core.automation_rules")
        ).all()
    return {row_id: json.loads(text) for row_id, text in [*alerts, *automations]}


def test_hidden_settings_are_sealed_in_place(at_previous) -> None:
    engine, url = at_previous

    run_alembic(url, "upgrade", REVISION)

    stored = _stored(engine)
    assert "hooks.example.invalid" not in json.dumps(stored[ALERT])
    assert "r20-db-signing" not in json.dumps(stored[ALERT])
    assert stored[ALERT]["email"] == CHANNELS["email"]
    assert open_channels(stored[ALERT]) == CHANNELS
    assert stored[SEALED_ALERT] == {"webhook": {"url": SEALED_HOOK}}, "not sealed twice"
    assert stored[AUTOMATION][1] == ACTIONS[1]
    assert open_value(stored[AUTOMATION][0]["params"]["url"]) == HOOK


def test_the_downgrade_opens_them_and_the_upgrade_seals_them_again(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)

    run_alembic(url, "downgrade", PREVIOUS)
    opened = _stored(engine)
    assert opened[ALERT] == CHANNELS
    assert opened[SEALED_ALERT] == {"webhook": {"url": open_value(SEALED_HOOK)}}
    assert opened[AUTOMATION] == ACTIONS
    # An API of 070 still running cannot write a sealed value the older code could not
    # open: the check the downgrade left refuses it.
    with pytest.raises(sa.exc.IntegrityError), engine.begin() as conn:
        conn.execute(
            sa.text(
                "UPDATE events.alert_rules SET notification_channels = CAST(:c AS jsonb) "
                "WHERE id = CAST(:id AS uuid)"
            ),
            {"c": json.dumps({"webhook": {"url": SEALED_HOOK}}), "id": ALERT},
        )

    run_alembic(url, "upgrade", REVISION)
    again = _stored(engine)
    assert open_channels(again[ALERT]) == CHANNELS
    assert "hooks.example.invalid" not in json.dumps(again)


def test_a_downgrade_meeting_a_value_its_key_cannot_open_changes_nothing(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    foreign = "fernet:" + Fernet(Fernet.generate_key()).encrypt(b'"x"').decode()
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "UPDATE events.alert_rules SET notification_channels = CAST(:c AS jsonb) "
                "WHERE id = CAST(:id AS uuid)"
            ),
            {"c": json.dumps({"webhook": {"url": foreign}}), "id": SEALED_ALERT},
        )
    before = _stored(engine)

    refused = run_alembic(url, "downgrade", PREVIOUS, expect_success=False)

    assert refused.returncode != 0
    assert SEALED_ALERT in refused.stderr and "nothing was changed" in refused.stderr
    assert foreign not in refused.stderr
    assert _stored(engine) == before
