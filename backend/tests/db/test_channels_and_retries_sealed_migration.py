# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 071 seals the hidden notification settings of SLA policies, correlation
rules, agents and agent schedules (R22) and the address of each recorded notification
retry (R24) saved before they were sealed.

Runs the real Alembic CLI against a scratch database upgraded from the frozen baseline
to 070, with rows written the way 070 wrote them (every setting and address in plain
text), and checks the upgrade seals the hidden ones in place and leaves the rest and a
sealed value alone; that its downgrade opens them for the older code and leaves a check
that refuses a sealed value, which the upgrade takes away again; and that a downgrade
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

REVISION = "071_seal_channels_and_retries"
PREVIOUS = "070_seal_rule_notify_secrets"

HOOK = "https://hooks.example.invalid/services/T01/B02/r22-db"
CHANNELS = {
    "email": {"enabled": True, "recipients": "ops@example.invalid"},
    "webhook": {"enabled": True, "url": HOOK, "method": "POST", "secret": "r22-db-signing"},
}
RETRY = {
    "provider_id": None,
    "recipient": HOOK,
    "body": "Device down",
    "body_html": None,
    "max_retries": 5,
    "organization_id": None,
}
SEALED_HOOK = encrypt_field(json.dumps("https://hooks.example.invalid/already/sealed"))
ORG, SITE = str(uuid4()), str(uuid4())
SLA, SEALED_SLA, CORRELATION, AGENT, SCHEDULE, DELIVERY, EMPTY_SLA = (
    str(uuid4()) for _ in range(7)
)
#: (table, column) by the row each test reads.
WHERE = {
    SLA: ("core.sla_policies", "notification_channels"),
    SEALED_SLA: ("core.sla_policies", "notification_channels"),
    EMPTY_SLA: ("core.sla_policies", "notification_channels"),
    CORRELATION: ("events.correlation_rules", "notification_channels"),
    AGENT: ("agents.remote_agents", "notification_channels"),
    SCHEDULE: ("agents.agent_schedules", "notification_channels"),
    DELIVERY: ("core.notification_deliveries", "retry_payload"),
}


def _insert_sla(conn: sa.Connection, row_id: str, channels: dict | None) -> None:
    conn.execute(
        sa.text(
            "INSERT INTO core.sla_policies (id, organization_id, name, status, scope, "
            "thresholds, evaluation_window_minutes, breach_after_consecutive, "
            "warning_threshold_percent, notification_channels) VALUES "
            "(CAST(:id AS uuid), CAST(:org AS uuid), :name, 'active', 'organization', "
            "CAST('{}' AS jsonb), 60, 3, 10.0, CAST(:channels AS jsonb))"
        ),
        {
            "id": row_id,
            "org": ORG,
            "name": "r22-" + row_id[:8],
            "channels": None if channels is None else json.dumps(channels),
        },
    )


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_channels_and_retries_071"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    channels = json.dumps(CHANNELS)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.organizations (id, name, slug, settings, is_active) "
                    "VALUES (CAST(:id AS uuid), 'R22 org', :slug, '{}'::jsonb, true)"
                ),
                {"id": ORG, "slug": "r22-" + ORG[:8]},
            )
            conn.execute(
                sa.text(
                    "INSERT INTO core.sites (id, organization_id, name, slug, timezone, "
                    "time_format, date_format, subnets, settings, is_active) VALUES "
                    "(CAST(:id AS uuid), CAST(:org AS uuid), 'r22', :slug, 'UTC', '24h', "
                    "'YYYY-MM-DD', '[]'::jsonb, '{}'::jsonb, true)"
                ),
                {"id": SITE, "org": ORG, "slug": "r22-" + SITE[:8]},
            )
            _insert_sla(conn, SLA, CHANNELS)
            _insert_sla(conn, SEALED_SLA, {"webhook": {"url": SEALED_HOOK}})
            _insert_sla(conn, EMPTY_SLA, None)
            conn.execute(
                sa.text(
                    "INSERT INTO events.correlation_rules (id, organization_id, name, status, "
                    "event_patterns, time_window_seconds, scope, severity, fire_count, "
                    "notification_channels) VALUES (CAST(:id AS uuid), CAST(:org AS uuid), "
                    "'r22', 'active', CAST('[]' AS jsonb), 300, 'organization', 'warning', 0, "
                    "CAST(:channels AS jsonb))"
                ),
                {"id": CORRELATION, "org": ORG, "channels": channels},
            )
            conn.execute(
                sa.text(
                    "INSERT INTO agents.remote_agents (id, agent_key, name, agent_type, "
                    "capabilities, supported_vendors, config, status, uptime_seconds, "
                    "total_connections, total_tasks_executed, failed_tasks, poll_interval, "
                    "is_approved, is_enabled, organization_id, site_id, "
                    "notification_channels) VALUES (CAST(:id AS uuid), :key, 'r22', 'site', "
                    "CAST('{}' AS jsonb), CAST('[]' AS jsonb), CAST('{}' AS jsonb), 'offline', "
                    "0, 0, 0, 0, 30, true, true, CAST(:org AS uuid), CAST(:site AS uuid), "
                    "CAST(:channels AS jsonb))"
                ),
                {"id": AGENT, "key": uuid4().hex, "org": ORG, "site": SITE, "channels": channels},
            )
            conn.execute(
                sa.text(
                    "INSERT INTO agents.agent_schedules (id, organization_id, site_id, name, "
                    "scan_type, cron, enabled, notify_on_failure, notify_on_new_devices, "
                    "notification_channels) VALUES (CAST(:id AS uuid), CAST(:org AS uuid), "
                    "CAST(:site AS uuid), 'r22', 'nmap', '0 3 * * *', true, true, 0, "
                    "CAST(:channels AS jsonb))"
                ),
                {"id": SCHEDULE, "org": ORG, "site": SITE, "channels": channels},
            )
            conn.execute(
                sa.text(
                    "INSERT INTO core.notification_deliveries (id, organization_id, channel, "
                    "category, severity, success, status, retry_due_at, retry_payload) VALUES "
                    "(CAST(:id AS uuid), CAST(:org AS uuid), 'webhook', 'system', 'info', "
                    "false, 'failed', now(), CAST(:payload AS jsonb))"
                ),
                {"id": DELIVERY, "org": ORG, "payload": json.dumps(RETRY)},
            )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _stored(engine: sa.Engine) -> dict[str, object]:
    out: dict[str, object] = {}
    with engine.connect() as conn:
        for row_id, (table, column) in WHERE.items():
            text = conn.execute(
                sa.text(
                    f"SELECT CAST({column} AS text) FROM {table} "
                    "WHERE id = CAST(CAST(:id AS text) AS uuid)"
                ),
                {"id": row_id},
            ).scalar_one()
            out[row_id] = None if text is None else json.loads(text)
    return out


def _update(engine: sa.Engine, row_id: str, value: object) -> None:
    table, column = WHERE[row_id]
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                f"UPDATE {table} SET {column} = CAST(:v AS jsonb) "
                "WHERE id = CAST(CAST(:id AS text) AS uuid)"
            ),
            {"v": json.dumps(value), "id": row_id},
        )


def test_hidden_settings_and_retry_addresses_are_sealed_in_place(at_previous) -> None:
    engine, url = at_previous

    run_alembic(url, "upgrade", REVISION)

    stored = _stored(engine)
    for row_id in (SLA, CORRELATION, AGENT, SCHEDULE):
        assert "hooks.example.invalid" not in json.dumps(stored[row_id])
        assert "r22-db-signing" not in json.dumps(stored[row_id])
        assert stored[row_id]["email"] == CHANNELS["email"]
        assert open_channels(stored[row_id]) == CHANNELS
    assert stored[SEALED_SLA] == {"webhook": {"url": SEALED_HOOK}}, "not sealed twice"
    assert stored[EMPTY_SLA] is None
    retry = stored[DELIVERY]
    assert "hooks.example.invalid" not in json.dumps(retry)
    assert {**retry, "recipient": open_value(retry["recipient"])} == RETRY


def test_the_downgrade_opens_them_and_the_upgrade_seals_them_again(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)

    run_alembic(url, "downgrade", PREVIOUS)
    opened = _stored(engine)
    for row_id in (SLA, CORRELATION, AGENT, SCHEDULE):
        assert opened[row_id] == CHANNELS
    assert opened[SEALED_SLA] == {"webhook": {"url": open_value(SEALED_HOOK)}}
    assert opened[DELIVERY] == RETRY
    # An API of 071 still running cannot write a sealed value the older code could not
    # open: the checks the downgrade left refuse it.
    for row_id, value in (
        (SLA, {"webhook": {"url": SEALED_HOOK}}),
        (SCHEDULE, {"webhook": {"url": SEALED_HOOK}}),
        (DELIVERY, {**RETRY, "recipient": SEALED_HOOK}),
    ):
        with pytest.raises(sa.exc.IntegrityError):
            _update(engine, row_id, value)
    # A retry's body quoting what looks like a seal is still let in.
    _update(engine, DELIVERY, {**RETRY, "body": SEALED_HOOK})
    _update(engine, DELIVERY, RETRY)

    run_alembic(url, "upgrade", REVISION)
    again = _stored(engine)
    for row_id in (SLA, CORRELATION, AGENT, SCHEDULE):
        assert open_channels(again[row_id]) == CHANNELS
    assert open_value(again[DELIVERY]["recipient"]) == HOOK
    assert "hooks.example.invalid" not in json.dumps(again)


def test_a_downgrade_meeting_a_value_its_key_cannot_open_changes_nothing(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    foreign = "fernet:" + Fernet(Fernet.generate_key()).encrypt(b'"x"').decode()
    _update(engine, DELIVERY, {**RETRY, "recipient": foreign})
    before = _stored(engine)

    refused = run_alembic(url, "downgrade", PREVIOUS, expect_success=False)

    assert refused.returncode != 0
    assert DELIVERY in refused.stderr and "nothing was changed" in refused.stderr
    assert foreign not in refused.stderr
    assert _stored(engine) == before
