# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Device configurations and controller answers keep their secrets sealed at rest.

Enterprise configuration (desired, pushed and running configuration, drift details,
overrides, templates, bulk operation payloads, version snapshots) and a staged change's
``applied_response`` kept RADIUS secrets, pre-shared keys and SNMP communities in plain
JSONB, so a database dump or backup carried them (security review 2026-12-12). They are
sealed on write and opened on load, as a staged payload is; migration 061 seals the rows
written before.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import sqlalchemy as sa

from app.core.staged_secrets import SEALED, SealedSecretsJSONB
from app.models.core import Organization
from app.models.enterprise import BulkOperation, ConfigTemplate, ConfigVersion, DeviceConfig
from app.models.staging import AdapterPendingChange

SEALED_COLUMNS = [
    (DeviceConfig, "desired_config"),
    (DeviceConfig, "pushed_config"),
    (DeviceConfig, "running_config"),
    (DeviceConfig, "drift_details"),
    (DeviceConfig, "device_overrides"),
    (ConfigTemplate, "config"),
    (BulkOperation, "config"),
    (ConfigVersion, "config_snapshot"),
    (AdapterPendingChange, "applied_response"),
    (AdapterPendingChange, "payload"),
]

PSK = "branch-wifi-psk-5520"
CONFIG = {"wlans": [{"ssid": "branch", "x_passphrase": PSK}], "snmp": {"community": "ro-77"}}


@pytest.mark.parametrize(("model", "column"), SEALED_COLUMNS)
def test_the_column_seals_its_secrets(model, column) -> None:
    assert isinstance(model.__table__.c[column].type, SealedSecretsJSONB)


def test_the_migration_seals_every_column_the_models_seal() -> None:
    """061 rewrites exactly the columns sealed here (the payload by 041)."""
    import importlib.util
    import pathlib

    path = (
        pathlib.Path(__file__).resolve().parents[2]
        / "alembic"
        / "versions"
        / "061_seal_enterprise_config.py"
    )
    spec = importlib.util.spec_from_file_location("m061", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    migrated = {
        (f"{schema}.{table}", column)
        for schema, table, columns in module.COLUMNS
        for column in columns
    }
    modelled = {
        (f"{model.__table__.schema}.{model.__table__.name}", column)
        for model, column in SEALED_COLUMNS
        if column != "payload"
    }
    assert migrated == modelled


async def test_a_template_is_stored_sealed_and_read_plain(db_session) -> None:
    org = Organization(id=uuid4(), name="sealed", slug="sealed-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    template = ConfigTemplate(
        organization_id=org.id, name="branch wifi", scope="organization", config=CONFIG
    )
    db_session.add(template)
    await db_session.flush()

    raw = (
        await db_session.execute(
            sa.text("SELECT config::text FROM core.config_templates WHERE id = :id"),
            {"id": template.id},
        )
    ).scalar_one()
    stored = json.loads(raw)
    assert PSK not in raw and "ro-77" not in raw
    assert stored["wlans"][0]["x_passphrase"].startswith(SEALED)
    assert stored["wlans"][0]["ssid"] == "branch"

    db_session.expire(template)
    await db_session.refresh(template)
    assert template.config == CONFIG
