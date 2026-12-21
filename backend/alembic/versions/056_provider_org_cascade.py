# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A deleted organization's notification providers go with it.

``core.notification_providers.organization_id`` was ``ON DELETE SET NULL``. A
provider whose ``organization_id`` is null is a platform provider: platform sends
(no organization) pick one by channel. So a hard-deleted organization's SMTP
server, webhook or SMS account became the platform's, and the next platform
notification went through the deleted tenant's credentials (G11-10).
The key becomes ``ON DELETE CASCADE``: the providers are deleted with
their organization, as its other rows are.

A provider already orphaned this way cannot be told from a real platform one, so
the upgrade leaves null rows alone. The downgrade restores ``SET NULL``.

Revision ID: 056_provider_org_cascade
Revises: 055_alert_fingerprint_index
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "056_provider_org_cascade"
down_revision: str | Sequence[str] | None = "055_alert_fingerprint_index"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "notification_providers"
_SCHEMA = "core"
_NAME = "fk_notification_providers_organization_id_organizations"


def _organization_keys() -> list[str]:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return []
    return [
        str(key["name"])
        for key in inspector.get_foreign_keys(_TABLE, schema=_SCHEMA)
        if key.get("constrained_columns") == ["organization_id"]
        and key.get("referred_table") == "organizations"
        and key.get("name")
    ]


def _replace(ondelete: str) -> None:
    names = _organization_keys()
    if not names:
        return
    for name in names:
        op.drop_constraint(name, _TABLE, schema=_SCHEMA, type_="foreignkey")
    op.create_foreign_key(
        _NAME,
        _TABLE,
        "organizations",
        ["organization_id"],
        ["id"],
        source_schema=_SCHEMA,
        referent_schema="core",
        ondelete=ondelete,
    )


def upgrade() -> None:
    _replace("CASCADE")


def downgrade() -> None:
    _replace("SET NULL")
