# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Mark each provider with no organization for an owner check.

Before 056 a hard-deleted organization's notification providers lost their
organization and became platform providers, which platform sends pick by channel.
Nothing recorded whose they were, so they cannot be told from a real platform
provider. This revision marks every provider with no organization that exists at the
upgrade, in the column ``core.notification_providers.owner_check_pending``. A marked
provider keeps working; a super administrator confirms it as a platform provider or
removes it (project decision 2026-12-20, SORT row 50). Providers added later are not
marked.

Downgrade drops the column; the code before this revision never reads it.

Revision ID: 077_provider_owner_check
Revises: 076_distribution_owed_end
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "077_provider_owner_check"
down_revision: str | Sequence[str] | None = "076_distribution_owed_end"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "notification_providers"
_SCHEMA = "core"
_COLUMN = "owner_check_pending"


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table(_TABLE, schema=_SCHEMA):
        return
    present = {c["name"] for c in sa.inspect(bind).get_columns(_TABLE, schema=_SCHEMA)}
    if _COLUMN in present:
        return
    op.add_column(
        _TABLE,
        sa.Column(_COLUMN, sa.Boolean(), server_default=sa.text("false"), nullable=False),
        schema=_SCHEMA,
    )
    bind.execute(
        sa.text(
            "UPDATE core.notification_providers SET owner_check_pending = true "
            "WHERE organization_id IS NULL"
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table(_TABLE, schema=_SCHEMA):
        return
    present = {c["name"] for c in sa.inspect(bind).get_columns(_TABLE, schema=_SCHEMA)}
    if _COLUMN in present:
        op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
