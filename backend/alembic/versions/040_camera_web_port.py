# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Give a camera its own web port.

A standalone camera's ``port`` is its RTSP port (the stream URL is built from it), but
FreeSDN also calls the camera's web API (Hikvision ISAPI, ONVIF), which listens on
another port. Until now that port was guessed: 80 for Hikvision, and the RTSP port for
every other vendor, so a standalone ONVIF camera with the default port was called on
554. ``cameras.cameras.web_port`` holds it. Cameras added before this revision have none
(NULL) and keep the old rule until their web port is set.

The check constraint's name carries the table prefix twice, as 010 explains: the model
declares ``ck_cameras_web_port`` and ``NAMING_CONVENTION["ck"]`` is
``ck_%(table_name)s_%(constraint_name)s``. It is spelled out literally in plain SQL so
this migration builds the same name ``create_all`` does whatever metadata the Alembic
environment is configured with.

Revision ID: 040_camera_web_port
Revises: 039_evidence_recorder_clock
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "040_camera_web_port"
down_revision: str | Sequence[str] | None = "039_evidence_recorder_clock"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCHEMA = "cameras"
_TABLE = "cameras"
_COLUMN = "web_port"
_CHECK = "ck_cameras_ck_cameras_web_port"
_EXPRESSION = "web_port IS NULL OR (web_port >= 1 AND web_port <= 65535)"


def _columns() -> set[str]:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return set()
    return {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}


def upgrade() -> None:
    columns = _columns()
    if columns and _COLUMN not in columns:
        op.add_column(_TABLE, sa.Column(_COLUMN, sa.Integer(), nullable=True), schema=_SCHEMA)
        op.execute(
            f'ALTER TABLE {_SCHEMA}.{_TABLE} ADD CONSTRAINT "{_CHECK}" CHECK ({_EXPRESSION})'
        )


def downgrade() -> None:
    if _COLUMN in _columns():
        op.execute(f'ALTER TABLE {_SCHEMA}.{_TABLE} DROP CONSTRAINT IF EXISTS "{_CHECK}"')
        op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
