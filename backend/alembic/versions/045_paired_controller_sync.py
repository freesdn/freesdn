# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The controller row paired with a gateway holds its password sealed and follows it.

The first staged change on a firewall gateway pairs it with a ``core.controllers`` row
under the gateway's id; every gateway service, the device sync and the site-to-site
tunnel push read that row. It was a copy taken once, with the gateway's password in
plain text (a controller made the usual way holds it sealed), and editing the gateway
never reached it: a gateway moved to another site left its controller and the devices
synced from it at the old one (fsdn-lab, 2026-12-09), and a changed address or login
kept being read from the old values. The code now keeps the row in step
(``app.modules.firewall.paired_controller``); this revision brings the rows paired
before it in step: site, name, type, address, TLS flags and login from the gateway,
the password sealed with the runtime's credential key (as 041 did for staged changes),
and the row of a deleted gateway deleted with it.

A gateway whose login cannot be opened (the key changed) keeps its other fields; its
row's password is still sealed. Replay-safe: a row already in step is written again
with the same values. The downgrade changes nothing: the code before this revision
opens a sealed password too (``Controller.password``, ``_decrypt``).

Revision ID: 045_paired_controller_sync
Revises: 044_vlan_tag_reusable
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from types import SimpleNamespace
from typing import Any

import sqlalchemy as sa

from alembic import context, op

revision: str = "045_paired_controller_sync"
down_revision: str | Sequence[str] | None = "044_vlan_tag_reusable"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

_PAIRED = sa.text(
    "SELECT c.id::text AS id, c.config::text AS config, g.vendor, "
    "g.credentials::text AS credentials, g.settings::text AS settings, "
    "g.site_id::text AS site_id, g.name, g.host, g.port, g.verify_ssl, g.deleted_at "
    "FROM core.controllers c JOIN firewall.gateway_connections g ON g.id = c.id "
    "WHERE c.deleted_at IS NULL"
)
_DELETE = sa.text(
    "UPDATE core.controllers SET deleted_at = :at WHERE id = CAST(CAST(:id AS text) AS uuid)"
)
_FOLLOW = sa.text(
    "UPDATE core.controllers SET "
    "site_id = COALESCE(CAST(CAST(:site_id AS text) AS uuid), site_id), name = :name, "
    "controller_type = :controller_type, host = :host, port = :port, use_ssl = :use_ssl, "
    "verify_ssl = :verify_ssl, config = CAST(CAST(:config AS text) AS jsonb) "
    "WHERE id = CAST(CAST(:id AS text) AS uuid)"
)
_SEAL = sa.text(
    "UPDATE core.controllers SET config = CAST(CAST(:config AS text) AS jsonb) "
    "WHERE id = CAST(CAST(:id AS text) AS uuid)"
)


def _has_tables() -> bool:
    inspector = sa.inspect(op.get_bind())
    return inspector.has_table("controllers", schema="core") and inspector.has_table(
        "gateway_connections", schema="firewall"
    )


def upgrade() -> None:
    if context.is_offline_mode() or not _has_tables():
        # A data rewrite needs the rows; `alembic upgrade --sql` has none.
        return
    from app.core.crypto import encrypt_credential, is_encrypted
    from app.modules.firewall.paired_controller import paired_controller_fields

    bind = op.get_bind()
    followed = sealed = deleted = 0
    for row in bind.execute(_PAIRED).mappings().all():
        if row["deleted_at"] is not None:
            bind.execute(_DELETE, {"at": row["deleted_at"], "id": row["id"]})
            deleted += 1
            continue
        config: dict[str, Any] = json.loads(row["config"] or "{}")
        gw = SimpleNamespace(
            vendor=row["vendor"],
            credentials=json.loads(row["credentials"] or "{}"),
            settings=json.loads(row["settings"] or "{}"),
            site_id=row["site_id"],
            name=row["name"],
            host=row["host"],
            port=row["port"],
            verify_ssl=row["verify_ssl"],
        )
        try:
            fields = paired_controller_fields(gw)
        except ValueError:
            # The gateway's login cannot be opened: seal what the row holds.
            password = config.get("password")
            if password and not is_encrypted(password):
                config["password"] = encrypt_credential(password)
                bind.execute(_SEAL, {"config": json.dumps(config), "id": row["id"]})
                sealed += 1
            continue
        fields["config"] = json.dumps({**config, **fields["config"]})
        bind.execute(_FOLLOW, {**fields, "id": row["id"]})
        followed += 1
    logger.info(
        "045: %d paired controller(s) follow their gateway, %d sealed only, %d deleted",
        followed,
        sealed,
        deleted,
    )


def downgrade() -> None:
    """Nothing to undo: the older code opens a sealed password as well."""
