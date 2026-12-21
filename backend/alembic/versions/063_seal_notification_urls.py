# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Seal the notification provider secrets saved before they were sealed.

A provider's secrets (passwords, tokens, webhook URLs) are sealed when a provider is
saved, and a generic webhook's ``url`` since 27.01: its endpoint can carry a credential
as any webhook URL can. A provider saved before then kept them in plain text until it
was saved again, so a database dump or backup carried them (12-17 late review). This
revision seals them in place, with the runtime's own seal (``encrypt_credential``, the
credential key derived from ``SECRET_KEY``).

It is replay-safe: a value that is already sealed, and an empty or non-text one, is
left alone, and a row is written only when sealing changes it. Only ``config`` changes.
The rows it reads are locked until it commits, so a provider saved meanwhile is not
overwritten with the config read before the save.

Downgrade changes nothing: the code before this revision opens every sealed value it
loads, whatever its key, so it reads these as it reads the ones it sealed itself.

Revision ID: 063_seal_notification_urls
Revises: 062_staging_discarded_from
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa

from alembic import context, op

revision: str = "063_seal_notification_urls"
down_revision: str | Sequence[str] | None = "062_staging_discarded_from"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

#: The keys the runtime seals in a provider's config, as of this revision
#: (``NotificationService._SENSITIVE_CONFIG_KEYS``).
SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "smtp_password",
        "password",
        "app_password",
        "token",
        "auth_token",
        "client_secret",
        "refresh_token",
        "api_key",
        "api_secret",
        "secret",
        "server_token",
        "secret_access_key",
        "webhook_url",
        "url",
    }
)
_BATCH = 500
_NIL = "00000000-0000-0000-0000-000000000000"


def seal(config: Any) -> Any:
    """``config`` with every plain value under a sensitive key sealed."""
    from app.core.crypto import encrypt_credential, is_encrypted

    if not isinstance(config, dict):
        return config
    out: dict[str, Any] = {}
    for key, value in config.items():
        if (
            isinstance(key, str)
            and key.lower() in SENSITIVE_KEYS
            and isinstance(value, str)
            and value
            and not is_encrypted(value)
        ):
            out[key] = encrypt_credential(value)
        else:
            out[key] = value
    return out


def upgrade() -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left
        # as they were, and no later revision rewrites them (12-18 review).
        raise RuntimeError(
            "063 rewrites stored rows and cannot be written out as SQL "
            "(alembic upgrade --sql); run it against the database"
        )
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("notification_providers", schema="core"):
        return
    # The providers held until the revision commits: an administrator saving one
    # meanwhile (an API process still up) waits, then writes over the sealed value with
    # its own; read unlocked, the edit was overwritten by the config read before it
    # (12-18 review). The table is held whole before the first read, plain reads going
    # on: held row by row in id order, a save that promotes a provider (the default is
    # demoted first, then the promoted row written) held one row and waited for one the
    # revision had taken, and one of the two was ended as a deadlock (12-18 recheck).
    bind.execute(sa.text("LOCK TABLE core.notification_providers IN EXCLUSIVE MODE"))
    select = sa.text(
        "SELECT id::text, config::text FROM core.notification_providers "
        "WHERE id > CAST(CAST(:after AS text) AS uuid) AND config IS NOT NULL "
        "ORDER BY id LIMIT :n"
    )
    update = sa.text(
        "UPDATE core.notification_providers SET config = CAST(CAST(:value AS text) AS jsonb) "
        "WHERE id = CAST(CAST(:id AS text) AS uuid)"
    )
    written = 0
    after = _NIL
    while True:
        rows = bind.execute(select, {"after": after, "n": _BATCH}).all()
        if not rows:
            break
        for row_id, text in rows:
            value = json.loads(text)
            sealed = seal(value)
            if sealed != value:
                bind.execute(update, {"value": json.dumps(sealed), "id": row_id})
                written += 1
        after = rows[-1][0]
    if written:
        logger.info("063: sealed core.notification_providers.config in %d row(s)", written)


def downgrade() -> None:
    """Nothing to undo: the older code opens every sealed value it loads."""
