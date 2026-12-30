# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Whether the current ``SECRET_KEY`` opens the credentials already stored.

The start-up check asked only controllers and firewall connections. An installation
with, say, cameras and a phone system and a changed key started as healthy, and then
sealed new passwords under a key that cannot read the old ones.

Every kind of credential ``app.core.crypto`` seals is asked now, and what
``app.core.security_utils`` seals with a key of its own (SSO, MFA and webhook secrets,
marked ``fernet:``): both keys come from ``SECRET_KEY``. The columns come from the lists
the backups open and seal again, where there is one.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from collections.abc import Iterator
from importlib import import_module
from typing import Any

from sqlalchemy import Text, cast, inspect, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import _get_fernet
from app.core.security_utils import decrypt_field

logger = logging.getLogger(__name__)

# Rows read per column at start: enough to see one that opens, and quick.
SAMPLE_ROWS = 3

# A sealed value wherever it stands: a column of its own, or inside a JSON document.
# The shortest, of up to 15 characters, is 98 long and "==". ``security_utils`` marks
# its own.
_FIELD_KEY = "fernet:"
_SEALED = re.compile(rf"(?:{_FIELD_KEY})?gAAAAA[A-Za-z0-9_-]{{92,}}={{0,2}}")

# It takes this many rows to keep the server from starting, of whatever kind: one or two
# can be leftovers of an earlier key. A full backup is refused by the same rule.
MISMATCH_ROWS = 3


def sealed_columns() -> Iterator[tuple[str, str, tuple[str, ...]]]:
    """``(module, model, columns)`` of the credentials stored sealed.

    A staged change is left out: its secrets live only until it is applied.
    """
    from app.modules.network.backup import _VPN_SECRET_FIELDS
    from app.modules.voip.backup import (
        _PBX_SECRET_ENC_FIELDS,
        _PHONE_SECRET_ENC_FIELDS,
        _TEMPLATE_FIELDS,
    )
    from app.services.backup import CREDENTIAL_SECRET_FIELDS

    yield "app.models.core", "Controller", ("config",)
    yield "app.models.core", "Credential", CREDENTIAL_SECRET_FIELDS
    yield "app.modules.firewall.models", "GatewayConnection", ("credentials",)
    yield "app.models.radius", "RadiusServerProfile", ("shared_secret_encrypted",)
    yield "app.models.notification", "NotificationProviderRecord", ("config",)
    yield "app.models.vpn", "VPNConnectionRecord", _VPN_SECRET_FIELDS
    yield "app.models.vpn", "SiteVPNConfiguration", ("openvpn_config_content",)
    yield "app.modules.network.models", "WifiNetwork", ("password_hash",)
    yield "app.modules.cameras.models", "Camera", ("password_encrypted", "settings")
    yield "app.modules.cameras.models", "NVR", ("password_encrypted", "settings")
    yield "app.modules.voip.models", "PBX", (*_PBX_SECRET_ENC_FIELDS, "settings")
    yield "app.modules.voip.models", "Phone", (*_PHONE_SECRET_ENC_FIELDS, "settings")
    yield "app.modules.voip.models", "Extension", ("settings",)
    yield "app.modules.voip.models", "ConfigTemplate", _TEMPLATE_FIELDS
    yield "app.modules.access_control.models", "AccessCredential", ("card_number", "facility_code")
    yield "app.modules.ai.models", "AIProviderConfig", ("api_key_encrypted",)
    yield "app.modules.backup.models", "StorageLocation", ("encrypted_credentials",)
    yield "app.models.core", "User", ("mfa_secret",)
    yield (
        "app.models.sso",
        "SSOProvider",
        ("oidc_client_secret", "saml_signing_key", "ldap_bind_password"),
    )
    yield "app.models.webhooks", "Webhook", ("url",)
    yield "app.models.alert_rules", "AlertRule", ("notification_channels",)


#: What these hold is sealed with the field key and marked so. A channel of an alert rule
#: holds text besides, and text that only looks like a sealed value is none: three such rules
#: kept a server without other credentials from starting (E1550).
_MARKED = frozenset({"AlertRule", "SSOProvider", "User", "Webhook"})


async def _sealed_values(
    session: AsyncSession, rows: int | None
) -> list[tuple[tuple[Any, ...], str]]:
    """``(row, value)`` of the sealed values, from at most ``rows`` rows per column.

    ``row`` is the model's name and the primary key: one row can hold several values. A
    deleted row does not count: nobody uses its credential, or can enter it anew.
    """
    values: list[tuple[tuple[Any, ...], str]] = []
    for module, name, columns in sealed_columns():
        begins = f"{_FIELD_KEY}gAAAAA" if name in _MARKED else "gAAAAA"
        try:
            # A module may be missing, and a table not migrated yet: the others still count.
            model = getattr(import_module(module), name)
            async with session.begin_nested():
                for column in columns:
                    # The backup's list for phone systems names columns only phones have.
                    if not hasattr(model, column):
                        continue
                    text = cast(getattr(model, column), Text)
                    key = inspect(model).primary_key
                    found = select(text, *key).where(text.contains(begins)).limit(rows)
                    if hasattr(model, "deleted_at"):
                        found = found.where(model.deleted_at.is_(None))
                    for stored, *identity in await session.execute(found):
                        row = (name, *identity)
                        values += [
                            (row, value)
                            for value in _SEALED.findall(stored)
                            if value.startswith(begins)
                        ]
        except Exception as exc:
            logger.warning("Credential key check could not read %s (%s)", name, type(exc).__name__)
    return values


def _opens(value: str) -> bool:
    try:
        if value.startswith(_FIELD_KEY):
            decrypt_field(value)
        else:
            _get_fernet().decrypt(value.encode("ascii"))
    except Exception:
        return False
    return True


async def check_credential_key(session: AsyncSession) -> dict[str, Any]:
    """In how many rows the key opens the stored credentials, and what that means.

    ``kinds`` counts the rows that do not open by the name of their model.
    ``status`` is ``empty`` without any, and ``ok`` when all that were asked open. Only a
    ``mismatch`` keeps the server from starting: nothing opens, in ``MISMATCH_ROWS`` rows or
    more of whatever kind. Everything else that does not open is ``unreadable``: reported,
    and stops nothing.

    There are two keys. That of the values marked ``fernet:`` comes from ``SECRET_KEY`` alone,
    the other also from ``ENCRYPTION_SALT``. So an MFA secret that opens says nothing about
    the salt, and the values under the other key are judged by themselves. The reverse does
    not hold: if one of those opens, both keys are right.

    It asks a few rows of every kind, which can all be leftovers too. So before it says
    that a key opens nothing, it asks every stored value.
    """
    for rows in (SAMPLE_ROWS, None):
        values = await _sealed_values(session, rows)
        # (field key or not, row, opens)
        asked = [(value.startswith(_FIELD_KEY), row, _opens(value)) for row, value in values]
        useful = {key for key, _, opens in asked if opens}
        if useful == {key for key, _, _ in asked}:
            break
    stored = {row for _, row, _ in asked}
    failed = {row for _, row, opens in asked if not opens}
    salted = {row for key, row, _ in asked if not key}
    enough = len(salted if useful else stored) >= MISMATCH_ROWS
    if not stored:
        status = "empty"
    elif not failed:
        status = "ok"
    elif False not in useful and enough:
        status = "mismatch"
    else:
        status = "unreadable"
    return {
        "encrypted": len(stored),
        "ok": len(stored) - len(failed),
        "failed": len(failed),
        "kinds": dict(Counter(sorted(row[0] for row in failed))),
        "status": status,
    }
