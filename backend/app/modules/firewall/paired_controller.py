# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The controller row a gateway is paired with, kept in step with the gateway.

A staged change needs a ``core.controllers`` row (the staging ledger's foreign key),
so the first staged change on a ``firewall.gateway_connections`` gateway pairs it with
a controller row under the gateway's own id. From then on every gateway service reads
that row (``GatewayServiceBase._resolve_controller_or_gateway`` finds it first), and so
do the device sync (the devices it makes take the controller's site) and the
site-to-site tunnel push.

The row was a copy taken once. Editing the gateway afterwards did not reach it: a
gateway moved to another site left its controller, and the devices synced from it, at
the old one (a tunnel then refused the gateway's device for the new site), and a
changed host, port or login kept being read from the old values. It also held the
gateway's password in plain text, where a controller made the usual way holds it
sealed, so a database dump or a backup carried the login. ``refresh_paired_controller``
now runs whenever the gateway is edited or deleted, the stored row holds the password
sealed, and migration 045 brings the rows paired before it in step.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from app.core.crypto import decrypt_dict, encrypt_credential, is_encrypted
from app.modules.firewall.gateway_credentials import adapter_login

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.models.core import Controller

# The strings must match the controller types the adapter registry knows.
GATEWAY_VENDOR_TO_CONTROLLER_TYPE: dict[str, str] = {
    "mikrotik": "mikrotik",
    "opnsense": "opnsense",
    "pfsense": "pfsense",
    "openwrt": "openwrt",
}


def gateway_controller_fields(gw: Any) -> dict[str, Any]:
    """The controller fields a gateway gives: what ``_get_client`` reads, with the
    vendor login in ``config`` in plain text (``paired_controller_fields`` seals it for
    a stored row)."""
    vendor = (gw.vendor or "").lower()
    # OPNsense an API key and secret, pfSense an API key alone or a local user,
    # MikroTik and OpenWrt a username and password.
    username, password = adapter_login(vendor, decrypt_dict(gw.credentials or {}) or {})
    # A gateway has no use_ssl column. Two opt-outs: settings["use_ssl"] = False, and a
    # MikroTik or OpenWrt on port 80 (RouterOS REST speaks plain HTTP there when www-ssl
    # is off). OPNsense and pfSense ship HTTPS only.
    settings = gw.settings or {}
    if "use_ssl" in settings:
        use_ssl = bool(settings["use_ssl"])
    else:
        use_ssl = not (vendor in ("mikrotik", "openwrt") and gw.port == 80)
    return {
        "site_id": gw.site_id,
        "name": gw.name,
        "controller_type": GATEWAY_VENDOR_TO_CONTROLLER_TYPE.get(vendor, vendor),
        "host": gw.host,
        "port": gw.port,
        "use_ssl": use_ssl,
        "verify_ssl": bool(gw.verify_ssl),
        "config": {"username": username, "password": password, "connection_mode": "local"},
    }


def paired_controller_fields(gw: Any) -> dict[str, Any]:
    """``gateway_controller_fields`` for the stored row: the password sealed, as every
    controller row holds it (``Controller.password`` and ``_decrypt`` open it)."""
    fields = gateway_controller_fields(gw)
    password = fields["config"]["password"]
    if password and not is_encrypted(password):
        fields["config"]["password"] = encrypt_credential(password)
    return fields


def revive_paired_controller(ctrl: Controller, gw: Any) -> None:
    """Take a deleted paired row back into use for a gateway that is still there, as a new
    pairing would make it. The row has the gateway's id, so no second one can be made:
    after an operator deleted it from the controllers page, every staged change on the
    gateway was refused as a race to retry."""
    from app.models.core import ControllerStatus

    for key, value in paired_controller_fields(gw).items():
        setattr(ctrl, key, value)
    ctrl.deleted_at = None
    ctrl.is_active = True
    ctrl.status = ControllerStatus.UNKNOWN
    ctrl.last_error = None


async def paired_controller(db: AsyncSession, gw: Any) -> Controller | None:
    """The controller row paired with ``gw``, paired now when no staged change has paired
    it yet, or when its paired row was deleted and the gateway was not. ``None`` for a
    gateway without a site (a controller belongs to one).

    A new row is committed in a transaction of its own, like the staging ledger that
    records the write needing it: the ledger writes in its own transaction, and a row
    only this session holds is invisible to it (the tunnel push on fsdn-lab answered
    IntegrityError, the ledger row's controller key, 2026-12-09). A concurrent pairing
    that wins is read back.
    """
    from sqlalchemy.exc import IntegrityError

    from app.models.core import Controller
    from app.services.device_writes import ledger_session

    ctrl = await db.get(Controller, gw.id)
    if ctrl is not None and ctrl.deleted_at is None:
        return ctrl
    if gw.site_id is None or gw.deleted_at is not None:
        return None
    async with ledger_session(db) as own:
        deleted = await own.get(Controller, gw.id) if ctrl is not None else None
        if deleted is not None:
            revive_paired_controller(deleted, gw)
        else:
            own.add(Controller(id=gw.id, status="unknown", **paired_controller_fields(gw)))
        try:
            await own.commit()
        except IntegrityError:
            await own.rollback()
    ctrl = await db.get(Controller, gw.id, populate_existing=ctrl is not None)
    return ctrl if ctrl is not None and ctrl.deleted_at is None else None


async def refresh_paired_controller(db: AsyncSession, gw: Any) -> bool:
    """Bring the controller row paired with ``gw`` (same id) in step with it: its site,
    name, address and login, or deleted with it. Keys of the row's ``config`` the
    gateway does not give are kept; a gateway without a site keeps the controller's
    (a controller belongs to a site). True when there was a paired row."""
    from app.models.core import Controller

    ctrl = await db.get(Controller, gw.id)
    if ctrl is None or ctrl.deleted_at is not None:
        return False
    if gw.deleted_at is not None:
        ctrl.deleted_at = gw.deleted_at
        return True
    fields = paired_controller_fields(gw)
    if fields["site_id"] is None:
        del fields["site_id"]
    fields["config"] = {**(ctrl.config or {}), **fields["config"]}
    for key, value in fields.items():
        setattr(ctrl, key, value)
    return True
