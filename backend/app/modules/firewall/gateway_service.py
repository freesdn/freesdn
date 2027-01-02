# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Gateway Integration Service
===========================================

Orchestration layer that abstracts vendor differences when talking to
OPNsense / pfSense / MikroTik gateways.  All database and adapter I/O
is centralised here; the API layer stays thin.
"""

import asyncio
import contextvars
import copy
import inspect
import logging
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID

from fastapi.encoders import jsonable_encoder
from sqlalchemy import func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.backup_inventory import validate_backup_metadata
from app.adapters.base import AdapterResult, BaseAdapter, unsupported_reads
from app.adapters.cache import adapter_cache
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConfirmationRequiredError,
    AdapterConnectionError,
    AdapterTimeoutError,
    CapabilityNotSupportedError,
)
from app.adapters.opnsense.client import HISTORY_RIGHT, LOG_RIGHT, TABLES_RIGHT
from app.adapters.opnsense.rule_refs import UUID_RE
from app.adapters.pfsense.refs import NOT_THE_OBJECT, row_ref
from app.adapters.registry import adapter_registry
from app.adapters.trust_inventory import inventory_data, inventory_rows, inventory_settings
from app.core.adapter_result import raise_for_adapter_result
from app.core.crypto import decrypt_dict, encrypt_dict
from app.core.required_fields import refuse_blank
from app.core.stale_rows import changed_keys
from app.core.tls_errors import tls_verify_failure, tls_words_in
from app.core.url_secrets import reply_text
from app.models.core import Organization, Site
from app.modules.firewall.adapter_settings import gateway_adapter_settings
from app.modules.firewall.gateway_bodies import port_forward_edit, rule_family, vendor_body
from app.modules.firewall.gateway_credentials import (
    adapter_login,
    brings_the_first_secret,
    merged_credentials,
    stored_credentials,
)
from app.modules.firewall.gateway_live_reads import aggregate_payload
from app.modules.firewall.gateway_tables import (
    arp_rows,
    ndp_rows,
    pfsense_rule_refs,
    table_count,
    table_rows,
    with_interface_state,
)
from app.modules.firewall.models import (
    SYNC_NOT_STORED,
    GatewayConnection,
    GatewaySyncLog,
    GatewaySyncStatus,
    GatewayVendor,
)
from app.modules.firewall.schemas import refuse_blocked_addresses
from app.services.adapter_preflight_common import ConfirmationRequiredError
from app.services.public_host import ask_about_a_public_host, look_up, tested_address
from app.services.site_contents import hold_live_sites

logger = logging.getLogger(__name__)

#: (read name, parameters) of the interactive ``get_live_*`` read in progress.
_live_read_params: contextvars.ContextVar[tuple[str, tuple[Any, ...]] | None] = (
    contextvars.ContextVar("freesdn_gateway_live_read", default=None)
)


# ═══════════════════════════════════════════════════════════════════════════════
# Exceptions
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayError(Exception):
    """Base gateway error."""

    pass


class GatewayNotFoundError(GatewayError):
    def __init__(self, gw_id: UUID):
        super().__init__(f"Gateway connection not found: {gw_id}")
        self.gateway_id = gw_id


#: The fields of a gateway that say how it is reached, and its FreeSDN site: a write
#: was checked against that site, so a move waits for the writes being sent.
_GATEWAY_REACH_FIELDS = (
    "site_id",
    "host",
    "port",
    "verify_ssl",
    "api_key",
    "api_secret",
    "username",
    "password",
)


def _same_host(new: Any, old: Any) -> bool:
    return str(new or "").strip().rstrip(".").lower() == str(old or "").strip().rstrip(".").lower()


def _gateway_moves(gw: Any, fields: dict[str, Any]) -> bool:
    """Whether this update sends the gateway's requests to another address. The edit
    form sends the unchanged host and port on every save: those are no move."""
    host, port = fields.get("host"), fields.get("port")
    return (host is not None and not _same_host(host, gw.host)) or (
        port is not None and port != gw.port
    )


#: Gateway writes to a VPN service the tunnel engine writes too: each applies the
#: service, which puts what a tunnel's unsettled write left saved in effect (G10-20).
_TUNNEL_SERVICES = frozenset({"wireguard", "openvpn"})
_SERVICE_STARTS = frozenset({"start_service", "restart_service"})
#: What stopping a service of an OpenWrt does, asked before it is done (E1484).
_OPENWRT_STOPS = {
    "firewall": "with the firewall stopped the router has no rules: whatever reaches it gets "
    "to its own services and to the networks behind it, until the firewall is started again",
    "dropbear": "with dropbear stopped nobody gets into the router over SSH until it is "
    "started again, which is the way in when its web interface does not answer",
}


async def _refuse_while_a_tunnel_holds(db: Any, gw: Any) -> None:
    """Refuse (409) a WireGuard or OpenVPN write to ``gw`` while a tunnel's write to
    the same box may have reached it and has no settled outcome; nothing is sent."""
    from fastapi import HTTPException

    from app.services.vpn_orchestration import VPNOrchestrationService, gateway_identity

    reason = await VPNOrchestrationService(db).held_for_a_vpn_write(gw.id, gateway_identity(gw))
    if reason is not None:
        raise HTTPException(status_code=409, detail=reason)


class GatewayConnectionTestError(GatewayError):
    pass


class GatewayCheckOffError(GatewayError):
    """The saved login would go out without the certificate check that was saved with it."""


class GatewayBackupInventoryError(GatewayError):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


class GatewayAggregateReadError(GatewayError):
    """A required live aggregate is unsupported or unavailable."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


class GatewayTrustInventoryError(GatewayError):
    """Trust/ACME inventory is unsupported, unavailable or incomplete."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


class GatewayCertificateInventoryError(GatewayError):
    """A certificate read is unsupported, unavailable or incomplete."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def _held_there(data: Any, field: str, read: int) -> dict[str, Any]:
    """``field``: how many rows the firewall holds, by its own total when the read gives
    one, and ``truncated``: more than the ``read`` ones listed. The number read was given
    as the total, so rows past it were missing without a word (E541)."""
    total = data.get("total") if isinstance(data, dict) else None
    held = max(total, read) if type(total) is int else read
    return {field: held, "truncated": held > read}


def _gateway_certificate_rows(result: Any) -> list[dict[str, Any]]:
    if isinstance(result, AdapterResult) and result.success is False:
        if result.error_code in {"NOT_SUPPORTED", "NOT_IMPLEMENTED"}:
            raise GatewayCertificateInventoryError(
                501, "Certificate inventory is not supported by this gateway"
            )
    if not isinstance(result, AdapterResult) or result.success is not True:
        raise GatewayCertificateInventoryError(502, "Certificate inventory is unavailable")
    data = result.data
    rows = data.get("certificates") if isinstance(data, dict) else None
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise GatewayCertificateInventoryError(502, "Certificate inventory is unavailable")
    if "count" in data and (type(data["count"]) is not int or data["count"] != len(rows)):
        raise GatewayCertificateInventoryError(502, "Certificate inventory is incomplete")
    return rows


def _certificate_expiry(value: Any) -> datetime | None:
    """Parse UTC expiry without treating missing/invalid vendor data as healthy."""
    if isinstance(value, bool):
        return None
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, UTC)
        if not isinstance(value, str) or not value.strip():
            return None
        text = value.strip()
        # OPNsense Trust Store returns Unix seconds, often as a JSON string.
        if text.lstrip("+-").isascii() and text.lstrip("+-").isdigit():
            return datetime.fromtimestamp(int(text), UTC)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            # Older exports use an OpenSSL notAfter string with an explicit UTC zone.
            parsed = None
            for fmt in ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y UTC"):
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            if parsed is None:
                return None
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    except (OverflowError, OSError, ValueError):
        return None


class GatewayConfigBackupUnavailableError(GatewayError):
    """Managed gateway artifact storage has no implementation."""

    def __init__(self):
        super().__init__(
            "Managed gateway configuration backup storage is not implemented; no backup was saved"
        )


class GatewayLogReadError(GatewayError):
    """A log read failed or returned an unrecognized envelope."""

    def __init__(self) -> None:
        super().__init__("Gateway logs are unavailable")


def _gateway_log_rows(result: AdapterResult, limit: int) -> list[dict[str, Any]]:
    if not result.success:
        if result.error_code == "NOT_SUPPORTED":
            raise_for_adapter_result(result)  # 501: the gateway has no such log
        raise GatewayLogReadError()
    rows = result.data
    if isinstance(rows, dict):
        rows = rows.get("logs", rows.get("rows"))
    if not isinstance(rows, list) or any(not isinstance(row, (dict, str)) for row in rows):
        raise GatewayLogReadError()
    return [
        {"message": row} if isinstance(row, str) else row
        for row in rows[: max(1, min(int(limit), 5000))]
    ]


class GatewayConfigDownloadError(GatewayError):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


class GatewayConfigComparisonError(GatewayError):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


# ═══════════════════════════════════════════════════════════════════════════════
# Error sanitisation helpers
# ═══════════════════════════════════════════════════════════════════════════════


def _sanitize_adapter_error(exc: Exception) -> str:
    """Map adapter exceptions to user-safe messages.

    Internal details (stack traces, raw messages) are never returned to clients.
    Caller logging policy is separate; avoid emitting raw device diagnostics.
    """
    certificate = tls_verify_failure(exc)
    if certificate:
        return f"Connection failed. {certificate}"
    if isinstance(exc, AdapterAuthenticationError):
        return "Authentication failed - check credentials"
    if isinstance(exc, AdapterConnectionError):
        return "Connection failed - check host and port"
    if isinstance(exc, AdapterTimeoutError):
        return "Connection timed out - device may be unreachable"
    return "An unexpected error occurred"


# ═══════════════════════════════════════════════════════════════════════════════
# Service
# ═══════════════════════════════════════════════════════════════════════════════


def _safe_gateway_adapter_settings(
    vendor: Any, settings: dict[str, Any] | None, *, gateway_id: Any = None
) -> dict[str, Any]:
    """Keep vendor options separate from trusted connection identity and write policy.

    Was a block-list (identity keys plus FORBIDDEN_ADAPTER_SETTINGS), so every
    other key became an adapter constructor argument. Now the vendor's explicit
    allow-list in app.modules.firewall.adapter_settings, shared with
    app.modules.gateway.adapter_helpers.build_adapter.
    """
    return gateway_adapter_settings(vendor, settings, gateway_id=gateway_id)


# What the connection test says of each right an OPNsense API key lacks.
_RIGHTS_MISSING = {
    "history_refused": (
        f"this API key lacks {HISTORY_RIGHT}. Without it FreeSDN cannot put the firewall back "
        "when a rule, alias or NAT change cuts FreeSDN off, and OPNsense 26.7 saves a rule or "
        "NAT change without loading it."
    ),
    "tables_refused": (
        f"this API key lacks {TABLES_RIGHT}. Without it FreeSDN cannot tell whether an alias "
        "saved in OPNsense was applied, and asks before a change that would load it."
    ),
    "log_refused": (
        f"this API key lacks {LOG_RIGHT}. Without it FreeSDN cannot tell whether a rule saved in "
        "OPNsense was applied, and asks before a change that would load it."
    ),
}


def _gateway_test_result_message(result: AdapterResult) -> str:
    """Expose fixed test outcomes, never arbitrary vendor diagnostics."""
    if result.success:
        # OPNsense (E759): nothing said so, and no change had a way back.
        rights = result.data if isinstance(result.data, dict) else {}
        missing = [said for right, said in _RIGHTS_MISSING.items() if rights.get(right) is True]
        if missing:
            return f"Connection successful, but {' Also, '.join(missing)}"
        return "Connection successful"
    certificate = tls_words_in(result.error) or tls_words_in(result.message)
    if certificate:
        return f"Connection failed. {certificate}"
    messages = {
        "AUTH_FAILED": "Authentication failed - check credentials",
        "CONN_FAILED": "Connection failed - check host and port",
        "TIMEOUT": "Connection timed out - device may be unreachable",
    }
    code = result.error_code
    return (
        messages.get(code, "Connection test failed")
        if isinstance(code, str)
        else "Connection test failed"
    )


# The vendor keys each field of the gateway API's rule becomes. An edit sends
# only the keys of the fields it names (see ``_translate_rule_to_vendor``).
# Match fields an edit may clear with an explicit null (sent as "any" where
# the vendor body can say so). A null anywhere else names nothing: a null
# action must not become a pass.
_CLEARABLE_MATCH = frozenset({"source_address", "source_port", "dest_address", "dest_port"})

_RULE_EDIT_KEYS: dict[str, dict[str, tuple[str, ...]]] = {
    "opnsense": {
        "action": ("action",),
        "protocol": ("protocol",),
        "interface": ("interface",),
        "source_address": ("source_net",),
        "source_port": ("source_port",),
        "dest_address": ("destination_net",),
        "dest_port": ("destination_port",),
        "description": ("description",),
        "enabled": ("enabled",),
        "log": ("log",),
        "sequence": ("sequence",),
    },
    "pfsense": {
        "action": ("type",),
        "protocol": ("protocol",),
        "interface": ("interface",),
        "source_address": ("src", "source"),
        "source_port": ("srcport", "source_port"),
        "dest_address": ("dst", "destination"),
        "dest_port": ("dstport", "destination_port"),
        "description": ("descr",),
        "enabled": ("disabled",),
        "log": ("log",),
    },
    "mikrotik": {
        "chain": ("chain",),
        "action": ("action",),
        "protocol": ("protocol",),
        "interface": ("in-interface", "out-interface"),
        "source_address": ("src-address",),
        "source_port": ("src-port",),
        "dest_address": ("dst-address",),
        "dest_port": ("dst-port",),
        "description": ("comment",),
        "enabled": ("disabled",),
        "log": ("log",),
    },
}


# What a vendor's rule read calls each match field. An empty value clears no match on
# MikroTik, so an edit that clears one is checked against the rule on the device and
# the match is cleared by its name (``_check_rule_edit``).
_DEVICE_MATCH_KEYS: dict[str, tuple[str, ...]] = {
    "source_address": ("src-address",),
    "source_port": ("src-port", "srcport", "source_port", "src_port"),
    "dest_address": ("dst-address",),
    "dest_port": ("dst-port", "dstport", "destination_port", "dst_port"),
    "protocol": ("protocol",),
}
_MATCH_WORDS = {
    "source_address": "source address",
    "source_port": "source port",
    "dest_address": "destination address",
    "dest_port": "destination port",
    "protocol": "protocol",
}
_VENDOR_WORDS = {"mikrotik": "MikroTik", "pfsense": "pfSense", "opnsense": "OPNsense"}


def _uncarried_clears(vendor: Any, rule: dict[str, Any], body: dict[str, Any]) -> list[str]:
    """Match fields an edit clears (null or empty) that its vendor body does not send."""
    keys_for = _RULE_EDIT_KEYS.get(str(getattr(vendor, "value", vendor)).lower())
    if keys_for is None:
        return []
    cleared = [
        field
        for field in _CLEARABLE_MATCH
        if field in rule
        and rule[field] in (None, "")
        and not any(key in body for key in keys_for.get(field, ()))
    ]
    # "Any protocol" is a clear too: MikroTik's body leaves the protocol out,
    # so RouterOS kept the old one (a block of every protocol stayed TCP only).
    # A null protocol names nothing, like a null action.
    if (
        rule.get("protocol") is not None
        and str(rule["protocol"]).strip().lower() in ("", "any")
        and not any(key in body for key in keys_for.get("protocol", ()))
    ):
        cleared.append("protocol")
    return sorted(cleared)


def _set_on_device(device_rule: dict[str, Any], field: str) -> bool:
    """Whether the rule, as the device reports it, still matches on ``field``."""
    for key in _DEVICE_MATCH_KEYS[field]:
        if device_rule.get(key) not in (None, "", "any"):
            return True
    if field.endswith("_port"):
        side = device_rule.get("source" if field.startswith("source") else "destination")
        if isinstance(side, dict) and side.get("port") not in (None, "", "any"):
            return True
    return False


def _router_writes(
    gw: Any, feature: str, operation: str, target_id: str | None, payload: dict[str, Any]
) -> list[Any]:
    """The writes a MikroTik gateway is sent for one of the page's, as its lockout check
    knows them (``adapter_mikrotik_reach``). [] for what its adapter does not make."""
    from app.services.adapter_mikrotik_reach import DirectWrite

    rule, entry = "mikrotik.firewall.filter_rule", "mikrotik.firewall.address_list"
    if feature == "firewall_rule":
        update = operation == "update"
        body: dict[str, Any] = {}
        if operation != "delete":
            body = GatewayService._translate_rule_to_vendor(gw.vendor, payload, update=update)
        for cleared in _uncarried_clears(gw.vendor, payload, body) if update else ():
            body[_RULE_EDIT_KEYS["mikrotik"][cleared][0]] = ""
        return [DirectWrite(gw.id, rule, operation, target_id, body)]
    if feature == "firewall_rule.bulk":
        action = payload["action"]
        ids = _bulk_order(gw.vendor, action, payload["rule_uuids"])
        body = {} if action == "delete" else {"disabled": str(action == "disable").lower()}
        return [
            DirectWrite(gw.id, rule, operation, rid, body, done=tuple(ids[:made]))
            for made, rid in enumerate(ids)
        ]
    if feature == "alias" and operation == "create":
        alias = vendor_body(gw.vendor, "alias", payload)
        body = {"list": alias.get("name")}
        if alias.get("enabled") is False:
            body["disabled"] = "true"
        return [
            DirectWrite(gw.id, entry, "create", None, {**body, "address": a})
            for a in alias.get("content") or ()
        ]
    if feature == "alias" and operation == "delete":
        return [DirectWrite(gw.id, entry, "delete", target_id)]
    return []


async def _ask_before_cutting_off(
    db: Any, gw: Any, adapter: Any, writes: list[Any], *, confirmed: bool
) -> None:
    """The check a staged MikroTik change passes, for a write made in the request: refused
    (409) when it surely cuts FreeSDN off from the router, asked about (409, to be sent
    again with ``confirmed=true``) when it may."""
    from app.core.url_secrets import JudgedText
    from app.services.adapter_mikrotik_reach import in_one_text, what_writing_could_cut
    from app.services.adapter_preflight_common import confirmation_required

    doubts = await what_writing_could_cut(db, adapter._api, writes, confirmed=confirmed)
    if doubts:
        # Only the reasons have the router's words; one that is hidden leaves the question.
        raise confirmation_required(
            JudgedText(
                f"This could cut FreeSDN off from the router {reply_text(gw.name)}: "
                f"{in_one_text(doubts)}. Nothing was changed; send it again with "
                "confirmed=true to proceed"
            ),
            confirm_with="confirmed",
        )


def _bulk_order(vendor: Any, action: str, rule_ids: list[str]) -> list[str]:
    """The order a bulk operation visits its rules, each once.

    pfSense numbers rules by position, and deleting one renumbers every rule
    after it: deleting positions 1 and 3 in that order removed the rule that
    had been 4, which could be an unselected block rule. Deletes go from the
    highest position down, so the positions still to delete stay where they
    were. An id named twice is visited once (a second delete of a position
    removed whichever rule had moved into it).
    """
    ordered = list(dict.fromkeys(rule_ids))
    if (
        action == "delete"
        and str(getattr(vendor, "value", vendor)).lower() == "pfsense"
        and all(str(rid).isdigit() for rid in ordered)
    ):
        ordered.sort(key=int, reverse=True)
    return ordered


class GatewayService:
    """
    Business logic for managing external firewall/router gateway integrations.
    """

    def __init__(self, db: AsyncSession, accessible_site_ids: set[UUID] | None = None):
        self.db = db
        # per-user site grant; gateway connections are
        # site-scoped, so a site-limited caller must not reach a non-granted one.
        self.accessible_site_ids = accessible_site_ids

    # ─── helpers ─────────────────────────────────────────────────────────

    def _build_adapter(self, gw: GatewayConnection) -> BaseAdapter:
        """Instantiate the correct vendor adapter from a GatewayConnection row.

        Never for a soft-deleted gateway: FreeSDN no longer manages it, so a
        caller that loaded the row without the deleted_at filter (the limb
        distribution used ``db.get``) is refused here instead of writing to it.
        """
        if getattr(gw, "deleted_at", None) is not None:
            raise GatewayNotFoundError(gw.id)
        creds = decrypt_dict(gw.credentials or {})
        # opnsense: api_key/api_secret; pfsense: an API key alone or a local
        # user; mikrotik/openwrt: username/password (gateway_credentials).
        username, password = adapter_login(gw.vendor, creds)

        # SECURITY (write-path audit, CRITICAL): never forward write-gate control
        # keys (direct_write_force, etc.) from operator-supplied settings into the
        # adapter constructor - that would bypass ADAPTER_READ_ONLY. The schema
        # strips these on write; this is the defense-in-depth backstop for any
        # pre-existing or out-of-band row.
        safe_settings = _safe_gateway_adapter_settings(gw.vendor, gw.settings, gateway_id=gw.id)
        return adapter_registry.create_adapter(
            adapter_id=gw.vendor,
            host=gw.host,
            username=username,
            password=password,
            port=gw.port,
            verify_ssl=gw.verify_ssl,
            **safe_settings,
        )

    def _build_adapter_from_raw(
        self,
        vendor: str,
        host: str,
        port: int,
        verify_ssl: bool,
        *,
        api_key: str | None = None,
        api_secret: str | None = None,
        username: str | None = None,
        password: str | None = None,
        **extra: Any,
    ) -> BaseAdapter:
        """Instantiate adapter from raw credentials (e.g. a test request)."""
        u, p = adapter_login(
            vendor,
            {
                "api_key": api_key,
                "api_secret": api_secret,
                "username": username,
                "password": password,
            },
        )

        safe_extra = _safe_gateway_adapter_settings(vendor, extra)
        return adapter_registry.create_adapter(
            adapter_id=vendor,
            host=host,
            username=u,
            password=p,
            port=port,
            verify_ssl=verify_ssl,
            **safe_extra,
        )

    def _scope_filters(self, org_id: UUID, *, record_only: bool = False) -> list[Any]:
        """Apply current parent and site-grant scope equally to rows and totals.

        ``record_only``: to list, show, move or delete the record, never to contact the
        gateway. A caller who is not limited to sites then also reaches one whose site was
        deleted or is deactivated: it was on no page and answered 404, so nobody could
        remove it or move it, and it kept a deactivated site from being deleted (E488).
        """
        active_org = (
            select(Organization.id)
            .where(
                Organization.id == GatewayConnection.org_id,
                Organization.deleted_at.is_(None),
                Organization.is_active.is_(True),
            )
            .exists()
        )
        site_in_use = [Site.deleted_at.is_(None), Site.is_active.is_(True)]
        if record_only and self.accessible_site_ids is None:
            site_in_use = []
        active_site = (
            select(Site.id)
            .where(
                Site.id == GatewayConnection.site_id,
                Site.organization_id == GatewayConnection.org_id,
                *site_in_use,
            )
            .exists()
        )
        filters = [
            GatewayConnection.org_id == org_id,
            active_org,
            or_(GatewayConnection.site_id.is_(None), active_site),
        ]
        if self.accessible_site_ids is not None:
            filters.append(GatewayConnection.site_id.in_(self.accessible_site_ids))
        return filters

    async def _get_gw(
        self, gw_id: UUID, org_id: UUID, *, record_only: bool = False
    ) -> GatewayConnection:
        result = await self.db.execute(
            select(GatewayConnection)
            .where(
                GatewayConnection.id == gw_id,
                GatewayConnection.deleted_at.is_(None),
                *self._scope_filters(org_id, record_only=record_only),
            )
            .execution_options(populate_existing=True)
        )
        gw = result.scalar_one_or_none()
        if not gw:
            raise GatewayNotFoundError(gw_id)
        return gw

    # ═══════════════════════════════════════════════════════════════════════
    # CRUD
    # ═══════════════════════════════════════════════════════════════════════

    async def list_gateways(
        self,
        org_id: UUID,
        *,
        site_id: UUID | None = None,
        vendor: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[GatewayConnection], int]:
        """List gateway connections with optional filters."""
        scope = self._scope_filters(org_id, record_only=True)
        q = (
            select(GatewayConnection)
            .where(GatewayConnection.deleted_at.is_(None), *scope)
            .options(selectinload(GatewayConnection.sync_logs))
            .order_by(GatewayConnection.created_at.desc())
        )
        count_q = (
            select(func.count())
            .select_from(GatewayConnection)
            .where(GatewayConnection.deleted_at.is_(None), *scope)
        )

        if site_id:
            q = q.where(GatewayConnection.site_id == site_id)
            count_q = count_q.where(GatewayConnection.site_id == site_id)
        if vendor:
            q = q.where(GatewayConnection.vendor == vendor)
            count_q = count_q.where(GatewayConnection.vendor == vendor)

        total = (await self.db.execute(count_q)).scalar() or 0
        items = list((await self.db.execute(q.limit(limit).offset(offset))).scalars().all())
        return items, total

    async def get_gateway(
        self, gw_id: UUID, org_id: UUID, *, record_only: bool = False
    ) -> GatewayConnection:
        return await self._get_gw(gw_id, org_id, record_only=record_only)

    async def _lock_assignment_parents(self, org_id: UUID, site_id: UUID | None) -> None:
        """Keep active assignment parents stable until this transaction ends."""
        if self.accessible_site_ids is not None and site_id not in self.accessible_site_ids:
            raise GatewayNotFoundError(site_id or org_id)
        query = select(Organization.id).where(
            Organization.id == org_id,
            Organization.deleted_at.is_(None),
            Organization.is_active.is_(True),
        )
        parents = (Organization,)
        if site_id is not None:
            query = query.join(Site, Site.organization_id == Organization.id).where(
                Site.id == site_id,
                Site.deleted_at.is_(None),
                Site.is_active.is_(True),
            )
            parents = (*parents, Site)
        # SHARE, not KEY SHARE: inactive/deleted status is not a key update.
        result = await self.db.execute(query.with_for_update(read=True, of=parents))
        if result.scalar_one_or_none() is None:
            raise GatewayNotFoundError(site_id or org_id)

    async def create_gateway(
        self,
        org_id: UUID,
        *,
        name: str,
        vendor: str,
        host: str,
        port: int = 443,
        verify_ssl: bool = True,
        site_id: UUID | None = None,
        api_key: str | None = None,
        api_secret: str | None = None,
        username: str | None = None,
        password: str | None = None,
        sync_enabled: bool = True,
        sync_interval_seconds: int = 300,
        settings: dict[str, Any] | None = None,
        description: str | None = None,
        confirm_public_host: bool = False,
        current_user: Any = None,
    ) -> GatewayConnection:
        """Create a new gateway connection.

        Tenant-scoped + SSRF-validated. Both checks were missing in the
        pre-May-2026 implementation: a caller with org A's token could
        pass an org B site_id and the create would succeed (effectively
        moving a gateway under a foreign tenant's site), and the host
        was accepted without checking against the SSRF blocklist that
        every Controller/Site form already runs through. Aligned to the
        canonical ``_validate_controller_host`` chokepoint and a tenant
        site lookup.
        """
        # Import the shared host policy only when an assignment is requested.
        from app.services.adapter_base import GatewayServiceBase as GatewayFeatureService

        # SSRF chokepoint — refuses cloud-metadata IPs / loopback /
        # FreeSDN's own host. RFC1918 is intentionally permitted.
        addresses = await look_up(host)
        refuse_blocked_addresses(host, addresses)
        GatewayFeatureService._validate_controller_host(host, addresses)

        if site_id is None and self.accessible_site_ids is not None:
            # FSDN-SG-002: a site-limited caller must NOT create an org-global
            # (null-site) gateway. Otherwise device_sync parents the resulting
            # shadow Device under an arbitrary fallback site that may be outside
            # the caller's grant (and, before the device_sync fix, another
            # tenant). Org admins (accessible_site_ids is None) may still create
            # org-wide gateways. Preserve the existing required-site 422.
            from fastapi import HTTPException

            raise HTTPException(
                status_code=422,
                detail="site_id is required when your access is limited to specific sites",
            )

        # Its login goes there at every later test, sync and change (E790).
        ask_about_a_public_host(
            "gateway",
            addresses,
            purpose=f"{name!r} added",
            confirmed=confirm_public_host,
            current_user=current_user,
        )
        await self._lock_assignment_parents(org_id, site_id)
        # One box, one spelling of its address (G10-19): a hostname and its address
        # would be two boxes to the device's turn and the tunnel hold.
        from app.services.same_box import refuse_another_spelling

        await refuse_another_spelling(self.db, host, org_id=org_id, addresses=addresses)

        creds = stored_credentials(
            vendor,
            api_key=api_key,
            api_secret=api_secret,
            username=username,
            password=password,
        )

        gw = GatewayConnection(
            org_id=org_id,
            site_id=site_id,
            name=name,
            description=description,
            vendor=vendor,
            host=host,
            port=port,
            verify_ssl=verify_ssl,
            credentials=encrypt_dict(creds),
            sync_enabled=sync_enabled,
            sync_interval_seconds=sync_interval_seconds,
            settings=settings or {},
        )
        self.db.add(gw)
        await self.db.flush()
        await self.db.refresh(gw)
        return gw

    async def update_gateway(
        self,
        gw_id: UUID,
        org_id: UUID,
        *,
        confirm_public_host: bool = False,
        current_user: Any = None,
        **fields: Any,
    ) -> GatewayConnection:
        """Partial-update a gateway connection.

        Both ``host`` (SSRF) and ``site_id`` (tenant boundary) must be
        re-validated on update for the same reasons documented in
        ``create_gateway`` — without these checks an operator could
        switch a gateway from a permitted host to a cloud-metadata IP,
        or attach a gateway to another tenant's site, mid-lifecycle.
        """
        from app.services.adapter_base import GatewayServiceBase as GatewayFeatureService

        gw = await self._get_gw(gw_id, org_id, record_only=True)
        refuse_blank(fields, gw, "name")
        if (vendor := fields.pop("vendor", None)) is not None and vendor != gw.vendor:
            from fastapi import HTTPException

            # It was left out without a word (E1726).
            raise HTTPException(
                status_code=422,
                detail=f"The vendor of a gateway cannot be changed (this one is {gw.vendor}): "
                "add the other firewall as a gateway of its own. Nothing was saved",
            )

        addresses: list[str] | None = None
        if fields.get("host") is not None:
            addresses = await look_up(fields["host"])
            refuse_blocked_addresses(fields["host"], addresses)
            GatewayFeatureService._validate_controller_host(fields["host"], addresses)
        # Asked for a new host, and for the first secret of a gateway without one; the
        # edit form sends the unchanged host with every save (E790).
        moves = fields.get("host") is not None and not _same_host(fields["host"], gw.host)
        if moves or brings_the_first_secret(gw.vendor, decrypt_dict(gw.credentials or {}), fields):
            ask_about_a_public_host(
                "gateway",
                await look_up(gw.host) if addresses is None else addresses,
                purpose=f"{gw.id} changed",
                confirmed=confirm_public_host,
                current_user=current_user,
            )
        # Its paired controller, its site, then the gateway, as a restore takes them (E1800,
        # E1809). What may not be used is refused below.
        await self._hold_paired_controller(gw_id)
        await hold_live_sites(self.db, {gw.site_id, fields.get("site_id")} - {None})
        # Resolve current gateway ownership again under a row lock before any
        # local update. Parent validation must not bind an obsolete identity-map
        # copy, and a concurrent tenant transfer must not race the pending edit.
        query = (
            select(GatewayConnection)
            .where(
                GatewayConnection.id == gw_id,
                GatewayConnection.deleted_at.is_(None),
                *self._scope_filters(org_id, record_only=True),
            )
            .with_for_update(of=GatewayConnection)
            .execution_options(populate_existing=True)
        )
        gw = (await self.db.execute(query)).scalar_one_or_none()
        if gw is None:
            raise GatewayNotFoundError(gw_id)
        target_site_id = fields.get("site_id")
        if target_site_id is None:
            # Explicit null still has the existing no-change semantics.
            target_site_id = gw.site_id
        try:
            await self._lock_assignment_parents(org_id, target_site_id)
        except GatewayNotFoundError:
            if target_site_id != gw.site_id:
                raise
            from fastapi import HTTPException

            raise HTTPException(
                status_code=409,
                detail="This gateway's site was deleted or is deactivated. Choose another site "
                "for it in the same change.",
            ) from None
        from app.core.device_slot import normalize_host

        if fields.get("host") is not None and normalize_host(fields["host"]) != normalize_host(
            gw.host
        ):
            # One box, one spelling of its address (G10-19); the paired controller
            # shares the gateway's id and is left out with it.
            from app.services.same_box import refuse_another_spelling

            await refuse_another_spelling(
                self.db, fields["host"], org_id=org_id, saving=gw.id, addresses=addresses
            )

        # Credential updates — decrypt existing, merge, re-encrypt. Merged before
        # any field changes, so a refused set leaves the row untouched. pfSense
        # keeps one set (an API key, or a local user): a new one replaces the other.
        current = decrypt_dict(gw.credentials or {})
        try:
            creds = merged_credentials(gw.vendor, current, fields)
        except ValueError as exc:
            from fastapi import HTTPException

            raise HTTPException(status_code=422, detail=reply_text(exc)) from None
        if _gateway_moves(gw, fields):
            # S4 for gateways (2026-12-15): the stored secret went to the new address
            # at the next test or poll, so whoever may edit a gateway could have it
            # sent to a server they run. The move needs the secret again.
            from app.modules.firewall.gateway_credentials import (
                MoveNeedsSecret,
                held_to_their_address,
            )

            try:
                creds = held_to_their_address(gw.vendor, current, creds, fields)
            except MoveNeedsSecret as exc:
                from fastapi import HTTPException

                raise HTTPException(
                    status_code=409,
                    detail=(
                        reply_text(
                            f"Changing this gateway's address needs its {exc.key} again in the "
                            "same request; a stored secret is never sent to a new address."
                        )
                    ),
                ) from None
        if any(fields.get(k) is not None for k in _GATEWAY_REACH_FIELDS):
            # How the gateway is reached may change (US-2 for gateways).
            # A paired controller row takes the same lock
            # when it follows below.
            await self._lock_reach_for_save(gw)

        simple_fields = {
            "name",
            "description",
            "host",
            "port",
            "verify_ssl",
            "site_id",
            "sync_enabled",
            "sync_interval_seconds",
            "settings",
        }
        for key in simple_fields:
            if key in fields and fields[key] is not None:
                setattr(gw, key, fields[key])
        gw.credentials = encrypt_dict(creds)
        # The controller row a staged change paired with this gateway is what the
        # gateway services, the device sync and the tunnel push read: it moves with
        # the gateway (a new site, address or login used to stop at this row).
        from app.modules.firewall.paired_controller import refresh_paired_controller

        await refresh_paired_controller(self.db, gw)

        await self.db.flush()
        await self.db.refresh(gw)
        return gw

    async def _lock_reach_for_save(self, gw: GatewayConnection) -> None:
        """Hold the gateway's reach lock until this save commits: a write being sent to
        it refuses the save (503, nothing saved), and new writes wait for the commit
        (``app/core/controller_reach.py``)."""
        from app.core.controller_reach import lock_for_save, save_locks

        connection = await self.db.connection()
        with save_locks():
            await connection.run_sync(lambda sync: lock_for_save(sync, gw.id))

    async def _hold_paired_controller(self, gw_id: UUID) -> None:
        """Take the controller row that carries this gateway's id, where there is one,
        before the gateway: the save writes it last, and a restore holds it first."""
        from app.core.controller_reach import save_locks
        from app.models.core import Controller

        # freesdn:include-deleted - only locked, and a new pairing takes a deleted row back.
        paired = select(Controller.id).where(Controller.id == gw_id)
        with save_locks():
            await self.db.scalar(paired.with_for_update(key_share=True))

    async def delete_gateway(self, gw_id: UUID, org_id: UUID) -> None:
        """Soft-delete a gateway connection.

        Also purges any ``SiteRoleAssignment`` rows that reference
        this gateway. The FK declares ``ondelete="CASCADE"`` but
        cascades only fire on hard DELETE — soft-deleting the parent
        gateway leaves role assignments orphaned with a dangling
        ``gateway_id``. Subsequent reconciliation queries would fail
        gracefully but the role map UI shows a dead brain/limb
        assignment, and if the same gateway is later undeleted the
        role map silently re-activates.
        """
        gw = await self._get_gw(gw_id, org_id, record_only=True)
        await self._hold_paired_controller(gw_id)
        # Not while a write is being sent to it, as a move: a paired controller row gave
        # the delete this lock only when the gateway had one.
        await self._lock_reach_for_save(gw)
        gw.deleted_at = datetime.now(UTC)
        # Its paired controller row goes with it: it kept answering for the gateway's
        # id, and the device sync kept the devices synced from it.
        from app.modules.firewall.paired_controller import refresh_paired_controller

        await refresh_paired_controller(self.db, gw)

        # Cascade soft-delete to role assignments referencing this
        # gateway. Use a DELETE statement (the audit-trail value of
        # keeping the row is low — the gateway's gone, the assignment
        # is meaningless without it).
        try:
            from sqlalchemy import delete as sql_delete

            from app.modules.gateway.models import SiteRoleAssignment

            await self.db.execute(
                sql_delete(SiteRoleAssignment).where(
                    SiteRoleAssignment.gateway_id == gw_id,
                )
            )
        except Exception:
            # Gateway module may not be loaded in every deployment
            # (e.g., minimal-install pipelines). The delete itself
            # must not fail because of a downstream cleanup hiccup.
            import logging

            logging.getLogger(__name__).warning(
                "role-assignment cleanup skipped for deleted gateway %s — orphans may remain",
                gw_id,
                exc_info=True,
            )

        await self.db.flush()

        # Its open drift events are about nothing any more: no check looks at this
        # gateway again, so they stayed open for good (E120).
        from app.modules.gateway.services.drift_service import DriftService

        await DriftService(self.db).close_obsolete_events(site_id=gw.site_id)

    # ═══════════════════════════════════════════════════════════════════════
    # Connection Test
    # ═══════════════════════════════════════════════════════════════════════

    async def test_connection(
        self,
        vendor: str,
        host: str,
        port: int,
        verify_ssl: bool,
        *,
        api_key: str | None = None,
        api_secret: str | None = None,
        username: str | None = None,
        password: str | None = None,
        confirm_public_host: bool = False,
        current_user: Any = None,
        saved: bool = False,
        **extra: Any,
    ) -> dict[str, Any]:
        """Test connection to a gateway without persisting. Returns a result dict.

        A typed host is judged first: refused when blocked, asked about when public. One
        that is ``saved`` was, and its test has no host to correct and no question to
        answer: the adapter alone judges it, as at every sync."""
        adapter: BaseAdapter | None = None
        t0 = time.monotonic()
        addresses = [] if saved else await look_up(host)
        refuse_blocked_addresses(host, addresses)
        try:
            if not saved:
                host = await tested_address(
                    "gateway",
                    host,
                    verified=verify_ssl,
                    purpose="connection test",
                    confirmed=confirm_public_host,
                    current_user=current_user,
                    addresses=addresses,
                )
            # In a thread: every adapter looks the name it is made for up (E830).
            adapter = await asyncio.to_thread(
                self._build_adapter_from_raw,
                vendor,
                host,
                port,
                verify_ssl,
                api_key=api_key,
                api_secret=api_secret,
                username=username,
                password=password,
                **extra,
            )
            result: AdapterResult = await adapter.test_connection()
            latency = int((time.monotonic() - t0) * 1000)

            if not result.success:
                return {
                    "success": False,
                    "message": _gateway_test_result_message(result),
                    "vendor": vendor,
                    "latency_ms": latency,
                }

            data = result.data or {}
            hostname = (
                data.get("hostname")
                or data.get("identity", {}).get("name")
                or data.get("status", {}).get("name")
            )
            version = (
                data.get("version")
                or data.get("resource", {}).get("version")
                or (data.get("status", {}).get("product_version") if "status" in data else None)
            )

            return {
                "success": True,
                "message": _gateway_test_result_message(result),
                "vendor": vendor,
                "hostname": hostname,
                "version": str(version) if version else None,
                "model": data.get("model"),
                "latency_ms": latency,
            }
        except ConfirmationRequiredError:
            raise
        except Exception as exc:
            latency = int((time.monotonic() - t0) * 1000)
            logger.warning("Gateway connection test failed for %s", vendor)
            return {
                "success": False,
                "message": _sanitize_adapter_error(exc),
                "vendor": vendor,
                "latency_ms": latency,
            }

        finally:
            if adapter is not None:
                try:
                    await adapter.disconnect()
                except Exception:
                    logger.warning("Gateway connection test cleanup failed for %s", vendor)

    async def test_existing_gateway(
        self,
        gw_id: UUID,
        org_id: UUID,
        *,
        verify_ssl: bool | None = None,
        may_skip_check: bool = False,
    ) -> dict[str, Any]:
        """Test an already-saved gateway connection against its STORED host.

        the decrypted stored credentials are ONLY ever sent to the
        gateway's persisted ``host``/``port`` — never a caller-supplied
        destination — so this read-tier test cannot be used to exfiltrate the
        firewall's admin secrets to an attacker-chosen host. ``verify_ssl`` may
        still be toggled (it does not redirect where the secret goes); a test with
        another value than the saved one stores nothing. Turning the check off sends
        that login to whoever answers there: only with ``may_skip_check`` (E882).
        """
        gw = await self._get_gw(gw_id, org_id)
        initial_site_id = gw.site_id
        authority = (
            select(GatewayConnection)
            .join(Organization, GatewayConnection.org_id == Organization.id)
            .where(
                GatewayConnection.id == gw_id,
                GatewayConnection.org_id == org_id,
                GatewayConnection.deleted_at.is_(None),
                Organization.deleted_at.is_(None),
                Organization.is_active.is_(True),
            )
        )
        parents = (Organization,)
        if initial_site_id is None:
            authority = authority.where(GatewayConnection.site_id.is_(None))
        else:
            authority = authority.join(Site, GatewayConnection.site_id == Site.id).where(
                Site.id == initial_site_id,
                Site.organization_id == org_id,
                Site.deleted_at.is_(None),
                Site.is_active.is_(True),
            )
            parents = (*parents, Site)
        authority = authority.execution_options(populate_existing=True, autoflush=False)
        gw = (await self.db.execute(authority)).scalar_one_or_none()
        if gw is None:
            raise GatewayNotFoundError(gw_id)
        if verify_ssl is False and gw.verify_ssl and not may_skip_check:
            raise GatewayCheckOffError("The certificate check of this gateway is on")

        def snapshot(row: GatewayConnection) -> tuple[Any, ...]:
            return (
                row.vendor,
                row.host,
                row.port,
                row.verify_ssl,
                copy.deepcopy(row.credentials or {}),
                copy.deepcopy(row.settings or {}),
                row.updated_at,
                row.is_online,
                row.last_seen_at,
                row.detected_hostname,
                row.detected_version,
                row.detected_model,
            )

        original = snapshot(gw)
        creds = decrypt_dict(gw.credentials or {})
        result = await self.test_connection(
            vendor=gw.vendor,
            host=gw.host,
            port=gw.port,
            verify_ssl=gw.verify_ssl if verify_ssl is None else verify_ssl,
            api_key=creds.get("api_key"),
            api_secret=creds.get("api_secret"),
            username=creds.get("username"),
            password=creds.get("password"),
            saved=True,
            **_safe_gateway_adapter_settings(gw.vendor, gw.settings, gateway_id=gw.id),
        )

        # Lock current resource authority only after device I/O has ended: its site and
        # organization, which are only read, then the gateway as its UPDATE takes it, in the
        # order of a restore. FOR UPDATE held up every row being added in the organization.
        for locked in (
            authority.with_for_update(of=parents, read=True),
            authority.with_for_update(of=GatewayConnection, key_share=True),
        ):
            gw = (await self.db.execute(locked)).scalar_one_or_none()
            if gw is None:
                raise GatewayNotFoundError(gw_id)
        if snapshot(gw) != original:
            raise GatewayConnectionTestError("Gateway changed during its connection test")
        if verify_ssl is not None and verify_ssl != gw.verify_ssl:
            # Not the connection FreeSDN uses: a pass without the certificate check showed
            # a gateway as online that FreeSDN cannot reach as it is saved (E540).
            return result

        # Persist detected metadata on successful test
        if result.get("success"):
            if result.get("hostname"):
                gw.detected_hostname = result["hostname"]
            if result.get("version"):
                gw.detected_version = result["version"]
            if result.get("model"):
                gw.detected_model = result["model"]
            gw.is_online = True
            gw.last_seen_at = datetime.now(UTC)
            await self.db.flush()
        else:
            gw.is_online = False
            await self.db.flush()

        return result

    # ═══════════════════════════════════════════════════════════════════════
    # Live Data (proxied through adapter)
    # ═══════════════════════════════════════════════════════════════════════

    async def _with_adapter(self, gw: GatewayConnection):
        """Return a connected adapter as async context manager."""
        adapter = self._build_adapter(gw)
        return adapter

    @asynccontextmanager
    async def _connected(self, gw: GatewayConnection) -> AsyncIterator[BaseAdapter]:
        """Build the gateway's adapter, connect, and disconnect afterwards."""
        adapter = self._build_adapter(gw)
        try:
            await adapter.connect()
            yield adapter
        finally:
            try:
                await adapter.disconnect()
            except Exception:
                logger.debug("Adapter disconnect failed for gateway %s", gw.id)

    # ─── device writes ───────────────────────────────────────────────────
    #
    # Every write the gateway API makes goes through one of the two envelopes
    # below. The gateway is authorized first; read-only mode then refuses the
    # write before the device is contacted; the device's slot is taken so the
    # write never lands on a sync or health poll in progress; and the write is
    # recorded. Responses are built from the adapter's result as before.

    async def _gateway_write(
        self,
        gw_id: UUID,
        org_id: UUID,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        perform: Callable[[GatewayConnection, BaseAdapter], Awaitable[Any]],
        target_id: str | None = None,
        confirmed: bool = False,
        cut_off_confirmed: bool = False,
    ) -> Any:
        """A configuration write, staged and applied in this request.

        Recorded as a ``direct.gateway.<feature>`` ledger row (secrets in the
        payload masked) with who, what, when and the result. The gateway API has
        never taken a force flag, so it passes one: behaviour is unchanged
        except that read-only mode now refuses before the device is contacted.
        The adapter's result comes back as it was, a refusal included, so the
        caller's ``_write_result`` raises with the same status as before.

        A write to a MikroTik that could cut FreeSDN off from it is refused or asked
        about first, as a staged one is; ``confirmed`` is the operator's answer.
        ``cut_off_confirmed`` is it for one that makes an OPNsense reload its firewall rules
        while it holds saved changes that cut FreeSDN off (``refuse_while_rules_wait``), or
        with nothing to put them back (``hand_down_restore_point``). Neither is the other's.
        """
        from fastapi import HTTPException

        from app.core.device_slot import gateway_address, gateway_slot_key
        from app.services.adapter_opnsense_firewall import (
            a_direct_load_goes_out,
            hand_down_restore_point,
            settle_direct_load,
        )
        from app.services.device_writes import (
            request_actor_id,
            write_through_staging,
            yes_answers,
        )

        gw = await self._get_gw(gw_id, org_id)
        # The box whose turn this write takes, kept apart from ``gw``: reading the
        # gateway again under the hold refreshes that same object.
        turn_key = gateway_slot_key(gw)
        address = gateway_address(gw)
        # A WireGuard or OpenVPN write waits for the tunnel hold (G10-20).
        tunnel_service = feature.partition(".")[0] in _TUNNEL_SERVICES

        async def _on_device() -> Any:
            # US-2 for gateways: the write
            # held no lock on how the gateway is reached, so a save could land between
            # this request's read and the send, and the send went to the address the
            # request had read. The gateway's lock is held from here to the end of the
            # send (a save meanwhile is refused), and the gateway is read again under it.
            from app.core.controller_reach import hold_for_write

            hold = await hold_for_write(gw.id, self.db.bind, self.db, switch=False)
            try:
                now = await self._get_gw(gw_id, org_id)
                if gateway_address(now) != address:
                    # Moved to another box before this write's turn came: the turn held
                    # is the old box's, so a write on the new one (a tunnel's push, say)
                    # was not kept out while this one was sent there.
                    # Nothing is sent; the request can be made again.
                    raise HTTPException(
                        status_code=409,
                        detail="The gateway was pointed at another address while this "
                        "change waited for its turn; nothing was sent. Make the change again.",
                    )
                if tunnel_service:
                    await _refuse_while_a_tunnel_holds(self.db, now)
                writes = []
                if now.vendor == GatewayVendor.MIKROTIK:
                    writes = _router_writes(now, feature, operation, target_id, payload)
                async with self._connected(now) as adapter:
                    if writes:
                        await _ask_before_cutting_off(
                            self.db, now, adapter, writes, confirmed=confirmed
                        )
                    if now.vendor != "opnsense":
                        return await perform(now, adapter)
                    # The load puts the staged writes waiting on this OPNsense into
                    # effect too: what to put back is from before them (E208).
                    await hand_down_restore_point(
                        self.db, now.id, feature, adapter, confirmed=cut_off_confirmed
                    )
                    await a_direct_load_goes_out(self.db, now.id, feature, adapter)
                    result = await perform(now, adapter)
                    return await settle_direct_load(self.db, now.id, feature, adapter, result)
            finally:
                if hold is not None:
                    await hold.release()

        return await write_through_staging(
            self.db,
            organization_id=gw.org_id,
            controller_id=None,
            site_id=gw.site_id,
            feature=f"gateway.{feature}",
            operation=operation,
            target_id=target_id or str(gw.id),
            payload={**payload, "gateway_id": str(gw.id)},
            perform=_on_device,
            force=True,
            actor_id=request_actor_id(),
            return_failed_result=True,
            slot_key=turn_key,
            answers=yes_answers(confirmed=confirmed, confirm_cut_off=cut_off_confirmed),
        )

    async def _gateway_action(
        self,
        gw_id: UUID,
        org_id: UUID,
        *,
        action: str,
        parameters: dict[str, Any],
        perform: Callable[[GatewayConnection, BaseAdapter], Awaitable[Any]],
        tunnel_service: bool = False,
        restart_confirmed: bool | None = None,
        cut_off_confirmed: bool = False,
    ) -> Any:
        """An operational action (reboot, service control, session kill...).

        Not staged: refused in read-only mode before the device is contacted,
        then run in the device's turn, and audited (``device_action:<action>``)
        once the gateway accepts it. ``tunnel_service``: a start or restart of a VPN
        service the tunnel engine writes, which waits for the tunnel hold (A4).
        ``restart_confirmed``: for a restart or halt of the gateway, whether the operator
        accepts that it starts saved changes that cut FreeSDN off (``refuse_a_restart``).
        ``cut_off_confirmed``: the same for a start of a service that makes OPNsense reload
        its firewall rules (``refuse_while_rules_wait``).
        """
        from fastapi import HTTPException

        from app.core.device_slot import GATEWAY_MOVED, gateway_address, gateway_slot_key
        from app.services.adapter_opnsense_firewall import (
            after_a_look,
            refuse_a_restart,
            refuse_while_rules_wait,
            started_service_feature,
        )
        from app.services.adapter_staging import AdapterStagingService
        from app.services.device_writes import (
            audited_device_action,
            request_actor_id,
            yes_answers,
        )

        gw = await self._get_gw(gw_id, org_id)
        # The box whose turn this action takes, kept apart from ``gw``: reading the
        # gateway again under the hold refreshes that same object.
        turn_key = gateway_slot_key(gw)
        address = gateway_address(gw)

        async def _still_writable() -> None:
            if AdapterStagingService.is_read_only():
                raise HTTPException(
                    403, detail="Read-only mode is on: gateway actions are refused."
                )

        await _still_writable()

        async def _on_device() -> Any:
            # As a configuration write's (below): the gateway's lock held to the end of
            # the action, and the gateway read again under it (US-2 for gateways).
            from app.core.controller_reach import hold_for_write

            hold = await hold_for_write(gw.id, self.db.bind, self.db, switch=False)
            try:
                now = await self._get_gw(gw_id, org_id)
                if gateway_address(now) != address:
                    # Pointed at another box before this action's turn came: the turn
                    # held is the old box's, so a write on the new one (a tunnel's push)
                    # was not kept out, and a restart there could apply what that write
                    # left. As a configuration write is refused.
                    raise HTTPException(status_code=409, detail=GATEWAY_MOVED)
                if tunnel_service:
                    await _refuse_while_a_tunnel_holds(self.db, now)
                async with self._connected(now) as adapter:
                    if now.vendor == "opnsense" and action in _SERVICE_STARTS:
                        # WireGuard, OpenVPN and the packet filter load the saved rules
                        # (E503, E709).
                        await refuse_while_rules_wait(
                            self.db,
                            now.id,
                            started_service_feature(parameters.get("service")),
                            getattr(adapter, "client", None),
                            cut_off_confirmed,
                        )
                    if now.vendor == "opnsense" and restart_confirmed is not None:
                        await refuse_a_restart(
                            self.db,
                            now.id,
                            getattr(adapter, "client", None),
                            restart_confirmed,
                            action.removesuffix("_device"),
                        )
                    result = await perform(now, adapter)
                    if now.vendor == "opnsense" and action in _SERVICE_STARTS:
                        return await after_a_look(self.db, now.id, adapter, result)
                    return result
            finally:
                if hold is not None:
                    await hold.release()

        return await audited_device_action(
            self.db,
            action=action,
            target_type="gateway",
            target_id=gw.id,
            target_name=gw.name,
            organization_id=gw.org_id,
            site_id=gw.site_id,
            actor_id=request_actor_id(),
            parameters={
                **parameters,
                **yes_answers(confirm_cut_off=restart_confirmed or cut_off_confirmed),
            },
            perform=_on_device,
            slot_key=turn_key,
            recheck=_still_writable,
        )

    async def _adapter_for(self, gw_id: UUID, org_id: UUID):
        """Fetch gateway + build + connect adapter, yielding it in a context manager.

        Usage::

            async with self._adapter_for(gw_id, org_id) as (gw, adapter):
                result = await adapter.get_device_status(str(gw.id))
        """

        @asynccontextmanager
        async def _ctx() -> AsyncIterator[tuple[GatewayConnection, BaseAdapter]]:
            gw = await self._get_gw(gw_id, org_id)
            current = _live_read_params.get()
            if current is not None:
                # An interactive read: wait briefly for the device's turn, or
                # answer from the last read (app/services/device_live_read.py).
                from app.core.device_slot import gateway_slot_key
                from app.services.device_live_read import cache_key, take_turn

                name, params = current
                key = (
                    None
                    if name in _UNREMEMBERED_READS
                    else cache_key("gateway", gw.id, name, *params)
                )
                await take_turn(gateway_slot_key(gw), key)
            async with self._connected(gw) as adapter:
                yield gw, adapter

        return _ctx()

    async def preflight_preview(
        self,
        gw_id: UUID,
        org_id: UUID,
        feature: str,
        operation: str,
        payload: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Dry-run a prospective staged write: classify its destructiveness and
        whether it will require ``confirmed=true`` at apply time, WITHOUT staging
        anything or touching the device.

        The preview reflects what apply will do. Only OPNsense has an assessment of
        its own; for another vendor's change the apply is asked whether it needs the
        confirmation, and one that does is catastrophic. A change that this gateway's
        staging would refuse is refused here in the same words (400): it was "safe" (E1718).
        """
        from fastapi import HTTPException

        from app.api.v1.endpoints.adapter_omada_vpn import _service_for_feature
        from app.services.adapter_opnsense_preflight import assess
        from app.services.adapter_preflight_common import change_requires_confirmation

        # Tenant-scope + existence (raises if the gateway isn't this org's).
        gw = await self._get_gw(gw_id, org_id)

        vendor = str(getattr(gw.vendor, "value", gw.vendor))
        if not feature.startswith(f"{vendor}."):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"{feature} is not a change for this gateway: its changes start with {vendor}."
                ),
            )
        problem = _service_for_feature(feature, self.db).unknown_write(feature, operation)
        if problem is not None:
            raise HTTPException(status_code=400, detail=problem)

        if not (feature or "").startswith("opnsense."):
            asks = change_requires_confirmation(feature, operation, payload)
            return {
                "feature": feature,
                "operation": operation,
                "risk": "catastrophic" if asks else "safe",
                "requires_confirmation": asks,
                "warnings": [],
                "impact": {},
            }
        result = await assess(feature, operation, payload or {}, adapter=None)
        return result.to_dict()

    async def get_live_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        """Pull live system status from the gateway."""
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_device_status(str(gw.id))

            # Update online state
            gw.is_online = result.success
            gw.last_seen_at = datetime.now(UTC) if result.success else gw.last_seen_at
            await self.db.flush()

            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "is_online": result.success,
                **(result.data or {}),
            }

    async def get_live_firewall_rules(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_firewall_rules()
            # A failed read is the answer, not "0 rules" (_read_data: 501 for no
            # such read, 504 on a timeout, else 502 with the device's reason).
            data = _read_data(result)
            rules = self._page_rows(gw, "firewall_rule", data)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "rules": rules,
                **_held_there(data, "total", len(rules)),
            }

    @staticmethod
    def _page_rows(gw: Any, kind: str, data: Any) -> list[dict[str, Any]]:
        """The rows the gateway page shows, from one adapter read: firewall rules
        (pfSense's with their ``rule_ref``), port forwards, or the NAT list the source
        NAT dialog edits. The stale-edit check (``_stale_edit``) compares against
        these, so it sees a row exactly as the page did."""
        if kind == "port_forward":
            return table_rows(data, "port_forwards", vendor=gw.vendor)
        if isinstance(data, list):
            rules: Any = data
        elif isinstance(data, dict):
            rules = data.get("rows", data.get("rules", []))
        else:
            # Not an empty list: the firewall's answer could not be read.
            raise UnreadableGatewayList(
                f"the firewall's {kind} list came back as {type(data).__name__}"
            )
        rules = rules if isinstance(rules, list) else []
        if kind == "firewall_rule":
            if str(gw.vendor or "").lower() == GatewayVendor.PFSENSE:
                rules = pfsense_rule_refs(rules)
            return rules
        return table_rows(rules, "nat_rules")

    async def _stale_edit(
        self,
        gw: Any,
        adapter: Any,
        kind: str,
        vendor_id: str,
        opened: dict[str, Any] | None,
    ) -> AdapterResult | None:
        """An edit whose dialog sent the row it opened is written only while the firewall
        holds that row as it was then (project decision D5, 2026-12-11: firewall rules and
        NAT). Just before the write the list the page read is read again; a row changed,
        gone or found twice since answers 409 (CONFLICT) and nothing is written. Traffic
        counters and a row's place in its list are not a change (``_changed_since_opened``).
        No ``opened``: no check, as before."""
        if opened is None:
            return None
        what = _STALE_WHAT[kind]
        vendor = str(getattr(gw.vendor, "value", gw.vendor) or "").lower()
        if kind == "firewall_rule":
            # A rule with a UUID is one of OPNsense's rules API: up to 25.x the whole
            # config.xml, read for the old rules page's, says nothing about it.
            own = vendor == GatewayVendor.OPNSENSE and UUID_RE.match(vendor_id)
            result = await adapter.get_firewall_rules(**({"legacy_fallback": False} if own else {}))
        elif kind == "port_forward":
            result = await adapter.get_port_forwards()
        else:
            result = await adapter.get_nat_rules()
        try:
            if not isinstance(result, AdapterResult) or not result.success:
                raise UnreadableGatewayList("the read failed")
            rows = self._page_rows(gw, kind, result.data)
        except UnreadableGatewayList:
            return AdapterResult.fail(
                f"Could not read the {what}s from the firewall to check that this {what} did "
                "not change since you opened it; nothing was written"
            )
        found = [row for row in rows if _answers_to(vendor, kind, row, vendor_id)]
        if len(found) != 1:
            return AdapterResult.fail(
                f"This {what} is no longer on the firewall as you opened it; nothing was "
                "written. Reload the list and make the edit again",
                error_code="CONFLICT",
            )
        changed = _changed_since_opened(vendor, kind, opened, jsonable_encoder(found[0]))
        if changed:
            return AdapterResult.fail(
                f"This {what} changed on the firewall since you opened it "
                f"({', '.join(changed)}); nothing was written. Reload the list and make the "
                "edit again",
                error_code="CONFLICT",
            )
        return None

    async def get_live_nat_rules(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_nat_rules()
            # The page fields (``source``, ``destination``) from the vendor's names.
            rows = self._page_rows(gw, "source_nat", _read_data(result))
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "rules": rows,
                "total": len(rows),
            }

    async def _read_live_aggregate(
        self, gw_id: UUID, org_id: UUID, method: str, kind: str
    ) -> dict[str, Any]:
        try:
            async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
                result = await getattr(adapter, method)()
                if (
                    isinstance(result, AdapterResult)
                    and result.success is False
                    and result.error_code in {"NOT_SUPPORTED", "NOT_IMPLEMENTED"}
                ):
                    raise GatewayAggregateReadError(501, "This gateway read is not supported")
                payload = aggregate_payload(result, kind, vendor=gw.vendor)
                return {"gateway_id": str(gw.id), "vendor": gw.vendor, **payload}
        except (GatewayNotFoundError, GatewayAggregateReadError):
            raise
        except Exception:
            raise GatewayAggregateReadError(502, "Gateway status is unavailable") from None

    async def get_live_vpn_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_vpn_status", "vpn")

    async def get_live_interfaces(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_interfaces()
            data = _read_data(result)
            rows = data.get("interfaces", data) if isinstance(data, dict) else data
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "interfaces": with_interface_state(rows, data),
                "statistics": data.get("statistics", {}) if isinstance(data, dict) else {},
            }

    async def get_live_dhcp_leases(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_dhcp_leases()
            data = _read_data(result)
            leases = data if isinstance(data, list) else data.get("rows", data.get("leases", []))
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "leases": leases if isinstance(leases, list) else [],
                "total": len(leases) if isinstance(leases, list) else 0,
            }

    async def get_live_services(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_services()
            data = _read_data(result)
            services = table_rows(data, "services")
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "services": services,
                "total": len(services),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # Live Data — deep integration (DNS, DHCP-static, port fwd, aliases,
    #   WireGuard, OpenVPN, IPsec, routing, ARP, gateways, IDS, shaper,
    #   backup, firmware, diagnostics, logs, dashboard, service control)
    # ═══════════════════════════════════════════════════════════════════════

    # --- DNS host overrides -----------------------------------------------

    async def get_live_dns_overrides(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_dns_overrides()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "overrides": table_rows(data, "overrides", vendor=gw.vendor),
                "count": table_count(data, "overrides"),
            }

    async def create_live_dns_override(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dns.override",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_dns_override(
                vendor_body(gw.vendor, "dns_override", payload)
            ),
        )
        return self._write_result(result)

    async def update_live_dns_override(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dns.override",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_dns_override(
                vendor_id, vendor_body(gw.vendor, "dns_override", payload, partial=True)
            ),
        )
        return self._write_result(result)

    async def delete_live_dns_override(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dns.override",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_dns_override(vendor_id),
        )
        return self._write_result(result)

    # --- DNS domain overrides ---------------------------------------------

    async def get_live_dns_domain_overrides(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_dns_domain_overrides()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "domain_overrides": table_rows(data, "domain_overrides", vendor=gw.vendor),
                "count": table_count(data, "domain_overrides"),
            }

    async def create_live_dns_domain_override(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dns.domain_override",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_dns_domain_override(
                vendor_body(gw.vendor, "dns_domain_override", payload)
            ),
        )
        return self._write_result(result)

    async def update_live_dns_domain_override(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dns.domain_override",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_dns_domain_override(
                vendor_id, vendor_body(gw.vendor, "dns_domain_override", payload)
            ),
        )
        return self._write_result(result)

    async def delete_live_dns_domain_override(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dns.domain_override",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_dns_domain_override(vendor_id),
        )
        return self._write_result(result)

    # --- DHCP static mappings ---------------------------------------------

    async def get_live_dhcp_static_mappings(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_dhcp_static_mappings()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "static_mappings": table_rows(data, "static_mappings", vendor=gw.vendor),
                "count": table_count(data, "static_mappings"),
            }

    async def create_live_dhcp_static_mapping(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dhcp.static_mapping",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_dhcp_static_mapping(
                vendor_body(gw.vendor, "dhcp_static_mapping", payload)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def update_live_dhcp_static_mapping(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dhcp.static_mapping",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_dhcp_static_mapping(
                vendor_id, vendor_body(gw.vendor, "dhcp_static_mapping", payload)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def delete_live_dhcp_static_mapping(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="dhcp.static_mapping",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_dhcp_static_mapping(vendor_id),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # --- Port forwards / DNAT ---------------------------------------------

    async def get_live_port_forwards(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_port_forwards()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "port_forwards": self._page_rows(gw, "port_forward", data),
                "count": table_count(data, "port_forwards"),
            }

    async def create_live_port_forward(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="nat.port_forward",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_port_forward(
                vendor_body(gw.vendor, "port_forward", payload)
            ),
        )
        return self._write_result(result)

    async def update_live_port_forward(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
        *,
        opened: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        async def _edit(gw: GatewayConnection, adapter: BaseAdapter) -> Any:
            stale = await self._stale_edit(gw, adapter, "port_forward", vendor_id, opened)
            if stale is not None:
                return stale
            return await adapter.update_port_forward(
                vendor_id, port_forward_edit(gw.vendor, payload, opened)
            )

        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="nat.port_forward",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=_edit,
        )
        return self._write_result(result)

    async def delete_live_port_forward(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="nat.port_forward",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_port_forward(vendor_id),
        )
        return self._write_result(result)

    # --- Source NAT -------------------------------------------------------

    async def create_live_source_nat_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="nat.source",
            operation="create",
            payload=payload,
            cut_off_confirmed=confirm_cut_off,
            perform=lambda gw, adapter: adapter.create_source_nat_rule(
                vendor_body(gw.vendor, "source_nat", payload)
            ),
        )
        return self._write_result(result)

    async def delete_live_source_nat_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="nat.source",
            operation="delete",
            payload={},
            target_id=vendor_id,
            cut_off_confirmed=confirm_cut_off,
            perform=lambda _gw, adapter: adapter.delete_source_nat_rule(vendor_id),
        )
        return self._write_result(result)

    # --- Aliases ----------------------------------------------------------

    async def get_live_aliases(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_aliases()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "aliases": table_rows(data, "aliases", vendor=gw.vendor),
                "count": table_count(data, "aliases"),
            }

    async def create_live_alias(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
        *,
        confirmed: bool = False,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="alias",
            operation="create",
            payload=payload,
            confirmed=confirmed,
            cut_off_confirmed=confirm_cut_off,
            perform=lambda gw, adapter: adapter.create_alias(
                vendor_body(gw.vendor, "alias", payload)
            ),
        )
        return self._write_result(result)

    async def update_live_alias(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="alias",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            cut_off_confirmed=confirm_cut_off,
            perform=lambda gw, adapter: adapter.update_alias(
                vendor_id, vendor_body(gw.vendor, "alias", payload, partial=True)
            ),
        )
        return self._write_result(result)

    async def delete_live_alias(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        *,
        confirmed: bool = False,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="alias",
            operation="delete",
            payload={},
            target_id=vendor_id,
            confirmed=confirmed,
            cut_off_confirmed=confirm_cut_off,
            perform=lambda _gw, adapter: adapter.delete_alias(vendor_id),
        )
        return self._write_result(result)

    # --- WireGuard --------------------------------------------------------

    async def get_live_wireguard(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            servers, peers, hs = await asyncio.gather(
                adapter.get_wireguard_servers(),
                adapter.get_wireguard_peers(),
                adapter.get_wireguard_handshakes(),
            )
            _refuse_if_unsupported(servers, peers, hs)
            _refuse_if_all_failed(servers, peers, hs)
            s_data = servers.data if servers.success else {}
            p_data = peers.data if peers.success else {}
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "servers": s_data.get("servers", []) if isinstance(s_data, dict) else [],
                "peers": p_data.get("peers", []) if isinstance(p_data, dict) else [],
                "handshakes": hs.data if hs.success else {},
                "count": (s_data.get("count", 0) if isinstance(s_data, dict) else 0)
                + (p_data.get("count", 0) if isinstance(p_data, dict) else 0),
            }

    async def create_live_wireguard_server(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="wireguard.server",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_wireguard_server(
                vendor_body(gw.vendor, "wireguard_server", payload)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def delete_live_wireguard_server(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="wireguard.server",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_wireguard_server(vendor_id),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def refuse_bad_wireguard_key(
        self, gw_id: UUID, org_id: UUID, peer: dict[str, Any], *, new: bool
    ) -> None:
        """422 for a peer whose public or preshared key is none, before anything is sent
        (E1713): OPNsense took any text, and after the next start of its WireGuard no peer
        worked, the good ones neither. An edit may send back the public key that the peer
        has already: the rest of it can still be changed."""
        from fastapi import HTTPException

        from app.adapters.wireguard_link import KEY_WANTED, bad_wireguard_keys

        bad = bad_wireguard_keys(peer)
        key = peer.get("public_key") or ""
        if not key and (new or "public_key" in peer):
            bad.insert(0, "public_key")
        if bad == ["public_key"] and not new:
            held = (await self.get_live_wireguard(gw_id, org_id))["peers"]
            if any((row.get("public_key") or "") == key for row in held):
                return
        if bad:
            raise HTTPException(422, detail=f"{', '.join(bad)} {KEY_WANTED}. Nothing was sent")

    async def create_live_wireguard_peer(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="wireguard.peer",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_wireguard_peer(
                vendor_body(gw.vendor, "wireguard_peer", payload)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def delete_live_wireguard_peer(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="wireguard.peer",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_wireguard_peer(vendor_id),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # --- OpenVPN ----------------------------------------------------------

    async def get_live_openvpn(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_openvpn_status()
            data = _read_data(result)
            # OpenVPN instance rows include ``tls_key``, ``tls_auth``,
            # ``tls_crypt``, ``cert``, ``key``, ``auth_user_pass`` —
            # all secret. Redact the whole shape before returning.
            from app.services.adapter_redaction import redact_secrets

            instances = data.get("instances", []) if isinstance(data, dict) else []
            sessions = data.get("sessions", []) if isinstance(data, dict) else []
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "instances": redact_secrets(instances),
                "sessions": redact_secrets(sessions),
            }

    async def create_live_openvpn_instance(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="openvpn.instance",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_openvpn_instance(
                vendor_body(gw.vendor, "openvpn_instance", payload)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def delete_live_openvpn_instance(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="openvpn.instance",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_openvpn_instance(vendor_id),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def kill_live_openvpn_session(
        self,
        gw_id: UUID,
        org_id: UUID,
        session_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="kill_openvpn_session",
            parameters={"session_id": session_id},
            perform=lambda _gw, adapter: adapter.kill_openvpn_session(session_id),
        )
        return self._write_result(result)

    # --- IPsec ------------------------------------------------------------

    async def get_live_ipsec(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            tunnels, ipsec_status = await asyncio.gather(
                adapter.get_ipsec_tunnels(),
                adapter.get_ipsec_status(),
            )
            _refuse_if_unsupported(tunnels, ipsec_status)
            _refuse_if_all_failed(tunnels, ipsec_status)
            t_data = tunnels.data if tunnels.success else {}
            s_data = ipsec_status.data if ipsec_status.success else {}
            # IPsec phase1/phase2 rows ship the ``psk``/``pre-shared-key``
            # field raw on most vendors. Redact before returning.
            from app.services.adapter_redaction import redact_secrets

            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "phase1": redact_secrets(
                    t_data.get("phase1", []) if isinstance(t_data, dict) else []
                ),
                "phase2": redact_secrets(
                    t_data.get("phase2", []) if isinstance(t_data, dict) else []
                ),
                "sad": s_data.get("sad", []) if isinstance(s_data, dict) else [],
                "spd": s_data.get("spd", []) if isinstance(s_data, dict) else [],
            }

    async def connect_live_ipsec_tunnel(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="connect_ipsec_tunnel",
            parameters={"tunnel": vendor_id},
            perform=lambda _gw, adapter: adapter.connect_ipsec_tunnel(vendor_id),
        )
        return self._write_result(result)

    async def disconnect_live_ipsec_tunnel(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="disconnect_ipsec_tunnel",
            parameters={"tunnel": vendor_id},
            perform=lambda _gw, adapter: adapter.disconnect_ipsec_tunnel(vendor_id),
        )
        return self._write_result(result)

    # --- Static Routes ----------------------------------------------------

    async def get_live_static_routes(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_static_routes()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "routes": table_rows(data, "routes", vendor=gw.vendor),
                "count": table_count(data, "routes"),
            }

    async def create_live_static_route(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="route.static",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_static_route(
                vendor_body(gw.vendor, "static_route", payload)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def delete_live_static_route(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="route.static",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_static_route(vendor_id),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def get_live_routing_table(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_routing_table()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "routing_table": table_rows(data, "routing_table"),
                "count": table_count(data, "routing_table"),
            }

    # --- ARP table --------------------------------------------------------

    async def get_live_arp_table(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_arp_table()
            entries = arp_rows(_read_data(result))
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "arp_entries": entries,
                "count": len(entries),
            }

    # --- Gateway health (WAN gateways) ------------------------------------

    async def get_live_gateway_health(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_gateway_status", "health")

    # --- IDS / IPS --------------------------------------------------------

    async def get_live_ids_settings(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_ids_settings()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                **(data if isinstance(data, dict) else {}),
            }

    async def update_live_ids_settings(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="ids.settings",
            operation="update",
            payload=payload,
            perform=lambda gw, adapter: adapter.update_ids_settings(
                vendor_body(gw.vendor, "ids_settings", payload, partial=True)
            ),
        )
        return self._write_result(result)

    async def get_live_ids_alerts(
        self,
        gw_id: UUID,
        org_id: UUID,
        limit: int = 500,
    ) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_ids_alerts(limit)
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "alerts": table_rows(data, "alerts"),
                **_held_there(data, "count", table_count(data, "alerts")),
            }

    # --- Traffic Shaper ---------------------------------------------------

    async def get_live_shaper_pipes(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_shaper_pipes()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "pipes": table_rows(data, "pipes"),
                "count": table_count(data, "pipes"),
            }

    async def create_live_shaper_pipe(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.pipe",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_shaper_pipe(
                vendor_body(gw.vendor, "shaper_pipe", payload)
            ),
        )
        return self._write_result(result)

    async def delete_live_shaper_pipe(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.pipe",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_shaper_pipe(vendor_id),
        )
        return self._write_result(result)

    async def get_live_shaper_queues(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_shaper_queues()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "queues": table_rows(data, "queues"),
                "count": table_count(data, "queues"),
            }

    async def get_live_shaper_rules(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_shaper_rules()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "rules": table_rows(data, "rules"),
                "count": table_count(data, "rules"),
            }

    # --- Traffic Shaper — CRUD completions --------------------------------

    async def update_live_shaper_pipe(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.pipe",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_shaper_pipe(
                vendor_id, vendor_body(gw.vendor, "shaper_pipe", payload, partial=True)
            ),
        )
        return self._write_result(result)

    async def create_live_shaper_queue(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.queue",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_shaper_queue(
                vendor_body(gw.vendor, "shaper_queue", payload)
            ),
        )
        return self._write_result(result)

    async def update_live_shaper_queue(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.queue",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_shaper_queue(
                vendor_id, vendor_body(gw.vendor, "shaper_queue", payload, partial=True)
            ),
        )
        return self._write_result(result)

    async def delete_live_shaper_queue(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.queue",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_shaper_queue(vendor_id),
        )
        return self._write_result(result)

    async def create_live_shaper_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.rule",
            operation="create",
            payload=payload,
            perform=lambda gw, adapter: adapter.create_shaper_rule(
                vendor_body(gw.vendor, "shaper_rule", payload)
            ),
        )
        return self._write_result(result)

    async def update_live_shaper_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.rule",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_shaper_rule(
                vendor_id, vendor_body(gw.vendor, "shaper_rule", payload, partial=True)
            ),
        )
        return self._write_result(result)

    async def delete_live_shaper_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="shaper.rule",
            operation="delete",
            payload={},
            target_id=vendor_id,
            perform=lambda _gw, adapter: adapter.delete_shaper_rule(vendor_id),
        )
        return self._write_result(result)

    # --- Backups ----------------------------------------------------------

    async def get_live_backups(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        try:
            async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
                operation = getattr(adapter, "get_backup_list", None)
                if not callable(operation):
                    raise GatewayBackupInventoryError(
                        501, "Backup inventory is not supported by this gateway"
                    )
                result = await operation()
                if isinstance(result, AdapterResult) and result.success is False:
                    if result.error_code in ("NOT_SUPPORTED", "NOT_IMPLEMENTED"):
                        raise GatewayBackupInventoryError(
                            501, "Backup inventory is not supported by this gateway"
                        )
                if (
                    not isinstance(result, AdapterResult)
                    or result.success is not True
                    or not isinstance(result.data, dict)
                ):
                    raise GatewayBackupInventoryError(
                        502, "Backup inventory could not be retrieved"
                    )
                backups = validate_backup_metadata(result.data.get("backups"))
                return {
                    "gateway_id": str(gw.id),
                    "vendor": gw.vendor,
                    "backups": backups,
                    "count": len(backups),
                }
        except (GatewayNotFoundError, GatewayBackupInventoryError):
            raise
        except Exception:
            raise GatewayBackupInventoryError(
                502, "Backup inventory could not be retrieved"
            ) from None

    async def create_live_backup(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="create_backup",
            parameters={},
            perform=lambda _gw, adapter: adapter.create_backup(),
        )
        return self._write_result(result)

    async def revert_live_backup(
        self,
        gw_id: UUID,
        org_id: UUID,
        filename: str,
    ) -> dict[str, Any]:
        import re

        if not filename or not re.match(r"^[a-zA-Z0-9._\-]+$", filename):
            raise ValueError("Invalid backup filename")
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="backup.revert",
            operation="update",
            payload={"filename": filename},
            target_id=filename,
            perform=lambda _gw, adapter: adapter.revert_backup(filename),
        )
        return self._write_result(result)

    # --- Firmware ---------------------------------------------------------

    async def get_live_firmware(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_firmware_info", "firmware")

    # --- Diagnostics (ping / traceroute / DNS) ----------------------------

    async def run_live_ping(
        self,
        gw_id: UUID,
        org_id: UUID,
        host: str,
        count: int = 3,
    ) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            # By keyword: MikroTik and pfSense take it in **kwargs (positional was a 500).
            result = await adapter.run_ping(host, count=count)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "result": result.data
                if result.success
                else {"error": reply_text(result.error or result.message)},
            }

    async def run_live_traceroute(
        self,
        gw_id: UUID,
        org_id: UUID,
        host: str,
    ) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.run_traceroute(host)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "result": result.data
                if result.success
                else {"error": reply_text(result.error or result.message)},
            }

    async def run_live_dns_lookup(
        self,
        gw_id: UUID,
        org_id: UUID,
        hostname: str,
    ) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.run_dns_lookup(hostname)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "result": result.data
                if result.success
                else {"error": reply_text(result.error or result.message)},
            }

    # --- Logs / System ----------------------------------------------------

    async def get_live_system_log(
        self,
        gw_id: UUID,
        org_id: UUID,
        limit: int = 100,
    ) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_system_log(limit)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "logs": _gateway_log_rows(result, limit),
            }

    async def get_live_firewall_log(
        self,
        gw_id: UUID,
        org_id: UUID,
        limit: int = 100,
    ) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_firewall_log(limit)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "logs": _gateway_log_rows(result, limit),
            }

    # --- Device summary ---------------------------------------------------

    async def get_live_device_summary(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(
            gw_id, org_id, "get_device_summary", "device-summary"
        )

    # --- Service control --------------------------------------------------

    async def control_live_service(
        self,
        gw_id: UUID,
        org_id: UUID,
        service_name: str,
        action: str,
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:

        async def _control(gw: GatewayConnection, adapter: BaseAdapter) -> Any:
            if action == "start":
                return await adapter.start_service(service_name)
            if action == "stop":
                asks = _OPENWRT_STOPS.get(service_name) if gw.vendor == "openwrt" else None
                if asks and not confirm_cut_off:
                    raise AdapterConfirmationRequiredError(
                        f"Nothing was sent: {asks}. Confirm to stop {service_name} all the same.",
                        adapter_id="openwrt",
                        confirm_with="confirm_cut_off",
                    )
                return await adapter.stop_service(service_name)
            return await adapter.restart_service(service_name)

        from app.services.vpn_orchestration import starts_a_tunnel_service

        verb = action if action in ("start", "stop") else "restart"
        result = await self._gateway_action(
            gw_id,
            org_id,
            action=f"{verb}_service",
            parameters={"service": service_name},
            perform=_control,
            # Starting OpenVPN or WireGuard applies what a tunnel's unsettled write left
            # saved on the gateway (A4, follow-up of G10-20).
            tunnel_service=starts_a_tunnel_service(verb, service_name),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # --- Reboot -----------------------------------------------------------

    async def reboot_live_gateway(
        self, gw_id: UUID, org_id: UUID, *, confirm_cut_off: bool = False
    ) -> dict[str, Any]:
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="reboot_device",
            parameters={},
            perform=lambda gw, adapter: adapter.reboot_device(str(gw.id)),
            restart_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # ─── write-result helper ─────────────────────────────────────────────

    @staticmethod
    def _write_result(result: AdapterResult) -> dict[str, Any]:
        """Convert a SUCCESSFUL AdapterResult to a standardised write-response dict.

        A failed write raises (via the central mapper) so it surfaces the right
        HTTP status (read-only->403, not-found->404, timeout->504, generic->502)
        instead of HTTP 200 with success:false — matching the gateway live-reads
        which already raise on failure. Single chokepoint for
        every gateway write endpoint.
        """
        from app.core.adapter_result import raise_for_adapter_result

        raise_for_adapter_result(result)
        data = result.data if isinstance(result.data, dict) else {}
        # pfSense numbers its rows, from 0 on. A number is no text: the answer to a write
        # that was made was a server error (E1580).
        row = data.get("uuid") or data.get("id")
        return {
            "success": result.success,
            "message": result.message or ("OK" if result.success else "Failed"),
            "vendor_id": None if row is None else str(row),
            "data": data,
        }

    # ═══════════════════════════════════════════════════════════════════════
    # Missing UPDATE operations (6 resources)
    # ═══════════════════════════════════════════════════════════════════════

    # --- Source NAT update ------------------------------------------------

    async def update_live_source_nat_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
        *,
        opened: dict[str, Any] | None = None,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        async def _edit(gw: GatewayConnection, adapter: BaseAdapter) -> Any:
            stale = await self._stale_edit(gw, adapter, "source_nat", vendor_id, opened)
            if stale is not None:
                return stale
            return await adapter.update_source_nat_rule(
                vendor_id, vendor_body(gw.vendor, "source_nat", payload, partial=True)
            )

        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="nat.source",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            cut_off_confirmed=confirm_cut_off,
            perform=_edit,
        )
        return self._write_result(result)

    # --- WireGuard update -------------------------------------------------

    async def update_live_wireguard_server(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="wireguard.server",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_wireguard_server(
                vendor_id, vendor_body(gw.vendor, "wireguard_server", payload, partial=True)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def update_live_wireguard_peer(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="wireguard.peer",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_wireguard_peer(
                vendor_id, vendor_body(gw.vendor, "wireguard_peer", payload, partial=True)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # --- OpenVPN update ---------------------------------------------------

    async def update_live_openvpn_instance(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="openvpn.instance",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_openvpn_instance(
                vendor_id, vendor_body(gw.vendor, "openvpn_instance", payload, partial=True)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # --- Static Route update ----------------------------------------------

    async def update_live_static_route(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_id: str,
        payload: dict[str, Any],
        *,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="route.static",
            operation="update",
            payload=payload,
            target_id=vendor_id,
            perform=lambda gw, adapter: adapter.update_static_route(
                vendor_id, vendor_body(gw.vendor, "static_route", payload, partial=True)
            ),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # ═══════════════════════════════════════════════════════════════════════
    # Newly-exposed adapter methods (previously unwired)
    # ═══════════════════════════════════════════════════════════════════════

    # --- System — halt ----------------------------------------------------

    async def halt_live_gateway(
        self, gw_id: UUID, org_id: UUID, *, confirm_cut_off: bool = False
    ) -> dict[str, Any]:
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="halt_device",
            parameters={},
            perform=lambda gw, adapter: adapter.halt_device(str(gw.id)),
            restart_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # --- Firmware extras --------------------------------------------------

    async def get_live_firmware_changelog(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_firmware_changelog()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "changelog": _read_data(result),
            }

    async def firmware_check(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        # Not a read: the gateway fetches its update mirror (OPNsense POSTs
        # core/firmware/check). An action like an ARP flush: refused in read-only
        # mode, run in the device's turn, audited. A failure raises instead of
        # answering 200 with an empty result.
        from app.core.adapter_result import raise_for_adapter_result

        gw = await self._get_gw(gw_id, org_id)
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="firmware_check",
            parameters={},
            perform=lambda _gw, adapter: adapter.firmware_check(),
        )
        raise_for_adapter_result(result)
        return {"gateway_id": str(gw.id), "vendor": gw.vendor, "result": result.data or {}}

    async def firmware_update(
        self, gw_id: UUID, org_id: UUID, *, confirm_cut_off: bool = False
    ) -> dict[str, Any]:
        from app.services.adapter_opnsense_firewall import refuse_a_restart

        async def _update(gw: GatewayConnection, adapter: BaseAdapter) -> Any:
            if gw.vendor == "opnsense":
                await refuse_a_restart(
                    self.db,
                    gw.id,
                    getattr(adapter, "client", None),
                    confirm_cut_off,
                    "firmware_update",
                )
            return await adapter.firmware_update()

        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="firmware",
            operation="update",
            payload={},
            perform=_update,
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    async def firmware_upgrade_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.firmware_upgrade_status()
            # pfSense has no such read: a 501, not an empty status with a 200.
            _refuse_if_unsupported(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "result": _read_data(result),
            }

    async def get_live_installed_packages(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        await self._get_gw(gw_id, org_id)
        cache_key = f"fw:packages:{org_id}:{gw_id}"
        cached = adapter_cache.get(cache_key)
        if cached is not None:
            return cached
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_installed_packages()
            # Before the 5-minute cache: an unsupported read is a 501 each time.
            _refuse_if_unsupported(result)
            data = _read_data(result)
            resp = {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "packages": table_rows(data, "packages"),
                "count": table_count(data, "packages"),
            }
            adapter_cache.set(cache_key, resp, ttl=300)
            return resp

    async def get_live_installed_plugins(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        await self._get_gw(gw_id, org_id)
        cache_key = f"fw:plugins:{org_id}:{gw_id}"
        cached = adapter_cache.get(cache_key)
        if cached is not None:
            return cached
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_installed_plugins()
            # Before the 5-minute cache: an unsupported read is a 501 each time.
            _refuse_if_unsupported(result)
            data = _read_data(result)
            resp = {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "plugins": table_rows(data, "plugins"),
                "count": table_count(data, "plugins"),
            }
            adapter_cache.set(cache_key, resp, ttl=300)
            return resp

    # --- Backup extras ----------------------------------------------------

    async def delete_live_backup(
        self,
        gw_id: UUID,
        org_id: UUID,
        filename: str,
    ) -> dict[str, Any]:
        import re

        if not filename or not re.match(r"^[a-zA-Z0-9._\-]+$", filename):
            raise ValueError("Invalid backup filename")
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="backup",
            operation="delete",
            payload={"filename": filename},
            target_id=filename,
            perform=lambda _gw, adapter: adapter.delete_backup(filename),
        )
        return self._write_result(result)

    async def download_live_config(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        import base64

        try:
            async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
                result = await adapter.download_config()
                if isinstance(result, AdapterResult) and result.success is False:
                    if result.error_code in ("NOT_SUPPORTED", "NOT_IMPLEMENTED"):
                        raise GatewayConfigDownloadError(
                            501, "Configuration download is not supported by this gateway"
                        )
                if (
                    not isinstance(result, AdapterResult)
                    or result.success is not True
                    or not isinstance(result.data, dict)
                ):
                    raise GatewayConfigDownloadError(
                        502, "Configuration download could not be retrieved"
                    )
                data = result.data
                limit = 16 * 1024 * 1024
                config: dict[str, Any]
                if "config_xml" in data and "backup_data" not in data:
                    content = data["config_xml"]
                    if (
                        not isinstance(content, str)
                        or not content.strip()
                        or len(content) > limit
                        or len(content.encode("utf-8")) > limit
                    ):
                        raise GatewayConfigDownloadError(
                            502, "Gateway returned invalid configuration content"
                        )
                    config = {"config_xml": content}
                elif "backup_data" in data and "config_xml" not in data:
                    archive = data["backup_data"]
                    if (
                        not isinstance(archive, bytes)
                        or not archive
                        or len(archive) > limit
                        or data.get("format") != "tar.gz"
                        or data.get("scope") not in ("/etc/config/", "sysupgrade")
                    ):
                        raise GatewayConfigDownloadError(
                            502, "Gateway returned invalid configuration content"
                        )
                    config = {
                        "backup_data": base64.b64encode(archive).decode("ascii"),
                        "encoding": "base64",
                        "format": "tar.gz",
                        "scope": data["scope"],
                    }
                else:
                    raise GatewayConfigDownloadError(
                        502, "Gateway returned invalid configuration content"
                    )
                return {"gateway_id": str(gw.id), "vendor": gw.vendor, "config": config}
        except (GatewayNotFoundError, GatewayConfigDownloadError):
            raise
        except Exception:
            # Device errors and configuration content can contain credentials.
            raise GatewayConfigDownloadError(
                502, "Configuration download could not be retrieved"
            ) from None

    # --- Interfaces extras ------------------------------------------------

    async def get_live_ndp_table(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_ndp_table()
            entries = ndp_rows(_read_data(result))
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "ndp_entries": entries,
                "count": len(entries),
            }

    async def flush_live_arp(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="flush_arp",
            parameters={},
            perform=lambda _gw, adapter: adapter.flush_arp(),
        )
        return self._write_result(result)

    async def get_live_vip_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_vip_status()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "virtual_ips": table_rows(data, "virtual_ips"),
                "count": table_count(data, "virtual_ips"),
            }

    # --- Firewall extras --------------------------------------------------

    async def toggle_live_firewall_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_rule_id: str,
        enabled: bool = True,
        *,
        confirmed: bool = False,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="firewall_rule",
            operation="update",
            payload={"enabled": enabled},
            target_id=vendor_rule_id,
            confirmed=confirmed,
            cut_off_confirmed=confirm_cut_off,
            perform=lambda _gw, adapter: adapter.toggle_firewall_rule(
                vendor_rule_id, enabled=enabled
            ),
        )
        return self._write_result(result)

    async def update_live_firewall_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_rule_id: str,
        payload: dict[str, Any],
        *,
        opened: dict[str, Any] | None = None,
        confirmed: bool = False,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        await self._refuse_unsupported_rule(gw_id, org_id, payload)

        async def _edit(gw: GatewayConnection, adapter: BaseAdapter) -> Any:
            stale = await self._stale_edit(gw, adapter, "firewall_rule", vendor_rule_id, opened)
            if stale is not None:
                return stale
            refusal, body, clears = await self._check_rule_edit(
                gw, adapter, vendor_rule_id, payload
            )
            if refusal is not None:
                return refusal
            if clears:
                # MikroTik only (see _check_rule_edit): cleared by their names.
                clearing = cast(Any, adapter).update_firewall_rule_clearing
                return await clearing(vendor_rule_id, body, clears)
            return await adapter.update_firewall_rule(vendor_rule_id, body)

        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="firewall_rule",
            operation="update",
            payload=payload,
            target_id=vendor_rule_id,
            confirmed=confirmed,
            cut_off_confirmed=confirm_cut_off,
            perform=_edit,
        )
        return self._write_result(result)

    # --- DNS extras -------------------------------------------------------

    async def get_live_unbound_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_unbound_status()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "status": _read_data(result),
            }

    # --- WireGuard extras -------------------------------------------------

    async def get_live_wireguard_handshakes(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_wireguard_handshakes()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "handshakes": table_rows(data, "handshakes"),
            }

    # --- OpenVPN extras ---------------------------------------------------

    async def get_live_openvpn_sessions(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_openvpn_sessions()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "sessions": table_rows(data, "sessions"),
                "count": table_count(data, "sessions"),
            }

    # --- IPsec extras -----------------------------------------------------

    async def get_live_ipsec_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_ipsec_status()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "status": _read_data(result),
            }

    async def apply_live_ipsec_changes(
        self, gw_id: UUID, org_id: UUID, *, confirm_cut_off: bool = False
    ) -> dict[str, Any]:
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="ipsec.apply",
            operation="update",
            payload={},
            perform=lambda _gw, adapter: adapter.apply_ipsec_changes(),
            cut_off_confirmed=confirm_cut_off,
        )
        return self._write_result(result)

    # --- IDS/IPS extras ---------------------------------------------------

    async def get_live_ids_rulesets(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_ids_rulesets()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "rulesets": table_rows(data, "rulesets"),
            }

    async def get_live_ids_rules(
        self,
        gw_id: UUID,
        org_id: UUID,
        *,
        page: int | None = None,
        page_size: int | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        """The gateway's IDS rules, all that are read at once; with any of ``page`` (from
        1), ``page_size`` and ``search`` that page of those that match (E541)."""
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            # Three named values, never a caller's own dict: there is no
            # kwarg-injection surface.
            if page is None and page_size is None and not search:
                result = await adapter.get_ids_rules()
            else:
                result = await adapter.get_ids_rules(
                    page=page or 1, page_size=page_size or 100, search=search or ""
                )
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "rules": table_rows(data, "rules"),
                **_held_there(data, "count", table_count(data, "rules")),
            }

    async def toggle_live_ids_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        sid: str,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        # The adapter needs the target state; the route used to pass none, so
        # every toggle from the UI failed with a TypeError. None flips the rule.
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="ids.rule",
            operation="update",
            payload={"toggle": True} if enabled is None else {"enabled": enabled},
            target_id=sid,
            perform=lambda _gw, adapter: adapter.toggle_ids_rule(sid, enabled),
        )
        return self._write_result(result)

    async def drop_live_ids_alert_log(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        result = await self._gateway_action(
            gw_id,
            org_id,
            action="drop_ids_alert_log",
            parameters={},
            perform=lambda _gw, adapter: adapter.drop_ids_alert_log(),
        )
        return self._write_result(result)

    async def get_live_ids_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_ids_status()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "status": _read_data(result),
            }

    async def control_live_ids(
        self,
        gw_id: UUID,
        org_id: UUID,
        action: str,
    ) -> dict[str, Any]:
        if action == "update-rules":
            # Downloads and installs the configured rule sets: a change to what
            # the IDS enforces, so it is staged rather than audited.
            result = await self._gateway_write(
                gw_id,
                org_id,
                feature="ids.rules_update",
                operation="update",
                payload={},
                perform=lambda _gw, adapter: adapter.update_ids_rules(),
            )
            return self._write_result(result)
        if action not in ("start", "stop", "restart"):
            # Authorize the gateway as before, then refuse without contacting it.
            await self._get_gw(gw_id, org_id)
            return {"success": False, "message": f"Unknown IDS action: {action}"}

        async def _control(_gw: GatewayConnection, adapter: BaseAdapter) -> Any:
            if action == "start":
                return await adapter.start_ids()
            if action == "stop":
                return await adapter.stop_ids()
            return await adapter.restart_ids()

        result = await self._gateway_action(
            gw_id, org_id, action=f"{action}_ids", parameters={}, perform=_control
        )
        return self._write_result(result)

    # --- Diagnostics extras -----------------------------------------------

    async def get_live_connections(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_connections()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "connections": table_rows(data, "connections"),
                "count": table_count(data, "connections"),
                # The read stopped at its row limit: count is the box's total.
                "truncated": isinstance(data, dict) and data.get("truncated") is True,
            }

    async def get_live_pf_info(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_pf_info()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "pf_info": _read_data(result),
            }

    async def get_live_pf_statistics(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_pf_statistics()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "pf_statistics": _read_data(result),
            }

    # --- Monitoring extras ------------------------------------------------

    async def get_live_temperature(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_temperature()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "temperature": _read_data(result),
            }

    async def get_live_disk_usage(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_disk_usage()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "disk_usage": _read_data(result),
            }

    async def get_live_traffic_stats(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_traffic_stats()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "traffic": _read_data(result),
            }

    # --- System extras ----------------------------------------------------

    async def get_live_cron_jobs(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_cron_jobs()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "cron_jobs": table_rows(data, "cron_jobs"),
                "count": table_count(data, "cron_jobs"),
            }

    # --- Health check (deep adapter health) -------------------------------

    async def health_check_live(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            # BaseAdapter stubs get_* names only: an adapter without a deep
            # check (MikroTik) raised AttributeError here, a 500.
            check = getattr(adapter, "health_check", None)
            if check is None:
                raise GatewayAggregateReadError(501, "This gateway read is not supported")
            result = await check()
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "health": result.data if result.success else {},
                "healthy": result.success,
            }

    # --- Tailscale VPN ---------------------------------------------------

    async def get_live_tailscale_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_tailscale_status", "tailscale")

    async def get_live_netbird_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_netbird_status", "netbird")

    # --- VLAN / LAGG / Virtual IP Devices --------------------------------

    async def get_live_vlan_devices(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_vlan_devices()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "vlans": table_rows(data, "vlans"),
                "count": table_count(data, "vlans"),
            }

    async def get_live_lagg_devices(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_lagg_devices()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "laggs": table_rows(data, "laggs"),
                "count": table_count(data, "laggs"),
            }

    async def get_live_virtual_ips(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_virtual_ips()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "virtual_ips": table_rows(data, "virtual_ips"),
                "count": table_count(data, "virtual_ips"),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # Rule Push (Tier A)
    # ═══════════════════════════════════════════════════════════════════════

    async def _refuse_unsupported_rule(
        self, gw_id: UUID, org_id: UUID, rule: dict[str, Any]
    ) -> None:
        """Refuse a gateway rule write the vendor cannot carry, before anything is staged.

        OpenWrt: an fw4 rule goes between firewall zones (``src`` / ``dest``),
        which the gateway rule form does not have. The rule reached UCI in the
        form's own names (``action``, ``source_address`` ...), which fw4 does not
        read, so it matched far more traffic than the operator asked for.

        A position (``sequence``) is carried to OPNsense only. Elsewhere it would
        be dropped and the rule would land where the device puts it, which may
        be after a rule that already passes the traffic it was meant to block.
        """
        gw = await self._get_gw(gw_id, org_id)
        vendor = str(getattr(gw.vendor, "value", gw.vendor)).lower()
        if vendor == GatewayVendor.OPENWRT:
            raise_for_adapter_result(
                AdapterResult.fail(
                    "OpenWrt firewall rules need source and destination zones, which "
                    "this form does not set yet; the rule was not written",
                    error_code="NOT_SUPPORTED",
                )
            )
        if rule.get("chain") and vendor != GatewayVendor.MIKROTIK:
            from fastapi import HTTPException

            # It was left out without a word, and an "input" rule went to the interface's
            # own rules (E1726).
            raise HTTPException(
                status_code=422,
                detail="Only a MikroTik has chains: name the interface the rule is for. The "
                "rule was not written",
            )
        if rule.get("sequence") is not None and vendor != GatewayVendor.OPNSENSE:
            raise_for_adapter_result(
                AdapterResult.fail(
                    "A rule position can be set for OPNsense only in this release; the "
                    "rule was not written. Leave the position empty and move the rule "
                    "on the firewall itself",
                    error_code="NOT_SUPPORTED",
                )
            )

    async def push_firewall_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        rule: dict[str, Any],
        *,
        confirmed: bool = False,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        """Push a vendor-normalised firewall rule to the gateway."""
        await self._refuse_unsupported_rule(gw_id, org_id, rule)
        vendors: list[str] = []

        def _translated(gw: GatewayConnection) -> dict[str, Any]:
            vendors.append(gw.vendor)
            return self._translate_rule_to_vendor(gw.vendor, rule)

        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="firewall_rule",
            operation="create",
            payload=rule,
            confirmed=confirmed,
            cut_off_confirmed=confirm_cut_off,
            # Translate normalised -> vendor-specific payload.
            perform=lambda gw, adapter: adapter.create_firewall_rule(_translated(gw)),
        )

        # Raise on a refused write, exactly as _write_result does for every
        # other gateway write. These two methods were the only ones that
        # bypassed that chokepoint, returning HTTP 200 with success:false --
        # the precise shape _write_result was introduced to eliminate (see
        # its docstring). The response body is built by hand here rather
        # than delegating because GatewayRulePushResponse needs
        # vendor_rule_id / applied, which _write_result does not produce.
        raise_for_adapter_result(result)

        return {
            "success": result.success,
            "message": result.message or ("Rule pushed" if result.success else "Push failed"),
            "vendor_rule_id": self._extract_vendor_rule_id(vendors[0], result),
            "applied": result.success,
        }

    async def delete_vendor_rule(
        self,
        gw_id: UUID,
        org_id: UUID,
        vendor_rule_id: str,
        *,
        confirmed: bool = False,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        """Delete a rule on the gateway by its vendor-native ID."""
        result = await self._gateway_write(
            gw_id,
            org_id,
            feature="firewall_rule",
            operation="delete",
            payload={},
            target_id=vendor_rule_id,
            confirmed=confirmed,
            cut_off_confirmed=confirm_cut_off,
            perform=lambda _gw, adapter: adapter.delete_firewall_rule(vendor_rule_id),
        )
        # Same chokepoint parity as push_firewall_rule above: a rule the
        # device refused to delete must not come back as HTTP 200.
        raise_for_adapter_result(result)
        return {
            "success": result.success,
            "message": result.message or ("Rule deleted" if result.success else "Delete failed"),
        }

    # ─── vendor translation helpers ──────────────────────────────────────

    @staticmethod
    async def _check_rule_edit(
        gw: Any, adapter: Any, vendor_rule_id: str, payload: dict[str, Any]
    ) -> tuple[AdapterResult | None, dict[str, Any], list[str]]:
        """A rule edit's vendor body and the RouterOS properties to clear, or a refusal.

        A clear the vendor body does not carry (MikroTik: every match, since an
        empty value clears none) used to apply while the device kept matching the
        old value, so a block rule stayed narrower than asked. The rule is read
        first. On MikroTik each match the router still holds is returned to be
        cleared (``rule_clears``), unless RouterOS would refuse the rule that
        leaves (ports without tcp or udp): then nothing is written. Any other
        vendor's uncarried clear of a value the device holds is refused. Clearing
        a value the device never had changes nothing and goes through. Only reads
        here: the caller sends the edit.
        """
        body = GatewayService._translate_rule_to_vendor(gw.vendor, payload, update=True)
        uncarried = _uncarried_clears(gw.vendor, payload, body)
        if uncarried:
            current = await adapter.get_firewall_rule(vendor_rule_id)
            device_rule = current.data if current.success else None
            if isinstance(device_rule, list) and len(device_rule) == 1:
                device_rule = device_rule[0]
            if not isinstance(device_rule, dict) or not device_rule:
                return (
                    AdapterResult.fail(
                        "Could not read the rule from the firewall to check what this edit "
                        "clears; nothing was written"
                    ),
                    body,
                    [],
                )
            still_set = [field for field in uncarried if _set_on_device(device_rule, field)]
            vendor = str(getattr(gw.vendor, "value", gw.vendor)).lower()
            if still_set and vendor == "mikrotik":
                from app.adapters.mikrotik.rule_clears import edit_problem

                clears = [_RULE_EDIT_KEYS["mikrotik"][field][0] for field in still_set]
                problem = edit_problem(device_rule, body, clears)
                if problem:
                    return AdapterResult.fail(problem, error_code="INVALID_CONFIG"), body, []
                return None, body, clears
            if still_set:
                words = " and ".join(_MATCH_WORDS[field] for field in still_set)
                return (
                    AdapterResult.fail(
                        f"Clearing the {words} of a {_VENDOR_WORDS.get(vendor, vendor)} rule "
                        "from FreeSDN is not supported in this release; nothing was written. "
                        "Clear it on the firewall itself",
                        error_code="NOT_SUPPORTED",
                    ),
                    body,
                    [],
                )
        return None, body, []

    @staticmethod
    def _translate_rule_to_vendor(
        vendor: str, rule: dict[str, Any], *, update: bool = False
    ) -> dict[str, Any]:
        """The vendor's body for a rule; for an edit, only the fields it names.

        An edit sent the whole translated rule, so whatever it left out went
        back to a new rule's defaults on the device: enabled (a disabled pass
        rule went live), any address, direction in, IPv4. An edit now sends
        the vendor keys of the fields it names (not None) and nothing else.
        """
        body = GatewayService._vendor_rule_body(vendor, rule, update=update)
        if not update:
            return body
        keys_for = _RULE_EDIT_KEYS.get(str(getattr(vendor, "value", vendor)).lower())
        if keys_for is None:
            return body
        named = [
            field for field, value in rule.items() if value is not None or field in _CLEARABLE_MATCH
        ]
        keep = {key for field in named for key in keys_for.get(field, ())}
        return {key: value for key, value in body.items() if key in keep}

    @staticmethod
    def _vendor_rule_body(
        vendor: str, rule: dict[str, Any], *, update: bool = False
    ) -> dict[str, Any]:
        """Convert a normalised FreeSDN rule dict to vendor-specific format.

        ``update``: an update that names no interface keeps the rule's
        interface on the device. Defaulting it to "lan" (as a new rule does)
        silently moved a WAN rule to LAN.
        """
        keep_interface = update and not rule.get("interface")
        action = rule.get("action", "pass")
        protocol = rule.get("protocol") or "any"
        src = rule.get("source_address", "")
        src_port = rule.get("source_port", "")
        dst = rule.get("dest_address", "")
        dst_port = rule.get("dest_port", "")
        desc = rule.get("description", "FreeSDN managed rule")
        enabled = rule.get("enabled", True)
        log = rule.get("log", False)

        if vendor == GatewayVendor.OPNSENSE:
            opn_action_map = {
                "allow": "pass",
                "deny": "block",
                "reject": "reject",
                "pass": "pass",
                "block": "block",
            }
            opn: dict[str, Any] = {
                "action": opn_action_map.get(action, "pass"),
                "quick": "1",
                "interface": rule.get("interface") or "lan",
                "direction": "in",
                "ipprotocol": rule_family(src, dst),
                "protocol": protocol.upper() if protocol != "any" else "",
                "source_net": src or "any",
                "source_port": src_port or "",
                "destination_net": dst or "any",
                "destination_port": dst_port or "",
                "description": desc,
                # OPNsense's filter API reads ``enabled``. It ignored
                # ``disabled``, so a rule asked for disabled went live.
                "enabled": "1" if enabled else "0",
                "log": "1" if log else "0",
            }
            if keep_interface:
                del opn["interface"]
            if rule.get("sequence") is not None:
                opn["sequence"] = str(int(rule["sequence"]))
            return opn

        elif vendor == GatewayVendor.PFSENSE:
            # pfSense REST API v2 (FirewallRule) field names: ``interface`` is
            # a list, ``protocol`` null means any, ports are
            # ``source_port`` / ``destination_port``.
            pf_type_map = {
                "allow": "pass",
                "deny": "block",
                "reject": "reject",
                "pass": "pass",
                "block": "block",
            }
            r: dict[str, Any] = {
                "type": pf_type_map.get(action, "pass"),
                "interface": [rule.get("interface") or "lan"],
                "ipprotocol": rule_family(src, dst),
                "protocol": protocol if protocol and protocol != "any" else None,
                "source": src or "any",
                "destination": dst or "any",
                "descr": desc,
                "disabled": not enabled,
                "log": bool(log),
            }
            # pfREST v2: a null port matches any port, so an edit that
            # clears one sends null (left out, the old port stayed).
            if src_port:
                r["source_port"] = src_port
            elif update and "source_port" in rule:
                r["source_port"] = None
            if dst_port:
                r["destination_port"] = dst_port
            elif update and "dest_port" in rule:
                r["destination_port"] = None
            if keep_interface:
                del r["interface"]
            return r

        elif vendor == GatewayVendor.MIKROTIK:
            mt_action_map = {
                "allow": "accept",
                "deny": "drop",
                "reject": "reject",
                "pass": "accept",
                "block": "drop",
            }
            # The API body always carries ``chain`` (None when unset): a new
            # rule goes to ``forward``, an edit keeps the rule's own chain.
            chain = rule.get("chain") or (None if update else "forward")
            r = {
                "action": mt_action_map.get(action, "accept"),
                "comment": desc,
                "disabled": "true" if not enabled else "false",
            }
            if chain:
                r["chain"] = chain
            if protocol and protocol != "any":
                r["protocol"] = protocol
            if src:
                r["src-address"] = src
            if src_port:
                r["src-port"] = src_port
            if dst:
                r["dst-address"] = dst
            if dst_port:
                r["dst-port"] = dst_port
            # The source port and interface were dropped: the rule matched
            # every source port and every interface. RouterOS matches the
            # inbound interface on input / forward / prerouting and the
            # outbound one on output / postrouting.
            interface = rule.get("interface")
            if interface:
                # An edit without its chain says in-interface: RouterOS
                # refuses that on output and postrouting rather than widen.
                outbound = chain in ("output", "postrouting")
                r["out-interface" if outbound else "in-interface"] = interface
            if log or update:
                # An edit that switches it off sent nothing (E827). One that does not
                # name it leaves it out (``_translate_rule_to_vendor``).
                r["log"] = "true" if log else "false"
            return r

        return rule  # fallback: pass through

    @staticmethod
    def _extract_vendor_rule_id(vendor: str, result: AdapterResult) -> str | None:
        """Try to pull the vendor-native rule ID from the adapter result.

        pfSense: the rule's ``tracker``, never its ``id``. In REST API v2 the
        ``id`` is the rule's position in the list, which shifts when an
        earlier rule is deleted or moved; the tracker stays with the rule,
        and the pfSense client resolves update / delete / toggle by it.
        """
        if not result.success or not result.data:
            return None
        data = result.data
        if vendor == GatewayVendor.PFSENSE:
            tracker = data.get("tracker") if isinstance(data, dict) else None
            if isinstance(tracker, bool):
                return None
            if isinstance(tracker, int) and tracker >= 0:
                return str(tracker)
            if isinstance(tracker, str) and tracker.strip().isdigit():
                return tracker.strip()
            return None
        # OPNsense answers {"result": "saved", "uuid": ...}, MikroTik REST the
        # created object with ".id", OpenWrt's ubus uci add {"section": ...}.
        # "result" is a status word ("saved"), never an id. (The old
        # expression parsed as `(... or str(result)) if result else None`, so
        # every reply without "result" gave no id at all.)
        if isinstance(data, dict):
            for key in ("uuid", "id", ".id", "rule_id", "section"):
                value = data.get(key)
                if isinstance(value, bool) or not isinstance(value, (str, int)):
                    continue
                if str(value).strip():
                    return str(value).strip()
        return None

    # ═══════════════════════════════════════════════════════════════════════
    # Sync
    # ═══════════════════════════════════════════════════════════════════════

    async def trigger_sync(
        self, gw_id: UUID, org_id: UUID, *, full: bool = False
    ) -> dict[str, Any]:
        """
        Trigger a sync that pulls remote state into the local DB.
        For now this records the sync attempt + pulls basic info to update
        the gateway row.  Full rule-sync into local models is a Tier B feature.
        """
        gw = await self._get_gw(gw_id, org_id)
        # An operator's "Sync" takes its turn at the device like a UI read: it
        # waits for a poll in progress to finish, and answers 503 "device
        # busy" (Retry-After) rather than pile a session onto a busy box.
        from app.core.config import settings
        from app.core.device_slot import API_TTL_SECONDS, SHARED, device_slots, gateway_slot_key
        from app.services.device_live_read import DeviceBusyError

        slot_key = gateway_slot_key(gw)
        lease = await device_slots.acquire(
            slot_key,
            "manual gateway sync",
            mode=SHARED,
            wait=float(settings.DEVICE_UI_READ_MAX_WAIT_SECONDS),
            ttl=API_TTL_SECONDS,
        )
        if lease is None:
            raise DeviceBusyError(await device_slots.abusy_reason(slot_key))
        try:
            log = GatewaySyncLog(
                gateway_id=gw.id,
                started_at=datetime.now(UTC),
                status="syncing",
            )
            self.db.add(log)

            adapter = self._build_adapter(gw)
            t0 = time.monotonic()
            try:
                await adapter.connect()

                # Discover device info
                devices = await adapter.discover_devices()

                elapsed = int((time.monotonic() - t0) * 1000)

                if devices:
                    dev = devices[0]
                    gw.detected_hostname = dev.name
                    gw.detected_model = dev.model
                    gw.detected_version = dev.firmware_version

                gw.is_online = True
                gw.last_seen_at = datetime.now(UTC)
                gw.last_sync_at = datetime.now(UTC)
                # This reads no section, so one that a full sync could not store is still
                # not stored: only the next full sync can say otherwise (E1542).
                if not (gw.last_sync_error or "").startswith(SYNC_NOT_STORED):
                    gw.sync_status = GatewaySyncStatus.SUCCESS
                    gw.last_sync_error = None
                gw.last_sync_duration_ms = elapsed

                log.finished_at = datetime.now(UTC)
                log.duration_ms = elapsed
                log.status = "success"
                log.items_synced = 1
                log.details = {
                    # By this key the schedule knows that it was no full sync (E1594).
                    "hostname": gw.detected_hostname,
                    "version": gw.detected_version,
                    "model": gw.detected_model,
                }

                await self.db.flush()
                return {
                    "status": "success",
                    "duration_ms": elapsed,
                    # `full` is accepted by the API (GatewaySyncRequest.full_sync)
                    # and cannot be honoured yet -- full rule-sync into the local
                    # models is a Tier B feature. Say so in the response instead
                    # of letting a caller who asked for a full sync believe they
                    # got one.
                    "full_sync_requested": full,
                    "full_sync_performed": False,
                    "hostname": gw.detected_hostname,
                    "version": gw.detected_version,
                }

            except Exception as exc:
                elapsed = int((time.monotonic() - t0) * 1000)
                logger.error(
                    "Gateway sync failed for %s: %s",
                    gw_id,
                    exc,
                    exc_info=True,
                )
                sanitized_msg = _sanitize_adapter_error(exc)
                gw.sync_status = GatewaySyncStatus.FAILED
                gw.last_sync_at = datetime.now(UTC)
                # Rows that are not stored still are not (E1584). The answer and the sync log
                # say what failed now, and the gateway shows as offline.
                if not (gw.last_sync_error or "").startswith(SYNC_NOT_STORED):
                    gw.last_sync_error = sanitized_msg
                gw.last_sync_duration_ms = elapsed
                gw.is_online = False

                log.finished_at = datetime.now(UTC)
                log.duration_ms = elapsed
                log.status = "failed"
                log.error = reply_text(sanitized_msg)

                await self.db.flush()
                return {
                    "status": "failed",
                    "duration_ms": elapsed,
                    "error": reply_text(sanitized_msg),
                }
            finally:
                with suppress(Exception):
                    await adapter.disconnect()
        finally:
            await device_slots.arelease(lease)

    async def get_sync_logs(
        self,
        gw_id: UUID,
        org_id: UUID,
        *,
        limit: int = 20,
    ) -> list[GatewaySyncLog]:
        """Get recent sync logs for a gateway."""
        # Validate ownership first
        await self._get_gw(gw_id, org_id)

        result = await self.db.execute(
            select(GatewaySyncLog)
            .where(GatewaySyncLog.gateway_id == gw_id)
            .order_by(GatewaySyncLog.started_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

    # ═══════════════════════════════════════════════════════════════════════
    # Summary / Stats
    # ═══════════════════════════════════════════════════════════════════════

    async def get_summary(self, org_id: UUID, site_id: UUID | None = None) -> dict[str, Any]:
        """Aggregate stats across all gateways in the org using SQL."""

        # a site-limited caller must not see an org-wide
        # aggregate (omitting site_id) nor probe a non-granted sibling
        # site (passing a foreign site_id). Reject an explicit out-of-grant
        # site_id with the same opaque "not found" shape used by _get_gw /
        # create_gateway, and fold the grant into the aggregate below.
        if (
            site_id is not None
            and self.accessible_site_ids is not None
            and site_id not in self.accessible_site_ids
        ):
            raise GatewayNotFoundError(site_id)

        base_filter = [
            GatewayConnection.deleted_at.is_(None),
            *self._scope_filters(org_id, record_only=True),
        ]
        # the summary stat cards ignored the selected site while
        # the gateway table below filtered by it — the counts mismatched.
        if site_id:
            base_filter.append(GatewayConnection.site_id == site_id)
        # Single query that counts everything in SQL
        q = select(
            func.count().label("total"),
            func.count().filter(GatewayConnection.is_online.is_(True)).label("online"),
            func.count()
            .filter(GatewayConnection.sync_status == GatewaySyncStatus.SUCCESS)
            .label("sync_success"),
            func.count()
            .filter(GatewayConnection.sync_status == GatewaySyncStatus.FAILED)
            .label("sync_failed"),
            func.count()
            .filter(GatewayConnection.sync_status == GatewaySyncStatus.IDLE)
            .label("sync_idle"),
            func.count()
            .filter(GatewayConnection.sync_status == GatewaySyncStatus.NEVER)
            .label("sync_never"),
            # A new record: FreeSDN neither reached nor read it yet, and nobody knows.
            func.count()
            .filter(
                GatewayConnection.is_online.is_not(True),
                GatewayConnection.last_seen_at.is_(None),
                GatewayConnection.last_sync_at.is_(None),
            )
            .label("never_asked"),
        ).where(*base_filter)

        row = (await self.db.execute(q)).one()

        # Vendor breakdown in a separate lightweight query
        vendor_q = (
            select(GatewayConnection.vendor, func.count().label("cnt"))
            .where(*base_filter)
            .group_by(GatewayConnection.vendor)
        )
        vendor_rows = (await self.db.execute(vendor_q)).all()
        by_vendor = dict(vendor_rows)

        total = row.total or 0
        online = row.online or 0

        return {
            "total_gateways": total,
            "online": online,
            "offline": total - online - (row.never_asked or 0),
            "never_asked": row.never_asked or 0,
            "sync_success": row.sync_success or 0,
            "sync_failed": row.sync_failed or 0,
            "sync_idle": row.sync_idle or 0,
            "sync_never": row.sync_never or 0,
            "by_vendor": by_vendor,
        }

    # ═══════════════════════════════════════════════════════════════════════
    # HAProxy — Load Balancer
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_haproxy_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_haproxy_status", "haproxy")

    async def get_live_haproxy_servers(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_haproxy_servers", "servers")

    async def get_live_haproxy_backends(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_haproxy_backends", "backends")

    async def get_live_haproxy_frontends(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_haproxy_frontends", "frontends")

    # ═══════════════════════════════════════════════════════════════════════
    # Certificate Management (Trust store)
    # ═══════════════════════════════════════════════════════════════════════

    async def _read_trust_inventory(
        self, gw_id: UUID, org_id: UUID, method: str, kind: str
    ) -> dict[str, Any]:
        try:
            async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
                result = await getattr(adapter, method)()
                if (
                    isinstance(result, AdapterResult)
                    and result.success is False
                    and result.error_code in {"NOT_SUPPORTED", "NOT_IMPLEMENTED"}
                ):
                    raise GatewayTrustInventoryError(
                        501, "Trust/ACME inventory is not supported by this gateway"
                    )
                data = inventory_data(result)
                if kind in {"certificate_authorities", "acme_certificates"}:
                    rows = inventory_rows(result, kind)
                    payload = {kind: rows, "count": len(rows)}
                else:
                    overview = data.get(kind)
                    if not isinstance(overview, dict):
                        raise ValueError("Missing inventory overview")
                    fields = (
                        {
                            "certificate_authorities": "ca_count",
                            "certificates": "cert_count",
                            "crls": "crl_count",
                        }
                        if kind == "trust"
                        else {
                            "certificates": "cert_count",
                            "accounts": "account_count",
                            "validations": None,
                            "actions": None,
                        }
                    )
                    normalized = {}
                    for key, count_key in fields.items():
                        rows = overview.get(key)
                        count = (
                            overview.get(count_key)
                            if count_key
                            else len(rows)
                            if isinstance(rows, list)
                            else None
                        )
                        normalized[key] = inventory_rows(
                            AdapterResult.ok({key: rows, "count": count}), key
                        )
                        if count_key:
                            normalized[count_key] = len(normalized[key])
                    if kind == "acme":
                        normalized["settings"] = inventory_settings(
                            AdapterResult.ok({"acme_settings": overview.get("settings")})
                        )
                    payload = {kind: normalized}
                return {"gateway_id": str(gw.id), "vendor": gw.vendor, **payload}
        except (GatewayNotFoundError, GatewayTrustInventoryError):
            raise
        except Exception:
            # Device bodies, key material and exception messages are never exposed.
            raise GatewayTrustInventoryError(502, "Trust/ACME inventory is unavailable") from None

    async def get_live_trust_overview(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_trust_inventory(gw_id, org_id, "get_trust_overview", "trust")

    async def get_live_certificates(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        try:
            async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
                rows = _gateway_certificate_rows(await adapter.get_certificates())
                return {
                    "gateway_id": str(gw.id),
                    "vendor": gw.vendor,
                    "certificates": rows,
                    "count": len(rows),
                }
        except (GatewayNotFoundError, GatewayCertificateInventoryError):
            raise
        except Exception:
            # Device error bodies and stack traces may include private key material.
            raise GatewayCertificateInventoryError(
                502, "Certificate inventory is unavailable"
            ) from None

    async def get_live_certificate_authorities(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_trust_inventory(
            gw_id, org_id, "get_certificate_authorities", "certificate_authorities"
        )

    # ═══════════════════════════════════════════════════════════════════════
    # ACME / Let's Encrypt
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_acme_overview(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_trust_inventory(gw_id, org_id, "get_acme_overview", "acme")

    async def get_live_acme_certificates(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_trust_inventory(
            gw_id, org_id, "get_acme_certificates", "acme_certificates"
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Syslog Forwarding
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_syslog_destinations(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_syslog_destinations()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "syslog_destinations": table_rows(data, "syslog_destinations"),
                "count": table_count(data, "syslog_destinations"),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # Dynamic DNS
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_dyndns_accounts(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_dyndns_accounts()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "dyndns_accounts": table_rows(data, "dyndns_accounts"),
                "count": table_count(data, "dyndns_accounts"),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # Captive Portal
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_captive_portal_zones(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_captive_portal_zones()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "captive_portal_zones": table_rows(data, "captive_portal_zones"),
                "count": table_count(data, "captive_portal_zones"),
            }

    async def get_live_captive_portal_sessions(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_captive_portal_sessions()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "captive_portal_sessions": table_rows(data, "captive_portal_sessions"),
                "count": table_count(data, "captive_portal_sessions"),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # High Availability / Config Sync
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_ha_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_ha_status()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                **(data if isinstance(data, dict) else {}),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # Kea DHCP (DHCPv4 + DHCPv6 + Reservations)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_kea_dhcpv4_subnets(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_kea_dhcpv4_subnets()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "kea_dhcpv4_subnets": table_rows(data, "kea_dhcpv4_subnets"),
                "count": table_count(data, "kea_dhcpv4_subnets"),
            }

    async def get_live_kea_dhcpv4_reservations(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_kea_dhcpv4_reservations()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "kea_reservations": table_rows(data, "kea_reservations"),
                "count": table_count(data, "kea_reservations"),
            }

    async def get_live_kea_dhcpv4_leases(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_kea_dhcpv4_leases()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "kea_leases": table_rows(data, "kea_leases"),
                "count": table_count(data, "kea_leases"),
            }

    async def get_live_kea_dhcpv6_subnets(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_kea_dhcpv6_subnets()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "kea_dhcpv6_subnets": table_rows(data, "kea_dhcpv6_subnets"),
                "count": table_count(data, "kea_dhcpv6_subnets"),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # 1:1 NAT
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_onetoone_nat_rules(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_onetoone_nat_rules()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "onetoone_nat_rules": table_rows(data, "onetoone_nat_rules"),
                "count": table_count(data, "onetoone_nat_rules"),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # Network Bridges
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_bridges(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_bridges()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "bridges": table_rows(data, "bridges"),
                "count": table_count(data, "bridges"),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP Relay
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_dhcp_relay(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_dhcp_relay_status()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "dhcp_relay": data.get("dhcp_relay") if isinstance(data, dict) else None,
            }

    # ═══════════════════════════════════════════════════════════════════════
    # Web Proxy / Squid
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_proxy_settings(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_proxy_settings", "proxy")

    async def get_live_proxy_blacklists(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
            result = await adapter.get_proxy_blacklists()
            data = _read_data(result)
            return {
                "gateway_id": str(gw.id),
                "vendor": gw.vendor,
                "proxy_blacklists": table_rows(data, "proxy_blacklists"),
                "count": table_count(data, "proxy_blacklists"),
            }

    # ═══════════════════════════════════════════════════════════════════════
    # CrowdSec
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_crowdsec_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_crowdsec_status", "crowdsec")

    # ═══════════════════════════════════════════════════════════════════════
    # Telegraf
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_telegraf_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_telegraf_status", "telegraf")

    # ═══════════════════════════════════════════════════════════════════════
    # Monit
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_monit_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_monit_status", "monit")

    # ═══════════════════════════════════════════════════════════════════════
    # NetFlow / sFlow
    # ═══════════════════════════════════════════════════════════════════════

    async def get_live_netflow_status(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        return await self._read_live_aggregate(gw_id, org_id, "get_netflow_status", "netflow")

    # ═══════════════════════════════════════════════════════════════════
    # Cross-cutting: Bulk Rule Operations
    # ═══════════════════════════════════════════════════════════════════

    async def bulk_rule_operation(
        self,
        gw_id: UUID,
        org_id: UUID,
        action: str,
        rule_uuids: list[str],
        *,
        confirmed: bool = False,
        confirm_cut_off: bool = False,
    ) -> dict[str, Any]:
        """Execute a bulk operation (enable/disable/delete) on firewall rules.

        SECURITY (write-path audit, HIGH): every per-rule mutation goes through the
        *public* adapter method (``delete_firewall_rule`` / ``toggle_firewall_rule``)
        rather than reaching into the private ``adapter._api`` client. The public
        methods thread ``self._direct_write_force`` (default False) into the client,
        so a bulk mutation is still refused by the read-only gate under
        ``ADAPTER_READ_ONLY`` — the prior ``_api`` shortcut silently bypassed that
        gate and could mass-delete up to 200 prod firewall rules with read-only ON.
        """
        if action not in ("delete", "enable", "disable"):
            raise ValueError(f"Unknown action: {action}")

        from app.adapters.exceptions import AdapterError
        from app.services.adapter_opnsense_firewall import STOPS_A_BATCH, settle_direct_load
        from app.services.device_writes import adapter_has

        async def _batch(gw: GatewayConnection, adapter: BaseAdapter) -> dict[str, Any]:
            results: dict[str, list[Any]] = {"success": [], "failed": []}
            feature = "firewall_rule.bulk"
            stopped_at: str | None = None
            #: The rule of a MikroTik whose change failed. Whether the next one cuts FreeSDN
            #: off was judged as if this one had been made: with a drop rule still on, the
            #: accept rule above it was switched off too (E529).
            failed_at: str | None = None
            for uuid in _bulk_order(gw.vendor, action, rule_uuids):
                if failed_at is not None:
                    results["failed"].append(
                        {
                            "uuid": uuid,
                            "error": f"Not sent: the change of rule {failed_at} before it "
                            "failed, and this one was checked as if that one had been made",
                        }
                    )
                    continue
                if stopped_at is not None:
                    # The firewall holds a change that cuts FreeSDN off: every further one
                    # would load it again, and the newest configuration to go back to
                    # holds it.
                    results["failed"].append(
                        {
                            "uuid": uuid,
                            "error": f"Not tried: the change of rule {stopped_at} cut FreeSDN "
                            "off from the firewall, or may have; see the reason given for that "
                            "rule",
                        }
                    )
                    continue
                try:
                    if action == "delete":
                        result = await adapter.delete_firewall_rule(uuid)
                    elif action == "enable":
                        result = await adapter.toggle_firewall_rule(uuid, enabled=True)
                    else:  # disable
                        result = await adapter.toggle_firewall_rule(uuid, enabled=False)
                    # Each rule loads by itself: the staged writes waiting on an
                    # OPNsense are loaded, or put back, with the first one (E208).
                    result = await settle_direct_load(self.db, gw.id, feature, adapter, result)

                    # Public methods return AdapterResult (they don't raise on a
                    # device-side failure / read-only refusal), so honour .success
                    # instead of treating "no exception" as success.
                    if getattr(result, "success", True):
                        results["success"].append(uuid)
                    else:
                        why = getattr(result, "error", None) or "Operation failed"
                        results["failed"].append({"uuid": uuid, "error": reply_text(why)})
                        code = getattr(result, "error_code", None)
                        if gw.vendor == "opnsense" and code in STOPS_A_BATCH:
                            stopped_at = uuid
                        if gw.vendor == GatewayVendor.MIKROTIK:
                            failed_at = uuid
                except SQLAlchemyError:
                    # What the load of this rule did may be on no record: no other goes out.
                    raise
                except Exception as exc:
                    if gw.vendor == GatewayVendor.MIKROTIK:
                        failed_at = uuid
                    logger.error("Bulk rule action failed for %s: %s", uuid, exc, exc_info=True)
                    why = str(exc) if isinstance(exc, AdapterError) else ""
                    results["failed"].append(
                        {"uuid": uuid, "error": reply_text(why or "Operation failed")}
                    )

            # Reconcile pending changes once after the batch. The per-rule public
            # methods already apply on most vendors; this is the trailing flush.
            # Do NOT silently swallow a failure — a write that didn't reconcile is
            # not a success, so surface it to the caller. Vendors that apply
            # immediately (e.g. MikroTik) expose no apply_firewall_changes(); for
            # them there is nothing to reconcile, so absence is not an error.
            # Nor after a rule that cut FreeSDN off: it would load that one again.
            apply_error: str | None = "apply_failed" if stopped_at is not None else None
            if adapter_has(adapter, "apply_firewall_changes") and stopped_at is None:
                try:
                    apply_result = await settle_direct_load(
                        self.db, gw.id, feature, adapter, await adapter.apply_firewall_changes()
                    )
                    if not getattr(apply_result, "success", True):
                        apply_error = "apply_failed"
                except SQLAlchemyError:
                    raise  # as above: how this load ended may be on no record
                except Exception as exc:
                    logger.error(
                        "Bulk rule apply_firewall_changes failed for gateway %s: %s",
                        gw_id,
                        exc,
                        exc_info=True,
                    )
                    apply_error = "apply_failed"

            return {
                "gateway_id": str(gw.id),
                "action": action,
                "total": len(results["success"]) + len(results["failed"]),
                "succeeded": len(results["success"]),
                "failed": len(results["failed"]),
                "details": results,
                "applied": apply_error is None,
                **({"apply_error": apply_error} if apply_error else {}),
            }

        # One staged row for the whole batch (the rule ids, and the outcome per
        # rule in its result), made over one connection as before. Read-only
        # mode now refuses the batch before the gateway is contacted, where each
        # rule used to be tried and reported as failed.
        return await self._gateway_write(
            gw_id,
            org_id,
            feature="firewall_rule.bulk",
            operation="delete" if action == "delete" else "update",
            payload={"action": action, "rule_uuids": list(rule_uuids)},
            confirmed=confirmed,
            cut_off_confirmed=confirm_cut_off,
            perform=_batch,
        )

    # ═══════════════════════════════════════════════════════════════════
    # Cross-cutting: Config Diff
    # ═══════════════════════════════════════════════════════════════════

    async def get_config_diff(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        """Get diff between current running config and last backup.

        A history listed without content (OPNsense) is fetched entry by entry
        (``download_backup``). OPNsense keeps a history entry of every saved
        configuration, so its newest entry IS the running configuration; when
        it is, the comparison is with the entry before it: the last change.
        ``compared_with`` names the entry used. That comparison masks every
        secret as the device configuration backups do."""
        import difflib

        def require_result(result: Any) -> dict[str, Any]:
            if isinstance(result, AdapterResult) and result.success is False:
                if result.error_code in ("NOT_SUPPORTED", "NOT_IMPLEMENTED"):
                    raise GatewayConfigComparisonError(
                        501, "Configuration comparison is not supported by this gateway"
                    )
            if (
                not isinstance(result, AdapterResult)
                or result.success is not True
                or not isinstance(result.data, dict)
            ):
                raise GatewayConfigComparisonError(
                    502, "Configuration comparison could not be retrieved"
                )
            return result.data

        try:
            async with await self._adapter_for(gw_id, org_id) as (gw, adapter):
                current_result, backups_result = await asyncio.gather(
                    adapter.download_config(), adapter.get_backup_list(), return_exceptions=True
                )
                # Cancellation remains cancellation even if the sibling read failed.
                for result in (current_result, backups_result):
                    if isinstance(result, asyncio.CancelledError):
                        raise result
                current = require_result(current_result)
                history = require_result(backups_result)
                current_xml = current.get("config_xml")
                backups = history.get("backups")
                if not isinstance(current_xml, str) or not current_xml.strip():
                    raise GatewayConfigComparisonError(
                        502, "Gateway did not return configuration content for comparison"
                    )
                if not isinstance(backups, list) or (backups and not isinstance(backups[0], dict)):
                    raise GatewayConfigComparisonError(
                        502, "Gateway returned invalid backup history"
                    )
                if not backups:
                    raise GatewayConfigComparisonError(409, "No backup is available for comparison")
                latest = backups[0]
                backup_xml = latest.get("config_xml")
                if backup_xml is None or backup_xml == "":
                    backup_xml = latest.get("content")
                if backup_xml is not None and not isinstance(backup_xml, str):
                    raise GatewayConfigComparisonError(
                        502, "Gateway returned invalid backup content"
                    )
                compared_with: dict[str, Any] | None = None
                download = getattr(adapter, "download_backup", None)
                if not backup_xml and callable(download):

                    async def entry_xml(entry: Any) -> str:
                        name = entry.get("filename") if isinstance(entry, dict) else None
                        if not isinstance(name, str) or not name:
                            raise GatewayConfigComparisonError(
                                502, "Gateway returned invalid backup history"
                            )
                        xml = require_result(await download(name)).get("config_xml")
                        if not isinstance(xml, str) or not xml.strip():
                            raise GatewayConfigComparisonError(
                                502, "Gateway did not return backup content for comparison"
                            )
                        return xml

                    compared_with = latest
                    backup_xml = await entry_xml(latest)
                    if backup_xml == current_xml and len(backups) > 1:
                        compared_with = backups[1]
                        backup_xml = await entry_xml(compared_with)
                if not backup_xml or not backup_xml.strip():
                    raise GatewayConfigComparisonError(
                        409, "Backup content is unavailable for comparison"
                    )
                truncated = False
                if compared_with is not None and getattr(gw, "vendor", None) == "opnsense":
                    # As the device configuration backups show it: every secret as
                    # a fingerprint, at most MAX_DIFF_LINES lines.
                    from app.services.device_config_render import (
                        OPNSENSE_XML,
                        redacted_diff,
                        render_redacted,
                    )

                    diff_lines, truncated = redacted_diff(
                        render_redacted(OPNSENSE_XML, backup_xml.encode()),
                        render_redacted(OPNSENSE_XML, current_xml.encode()),
                        older_label=str(compared_with["filename"]),
                        newer_label="Running Config",
                    )
                else:
                    diff_lines = list(
                        difflib.unified_diff(
                            backup_xml.splitlines(keepends=True),
                            current_xml.splitlines(keepends=True),
                            fromfile="Last Backup",
                            tofile="Running Config",
                            lineterm="",
                        )
                    )
                return {
                    "gateway_id": str(gw.id),
                    "comparison_available": True,
                    "has_changes": bool(diff_lines),
                    "diff_lines": diff_lines,
                    "current_size": len(current_xml),
                    "backup_size": len(backup_xml),
                    "truncated": truncated,
                    "compared_with": (
                        {
                            key: compared_with.get(key)
                            for key in ("filename", "timestamp", "description")
                        }
                        if compared_with
                        else None
                    ),
                    "summary": f"{sum(1 for line in diff_lines if line.startswith('+') and not line.startswith('+++'))} additions, "
                    f"{sum(1 for line in diff_lines if line.startswith('-') and not line.startswith('---'))} deletions",
                }
        except (GatewayNotFoundError, GatewayConfigComparisonError):
            raise
        except Exception:
            # Device diagnostics and configuration bodies may contain secrets.
            raise GatewayConfigComparisonError(
                502, "Configuration comparison could not be retrieved"
            ) from None

    # ═══════════════════════════════════════════════════════════════════
    # Cross-cutting: Config Backup Trigger
    # ═══════════════════════════════════════════════════════════════════

    async def trigger_config_backup(self, gw_id: UUID, org_id: UUID) -> dict[str, Any]:
        """Refuse a managed backup until durable artifact storage is implemented."""
        # Preserve tenant/site/existence checks without fetching secret-bearing
        # configuration or silently changing this route into a vendor write.
        await self._get_gw(gw_id, org_id)
        raise GatewayConfigBackupUnavailableError()

    # ═══════════════════════════════════════════════════════════════════
    # Cross-cutting: Certificate Lifecycle
    # ═══════════════════════════════════════════════════════════════════

    async def get_certificate_expiry(
        self, gw_id: UUID, org_id: UUID, days_threshold: int = 30
    ) -> dict[str, Any]:
        """Classify every returned certificate; unavailable inventory is an error."""
        inventory = await self.get_live_certificates(gw_id, org_id)
        certs = inventory["certificates"]
        now = datetime.now(UTC)
        threshold = now + timedelta(days=days_threshold)
        expiring = []
        expired = []
        unknown = []
        valid_count = 0

        def public_text(row: dict[str, Any], *keys: str) -> str:
            return next(
                (row[key] for key in keys if isinstance(row.get(key), str) and row[key]),
                "",
            )

        for cert in certs:
            common_name = public_text(cert, "cn", "common_name", "dn_commonname")
            identity = {
                "name": public_text(cert, "descr", "description") or common_name or "Unknown",
                "common_name": common_name,
            }
            not_after = next(
                (
                    cert[key]
                    for key in ("not_after", "valid_to", "notAfter")
                    if key in cert and cert[key] is not None and cert[key] != ""
                ),
                None,
            )
            expires = _certificate_expiry(not_after)
            if expires is None:
                unknown.append(
                    {**identity, "status": "unknown", "expires": None, "days_remaining": None}
                )
                continue
            info = {
                **identity,
                "expires": expires.isoformat(),
                "days_remaining": (expires - now).days,
            }
            if expires <= now:
                expired.append({**info, "status": "expired"})
            elif expires <= threshold:
                expiring.append({**info, "status": "expiring_soon"})
            else:
                valid_count += 1

        return {
            "gateway_id": inventory["gateway_id"],
            "days_threshold": days_threshold,
            "total_certificates": len(certs),
            "expired": expired,
            "expiring_soon": expiring,
            "valid_count": valid_count,
            "unknown": unknown,
            "unknown_count": len(unknown),
            "needs_attention": bool(expired or expiring or unknown),
        }


# ═══════════════════════════════════════════════════════════════════════════
# Live reads take their turn at the device
# ═══════════════════════════════════════════════════════════════════════════


#: Raw device logs and diagnostic output (the log and diagnostics GET routes):
#: their free text can carry a secret no redactor recognises, so they are never
#: remembered for the "as of" cache.
_UNREMEMBERED_READS = frozenset(
    {
        "get_live_system_log",
        "get_live_firewall_log",
        "get_live_ids_alerts",
        "get_live_connections",
        "get_live_pf_info",
        "get_live_pf_statistics",
    }
)


#: Live reads made of several adapter reads, any of which a vendor may lack
#: (MikroTik has WireGuard peers but no servers or handshakes): they refuse
#: only when every part is missing (``_refuse_if_unsupported``).
_PARTLY_SUPPORTED_READS = frozenset({"get_live_wireguard", "get_live_ipsec"})

_UNSUPPORTED_CODES = frozenset({"NOT_SUPPORTED", "NOT_IMPLEMENTED"})


def _refuse_if_unsupported(*results: Any) -> None:
    """501 when every one of ``results`` is the adapter saying it has no such read."""
    if all(
        isinstance(r, AdapterResult) and not r.success and r.error_code in _UNSUPPORTED_CODES
        for r in results
    ):
        raise CapabilityNotSupportedError("This gateway does not support this read")


class UnreadableGatewayList(TypeError):
    """A gateway list read that succeeded but gave no list (``_page_rows``)."""


_STALE_WHAT = {
    "firewall_rule": "firewall rule",
    "port_forward": "port forward",
    "source_nat": "source NAT rule",
}

#: Row keys that change while nobody changes the row, by vendor. RouterOS counts a rule's
#: bytes and packets as traffic passes, and says whether the rule can work just now
#: (``invalid``). pfSense's REST API v2 ``id`` is a row's place in its
#: list, and so is the ``uci_name`` of an anonymous OpenWrt section (``@redirect[2]``): both
#: move when another row is added or removed. A pfSense rule's ``rule_ref`` is there only
#: while another rule shares its tracker, and one that pfSense keeps no record of gets the
#: time of the read as the time it was saved. The row itself is found by the id the page
#: writes it by (``_answers_to``), which stays.
_UNWATCHED_ROW_KEYS: dict[str, frozenset[str]] = {
    "mikrotik": frozenset({"bytes", "packets", "invalid"}),
    "pfsense": NOT_THE_OBJECT,
    "openwrt": frozenset({"uci_name"}),
}

_PFSENSE_RULE_REF = re.compile(r"pfref\.[A-Za-z0-9_-]+")


def _page_row_id(vendor: str, kind: str, row: Any) -> str | None:
    """The id the gateway page writes a row by: a rule's as the frontend's
    ``gatewayRuleVendorId`` picks it (pfSense: ``rule_ref``, else the tracker; never the
    v2 ``id``, a list position), a NAT row's as ``rowWriteId`` (``uuid``, else ``id``).
    A RouterOS row carries only its ``.id``, which is what a caller writes it by."""
    if not isinstance(row, dict):
        return None
    if vendor == "mikrotik" and isinstance(row.get(".id"), str) and row[".id"].strip():
        # RouterOS names a row by its .id; another id the row may carry is not it.
        return row[".id"].strip()
    if kind == "firewall_rule":
        if vendor == "pfsense":
            ref = row.get("rule_ref")
            if isinstance(ref, str) and _PFSENSE_RULE_REF.fullmatch(ref):
                return ref
            tracker = row.get("tracker")
            if isinstance(tracker, int) and not isinstance(tracker, bool) and tracker >= 0:
                return str(tracker)
            if isinstance(tracker, str) and tracker.strip().isdigit():
                return tracker.strip()
            return None
        rule_id = row.get("uuid") or row.get("id") or row.get("tracking_id") or row.get(".id")
        return None if rule_id is None or rule_id == "" else str(rule_id)
    for row_id in (row.get("uuid"), row.get("id"), row.get(".id")):
        if isinstance(row_id, int) and not isinstance(row_id, bool):
            return str(row_id)
        if isinstance(row_id, str) and row_id.strip():
            return row_id.strip()
    return None


def _answers_to(vendor: str, kind: str, row: Any, vendor_id: str) -> bool:
    """Whether ``row`` is the one the page wrote ``vendor_id`` for. A pfSense rule the
    page named by ``rule_ref`` (another rule shared its tracker) loses that key once the
    other rule is gone, but the adapter still finds it by the fields the reference
    carries, and so does this."""
    if _page_row_id(vendor, kind, row) == vendor_id:
        return True
    return (
        vendor == "pfsense"
        and kind == "firewall_rule"
        and isinstance(row, dict)
        and _PFSENSE_RULE_REF.fullmatch(vendor_id) is not None
        and row_ref("firewall_rules", row) == vendor_id
    )


def _changed_since_opened(
    vendor: str, kind: str, opened: dict[str, Any], now: dict[str, Any]
) -> list[str]:
    """The row keys whose value differs between the row the dialog opened and the row
    the firewall holds now (a key one of them lacks counts), the vendor's moving keys
    (``_UNWATCHED_ROW_KEYS``) left out."""
    return changed_keys(opened, now, _UNWATCHED_ROW_KEYS.get(vendor, frozenset()))


def _read_data(result: Any) -> Any:
    """The data of a live read's one adapter call, or the call's failure.

    A failed call used to give an empty table with a 200: the page said "none"
    where the device could not be read, and ``run_read`` remembered that empty
    answer as the device's last one. Now it is the read's answer: 501 when the
    adapter has no such read, else ``raise_for_adapter_result`` (502 with the
    device's reason, 504 on a timeout...).
    """
    _refuse_if_unsupported(result)
    raise_for_adapter_result(result)
    return result.data


def _refuse_if_all_failed(*results: Any) -> None:
    """A read made of several adapter calls shows what it could read; when every
    call failed it answers the first real failure instead of empty tables."""
    failed = [r for r in results if isinstance(r, AdapterResult) and not r.success]
    if results and len(failed) == len(results):
        real = [r for r in failed if r.error_code not in _UNSUPPORTED_CODES]
        if real:
            raise_for_adapter_result(real[0])


def _turn_taking_read(name: str, read: Any) -> Any:
    """Wrap one ``get_live_*`` read (see app/services/device_live_read.py).

    ``_adapter_for`` authorizes the gateway (scoped to the caller's
    organization) and then takes the device's turn before connecting, so the
    remembered answer is only ever served to somebody who may read that
    gateway live, and only after the same checks a live read makes.
    """
    import functools

    @functools.wraps(read)
    async def wrapper(self: GatewayService, gw_id: UUID, org_id: UUID, *args: Any, **kw: Any):
        from app.services.device_live_read import run_read

        params = (args, tuple(sorted(kw.items()))) if (args or kw) else ()
        holder = f"UI read ({name.removeprefix('get_live_')})"
        token = _live_read_params.set((name, params))

        async def checked() -> Any:
            missing: list[str] = []
            watching = unsupported_reads.set(missing)
            try:
                answer = await read(self, gw_id, org_id, *args, **kw)
            finally:
                unsupported_reads.reset(watching)
            if missing and name not in _PARTLY_SUPPORTED_READS:
                # The adapter has no such read (BaseAdapter's stub answered):
                # say so (501), not an empty table as if the gateway had none.
                raise CapabilityNotSupportedError("This gateway does not support this read")
            return answer

        try:
            return await run_read(holder, checked)
        finally:
            _live_read_params.reset(token)

    return wrapper


for _name, _read in list(vars(GatewayService).items()):
    if _name.startswith("get_live_") and inspect.iscoroutinefunction(_read):
        setattr(GatewayService, _name, _turn_taking_read(_name, _read))
del _name, _read
