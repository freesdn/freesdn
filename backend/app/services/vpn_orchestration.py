# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VPN Orchestration Service
=========================================

Creates, manages, and tears down site-to-site VPN tunnels
using tunnel templates.  Supports point-to-point and full-mesh
topologies.
"""

import copy
import inspect
import itertools
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import or_, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.base import OUTCOME_UNKNOWN_ANSWER, UNUSABLE_ID, AdapterResult
from app.adapters.wireguard_link import TunnelSide, side_name, to_act_on, tunnel_side
from app.core.controller_reach import lock_wait_lost
from app.core.tls_errors import failure_name
from app.core.url_secrets import JudgedText, exception_text, reply_text
from app.models.core import Controller, Site
from app.models.devices import Device
from app.models.vpn import SiteToSiteTunnel, VPNTunnelTemplate

logger = logging.getLogger(__name__)


# A teardown that cannot reach or check a side changes nothing, so the tunnel's status
# stays: the reason starts with this.
_CANNOT_CHECK = "FreeSDN cannot remove the tunnel from every gateway or check it is gone"


class TunnelTeardownError(Exception):
    """A gateway refused to remove the tunnel; FreeSDN kept it."""


class TunnelRefused(ValueError):
    """A tunnel or mesh request FreeSDN refuses, with a reason written for the user.

    The routes answered every refusal "VPN tunnel creation failed", so "a tunnel between
    these sites already exists" or a wrong gateway read the same as a fault. Only these
    reasons are shown; any other ValueError keeps the generic answer."""


def _implements(adapter: Any, name: str) -> bool:
    """True when the adapter overrides ``name`` (BaseAdapter's is a NOT_SUPPORTED stub)."""
    from app.adapters.base import BaseAdapter

    method = getattr(type(adapter), name, None)
    return method is not None and method is not getattr(BaseAdapter, name, None)


#: In a side's stored config: the hardware it may have been pushed to (never sent).
PUSHED_TO = "pushed_to"


#: What counts as blank around a recorded value: the ASCII whitespace PostgreSQL's
#: regular expressions also know (migration 053 reads a record the same way).
BLANK = " \t\n\r\f\v"


def _host_spelling(host: str) -> str:
    """One spelling of an address: an IP literal in its canonical form
    (``fd00:0:0:0:0:0:0:10`` is ``fd00::10``, an IPv4-mapped address its IPv4 form),
    a name without case or a trailing dot (``GW.example.org.`` is
    ``gw.example.org``)."""
    import ipaddress

    name = host.strip(BLANK).rstrip(".").lower()
    bare = name[1:-1] if name.startswith("[") and name.endswith("]") else name
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        return name
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped if mapped is not None else ip)


def normalize_identity(identity: str) -> str:
    """One spelling of a side's hardware (type, address, port): two spellings of one
    box compare equal (:func:`_host_spelling`)."""
    kind, sep, rest = identity.partition("|")
    host, sep2, port = rest.rpartition("|")
    if not (sep and sep2):
        return identity.strip(BLANK).lower()
    return f"{kind.strip(BLANK)}|{_host_spelling(host)}|{port.strip(BLANK)}"


def side_identity(ctrl: Any) -> str | None:
    """The hardware a side goes to: its controller's type, address and port. A gateway
    edited since to point at other hardware has another identity."""
    if ctrl is None:
        return None
    kind = getattr(ctrl.controller_type, "value", ctrl.controller_type)
    return normalize_identity(f"{kind}|{ctrl.host}|{ctrl.port}")


def gateway_identity(gw: Any) -> str | None:
    """The hardware a firewall gateway (``GatewayConnection``) points at, spelled as
    ``side_identity`` spells its paired controller's."""
    from types import SimpleNamespace

    from app.modules.firewall.paired_controller import GATEWAY_VENDOR_TO_CONTROLLER_TYPE

    vendor = (gw.vendor or "").lower()
    kind = GATEWAY_VENDOR_TO_CONTROLLER_TYPE.get(vendor, vendor)
    return side_identity(SimpleNamespace(controller_type=kind, host=gw.host, port=gw.port))


#: The names of the services the tunnel engine writes, as a gateway's service list
#: names them: OPNsense lists ``openvpn`` and ``wireguard`` (an instance as
#: ``openvpn/<id>`` or ``wireguard/<id>``: the 26.7 lab box's own service definitions),
#: and pfSense's WireGuard package runs ``wireguardd``.
_TUNNEL_SERVICE_NAMES = ("openvpn", "wireguard")


def starts_a_tunnel_service(action: str, service: Any) -> bool:
    """Whether ``action`` on the gateway service ``service`` starts a VPN service the
    tunnel engine writes. A start or restart applies its saved configuration, which
    puts what a tunnel's unsettled write left there in effect, so it waits for the
    tunnel hold as a WireGuard or OpenVPN write does (A4, follow-up of G10-20). A stop
    applies nothing."""
    if action not in ("start", "restart"):
        return False
    return str(service or "").split("/", 1)[0].strip().lower().startswith(_TUNNEL_SERVICE_NAMES)


def staged_start_of_a_tunnel_service(feature: str, target_id: Any) -> bool:
    """Whether a staged OPNsense or pfSense service change (``<vendor>.services.<action>``,
    its target the service's name) starts a VPN service the tunnel engine writes."""
    vendor, _, rest = (feature or "").partition(".")
    if vendor not in ("opnsense", "pfsense") or not rest.startswith("services."):
        return False
    return starts_a_tunnel_service(rest.removeprefix("services."), target_id)


def pushed_identities(config: dict[str, Any] | None) -> list[str]:
    """The hardware recorded in a side's config (``PUSHED_TO``): a list of text, or
    nothing. A tunnel's config starts as a free-form template; any other value there
    is not a record (a number made the push's bookkeeping raise after the device took
    the tunnel)."""
    recorded = (config or {}).get(PUSHED_TO)
    if not isinstance(recorded, list):
        return []
    return [normalize_identity(i) for i in recorded if isinstance(i, str) and i.strip(BLANK)]


def mark_pushed(config: dict[str, Any] | None, identity: str | None) -> dict[str, Any]:
    """``config`` with ``identity`` among the hardware the side may be on."""
    marked = dict(config or {})
    if identity:
        seen = pushed_identities(marked)
        if identity not in seen:
            seen.append(identity)
        marked[PUSHED_TO] = seen
    return marked


#: The ledger features of a tunnel side's push: the group (both sides) and one side.
PUSH_FEATURES = ("direct.vpn.s2s.push", "direct.vpn.s2s.wireguard")
#: The ledger rows of a tunnel's removal from a gateway.
REMOVE_FEATURES = ("direct.vpn.s2s.remove",)
#: Every ledger row that writes a tunnel side: a push (which replaces the side it
#: finds), a removal, and the compensation that undoes either.
SIDE_WRITE_FEATURES = tuple(
    feature + suffix
    for feature in (*PUSH_FEATURES, *REMOVE_FEATURES)
    for suffix in ("", ".compensate")
)
#: Ledger rows whose push may have reached the device: made, sent, unknown, or
#: discarded by an operator after any of those. ``pending`` was never sent, ``failed``
#: was refused or never sent, ``compensated`` was removed again.
_MAY_HAVE_REACHED = ("applied", "applying", "reconciliation_required", "discarded")


def _may_have_reached(model: Any) -> Any:
    """The ledger rows of ``_MAY_HAVE_REACHED``, less one discarded while it was still
    pending: never sent, it made nothing. Taken as one that may have, an OpenVPN push
    discarded before it was sent (no id recorded) refused the tunnel's teardown for good
    (gate 10, tracked Medium). A row discarded before ``discarded_from`` was recorded
    (NULL) is read as before."""
    return model.status.in_(_MAY_HAVE_REACHED) & or_(
        model.status != "discarded", model.discarded_from.is_distinct_from("pending")
    )


def _recorded_id(answer: Any) -> Any:
    """What a push's answer gave as the id of what it made (``data.uuid``), as it
    was recorded; None when it gave none (:func:`_made_ids`)."""
    if isinstance(answer, dict) and isinstance(answer.get(OUTCOME_UNKNOWN_ANSWER), dict):
        answer = answer[OUTCOME_UNKNOWN_ANSWER]
    data = answer.get("data") if isinstance(answer, dict) else getattr(answer, "data", None)
    return data.get("uuid") if isinstance(data, dict) else None


def _answered_unusable_id(answer: Any) -> bool:
    """Whether a push's recorded answer says the gateway answered its create with an
    id that cannot name what it made (``UNUSABLE_ID``): the client refuses such an
    answer, so no id is recorded, and the push read as one whose answer was lost; the
    removal looked for the side's instance by its description, and could remove an
    operator's."""
    if isinstance(answer, dict) and isinstance(answer.get(OUTCOME_UNKNOWN_ANSWER), dict):
        answer = answer[OUTCOME_UNKNOWN_ANSWER]
    data = answer.get("data") if isinstance(answer, dict) else getattr(answer, "data", None)
    return isinstance(data, dict) and data.get(UNUSABLE_ID) is True


def _made_ids(answer: Any) -> tuple[str, ...]:
    """The id a push's answer gives what it made (an OpenVPN instance's ``uuid`` in its
    ``data``), from the push's result or a ledger row's recorded answer (an answer to a
    push whose outcome is unknown is kept under ``OUTCOME_UNKNOWN_ANSWER``: OPNsense
    confirmed the instance, then its apply failed); none when it gives none, or one
    not written as a listing names a row (no spaces around it): trimmed, it was proof
    that another instance was this push's. Nor one
    the ledger may have changed when it stored it (U+FFFD for a NUL or a lone
    surrogate), or could not have kept: it names no instance on the gateway, and a
    teardown that looked for it removed nothing and said done.
    A push with no such id is one whose instance no recorded answer names; one
    whose answer gave an id this refuses is one whose id cannot name it."""
    made = _recorded_id(answer)
    return (made,) if _usable_made_id(made) else ()


def _pushed_ids(answer: Any) -> tuple[str, ...]:
    """What the undo of one push removes on a gateway that takes ids (OPNsense): the
    OpenVPN instance's id (``_made_ids``) and the ids a WireGuard push's answer gives
    the instance and the peer it made (``data.server``, ``data.peer``: the id, or the
    create's answer holding it). The undo removed every object carrying the tunnel's
    tag, an earlier push's peer too. For an undo only,
    which touches one service: a teardown's ids name OpenVPN instances, and WireGuard
    ids among them turned off its search by the push's mark for an instance recorded
    before its id was."""
    found = [_recorded_id(answer), *_wireguard_ids(answer)]
    return tuple(dict.fromkeys(made for made in found if _usable_made_id(made)))


def _usable_made_id(made: Any) -> bool:
    """Whether ``made`` can name what a push made (``_made_ids``)."""
    if not isinstance(made, str) or not made or made != made.strip():
        return False
    return made != _MASKED_WHEN_KEPT and not _CHANGED_WHEN_STORED.search(made)


def _wireguard_ids(answer: Any) -> list[Any]:
    """The ids a WireGuard push's recorded answer gives its instance and its peer."""
    if isinstance(answer, dict) and isinstance(answer.get(OUTCOME_UNKNOWN_ANSWER), dict):
        answer = answer[OUTCOME_UNKNOWN_ANSWER]
    data = answer.get("data") if isinstance(answer, dict) else getattr(answer, "data", None)
    if not isinstance(data, dict):
        return []
    found = [data.get(kind) for kind in ("server", "peer")]
    return [made.get("uuid") if isinstance(made, dict) else made for made in found]


def _put_back(answer: Any) -> bool:
    """Whether the recorded answer of a push's undo says that the side is there again as it
    was before that push (an adapter's ``undo_vpn_push``), and not removed."""
    data = answer.get("data") if isinstance(answer, dict) else None
    return isinstance(data, dict) and data.get("put_back") is True


#: An id the change ledger may have changed when it stored it, or could not keep.
_CHANGED_WHEN_STORED = re.compile(r"[\x00\ud800-\udfff\ufffd]")
#: What the ledger keeps of an unknown outcome's text that is no id (adapter_staging's
#: ``_ids_only``, gate 10 piece 1): an id so kept names no instance.
_MASKED_WHEN_KEPT = "***"


def _removal_made(
    adapter: Any,
    made: tuple[str, ...],
    wireguard: tuple[str, ...] | None = None,
    *,
    vpn_type: str | None = None,
) -> dict[str, Any]:
    """``made`` for a gateway whose removal takes it (OPNsense, for its OpenVPN
    instances); a removal written to the older contract (a plugin's) is called as
    before. ``wireguard``: for a teardown, the WireGuard ids every push of the side
    recorded (``_ledger_wireguard_made``), passed only to a removal naming
    ``made_wireguard``. ``vpn_type``: for a push's undo, the service it wrote, passed
    only to a removal that takes it; a plugin's two-argument removal was called with it
    and its undo failed with a TypeError (gate 10, tracked Medium).

    Each is passed by keyword, so only to a parameter that can take one: a plugin
    naming ``vpn_type`` positional-only was passed it by keyword, and its undo failed
    with a TypeError too (12-17 review of c54, E38)."""
    try:
        params = inspect.signature(adapter.remove_vpn_config).parameters
    except (TypeError, ValueError):
        return {}
    any_keyword = any(p.kind is p.VAR_KEYWORD for p in params.values())

    def by_keyword(name: str) -> bool:
        param = params.get(name)
        if param is None:
            return any_keyword
        return param.kind in (param.POSITIONAL_OR_KEYWORD, param.KEYWORD_ONLY)

    kwargs: dict[str, Any] = {"made": made} if by_keyword("made") else {}
    if wireguard and "made_wireguard" in params and by_keyword("made_wireguard"):
        kwargs["made_wireguard"] = wireguard
    if vpn_type is not None and by_keyword("vpn_type"):
        kwargs["vpn_type"] = vpn_type
    return kwargs


def _removal_service(adapter: Any, vpn_type: str | None) -> tuple[str, ...]:
    """``vpn_type`` as the third argument, for a removal naming it positional-only in
    the contract's place (``device_id, tunnel_id, vpn_type, /``). :func:`_removal_made`
    leaves it out, and the removal ran with None, which means every service: the undo
    of a WireGuard push took the tunnel's OpenVPN side down too (12-19 review)."""
    if vpn_type is None:
        return ()
    try:
        params = list(inspect.signature(adapter.remove_vpn_config).parameters.values())
    except (TypeError, ValueError):
        return ()
    third = params[2] if len(params) > 2 else None
    if third is not None and third.name == "vpn_type" and third.kind is third.POSITIONAL_ONLY:
        return (vpn_type,)
    return ()


#: A push's ledger row whose outcome is not settled: never sent yet, in flight, or
#: answered without saying it was done (a gateway's HTTP 202, a lost answer). The
#: gateway may still make it after a removal truthfully found nothing; a teardown waits
#: until an operator settles it (a forced discard, after checking the gateway).
_UNSETTLED_PUSH = ("pending", "applying", "reconciliation_required")
#: The unsettled writes that may have reached the gateway (a staged one was never sent).
_SENT_UNSETTLED = ("applying", "reconciliation_required")


#: Why a side is not written while another tunnel's write to its gateway is unsettled.
HELD_BY_ANOTHER_TUNNEL = (
    "another tunnel's earlier write to this gateway has no settled outcome, and "
    "applying this one would put what that write left saved in effect; check the "
    "gateway and settle that change in the change ledger first"
)


def gateway_key(device: Any, ctrl: Any) -> Any:
    """The controller a side's ledger rows name for its gateway."""
    return getattr(device, "controller_id", None) or getattr(ctrl, "id", None)


def unsettled_write_reason(side: str) -> str:
    """Why a side is not pushed: an earlier write to it has no settled outcome."""
    return (
        f"Side {side}: an earlier write to its gateway (a push, a removal or the undo "
        "of one) has no settled outcome (the gateway may still make it); check the "
        "gateway and settle that change in the change ledger first"
    )


def push_payload(config: dict[str, Any], tunnel_id: str) -> dict[str, Any]:
    """What a gateway's ``push_vpn_config`` gets for one side: the side's stored
    config with the tunnel's id, and the private key ``generate-keys`` stores
    encrypted, decrypted (an adapter would push the encrypted text as the key)."""
    from app.core.redaction import note_sent_secret

    payload = {**{k: v for k, v in config.items() if k != PUSHED_TO}, "tunnel_id": tunnel_id}
    if payload.get("private_key"):
        payload["private_key"] = _safe_decrypt(payload["private_key"])
        # Opened for this push only: what the gateway answers is masked by it.
        note_sent_secret(payload["private_key"])
    return payload


def _pushed_side(config: dict[str, Any] | None, tunnel_id: str) -> TunnelSide | None:
    """The side a push of ``config`` makes; None: the push refuses it, and writes nothing."""
    try:
        return tunnel_side(push_payload(config or {}, tunnel_id))
    except ValueError:
        return None


@dataclass(frozen=True)
class _Push:
    """What a push of a tunnel does, seen from one of its two gateways."""

    #: The public keys the tunnel has then: the other side's and this gateway's.
    keys: tuple[Any, Any]
    #: This gateway's side; None: it is left as it is.
    side: TunnelSide | None = None
    #: Whether the push changes the other gateway's side; None: it is left as it is.
    other_changes: Callable[[], Awaitable[bool]] | None = None


AWAITS_KEYS = "Not pushed yet: generate the tunnel's keys, then enable it."


def _awaits_keys(vpn_type: str | None, tunnel: SiteToSiteTunnel) -> bool:
    """A WireGuard tunnel no gateway can take yet: neither side holds the keys
    ``generate-keys`` makes, nor a template's own ``server`` or ``peer`` section
    (OPNsense pushes those as they are).

    Create, generate-keys, enable is the only order there is, and every gateway
    refuses a WireGuard side without keys: the push on create turned every new
    WireGuard tunnel "error" (lab, 2026-12-09).
    """
    from app.adapters.wireguard_link import is_tunnel_side

    if (vpn_type or "wireguard").lower() != "wireguard":
        return False
    return not any(
        is_tunnel_side(cfg) or cfg.get("server") or cfg.get("peer")
        for cfg in (tunnel.config_a or {}, tunnel.config_b or {})
    )


def _safe_decrypt(value: str | None) -> str:
    """Decrypt a credential, falling back to the raw value if not encrypted."""
    if not value:
        return ""
    from app.core.crypto import decrypt_credential, is_encrypted

    if not is_encrypted(value):
        return value
    try:
        return decrypt_credential(value)
    except ValueError:
        raise ValueError("Stored controller credential could not be decrypted") from None


#: A side's gateway is no longer at the site the tunnel names for that side.
MOVED_FROM_ITS_SITE = (
    "its gateway is no longer at the tunnel's site for this side (moved to another "
    "site); the tunnel's configuration is never sent to another site's gateway"
)


def at_its_site(tunnel: Any, side: str, device: Any) -> bool:
    """The side's gateway is still at the site the tunnel names for that side. The
    checks before a write (``side_sites`` against the plan) see a move during the
    change; this one sees a move before it was planned
    (a gateway moved to site C, its device and controller in step, was sent site B's
    configuration and the tunnel was marked active)."""
    expected = tunnel.site_a_id if side == "a" else tunnel.site_b_id
    return device is not None and getattr(device, "site_id", None) == expected


def side_sites(device: Any, ctrl: Any) -> tuple[Any, Any]:
    """The sites a tunnel side is at: its device's (the site a change's grant is
    checked for) and its controller's (a firewall gateway's paired controller follows
    the gateway's site)."""
    return (getattr(device, "site_id", None), getattr(ctrl, "site_id", None))


class VPNOrchestrationService:
    """Orchestration layer for site-to-site VPN tunnels."""

    def __init__(self, db: AsyncSession):
        self.db = db
        #: What the gateways said of the last push, done on every side, that somebody has to
        #: know or do (``_push_to_gateways``).
        self.push_notes = ""

    # ──────────────────────────────────────────────────────────────────────
    # Templates
    # ──────────────────────────────────────────────────────────────────────

    async def list_templates(
        self,
        org_id: UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[VPNTunnelTemplate], int]:
        """List tunnel templates for the organisation."""
        from sqlalchemy import func

        base = select(VPNTunnelTemplate).where(
            VPNTunnelTemplate.organization_id == org_id,
            VPNTunnelTemplate.deleted_at.is_(None),
        )
        total = (
            await self.db.execute(select(func.count()).select_from(base.subquery()))
        ).scalar() or 0

        q = base.order_by(VPNTunnelTemplate.created_at.desc()).offset(offset).limit(limit)
        result = await self.db.execute(q)
        return list(result.scalars().all()), total

    async def get_template(self, template_id: UUID, org_id: UUID) -> VPNTunnelTemplate | None:
        filters = [
            VPNTunnelTemplate.id == template_id,
            VPNTunnelTemplate.deleted_at.is_(None),
            VPNTunnelTemplate.organization_id == org_id,
        ]
        result = await self.db.execute(select(VPNTunnelTemplate).where(*filters))
        return result.scalar_one_or_none()

    async def create_template(
        self,
        org_id: UUID,
        data: dict[str, Any],
        *,
        created_by: UUID | None = None,
    ) -> VPNTunnelTemplate:
        template = VPNTunnelTemplate(
            organization_id=org_id,
            name=data["name"],
            vpn_type=data["vpn_type"],
            topology=data.get("topology", "point_to_point"),
            config_template=data.get("config_template", {}),
            default_subnets=data.get("default_subnets", []),
            mtu=data.get("mtu"),
            mss_clamp=data.get("mss_clamp"),
        )
        if created_by and hasattr(template, "created_by"):
            template.created_by = created_by
        self.db.add(template)
        await self.db.flush()
        return template

    # ──────────────────────────────────────────────────────────────────────
    # Tunnels
    # ──────────────────────────────────────────────────────────────────────

    async def list_tunnels(
        self,
        org_id: UUID,
        *,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[SiteToSiteTunnel], int]:
        """List site-to-site tunnels for the organisation.

        Site-grant scoping: a site-limited caller only
        sees tunnels touching one of their granted sites — never a tunnel between
        two sibling sites they lack a grant for. The per-tunnel action endpoints
        already gate via ``_assert_tunnel_sites``; this closes the matching gap on
        the ``GET /tunnels`` list. Reads the request-scoped contextvar (no-op for
        super_admin / org_admin / grant-less callers and in background context).
        """
        from sqlalchemy import and_, func

        from app.core.site_access import site_ids_for_request

        base = select(SiteToSiteTunnel).where(
            SiteToSiteTunnel.organization_id == org_id,
        )
        if status:
            base = base.where(SiteToSiteTunnel.status == status)

        granted_site_ids = site_ids_for_request()
        if granted_site_ids is not None:
            ids = list(granted_site_ids)
            # Both sites, as every endpoint of one tunnel requires: a caller granted
            # site A alone was listed an A-B tunnel with site B's ids, gateway and
            # status.
            base = base.where(
                and_(
                    SiteToSiteTunnel.site_a_id.in_(ids),
                    SiteToSiteTunnel.site_b_id.in_(ids),
                )
            )

        total = (
            await self.db.execute(select(func.count()).select_from(base.subquery()))
        ).scalar() or 0

        q = base.order_by(SiteToSiteTunnel.created_at.desc()).offset(offset).limit(limit)
        result = await self.db.execute(q)
        return list(result.scalars().all()), total

    async def get_tunnel(self, tunnel_id: UUID, org_id: UUID) -> SiteToSiteTunnel | None:
        filters = [
            SiteToSiteTunnel.id == tunnel_id,
            SiteToSiteTunnel.organization_id == org_id,
        ]
        result = await self.db.execute(select(SiteToSiteTunnel).where(*filters))
        return result.scalar_one_or_none()

    async def create_tunnel(
        self,
        org_id: UUID,
        template_id: UUID,
        site_a_id: UUID,
        site_b_id: UUID,
        *,
        gateway_a_device_id: UUID | None = None,
        gateway_b_device_id: UUID | None = None,
        created_by: UUID | None = None,
    ) -> SiteToSiteTunnel:
        """
        Create a single tunnel between two sites using a template.

        The template's ``config_template`` is copied into ``config_a`` and
        ``config_b`` as the starting configuration for each side.
        """
        if site_a_id == site_b_id:
            raise TunnelRefused("A tunnel needs two different sites")
        # Load the template to populate default config
        template = await self.get_template(template_id, org_id=org_id)
        if not template:
            raise TunnelRefused("Template not found")

        # Validate that both sites belong to the organization
        site_check_q = select(Site.id).where(
            Site.id.in_([site_a_id, site_b_id]),
            Site.organization_id == org_id,
            Site.deleted_at.is_(None),
        )
        site_result = await self.db.execute(site_check_q)
        found_site_ids = set(site_result.scalars().all())
        if site_a_id not in found_site_ids:
            raise TunnelRefused("Site A does not belong to this organisation")
        if site_b_id not in found_site_ids:
            raise TunnelRefused("Site B does not belong to this organisation")

        # Check for existing tunnel between these sites (either direction)
        from sqlalchemy import or_

        existing = await self.db.execute(
            select(SiteToSiteTunnel.id).where(
                SiteToSiteTunnel.organization_id == org_id,
                or_(
                    (SiteToSiteTunnel.site_a_id == site_a_id)
                    & (SiteToSiteTunnel.site_b_id == site_b_id),
                    (SiteToSiteTunnel.site_a_id == site_b_id)
                    & (SiteToSiteTunnel.site_b_id == site_a_id),
                ),
            )
        )
        if existing.scalar_one_or_none():
            raise TunnelRefused("A tunnel between these two sites already exists")

        # Validate gateway devices belong to the org and correct sites
        for gw_id, site_id_check in [
            (gateway_a_device_id, site_a_id),
            (gateway_b_device_id, site_b_id),
        ]:
            if gw_id:
                gw_check = await self.db.execute(
                    select(Device)
                    .options(selectinload(Device.controller))
                    .join(Site)
                    .where(
                        Device.id == gw_id,
                        Device.site_id == site_id_check,
                        Site.organization_id == org_id,
                        Device.deleted_at.is_(None),
                    )
                )
                gateway = gw_check.scalar_one_or_none()
                if gateway is None:
                    raise TunnelRefused(
                        "Gateway device not found or does not belong to the specified site"
                    )
                await self._refuse_a_gateway_without_tunnels(gateway, org_id)

        base_config = copy.deepcopy(template.config_template or {})
        # FreeSDN's own record of where a side was pushed, never a template's.
        base_config.pop(PUSHED_TO, None)
        # What a push writes: a side without a type is pushed as WireGuard
        # (``pushed_vpn_type``), and only the template says that it is not.
        base_config["vpn_type"] = template.vpn_type

        fields: dict[str, Any] = {
            "organization_id": org_id,
            "template_id": template_id,
            "site_a_id": site_a_id,
            "site_b_id": site_b_id,
            "gateway_a_device_id": gateway_a_device_id,
            "gateway_b_device_id": gateway_b_device_id,
            "status": "pending",
            "config_a": {**base_config, "role": "site_a"},
            "config_b": {**base_config, "role": "site_b"},
        }
        if created_by and hasattr(SiteToSiteTunnel, "created_by"):
            fields["created_by"] = created_by
        tunnel = SiteToSiteTunnel(**fields)

        if (gateway_a_device_id or gateway_b_device_id) and not _awaits_keys(
            template.vpn_type, tunnel
        ):
            # A gateway is written next: the record is committed first, in a
            # transaction of its own (as the staging ledger's rows are), so a request
            # that stops after a side took its config leaves the tunnel to find, check
            # and remove. Rolled back with the request, it was lost while the side
            # kept the tunnel (the ledger alone has no teardown).
            from app.services.device_writes import ledger_session

            tunnel_id = uuid4()
            async with ledger_session(self.db) as own:
                own.add(SiteToSiteTunnel(id=tunnel_id, **fields))
                await own.commit()
            # Held (``FOR UPDATE``, as a teardown, a reprovision and a one-side push
            # hold it) until the request commits: committed, the tunnel can be found,
            # and a teardown that took it now removed nothing and deleted the record
            # while this push went on.
            tunnel = (
                await self.db.execute(
                    select(SiteToSiteTunnel)
                    .where(SiteToSiteTunnel.id == tunnel_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).scalar_one()
        else:
            self.db.add(tunnel)
            await self.db.flush()

        logger.info(
            "Created S2S tunnel %s between sites %s <-> %s (template %s)",
            tunnel.id,
            site_a_id,
            site_b_id,
            template_id,
        )

        # A WireGuard tunnel gets its keys after it is created: nothing to push yet.
        has_gateway = bool(tunnel.gateway_a_device_id or tunnel.gateway_b_device_id)
        if has_gateway and _awaits_keys(template.vpn_type, tunnel):
            tunnel.error_message = AWAITS_KEYS
            return tunnel

        # Push each side's config to its gateway. A tunnel with no gateway stays
        # "pending": nothing was pushed, so it is not active and not broken.
        if await self._push_to_gateways(tunnel):
            tunnel.status = "active"
            tunnel.provisioned_at = datetime.now(UTC)
        elif tunnel.gateway_a_device_id or tunnel.gateway_b_device_id:
            tunnel.status = "error"

        return tunnel

    async def _refuse_a_gateway_without_tunnels(self, device: Device, org_id: UUID) -> None:
        """Refuse a gateway of a type FreeSDN pushes no tunnel to (OpenWrt), before anything
        is saved: only the push said so, and a tunnel's gateway cannot be changed (E1704).
        One whose type is not known now is left to the push."""
        from types import SimpleNamespace

        from app.services.device_writes import those_that_take

        kind = (await self.side_hardware(device, org_id) or "").partition("|")[0]
        if kind and not those_that_take([SimpleNamespace(controller_type=kind)], "push_vpn_config"):
            raise TunnelRefused(
                f"{device.name}: a {kind} gateway cannot receive a site-to-site tunnel from "
                "FreeSDN. Create the tunnel to that site on its own, without its gateway, and "
                "set that side up on the gateway itself"
            )

    async def side_controller(
        self, device: Device | None, org_id: UUID, *, hold: bool = False
    ) -> Controller | None:
        """The controller a tunnel side goes through: the device's own, or for the
        device FreeSDN keeps for a firewall gateway (``gateway:<id>``, synced from the
        gateway, with no controller of its own) the controller row paired with that
        gateway, paired now when no staged change has paired it yet. ``None`` when the
        device or its gateway is gone, or the gateway belongs to no site.

        The push and the removal took ``device.controller`` only, so a gateway's own
        device was refused as "no longer registered", and a gateway that had never
        taken a staged change (the lab OPNsense, 2026-12-09) had no device a tunnel
        could use.

        A paired row is a copy of its gateway, made from a read of it: a pairing made
        from a read older than an edit of the gateway (the edit found no row to bring
        in step) points at the old hardware, so one that does not match its gateway is
        not used. With ``hold`` the gateway and controller rows are read again and held
        (``FOR SHARE``) until the request commits: an edit waits, and one made before
        is seen.
        """
        if device is None or getattr(device, "deleted_at", None) is not None:
            return None
        if device.controller is not None:
            # A deleted controller is never written to (the device row keeps it).
            if getattr(device.controller, "deleted_at", None):
                return None
            own = await self._held(device.controller) if hold else device.controller
            if own is None or getattr(device, "site_id", None) != own.site_id:
                # A device kept under a gateway's paired controller (a copy discovered
                # before, which a tunnel may name) has its site moved with the next
                # device sync, the controller at once: until they agree, the site a
                # change's grant was checked for may not be where it is written.
                return None
            return own
        prefix, _, raw_id = (getattr(device, "external_id", None) or "").partition(":")
        if prefix != "gateway":
            return None
        try:
            gateway_id = UUID(raw_id)
        except ValueError:
            return None
        from app.models.core import Controller
        from app.modules.firewall.models import GatewayConnection
        from app.modules.firewall.paired_controller import paired_controller

        query = (
            select(GatewayConnection)
            .where(
                GatewayConnection.id == gateway_id,
                GatewayConnection.org_id == org_id,
                GatewayConnection.deleted_at.is_(None),
            )
            .execution_options(populate_existing=True)
        )
        row = await self.db.get(Controller, gateway_id)
        if hold and row is not None:
            # Before its gateway, as a save of the gateway and a restore take them (E1809).
            await self._held(row)
        if hold or row is None or row.deleted_at is not None:
            # Held (``FOR SHARE``) until the request commits: a pairing made now copies
            # the gateway as it stands, and an edit waits, then brings it in step.
            query = query.with_for_update(read=True)
        gw = (await self.db.execute(query)).scalar_one_or_none()
        if gw is None:
            return None
        ctrl = await paired_controller(self.db, gw)
        if ctrl is not None and hold:
            ctrl = await self._held(ctrl)
        if ctrl is not None and side_identity(ctrl) != gateway_identity(gw):
            return None
        if ctrl is not None and not (
            getattr(device, "site_id", None) == gw.site_id == ctrl.site_id
        ):
            # A move of the gateway reaches its paired controller at once, and the
            # device FreeSDN keeps for it with the next device sync. Until the three
            # agree, the site a change's grant is checked for (the device's) may not be
            # where the gateway is.
            return None
        return ctrl

    async def other_side_identity(self, tunnel: SiteToSiteTunnel, side: str) -> str | None:
        """The hardware the side of ``tunnel`` other than ``side`` resolves to now; None
        without a gateway there or one FreeSDN can resolve."""
        other_id = tunnel.gateway_b_device_id if side == "a" else tunnel.gateway_a_device_id
        if other_id is None:
            return None
        other = (
            await self.db.execute(
                select(Device)
                .options(selectinload(Device.controller))
                .where(Device.id == other_id, Device.deleted_at.is_(None))
            )
        ).scalar_one_or_none()
        return await self.side_hardware(other, tunnel.organization_id)

    async def side_hardware(self, device: Device | None, org_id: UUID) -> str | None:
        """The hardware a side resolves to now (``side_identity``), without pairing
        anything: the device's own controller, or a gateway as it stands (read again and
        held until the request commits). None without one."""
        if device is None or getattr(device, "deleted_at", None) is not None:
            return None
        if device.controller is not None:
            if getattr(device.controller, "deleted_at", None):
                return None
            return side_identity(device.controller)
        prefix, _, raw_id = (getattr(device, "external_id", None) or "").partition(":")
        if prefix != "gateway":
            return None
        try:
            gateway_id = UUID(raw_id)
        except ValueError:
            return None
        from app.modules.firewall.models import GatewayConnection

        gw = (
            await self.db.execute(
                select(GatewayConnection)
                .where(
                    GatewayConnection.id == gateway_id,
                    GatewayConnection.org_id == org_id,
                    GatewayConnection.deleted_at.is_(None),
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        return gateway_identity(gw) if gw is not None else None

    async def provisioned(self, tunnel: SiteToSiteTunnel) -> bool:
        """Both sides are on their gateways as far as FreeSDN knows: pushed
        (``provisioned_at``), and no write of a side may have reached a gateway since.
        A push that completes sets ``provisioned_at`` after its writes; any later one
        (a removal, a push that stopped or was refused on the other side, as it
        replaces the side it finds, or the compensation that undid it) leaves its
        ledger rows, committed before the gateway was contacted, whether or not the
        request lived to record anything on the tunnel."""
        if tunnel.provisioned_at is None:
            return False
        from app.models.staging import AdapterPendingChange

        removal = await self.db.scalar(
            select(AdapterPendingChange.id)
            .where(
                AdapterPendingChange.feature.in_(SIDE_WRITE_FEATURES),
                AdapterPendingChange.target_id == str(tunnel.id),
                _may_have_reached(AdapterPendingChange),
                AdapterPendingChange.created_at >= tunnel.provisioned_at,
            )
            .limit(1)
        )
        return removal is None

    async def _held(self, ctrl: Controller) -> Controller | None:
        """``ctrl`` read again and held (``FOR SHARE``) until the request commits;
        None once deleted."""
        return (
            await self.db.execute(
                select(Controller)
                .where(Controller.id == ctrl.id, Controller.deleted_at.is_(None))
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()

    def _gateway_adapter(self, device: Device, ctrl: Controller | None = None) -> Any:
        """The adapter for a tunnel side: ``ctrl`` (``side_controller``), else the
        device's own controller."""
        from app.services.adapter_factory import get_adapter

        ctrl = ctrl or device.controller
        return get_adapter(
            ctrl.controller_type,
            host=ctrl.host,
            username=_safe_decrypt(ctrl.username),
            password=_safe_decrypt(ctrl.password),
            port=ctrl.port,
            ssl=ctrl.use_ssl,
            verify_ssl=ctrl.verify_ssl,
        )

    async def _may_cut_off(
        self,
        adapter: Any,
        ctrl: Any,
        tunnel_id: str,
        *,
        confirmed: bool,
        push: _Push | None = None,
    ) -> list[str]:
        """What a push of the tunnel, or without ``push`` its removal, may do to FreeSDN's own
        connection to a MikroTik gateway of it, which may come in by the tunnel; an
        ``HTTPException`` when it surely ends it. No other vendor's gateway is looked at.

        A push changes a side in place. With other keys on one side the tunnel is down until
        the other one has them too, and what gives them to it would not arrive any more
        (E258). With the keys it has, it should come back: a question (E691), and another
        one when what the push changes on this side may keep FreeSDN out after that. A push
        that changes nothing asks nothing."""
        from fastapi import HTTPException

        from app.adapters.mikrotik.adapter import MikroTikAdapter
        from app.services.adapter_mikrotik_reach import (
            CutOffError,
            TunnelRows,
            what_writing_could_cut,
        )

        if not isinstance(adapter, MikroTikAdapter):
            return []
        async with adapter:
            client = adapter._api
            judged = partial(what_writing_could_cut, self.db, client, confirmed=confirmed)
            rows = await TunnelRows.read(client, ctrl.id, side_name(tunnel_id))
            if push is None:
                return await judged(rows.ends())
            keeps_keys = rows.has_keys(*push.keys)
            edits = [] if push.side is None else rows.edits(push.side)
            new_keys = edits is None or (push.side is not None and not keeps_keys)
            if not new_keys and (lasting := await judged(edits or [])):
                return lasting  # the tunnel's return would not answer this one
            doubts: list[str] = []
            refused = None
            if new_keys or push.other_changes is not None:
                try:
                    own = push.keys[1]
                    doubts = await judged(rows.ends() if edits is None else rows.touched(own))
                except HTTPException as exc:
                    refused = exc
            if (doubts or refused) and not new_keys and push.other_changes is not None:
                if not await push.other_changes():
                    doubts, refused = [], None
            if isinstance(refused, CutOffError):
                if not keeps_keys:
                    raise CutOffError(refused.way, "new keys for the tunnel")
                if not confirmed:
                    again = "the tunnel keeps its keys, so it should come back"
                    if push.other_changes is not None:
                        # The other gateway's side is not judged here.
                        again += (
                            ", unless FreeSDN's way in needs something set by hand on the "
                            "other gateway, which the push sets back"
                        )
                    doubts = [f"{refused.way}; {again}"]
            elif refused is not None and not (keeps_keys and confirmed):
                raise refused  # confirmed, a tunnel that comes back need not be read (E692)
            if doubts or not new_keys:
                return doubts
            return await judged(edits or [])

    async def _may_lose(
        self, adapter: Any, config: dict[str, Any] | None, tunnel_id: str
    ) -> str | None:
        """What a push of a side's ``config`` may lose of what was set by hand on its
        pfSense (E1574); None: nothing, or the push is refused. Every other gateway changes
        a side without losing any."""
        from app.adapters.pfsense.adapter import PfSenseAdapter
        from app.adapters.wireguard_in_place import OwnSideError

        side = _pushed_side(config, tunnel_id)
        if side is None or not isinstance(adapter, PfSenseAdapter):
            return None
        try:
            async with adapter:
                return await adapter.lost_when_pushed(side)
        except OwnSideError:
            return None

    async def _side_changes(
        self, router: tuple[Device, Controller] | None, side: TunnelSide | None, tunnel_id: str
    ) -> bool:
        """Whether a push of ``side`` changes anything on its gateway. ``router``: that
        gateway when it is a MikroTik; any other vendor's side is replaced, and what is not
        read may change."""
        from app.adapters.mikrotik.wireguard import OwnPeerError
        from app.services.adapter_mikrotik_reach import TunnelRows

        if router is None:
            return True
        if side is None:
            return False
        try:
            adapter = self._gateway_adapter(*router)
            async with adapter:
                rows = await TunnelRows.read(adapter._api, router[1].id, side_name(tunnel_id))
                return rows.edits(side) != []
        except OwnPeerError:
            return False  # its push is refused
        except Exception as exc:  # noqa: BLE001 - unread is not "it does not"
            logger.warning(
                "What a push of tunnel %s changes was not read (%s)", tunnel_id, failure_name(exc)
            )
            return True

    async def cut_off_by(
        self,
        adapter: Any,
        ctrl: Any,
        tunnel_id: str,
        *,
        confirmed: bool,
        pushed: dict[str, Any] | None = None,
    ) -> str | None:
        """:meth:`_may_cut_off` for a side about to be written, with the router's turn held:
        why it is not, or None. ``pushed``: the side's config, for a push; what that may
        lose on a pfSense is looked for as well (:meth:`_may_lose`)."""
        from fastapi import HTTPException

        from app.adapters.mikrotik.wireguard import OwnPeerError
        from app.services.adapter_mikrotik_reach import in_one_text

        push = None
        if pushed is not None:
            side = _pushed_side(pushed, tunnel_id)
            if side is None:
                return None  # the push says why it writes nothing
            push = _Push((side.peer_public_key, side.public_key), side)
            if not confirmed:
                try:
                    lost = await self._may_lose(adapter, pushed, tunnel_id)
                except Exception as exc:  # noqa: BLE001 - unread is not "it does not"
                    return (
                        "the firewall's WireGuard tunnels could not be read "
                        f"({failure_name(exc)}), so FreeSDN cannot tell what a push would lose "
                        "there; nothing was sent"
                    )
                if lost:
                    return JudgedText(
                        f"{lost}. FreeSDN did not see that when it looked first; nothing was sent"
                    )
        try:
            doubts = await self._may_cut_off(
                adapter, ctrl, tunnel_id, confirmed=confirmed, push=push
            )
        except HTTPException as exc:
            return str(exc.detail)
        except OwnPeerError:
            return None  # so does this one
        except Exception as exc:  # noqa: BLE001 - unread is not "it does not"
            return (
                f"the router's WireGuard tunnels could not be read ({failure_name(exc)}), so "
                "FreeSDN cannot tell whether it comes in by this one; nothing was sent"
            )
        if not doubts:
            return None
        return JudgedText(
            f"this could cut FreeSDN off from the router: {in_one_text(doubts)}. That was not "
            "so when FreeSDN looked first; nothing was sent"
        )

    async def ask_before_cutting_off(
        self,
        tunnel: SiteToSiteTunnel,
        *,
        confirmed: bool,
        push: bool,
        only: str | None = None,
    ) -> None:
        """Before a push or a removal of the tunnel: refuse (409) what surely cuts FreeSDN
        off from the MikroTik of a side, and ask (409, answered by ``confirmed=true``) about
        what may. Both sides are looked at, whichever is written: FreeSDN may reach the one
        gateway through the tunnel that ends on the other. One that does not answer is asked
        about as well (E686): left out, FreeSDN could lose it without a word. Once that is
        confirmed, the change's own preflight says what a side it writes needs.

        The same question names what the push may lose on a pfSense (:meth:`_may_lose`): one
        answer is for all of it. A pfSense that does not answer is not asked about; the push
        looks again before it writes (:meth:`cut_off_by`).

        ``only``: the one side that is pushed. The other one is left as it is there."""
        from fastapi import HTTPException

        from app.adapters.mikrotik.wireguard import OwnPeerError
        from app.services.adapter_mikrotik_reach import NotAnsweredError, in_one_text
        from app.services.adapter_preflight_common import confirmation_required
        from app.services.adapter_staging import AdapterStagingService

        if await AdapterStagingService(self.db).read_only_now():
            return  # refused for that, and nothing is written
        first = "a push changes the tunnel. " if push else ""
        asked: list[str] = []
        # Each side has the other's public key.
        theirs = {
            "a": (tunnel.config_a or {}).get("peer_public_key"),
            "b": (tunnel.config_b or {}).get("peer_public_key"),
        }
        configs = {"a": tunnel.config_a, "b": tunnel.config_b}
        gateways = {"a": tunnel.gateway_a_device_id, "b": tunnel.gateway_b_device_id}
        written = {s for s, gw in gateways.items() if push and gw and only in (None, s)}
        tunnel_id = str(tunnel.id)
        routers: dict[str, tuple[Device, Controller]] = {}
        for side, gw_id in gateways.items():
            if not gw_id:
                continue
            device = (
                await self.db.execute(
                    select(Device)
                    .options(selectinload(Device.controller))
                    .where(Device.id == gw_id, Device.deleted_at.is_(None))
                )
            ).scalar_one_or_none()
            ctrl = await self.side_controller(device, tunnel.organization_id)
            if device is None or ctrl is None:
                continue
            if str(ctrl.controller_type) == "mikrotik":
                routers[side] = device, ctrl
            elif str(ctrl.controller_type) == "pfsense" and side in written and not confirmed:
                try:
                    firewall = self._gateway_adapter(device, ctrl)
                    if lost := await self._may_lose(firewall, configs[side], tunnel_id):
                        asked.append(f"Side {side}: {lost}")
                except Exception as exc:  # noqa: BLE001 - the push looks again
                    logger.warning(
                        "Side %s of tunnel %s not read before a push (%s)",
                        side,
                        tunnel.id,
                        failure_name(exc),
                    )
        for side, (device, ctrl) in routers.items():
            left_alone = only not in (None, side)
            other = "a" if side == "b" else "b"
            changes = partial(
                self._side_changes,
                routers.get(other),
                _pushed_side(configs[other], tunnel_id) if other in written else None,
                tunnel_id,
            )
            pushed = _Push(
                keys=(theirs[side], theirs[other]),
                side=_pushed_side(configs[side], tunnel_id) if side in written else None,
                other_changes=changes if other in written else None,
            )
            try:
                adapter = self._gateway_adapter(device, ctrl)
                doubts = await self._may_cut_off(
                    adapter, ctrl, tunnel_id, confirmed=confirmed, push=pushed if push else None
                )
            except OwnPeerError as exc:
                # Refused by the push too, but then the other side is written already.
                reason = reply_text(exception_text(exc))
                raise HTTPException(409, detail=JudgedText(f"Side {side}: {reason}")) from None
            except HTTPException as exc:
                if left_alone and isinstance(exc, NotAnsweredError):
                    continue  # asked about, as one that does not answer at all
                reason = reply_text(str(exc.detail))
                raise HTTPException(
                    409, detail=JudgedText(f"Side {side}: {first}{reason}")
                ) from None
            except Exception as exc:  # noqa: BLE001 - unread is not "it does not"
                logger.warning(
                    "Side %s of tunnel %s not read before a change (%s)",
                    side,
                    tunnel.id,
                    failure_name(exc),
                )
                if confirmed:
                    continue
                doubts = [
                    f"FreeSDN could not read that router ({failure_name(exc)}), so it cannot "
                    "tell whether it reaches it through this tunnel"
                ]
            if doubts:
                asked.append(
                    f"This could cut FreeSDN off from the router of side {side}: "
                    f"{first}{in_one_text(doubts)}"
                )
        if asked:
            raise confirmation_required(
                JudgedText(
                    f"{'. '.join(asked)}. Nothing was changed; send it again with "
                    "confirmed=true to proceed"
                ),
                confirm_with="confirmed",
            )

    async def _push_to_gateways(self, tunnel: SiteToSiteTunnel, *, confirmed: bool = False) -> bool:
        """Push the tunnel to both gateways as ONE change group.

        True only when every assigned side accepted it. Create and reprovision
        both use this, so neither can mark a tunnel active on a push nobody
        confirmed. Every failure reason is written to ``tunnel.error_message``.

        The two sides are one staged change group (a ledger row per gateway).
        Every side is preflighted before either is pushed: the gateway and its
        controller must still be registered, its adapter must be able to
        receive a tunnel (only OPNsense can today), and it must answer. A
        refused preflight on either side pushes nothing, so a tunnel can no
        longer end up configured on one gateway because the other could never
        take it. If a push then fails, the side already pushed is removed again
        where its adapter can do that, and the result says so.

        ``confirmed``: the operator accepts that a push may cut FreeSDN off from a router, or
        lose a key set by hand (:meth:`ask_before_cutting_off`, which asks before this).
        """
        from app.services.adapter_staging import GroupMember
        from app.services.device_writes import (
            apply_group_through_staging,
            request_actor_id,
            yes_answers,
        )
        from app.services.vpn_key_exchange import OTHER_SIDE_LEFT_HERE

        sides = [
            (side, gw_id, config_dict or {})
            for side, gw_id, config_dict in (
                ("a", tunnel.gateway_a_device_id, tunnel.config_a),
                ("b", tunnel.gateway_b_device_id, tunnel.config_b),
            )
            if gw_id
        ]
        if not sides:
            tunnel.error_message = "No gateway is assigned, so nothing was pushed to a device."
            return False
        # An earlier write to a side whose outcome is not settled may still be made
        # after this push: it would remove or replace the side this push makes while
        # the tunnel is marked active. Nothing is pushed until it is settled.
        unsettled = await self.unsettled_sides(tunnel)
        held = [side for side, _gw_id, _config in sides if side in unsettled or None in unsettled]
        if held:
            tunnel.error_message = (
                "; ".join(unsettled_write_reason(side) for side in held)
                + "; nothing was pushed to either gateway"
            )[:500]
            return False

        dev_result = await self.db.execute(
            select(Device)
            .options(selectinload(Device.controller))
            .where(
                Device.id.in_([gw_id for _, gw_id, _ in sides]),
                Device.deleted_at.is_(None),
            )
        )
        devices_by_id = {dev.id: dev for dev in dev_result.scalars().all()}
        tunnel_id = str(tunnel.id)
        members: list[GroupMember] = []
        #: What a gateway says of a side it put back, and what somebody has to know or do
        #: about one it took, by its member's key.
        undone: dict[str, str] = {}
        notes: dict[str, str] = {}
        self.push_notes = ""
        identities: dict[str, str | None] = {}
        planned: list[tuple[str, Any, dict[str, Any], Any, Any]] = []
        for side, gw_id, config_dict in sides:
            device = devices_by_id.get(gw_id)
            ctrl = await self.side_controller(device, tunnel.organization_id)
            identities[f"Side {side}"] = side_identity(ctrl)
            planned.append((side, gw_id, config_dict, device, ctrl))
        # Two gateway records on one box: both sides carry the tunnel's name, so the
        # second would replace the first and both would answer success.
        known = [identity for identity in identities.values() if identity]
        same_hardware = len(known) != len(set(known))
        held_gateways = await self.gateways_held_by_others(
            tunnel,
            [
                (gateway_key(device, ctrl), identities[f"Side {side}"])
                for side, _gw, _config, device, ctrl in planned
            ],
        )
        # The other side pushed to this side's hardware before its gateway was pointed
        # elsewhere (or has a write there not settled): both carry the tunnel's name, so
        # this side's push replaced it, and a failure after undid this side alone.
        # Checked again right before each push.
        left_by_other = {
            side: await self.other_side_left_on(tunnel, side, identities[f"Side {side}"])
            for side, _gw, _config, _device, _ctrl in planned
        }
        for side, _gw_id, config_dict, device, ctrl in planned:
            identity = identities[f"Side {side}"]
            adapter = None
            build_error: str | None = None
            if device is not None and ctrl is not None:
                try:
                    adapter = self._gateway_adapter(device, ctrl)
                except Exception as exc:  # noqa: BLE001 - reported by the preflight
                    build_error = failure_name(exc)

            async def _preflight(
                ctrl: Controller | None = ctrl,
                adapter: Any = adapter,
                build_error: str | None = build_error,
                same_hardware: bool = same_hardware,
                held: bool = ctrl is not None and gateway_key(device, ctrl) in held_gateways,
                left: bool = left_by_other[side],
                moved: bool = device is not None and not at_its_site(tunnel, side, device),
                device: Any = device,
            ) -> str | None:
                if moved:
                    return MOVED_FROM_ITS_SITE + ", so nothing was pushed"
                if held:
                    return HELD_BY_ANOTHER_TUNNEL + ", so nothing was pushed"
                if left:
                    return OTHER_SIDE_LEFT_HERE + ", so nothing was pushed"
                if ctrl is None:
                    return (
                        "the gateway or its controller is no longer registered, its "
                        "firewall gateway belongs to no site, or the gateway was moved and "
                        "its device has not caught up yet (the device sync), so nothing "
                        "was pushed"
                    )
                if same_hardware:
                    return (
                        "both sides of the tunnel resolve to the same gateway hardware "
                        "(one would replace the other), so nothing was pushed"
                    )
                if adapter is None:
                    return f"its controller could not be reached ({build_error})"
                if not _implements(adapter, "push_vpn_config"):
                    return (
                        f"a {ctrl.controller_type} gateway cannot receive a "
                        "site-to-site tunnel from FreeSDN"
                    )
                try:
                    async with adapter:
                        pass
                except Exception as exc:  # noqa: BLE001 - the reason is the answer
                    return f"the gateway did not answer ({failure_name(exc)})"
                waits = await self._rules_wait_there(tunnel, device, ctrl, adapter)
                return f"{waits}, so nothing was pushed" if waits else None

            sites = side_sites(device, ctrl)

            async def _push(
                adapter: Any = adapter,
                device: Any = device,
                ctrl: Any = ctrl,
                config: Any = config_dict,
                identity: str | None = identity,
                sites: tuple[Any, Any] = sites,
                side: str = side,
            ) -> Any:
                moved = await self._side_moved(device.id, tunnel.organization_id, identity, sites)
                if moved:
                    return AdapterResult.fail(moved)
                if await self.other_side_left_on(tunnel, side, identity):
                    return AdapterResult.fail(f"{OTHER_SIDE_LEFT_HERE}, so nothing was pushed")
                cut = await self.cut_off_by(
                    adapter, ctrl, tunnel_id, confirmed=confirmed, pushed=config
                )
                if cut:
                    return AdapterResult.fail(cut)
                held = await self.held_when_written(tunnel, device, ctrl, identity, adapter)
                if held:
                    return AdapterResult.fail(f"{held}, so nothing was pushed")
                # The tunnel's id goes with the config: the gateway marks what it
                # makes with it, so remove_vpn_config (delete, undo) finds it again.
                async with adapter:
                    answer = await adapter.push_vpn_config(
                        device.mac_address, push_payload(config, tunnel_id)
                    )
                    notes[f"Side {side}"] = to_act_on(answer.message)
                    return await self.once_looked_after(device, ctrl, adapter, answer)

            async def _undo(
                _result: Any,
                adapter: Any = adapter,
                device: Any = device,
                ctrl: Any = ctrl,
                config: Any = config_dict,
                identity: str | None = identity,
                sites: tuple[Any, Any] = sites,
                key: str = f"Side {side}",
            ) -> Any:
                from app.adapters.wireguard_link import is_tunnel_side, pushed_vpn_type

                moved = await self._side_moved(device.id, tunnel.organization_id, identity, sites)
                if moved:
                    return AdapterResult.fail(moved)
                service = pushed_vpn_type(config)
                # A side that was there before the push gets its values back: by name, the
                # undo removed one that worked (E762, E1065). Only a side in FreeSDN's own
                # shape is changed in place: OPNsense makes a template's sections new.
                puts_back = (
                    service == "wireguard"
                    and is_tunnel_side(config)
                    and _implements(adapter, "undo_vpn_push")
                )
                if not puts_back or adapter.undo_ends_the_side(tunnel_id):
                    cut = await self.cut_off_by(adapter, ctrl, tunnel_id, confirmed=True)
                    if cut:
                        return AdapterResult.fail(cut)
                # The undo applies the service too: another tunnel's write left there
                # meanwhile, unsettled, would go live with it.
                held = await self.held_when_written(
                    tunnel, device, ctrl, identity, adapter, undoes=True
                )
                if held:
                    return AdapterResult.fail(f"{held}, so the side was not undone")
                async with adapter:
                    if puts_back:
                        answer = await adapter.undo_vpn_push(device.mac_address, tunnel_id)
                        undone[key] = answer.message or ""
                        return await self.once_looked_after(device, ctrl, adapter, answer)
                    # Only the service this push wrote (the
                    # undo of a WireGuard push applied an OpenVPN instance still running
                    # by the tunnel's name). With nothing of the side saved, the gateway
                    # applies only what runs the side by its name, or by the id this
                    # push's answer gave it (``made``); a running state it cannot tell
                    # keeps the undo unsettled (``AdapterBase.remove_vpn_config``).
                    answer = await adapter.remove_vpn_config(
                        device.mac_address,
                        tunnel_id,
                        *_removal_service(adapter, service),
                        **_removal_made(adapter, _pushed_ids(_result), vpn_type=service),
                    )
                    return await self.once_looked_after(device, ctrl, adapter, answer)

            can_undo = adapter is not None and _implements(adapter, "remove_vpn_config")
            member = GroupMember(
                key=f"Side {side}",
                organization_id=tunnel.organization_id,
                controller_id=getattr(device, "controller_id", None) or getattr(ctrl, "id", None),
                site_id=getattr(device, "site_id", None),
                feature="vpn.s2s.push",
                operation="update",
                target_id=tunnel_id,
                # ``destination``: the hardware this side goes to, committed with the
                # group's plan before any side is written. A teardown reads it, so a
                # side made before the request stopped is not looked for elsewhere.
                payload={
                    "tunnel_id": tunnel_id,
                    "side": side,
                    "config": config_dict,
                    "destination": identity,
                },
                own_payload=yes_answers(confirmed=confirmed),
                perform=_push,
                preflight=_preflight,
                compensate=_undo,
            )
            if not can_undo:
                member.compensate = None
            members.append(member)

        try:
            outcome = await apply_group_through_staging(
                self.db,
                members,
                # The tunnel routes have never taken a force flag; unchanged.
                force=True,
                actor_id=request_actor_id(),
                notes=f"site-to-site tunnel {tunnel.id}",
            )
        except Exception as exc:
            from fastapi import HTTPException

            if not isinstance(exc, HTTPException):
                # Stopped part way: any side may have been pushed.
                self._mark_pushed_sides(tunnel, [m.key for m in members], identities)
            tunnel.error_message = (
                reply_text(str(exc.detail) if isinstance(exc, HTTPException) else failure_name(exc))
            )[:500]
            return False

        # The hardware each side may now hold the tunnel on: a teardown removes it
        # there, and refuses when the gateway has been pointed elsewhere since.
        self._mark_pushed_sides(
            tunnel,
            [m.key for m in outcome.members if m.status in ("applied", "reconciliation_required")],
            identities,
        )
        if outcome.applied:
            tunnel.error_message = None
            for member in outcome.members:
                logger.info("VPN config pushed to gateway (%s)", member.key)
            self.push_notes = ". ".join(
                f"{member.key}: {notes[member.key]}"
                for member in outcome.members
                if notes.get(member.key)
            )
            return True
        failures = []
        for member in outcome.members:
            if member.status == "applied" and not member.reason:
                continue
            # A side kept because the other's outcome is unknown says so too, and one put
            # back what somebody has to set on it again (E1065).
            said = (undone if member.status == "compensated" else notes).get(member.key)
            why = reply_text(member.reason or member.status)
            failures.append(f"{member.key}: {why}" + (f" ({reply_text(said)})" if said else ""))
        if outcome.preflight_refused:
            failures.append("nothing was pushed to either gateway")
        # Not judged again as a whole: "Side b:" after what side a says of a preshared key
        # hid what both sides have (E1619).
        tunnel.error_message = JudgedText("; ".join(failures))
        return False

    async def create_mesh(
        self,
        org_id: UUID,
        template_id: UUID,
        site_ids: list[UUID],
        *,
        created_by: UUID | None = None,
    ) -> list[SiteToSiteTunnel]:
        """
        Create full-mesh tunnels among all provided sites.

        For N sites this produces N*(N-1)/2 tunnels.
        Existing tunnels between any pair are skipped.

        Each tunnel takes its sites' gateways (``_site_gateways``) and goes through
        ``create_tunnel``, as one made by hand would. The mesh made bare records: no
        gateway on either side, nothing pushed, and no way to set a gateway later, so a
        mesh tunnel's push answered "No gateway device assigned" for good (lab,
        2026-12-10). A site with more than one gateway is refused (which one is the
        admin's choice); a site with none gets a side without a gateway.
        """
        site_ids = list(dict.fromkeys(site_ids))  # a site named twice is one site
        if len(site_ids) < 2:
            raise TunnelRefused("At least 2 sites are required for a mesh")

        # Pre-fetch template once to avoid re-querying per tunnel
        template = await self.get_template(template_id, org_id=org_id)
        if not template:
            raise TunnelRefused("Template not found")

        # Validate that all sites belong to the organization
        site_check_q = select(Site.id).where(
            Site.id.in_(site_ids),
            Site.organization_id == org_id,
            Site.deleted_at.is_(None),
        )
        site_result = await self.db.execute(site_check_q)
        found_site_ids = set(site_result.scalars().all())
        missing_sites = set(site_ids) - found_site_ids
        if missing_sites:
            raise TunnelRefused("One or more sites do not belong to this organisation")

        gateways = await self._site_gateways(site_ids)
        crowded = {site: rows for site, rows in gateways.items() if len(rows) > 1}
        if crowded:
            parts = []
            for site, rows in crowded.items():
                listed = ", ".join(name for _, name in rows)
                parts.append(f"{await self._site_name(site)}: {listed}")
            names = "; ".join(sorted(parts))
            raise TunnelRefused(
                "A mesh takes each site's gateway, and these sites have more than one "
                f"({names}): create their tunnels one at a time and choose the gateway"
            )

        # Before the first tunnel is made: one with a pushed gateway is kept on its own.
        chosen = [device_id for rows in gateways.values() for device_id, _name in rows]
        found = await self.db.execute(
            select(Device)
            .options(selectinload(Device.controller))
            .where(Device.id.in_(chosen), Device.deleted_at.is_(None))
        )
        for device in found.scalars().all():
            await self._refuse_a_gateway_without_tunnels(device, org_id)

        # Pre-fetch all existing tunnels for this org to avoid N+1 queries
        existing_q = (
            select(SiteToSiteTunnel.site_a_id, SiteToSiteTunnel.site_b_id)
            .where(SiteToSiteTunnel.organization_id == org_id)
            .with_for_update()
        )
        existing_result = await self.db.execute(existing_q)
        existing_pairs: set[frozenset[UUID]] = set()
        for row in existing_result.all():
            existing_pairs.add(frozenset([row[0], row[1]]))

        tunnels: list[SiteToSiteTunnel] = []
        for a, b in itertools.combinations(site_ids, 2):
            pair = frozenset([a, b])
            if pair in existing_pairs:
                logger.info("Tunnel between %s and %s already exists, skipping", a, b)
                continue

            tunnel = await self.create_tunnel(
                org_id,
                template_id,
                a,
                b,
                gateway_a_device_id=next(iter(gateways.get(a, [])), (None, ""))[0],
                gateway_b_device_id=next(iter(gateways.get(b, [])), (None, ""))[0],
                created_by=created_by,
            )
            tunnels.append(tunnel)
            existing_pairs.add(pair)

        logger.info(
            "Created %d mesh tunnels for %d sites (template %s)",
            len(tunnels),
            len(site_ids),
            template_id,
        )
        return tunnels

    async def _site_gateways(self, site_ids: list[UUID]) -> dict[UUID, list[tuple[UUID, str]]]:
        """Each site's gateways: the devices FreeSDN keeps for the firewall gateways at
        the site (``gateway:<id>``), as (device id, name). The caller has checked that
        every site is the organization's (``create_mesh``)."""
        rows = await self.db.execute(
            select(Device.id, Device.name, Device.site_id)
            .where(
                Device.site_id.in_(site_ids),
                Device.deleted_at.is_(None),
                Device.external_id.like("gateway:%"),
            )
            .order_by(Device.name, Device.id)
        )
        found: dict[UUID, list[tuple[UUID, str]]] = {}
        for device_id, name, site_id in rows.all():
            found.setdefault(site_id, []).append((device_id, name or str(device_id)))
        return found

    async def _site_name(self, site_id: UUID) -> str:
        name = await self.db.scalar(
            select(Site.name).where(Site.id == site_id, Site.deleted_at.is_(None))
        )
        return str(name or site_id)

    async def teardown_tunnel(
        self,
        tunnel_id: UUID,
        org_id: UUID,
        *,
        local_only: bool = False,
        confirmed: bool = False,
    ) -> bool:
        """
        Tear down (delete) a site-to-site tunnel.

        Returns True if the tunnel was found and deleted. The tunnel is removed
        from both gateways first, as ONE change group; when a gateway refuses,
        FreeSDN keeps the tunnel (status ``error``, the reason in
        ``error_message``) and raises :class:`TunnelTeardownError`. It used to
        delete the record whatever the gateways answered, which left the tunnel
        configured on a gateway with nothing in FreeSDN pointing at it.
        ``local_only`` removes only FreeSDN's record.

        A removal that surely cuts FreeSDN off from a MikroTik keeps the tunnel too, as it
        is; one that may asks first (``ask_before_cutting_off``), unless ``confirmed``.

        The tunnel's row is held (``FOR UPDATE``) until the caller's transaction
        ends, so a push of the same tunnel cannot run between the two removals.
        """
        result = await self.db.execute(
            select(SiteToSiteTunnel)
            .where(
                SiteToSiteTunnel.id == tunnel_id,
                SiteToSiteTunnel.organization_id == org_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        tunnel = result.scalar_one_or_none()
        if not tunnel:
            return False

        if not local_only:
            from fastapi import HTTPException

            from app.services.adapter_preflight_common import ConfirmationRequiredError

            try:
                await self.ask_before_cutting_off(tunnel, confirmed=confirmed, push=False)
            except ConfirmationRequiredError:
                raise
            except HTTPException as exc:
                # Nothing was sent to either gateway: the tunnel's status stays.
                tunnel.error_message = reply_text(exc.detail)[:500]
                await self.db.flush()
                raise TunnelTeardownError(exc.detail) from None
        if not local_only and not await self._remove_from_gateways(tunnel, confirmed=confirmed):
            reason = tunnel.error_message or "a gateway refused the removal"
            if not reason.startswith(("Read-only mode is on", _CANNOT_CHECK)):
                # A gateway refused (one side may already be removed). In
                # read-only mode nothing was touched, so the status stays. Not
                # provisioned any more: enable pushes both sides again instead of
                # saying they are still there, and a health check that reaches the
                # far gateway does not turn it active.
                tunnel.status = "error"
                tunnel.provisioned_at = None
            await self.db.flush()
            raise TunnelTeardownError(reason)

        await self.db.delete(tunnel)
        await self.db.flush()

        logger.info("Torn down S2S tunnel %s", tunnel_id)
        return True

    @staticmethod
    def _mark_pushed_sides(
        tunnel: SiteToSiteTunnel, keys: list[str], identities: dict[str, str | None]
    ) -> None:
        for key in keys:
            identity = identities.get(key)
            if key == "Side a":
                tunnel.config_a = mark_pushed(tunnel.config_a, identity)
            elif key == "Side b":
                tunnel.config_b = mark_pushed(tunnel.config_b, identity)

    async def _ledger_destinations(self, tunnel: SiteToSiteTunnel) -> dict[str, set[str]]:
        """The hardware each side's pushes may have reached, from the staging ledger:
        each push's row names its side's hardware (``destination``) and is committed
        before the device is contacted, so it stays when the request that pushed
        stopped before recording it on the tunnel. A push its own group undid again
        (its undo applied) removed the side from that hardware: its row stays
        ``applied``, and counted here it refused a teardown after the gateway's address
        changed, until someone reconciled it (gate 10, tracked Medium)."""
        from app.models.staging import AdapterPendingChange

        # The tunnel, read for its organization, names its own rows (its id is the
        # rows' target).
        rows = await self.db.execute(
            select(AdapterPendingChange.payload, AdapterPendingChange.group_id).where(
                AdapterPendingChange.feature.in_(PUSH_FEATURES),
                AdapterPendingChange.target_id == str(tunnel.id),
                _may_have_reached(AdapterPendingChange),
            )
        )
        undone = await self._undone_pushes(tunnel)
        reached: dict[str, set[str]] = {}
        for payload, group_id in rows:
            side = (payload or {}).get("side")
            destination = (payload or {}).get("destination")
            if group_id is not None and (group_id, side) in undone:
                continue
            if side in ("a", "b") and isinstance(destination, str) and destination.strip(BLANK):
                reached.setdefault(side, set()).add(normalize_identity(destination))
        return reached

    async def _undone_pushes(self, tunnel: SiteToSiteTunnel) -> set[tuple[Any, str]]:
        """The group and side of each push of the tunnel whose undo, written by its own
        group (``{member key}.compensate``, naming the member it ``undoes``), applied."""
        from app.models.staging import AdapterPendingChange

        rows = await self.db.execute(
            select(AdapterPendingChange.group_id, AdapterPendingChange.payload).where(
                AdapterPendingChange.feature.in_(
                    tuple(feature + ".compensate" for feature in PUSH_FEATURES)
                ),
                AdapterPendingChange.target_id == str(tunnel.id),
                AdapterPendingChange.status == "applied",
                AdapterPendingChange.group_id.is_not(None),
            )
        )
        undone: set[tuple[Any, str]] = set()
        for group_id, payload in rows:
            undoes = (payload or {}).get("undoes")
            if isinstance(undoes, str) and undoes.startswith("Side "):
                undone.add((group_id, undoes.removeprefix("Side ")))
        return undone

    async def _ledger_made(
        self, tunnel: SiteToSiteTunnel
    ) -> tuple[dict[str, tuple[str, ...]], set[str], set[str]]:
        """The ids the answers of each side's pushes gave what they made (an OpenVPN
        instance's uuid), from the staging ledger's recorded answers: a removal tells
        the side's own instance by them, never by its description alone.
        And the sides where an OpenVPN push that may have reached the
        gateway has no id recorded (its answer lost, the row settled by a discard): the
        ids do not name everything the side's pushes made.
        And the sides where such a push recorded an id that cannot name an instance
        (changed when stored, spaces around it): taken for no id, the removal looked for
        the side's instances by their description, and could remove an operator's.
        """
        from app.adapters.wireguard_link import pushed_vpn_type
        from app.models.staging import AdapterPendingChange

        rows = await self.db.execute(
            select(
                AdapterPendingChange.payload,
                AdapterPendingChange.applied_response,
                AdapterPendingChange.group_id,
            ).where(
                AdapterPendingChange.feature.in_(PUSH_FEATURES),
                AdapterPendingChange.target_id == str(tunnel.id),
                _may_have_reached(AdapterPendingChange),
            )
        )
        # A push its own group undid again left nothing on the hardware: its ids name
        # nothing there now (12-17 evening logic review, High: a WireGuard side whose
        # undone push recorded one id was refused a teardown, and an undone OpenVPN
        # push's uuid went to the replacement gateway's removal).
        undone = await self._undone_pushes(tunnel)
        made: dict[str, list[str]] = {}
        unnamed: set[str] = set()
        unusable: set[str] = set()
        for payload, answer, group_id in rows:
            side = (payload or {}).get("side")
            if group_id is not None and (group_id, side) in undone:
                continue
            if side in ("a", "b"):
                ids = _made_ids(answer)
                made.setdefault(side, []).extend(ids)
                if not ids and pushed_vpn_type((payload or {}).get("config")) == "openvpn":
                    unnamed.add(side)
                    if _recorded_id(answer) is not None or _answered_unusable_id(answer):
                        unusable.add(side)
        return (
            {side: tuple(dict.fromkeys(ids)) for side, ids in made.items()},
            unnamed,
            unusable,
        )

    async def _ledger_wireguard_made(
        self, tunnel: SiteToSiteTunnel
    ) -> tuple[dict[str, tuple[str, ...]], set[str]]:
        """Per side, the ids the answers of all its WireGuard pushes gave the instance
        and the peer they made, from the staging ledger: a teardown removes those
        objects, not every one carrying the tunnel's mark. And the
        sides where a WireGuard push that may have reached the gateway recorded fewer
        than both (its answer lost, or one id of two) beside ids another push or the
        same one did record: by the mark, the teardown took an operator's copy of the
        object whose id was lost, so it is refused there, as
        an OpenVPN side's is. A side none of whose pushes recorded an id (pushes from
        before ids were recorded) goes by the mark, as before."""
        from app.adapters.wireguard_link import pushed_vpn_type
        from app.models.staging import AdapterPendingChange

        rows = await self.db.execute(
            select(
                AdapterPendingChange.payload,
                AdapterPendingChange.applied_response,
                AdapterPendingChange.group_id,
            ).where(
                AdapterPendingChange.feature.in_(PUSH_FEATURES),
                AdapterPendingChange.target_id == str(tunnel.id),
                _may_have_reached(AdapterPendingChange),
            )
        )
        # A push its own group undid again left nothing on the hardware: its ids name
        # nothing there now (12-17 evening logic review, High: a WireGuard side whose
        # undone push recorded one id was refused a teardown, and an undone OpenVPN
        # push's uuid went to the replacement gateway's removal).
        undone = await self._undone_pushes(tunnel)
        made: dict[str, list[str]] = {}
        incomplete: set[str] = set()
        recorded: set[str] = set()
        for payload, answer, group_id in rows:
            side = (payload or {}).get("side")
            if side not in ("a", "b"):
                continue
            if group_id is not None and (group_id, side) in undone:
                continue
            if pushed_vpn_type((payload or {}).get("config")) != "wireguard":
                continue
            ids = [made_id for made_id in _wireguard_ids(answer) if _usable_made_id(made_id)]
            if ids:
                recorded.add(side)
            if len(ids) < 2:
                incomplete.add(side)
            else:
                made.setdefault(side, []).extend(ids)
        complete = {
            side: tuple(dict.fromkeys(ids)) for side, ids in made.items() if side not in incomplete
        }
        return complete, incomplete & recorded

    async def _sides_written(
        self,
        tunnel: SiteToSiteTunnel,
        features: tuple[str, ...],
        statuses: tuple[str, ...],
    ) -> set[str | None]:
        """The sides of ``tunnel`` that a ledger row of one of ``features`` in one of
        ``statuses`` writes (``None``: a row that names no side, which holds both)."""
        from app.models.staging import AdapterPendingChange

        rows = await self.db.execute(
            select(AdapterPendingChange.payload).where(
                AdapterPendingChange.feature.in_(features),
                AdapterPendingChange.target_id == str(tunnel.id),
                AdapterPendingChange.status.in_(statuses),
            )
        )
        sides: set[str | None] = set()
        for (payload,) in rows:
            side = (payload or {}).get("side")
            sides.add(side if side in ("a", "b") else None)
        return sides

    async def gateways_held_by_others(
        self,
        tunnel: SiteToSiteTunnel | None,
        gateways: list[tuple[Any, str | None]],
        *,
        sent_only: bool = False,
    ) -> set[Any]:
        """The gateways (each given as the controller its ledger rows name,
        :func:`gateway_key`, and the hardware it goes to, :func:`side_identity`; each
        answered by its controller key) where a side write of another tunnel has no
        settled outcome. Applying a service's changes on a gateway puts every change
        saved there in effect: a WireGuard server another tunnel saved, then left
        unapplied when its peer was refused or its answer lost, went live with this
        tunnel's push or removal. A write there waits until
        that one is settled.

        A gateway is its hardware: two controller records for one box hold it alike.
        Another tunnel's write is matched by its controller, and by the hardware its row
        recorded (``destination``) or, for a row that recorded none, the hardware its
        controller points at now (a write through another
        record of the same OPNsense was not held). ``sent_only``: only writes that may
        have reached a gateway (:meth:`held_when_written`). ``tunnel`` None: every
        tunnel's write holds the gateway (:meth:`held_for_a_vpn_write`)."""
        from app.models.staging import AdapterPendingChange

        wanted = [(key, identity) for key, identity in gateways if key is not None or identity]
        if not wanted:
            return set()
        others = [] if tunnel is None else [AdapterPendingChange.target_id != str(tunnel.id)]
        rows = (
            await self.db.execute(
                select(AdapterPendingChange.controller_id, AdapterPendingChange.payload).where(
                    AdapterPendingChange.feature.in_(SIDE_WRITE_FEATURES),
                    *others,
                    AdapterPendingChange.status.in_(
                        _SENT_UNSETTLED if sent_only else _UNSETTLED_PUSH
                    ),
                )
            )
        ).all()
        held_controllers = {controller_id for controller_id, _payload in rows if controller_id}
        held_hardware: set[str] = set()
        unrecorded: set[Any] = set()
        for controller_id, payload in rows:
            destination = payload.get("destination") if isinstance(payload, dict) else None
            if isinstance(destination, str) and destination.strip(BLANK):
                held_hardware.add(normalize_identity(destination))
            elif controller_id is not None:
                unrecorded.add(controller_id)
        if unrecorded:
            held_hardware |= set((await self._controllers_hardware(unrecorded)).values())
        return {
            key
            for key, identity in wanted
            if (key is not None and key in held_controllers)
            or (identity is not None and identity in held_hardware)
        }

    async def _controllers_hardware(self, controller_ids: set[Any]) -> dict[Any, str]:
        """The hardware each controller record points at now (:func:`side_identity`),
        by the record's id, deleted records included: an unsettled write through a
        deleted record still holds its box. Read as stored, with the global soft-delete
        filter on too, and not from a record this session loaded before.
        """
        ctrls = await self.db.execute(
            # freesdn:include-deleted -- only the hardware an unsettled write's
            # controller points at is read: a deleted record's box is still held.
            select(Controller)
            .where(Controller.id.in_(controller_ids))
            .execution_options(include_deleted=True, populate_existing=True)
        )
        return {ctrl.id: identity for ctrl in ctrls.scalars() if (identity := side_identity(ctrl))}

    async def other_side_left_on(
        self, tunnel: SiteToSiteTunnel, side: str, identity: str | None
    ) -> bool:
        """Whether the side of ``tunnel`` other than ``side`` may have left a write on
                the hardware ``identity``: a push of it that may have reached that hardware and
                was not removed from it after, or any write of it there whose outcome is not
                settled (each matched by the hardware its row recorded, or, for a row that
                recorded none, by the hardware its controller points at now). Both sides carry
                the tunnel's name: a push of ``side`` there would replace what the other side
                left, or apply what it left unsettled. Compared with the other side's current
                gateway alone, a side pushed to a gateway since pointed elsewhere was replaced.

                The hardware the other side's record names (``PUSHED_TO``: written by its
                pushes, and by the 27.01 upgrade for a tunnel pushed before the change ledger
                kept writes) counts as a push there before every ledger row: a tunnel pushed
                before the upgrade left no row, and a side pushed there then was replaced.
        A row that recorded no hardware is matched by where
                its own controller points now, not by where any of the side's controllers do:
                a removal through a controller at other hardware proves nothing about this one
        . An undo that put back what was there before its push removed nothing."""
        from app.models.staging import AdapterPendingChange

        if identity is None:
            return False
        other = "b" if side == "a" else "a"
        recorded = tunnel.config_b if other == "b" else tunnel.config_a
        rows = (
            await self.db.execute(
                select(
                    AdapterPendingChange.feature,
                    AdapterPendingChange.status,
                    AdapterPendingChange.controller_id,
                    AdapterPendingChange.payload,
                    AdapterPendingChange.applied_response,
                )
                .where(
                    AdapterPendingChange.feature.in_(SIDE_WRITE_FEATURES),
                    AdapterPendingChange.target_id == str(tunnel.id),
                    or_(
                        _may_have_reached(AdapterPendingChange),
                        AdapterPendingChange.status.in_(_UNSETTLED_PUSH),
                    ),
                )
                .order_by(AdapterPendingChange.created_at, AdapterPendingChange.id)
            )
        ).all()
        mine = [
            row
            for row in rows
            if (row.payload or {}).get("side") not in ("a", "b")
            or (row.payload or {}).get("side") == other
        ]
        unrecorded = {
            row.controller_id
            for row in mine
            if row.controller_id is not None
            and not (
                isinstance((row.payload or {}).get("destination"), str)
                and row.payload["destination"].strip(BLANK)
            )
        }
        now_at = await self._controllers_hardware(unrecorded) if unrecorded else {}
        left = identity in pushed_identities(recorded)
        for row in mine:
            destination = (row.payload or {}).get("destination")
            if isinstance(destination, str) and destination.strip(BLANK):
                there = normalize_identity(destination) == identity
            else:
                there = row.controller_id is not None and now_at.get(row.controller_id) == identity
            if not there:
                continue
            if row.status in _UNSETTLED_PUSH:
                return True
            undo = row.feature.endswith(".compensate")
            pushes = row.feature.removesuffix(".compensate") in PUSH_FEATURES
            if pushes != undo:  # a push, or the undo of a removal: it may be there
                left = True
            elif row.status == "applied" and not _put_back(row.applied_response):
                left = False  # a removal, or the undo of a push that made the side
        return left

    async def held_when_written(
        self,
        tunnel: SiteToSiteTunnel,
        device: Any,
        ctrl: Any,
        identity: str | None,
        adapter: Any = None,
        *,
        undoes: bool = False,
    ) -> str | None:
        """Why a side's gateway is not written now (a push, a removal, the undo of
        either), checked right before it is, under the device's turn: another tunnel's
        write there that may have reached it has no settled outcome. The plan checks it
        too, but two tunnels planned at once both passed that check, and the first's
        write, left unsettled, went live with the second's push, or with the undo of the
        first's own side after the second's. Another tunnel's
        write only staged was never sent: it is checked in its own turn.

        The last check before the device is written: when nothing holds the side, the
        write's own claim is renewed (``claim_renewed``), as these reads can wait on
        other transactions, and recovery took a claim over meanwhile while the write
        went on to the device; it raises when the claim is no
        longer the request's, and nothing is sent. ``adapter``: the side's, asked which
        staged firewall changes run already. ``undoes``: the undo of a push in the same
        request, which an alias that waits does not hold up (E1033)."""
        from app.services.adapter_staging import claim_renewed

        held = await self.gateways_held_by_others(
            tunnel, [(gateway_key(device, ctrl), identity)], sent_only=True
        )
        if held:
            return HELD_BY_ANOTHER_TUNNEL
        if waits := await self._rules_wait_there(tunnel, device, ctrl, adapter, undoes=undoes):
            return waits
        await claim_renewed()
        return None

    async def once_looked_after(self, device: Any, ctrl: Any, adapter: Any, answer: Any) -> Any:
        """``answer`` of a write to a side, once FreeSDN looked whether it still gets in there
        (``look_after_a_load``, E1033). The answer stands when it does not, and an alert says
        so: the side is as it was asked to be, and undoing it would take the other one apart."""
        from app.services.adapter_opnsense_firewall import look_after_a_load

        client = getattr(adapter, "client", None)
        await look_after_a_load(self.db, gateway_key(device, ctrl), client)
        return answer

    async def _rules_wait_there(
        self,
        tunnel: SiteToSiteTunnel,
        device: Any,
        ctrl: Any,
        adapter: Any,
        *,
        undoes: bool = False,
    ) -> str | None:
        """Why a side's OPNsense may not reload its firewall rules now, as it does with
        WireGuard (E503) and OpenVPN (E709). Asked before the first side is written too:
        refused at the second one's turn, a tunnel was removed from one gateway and left on
        the other."""
        kind = getattr(ctrl, "controller_type", None)
        if getattr(kind, "value", kind) != "opnsense":
            return None
        from app.adapters.wireguard_link import pushed_vpn_type
        from app.services.adapter_opnsense_firewall import why_rules_wait

        feature = f"{pushed_vpn_type(tunnel.config_a or {})}.tunnel"
        client = getattr(adapter, "client", None)
        try:
            waits = await why_rules_wait(self.db, gateway_key(device, ctrl), feature, client)
        finally:
            if client is not None:
                # The write opens its own connection.
                await client.close()
        if undoes and waits and waits.held and not waits.cut_off:
            return None  # an alias saved since: the push to undo filled the tables already
        return f"{waits.reason}; {waits.way_on}" if waits else None

    async def held_for_a_vpn_write(self, key: Any, identity: str | None) -> str | None:
        """Why an ordinary VPN write to a gateway is not made now: a WireGuard or
        OpenVPN server, peer or instance, or the service's apply, written outside the
        tunnel engine (the gateway routes, the staged OPNsense VPN changes). Applying
        the service puts what any tunnel's write left saved there in effect, so a
        tunnel's write there that may have reached the gateway and has no settled
        outcome holds it, as it holds another tunnel's.
        ``key``: the controller the gateway's ledger rows name; ``identity``:
        its hardware (:func:`side_identity`, :func:`gateway_identity`). Checked under
        the device's turn, right before the write; when nothing holds the gateway, the
        write's own claim is renewed, as :meth:`held_when_written` does.
        """
        from app.services.adapter_staging import claim_renewed

        held = await self.gateways_held_by_others(None, [(key, identity)], sent_only=True)
        if held:
            return HELD_BY_ANOTHER_TUNNEL
        await claim_renewed()
        return None

    async def unsettled_sides(self, tunnel: SiteToSiteTunnel) -> set[str | None]:
        """The sides an earlier write to (a push, a removal or the undo of one) has no
        settled outcome: the gateway may still make it, after a new push of the side
        too, and remove or replace what that push made while FreeSDN marks the tunnel
        active (the new ``provisioned_at`` would then hide the row from
        :meth:`provisioned`). A push of the side waits until it is settled."""
        return await self._sides_written(tunnel, SIDE_WRITE_FEATURES, _UNSETTLED_PUSH)

    async def _side_moved(
        self, device_id: UUID, org_id: UUID, identity: str | None, sites: tuple[Any, Any]
    ) -> str | None:
        """Right before a side's gateway is written: it is still registered, still on
        the hardware the change was planned for, and still at the site it was planned
        at (``sites``: its device's and its controller's, :func:`side_sites`; the
        change's site grant was checked for that site), and stays so while it is
        written (its device and controller rows are held until the request commits, so
        a delete, a move or an address change waits). The group is planned, and every
        side preflighted, before the first is written: another session could delete the
        next side's gateway, move it, or point it elsewhere, meanwhile. The reason it
        may not be written, or None."""
        try:
            # A job that holds the controller of this side can wait for its device (a
            # restore). PostgreSQL then ends one of the two; in a savepoint it is this read
            # alone, and the side that was written before is still put back (E1804).
            async with self.db.begin_nested():
                device = (
                    await self.db.execute(
                        select(Device)
                        .options(selectinload(Device.controller))
                        .where(Device.id == device_id, Device.deleted_at.is_(None))
                        .with_for_update(read=True)
                        .execution_options(populate_existing=True)
                    )
                ).scalar_one_or_none()
                ctrl = await self.side_controller(device, org_id, hold=True)
        except DBAPIError as exc:
            if not lock_wait_lost(exc):
                raise
            return (
                "another job, such as a restore, is changing its gateway; nothing was sent to "
                "it. Try again when that is done"
            )
        if (
            identity is None
            or ctrl is None
            or side_identity(ctrl) != identity
            or side_sites(device, ctrl) != sites
        ):
            return (
                "its gateway was deleted, moved to another site or pointed at other "
                "hardware after the change was planned; nothing was sent to it"
            )
        return None

    async def _remove_from_gateways(
        self, tunnel: SiteToSiteTunnel, *, confirmed: bool = False
    ) -> bool:
        """Remove the tunnel from both gateways as one change group.

        True when every gateway that can hold it removed it (or there is none).
        A side whose adapter cannot hold a site-to-site tunnel has nothing FreeSDN
        could have pushed, so it is skipped. A side whose gateway is gone (deleted
        or soft-deleted) or whose controller cannot be found may still hold the
        tunnel, and FreeSDN cannot remove it there or check: nothing is contacted,
        the record is kept and the reason names ``local_only`` (FreeSDN never writes
        to a deleted gateway). It used to skip such a side and delete the record.
        Every other side is preflighted (the gateway must answer) before either is
        changed. In read-only mode nothing is contacted and the reason is recorded.
        ``confirmed`` as for a push.
        """
        from fastapi import HTTPException

        from app.services.adapter_staging import GroupMember
        from app.services.device_writes import (
            apply_group_through_staging,
            request_actor_id,
            yes_answers,
        )

        sides = [
            (side, gw_id)
            for side, gw_id in (
                ("a", tunnel.gateway_a_device_id),
                ("b", tunnel.gateway_b_device_id),
            )
            if gw_id
        ]
        if not sides:
            return True
        dev_result = await self.db.execute(
            select(Device)
            .options(selectinload(Device.controller))
            .where(Device.id.in_([gw_id for _, gw_id in sides]), Device.deleted_at.is_(None))
        )
        devices_by_id = {dev.id: dev for dev in dev_result.scalars().all()}
        tunnel_id = str(tunnel.id)
        reached = await self._ledger_destinations(tunnel)
        made_by_side, unnamed, unusable = await self._ledger_made(tunnel)
        wireguard_by_side, wireguard_part_named = await self._ledger_wireguard_made(tunnel)
        # Only a push would undo a removal: a teardown waits for an unsettled one.
        unsettled = await self._sides_written(tunnel, PUSH_FEATURES, _UNSETTLED_PUSH)
        members: list[GroupMember] = []
        unreachable: list[str] = []
        resolved: list[tuple[str, Any, Any, Any]] = []
        for side, gw_id in sides:
            device = devices_by_id.get(gw_id)
            ctrl = await self.side_controller(device, tunnel.organization_id)
            config = (tunnel.config_a if side == "a" else tunnel.config_b) or {}
            pushed = set(pushed_identities(config)) | reached.get(side, set())
            if device is None:
                unreachable.append(f"Side {side}: its gateway is no longer in FreeSDN")
            elif ctrl is None:
                unreachable.append(f"Side {side}: its gateway's controller cannot be found")
            elif side in unsettled or None in unsettled:
                # The gateway may make that push after the removal found nothing: the
                # tunnel would then stay on it with FreeSDN's record gone.
                unreachable.append(
                    f"Side {side}: an earlier push to its gateway has no settled outcome "
                    "(the gateway may still make it); check the gateway and settle that "
                    "change in the change ledger first"
                )
            elif await self.gateways_held_by_others(
                tunnel, [(gateway_key(device, ctrl), side_identity(ctrl))]
            ):
                unreachable.append(f"Side {side}: {HELD_BY_ANOTHER_TUNNEL}")
            elif side in unusable:
                # Its recorded id names no instance: taken for no id, the removal would
                # look for the side's instance by its description.
                unreachable.append(
                    f"Side {side}: an OpenVPN push to its gateway recorded an id that "
                    "cannot name the instance it made, so FreeSDN cannot tell which "
                    "instance is the side's; check the gateway and remove it there"
                )
            elif side in wireguard_part_named:
                # Some of what its WireGuard pushes made is named by a recorded id, the
                # rest is not: by the mark, an operator's copy of an object whose id was
                # lost went with the side.
                unreachable.append(
                    f"Side {side}: a WireGuard push to its gateway recorded the id of only "
                    "part of what it made, so FreeSDN cannot tell the side's WireGuard "
                    "instance or peer from a copy; check the gateway and remove it there"
                )
            elif side in unnamed and made_by_side.get(side):
                # The removal deletes the recorded instances only: one a push without a
                # recorded id made would stay on the gateway with FreeSDN's record gone,
                # and its description cannot tell it from an operator's.
                unreachable.append(
                    f"Side {side}: an OpenVPN push to its gateway may have made an "
                    "instance that no recorded answer names (its answer was lost), beside "
                    "the ones recorded; check the gateway and remove that one there"
                )
            elif any(identity != side_identity(ctrl) for identity in pushed):
                # The gateway now points at other hardware than the side was pushed
                # to: that one would truthfully say it has no such tunnel.
                unreachable.append(
                    f"Side {side}: its gateway now points at other hardware than the "
                    "tunnel was pushed to"
                )
            else:
                resolved.append((side, gw_id, device, ctrl))
        if unreachable:
            tunnel.error_message = (
                f"{_CANNOT_CHECK} ({'; '.join(unreachable)}); nothing was removed from "
                "either gateway. To remove only FreeSDN's record, delete it with local_only"
            )[:500]
            return False
        for side, gw_id, device, ctrl in resolved:
            try:
                adapter = self._gateway_adapter(device, ctrl)
            except Exception as exc:  # noqa: BLE001 - the reason is the answer
                tunnel.error_message = reply_text(
                    f"Side {side}: its controller could not be reached ({failure_name(exc)})"
                )
                return False
            if not _implements(adapter, "remove_vpn_config"):
                continue

            async def _preflight(
                adapter: Any = adapter, device: Any = device, ctrl: Any = ctrl
            ) -> str | None:
                renamed: str | None = None
                try:
                    async with adapter:
                        if _implements(adapter, "side_renamed"):
                            renamed = await adapter.side_renamed(tunnel_id)
                except Exception as exc:  # noqa: BLE001 - the reason is the answer
                    return f"the gateway did not answer ({failure_name(exc)})"
                if renamed:
                    return renamed
                waits = await self._rules_wait_there(tunnel, device, ctrl, adapter)
                return f"{waits}, so nothing was removed" if waits else None

            async def _remove(
                adapter: Any = adapter,
                device: Any = device,
                identity: str | None = side_identity(ctrl),
                sites: tuple[Any, Any] = side_sites(device, ctrl),
                made: tuple[str, ...] = made_by_side.get(side, ()),
                made_wireguard: tuple[str, ...] | None = wireguard_by_side.get(side),
                ctrl: Any = ctrl,
            ) -> Any:
                moved = await self._side_moved(device.id, tunnel.organization_id, identity, sites)
                if moved:
                    return AdapterResult.fail(moved)
                cut = await self.cut_off_by(adapter, ctrl, tunnel_id, confirmed=confirmed)
                if cut:
                    return AdapterResult.fail(cut)
                held = await self.held_when_written(tunnel, device, ctrl, identity, adapter)
                if held:
                    return AdapterResult.fail(f"{held}, so nothing was removed")
                async with adapter:
                    # With nothing of the side saved, the gateway reads what it runs and
                    # applies a service only where the side runs by its name, or by the
                    # id a push of it made (``made``, from the ledger's recorded
                    # answers); where it cannot tell, the removal fails and the record
                    # stays (no ledger row says enough to apply
                    # a whole service on a guess; nor does a description).
                    answer = await adapter.remove_vpn_config(
                        device.mac_address,
                        tunnel_id,
                        **_removal_made(adapter, made, made_wireguard),
                    )
                    return await self.once_looked_after(device, ctrl, adapter, answer)

            members.append(
                GroupMember(
                    key=f"Side {side}",
                    organization_id=tunnel.organization_id,
                    controller_id=getattr(device, "controller_id", None) or ctrl.id,
                    site_id=getattr(device, "site_id", None),
                    feature="vpn.s2s.remove",
                    operation="delete",
                    target_id=tunnel_id,
                    # ``destination``: the hardware it goes to, for the hold another
                    # tunnel's write reads (``gateways_held_by_others``).
                    payload={
                        "tunnel_id": tunnel_id,
                        "side": side,
                        "gateway_id": str(gw_id),
                        "destination": side_identity(ctrl),
                    },
                    own_payload=yes_answers(confirmed=confirmed),
                    perform=_remove,
                    preflight=_preflight,
                )
            )
        if not members:
            return True
        try:
            outcome = await apply_group_through_staging(
                self.db,
                members,
                # The tunnel routes have never taken a force flag; unchanged.
                force=True,
                actor_id=request_actor_id(),
                notes=f"remove site-to-site tunnel {tunnel.id}",
            )
        except HTTPException as exc:
            # Read-only mode: refused before either gateway was contacted.
            tunnel.error_message = reply_text(str(exc.detail))[:500]
            return False
        except Exception as exc:  # noqa: BLE001 - reported on the kept tunnel
            tunnel.error_message = reply_text(failure_name(exc))
            return False
        if outcome.applied:
            return True
        reasons = [
            f"{m.key}: {m.reason or m.status}" for m in outcome.members if m.status != "applied"
        ]
        removed = [m.key for m in outcome.members if m.status == "applied"]
        if removed:
            reasons.append(f"already removed from {', '.join(removed)}")
        if outcome.preflight_refused:
            reasons.append("nothing was removed from either gateway")
        if outcome.taken_over:
            # Why the tunnel is kept although a side reads removed.
            reasons.insert(
                0,
                (
                    "recovery took this removal over before it finished"
                    if outcome.taken_over == "taken"
                    else "this removal's progress could not be recorded, so it stopped"
                )
                + "; FreeSDN keeps the tunnel until both gateways are checked",
            )
        tunnel.error_message = "; ".join(reasons)[:500]
        return False

    async def _reprovision_tunnel(
        self, tunnel: SiteToSiteTunnel, *, confirmed: bool = False
    ) -> bool:
        """Re-push VPN config to gateway devices for an existing tunnel.

        Returns True only when every assigned side accepted the push. This used
        to mark a tunnel with no gateway "active", and to ignore the adapter's
        answer, so every adapter but OPNsense came back active with nothing
        pushed. A tunnel with no gateway now stays "pending", and so does a
        WireGuard tunnel whose keys were never generated (nothing is sent). A push that
        cuts FreeSDN off from a MikroTik raises before anything is changed
        (:meth:`ask_before_cutting_off`).
        """
        has_gateway = bool(tunnel.gateway_a_device_id or tunnel.gateway_b_device_id)
        template_id = getattr(tunnel, "template_id", None)
        if has_gateway and template_id is not None:
            template = await self.get_template(template_id, org_id=tunnel.organization_id)
            if template is not None and _awaits_keys(template.vpn_type, tunnel):
                tunnel.status = "pending"
                tunnel.error_message = AWAITS_KEYS
                return False
            if template is not None:
                # A tunnel made before its sides kept the type: without one a gateway
                # takes the push as WireGuard (``pushed_vpn_type``).
                for name in ("config_a", "config_b"):
                    config = getattr(tunnel, name) or {}
                    if not config.get("vpn_type"):
                        setattr(tunnel, name, {**config, "vpn_type": template.vpn_type})
        if has_gateway:
            await self.ask_before_cutting_off(tunnel, confirmed=confirmed, push=True)
        if await self._push_to_gateways(tunnel, confirmed=confirmed):
            tunnel.status = "active"
            tunnel.provisioned_at = datetime.now(UTC)
            return True
        tunnel.status = "error" if has_gateway else "pending"
        return False
