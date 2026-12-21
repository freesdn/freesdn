# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VPN Orchestration API Endpoints
===============================================

CRUD for VPN tunnel templates and site-to-site tunnels,
including full-mesh provisioning.

Endpoints:
  Templates
  - GET    /vpn/templates          - List tunnel templates
  - POST   /vpn/templates          - Create a tunnel template

  Tunnels
  - GET    /vpn/tunnels            - List site-to-site tunnels
  - POST   /vpn/tunnels            - Create a single tunnel
  - POST   /vpn/tunnels/mesh       - Create full-mesh tunnels
  - DELETE /vpn/tunnels/{id}       - Tear down a tunnel
"""

import logging
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_db
from app.core.dependencies import CurrentUser, require_permissions
from app.core.site_access import assert_can_access_site
from app.core.url_secrets import reply_text
from app.db.session import get_logdb_session
from app.services.vpn_orchestration import (
    TunnelRefused,
    TunnelTeardownError,
    VPNOrchestrationService,
    pushed_identities,
)

logger = logging.getLogger(__name__)

router = APIRouter()


# ─────────────────────────────────────────────────────────────────────────────
# Inline Pydantic Schemas
# ─────────────────────────────────────────────────────────────────────────────


class VPNTunnelTemplateCreate(BaseModel):
    name: str = Field(..., max_length=255)
    vpn_type: str = Field(
        ...,
        max_length=20,
        description="ipsec, wireguard, openvpn",
        pattern=r"^(ipsec|wireguard|openvpn)$",
    )
    topology: str = Field(
        "point_to_point",
        max_length=20,
        description="hub_spoke, full_mesh, point_to_point",
        pattern=r"^(hub_spoke|full_mesh|point_to_point)$",
    )
    config_template: dict[str, Any] = Field(default_factory=dict)
    default_subnets: list[Any] = Field(default_factory=list)
    mtu: int | None = Field(default=None, ge=576, le=9000)
    mss_clamp: int | None = Field(default=None, ge=536, le=8960)

    @field_validator("config_template", mode="before")
    @classmethod
    def validate_config_size(cls, v: Any) -> Any:
        import json

        if v and len(json.dumps(v)) > 65536:
            raise ValueError("config_template too large (max 64KB)")
        return v

    @field_validator("default_subnets", mode="before")
    @classmethod
    def validate_subnets_size(cls, v: Any) -> Any:
        import json

        if v and len(json.dumps(v)) > 65536:
            raise ValueError("default_subnets too large (max 64KB)")
        return v


class VPNTunnelTemplateResponse(BaseModel):
    id: UUID
    organization_id: UUID
    name: str
    vpn_type: str
    topology: str
    config_template: dict[str, Any] = Field(default_factory=dict)
    default_subnets: list[Any] = Field(default_factory=list)
    mtu: int | None = None
    mss_clamp: int | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    class Config:
        from_attributes = True

    def model_post_init(self, __context: Any) -> None:
        """Strip sensitive keys from the template config before returning.

        ``SiteToSiteTunnelResponse`` below does exactly this for ``config_a`` /
        ``config_b``, and a tunnel's config is BUILT FROM this template -- so
        the template holds the same pre-shared keys, certificates and
        credentials in their source form.

        Returning it unredacted meant the careful redaction on the tunnel
        endpoint bought nothing: anyone who could read a tunnel could read the
        template it came from, secrets included, from
        ``GET /vpn-orchestration/templates``. Both now use the same helper and
        the same key set, so they cannot drift apart again.
        """
        self.config_template = _redact_sensitive(self.config_template)


class VPNTunnelTemplateListResponse(BaseModel):
    templates: list[VPNTunnelTemplateResponse]
    total: int


class SiteToSiteTunnelCreate(BaseModel):
    template_id: UUID
    site_a_id: UUID
    site_b_id: UUID
    gateway_a_device_id: UUID | None = None
    gateway_b_device_id: UUID | None = None


class MeshTunnelCreate(BaseModel):
    template_id: UUID
    site_ids: list[UUID] = Field(..., min_length=2, max_length=20)


_SENSITIVE_CONFIG_KEYS = {"private_key", "preshared_key", "secret", "password", "key", "token"}


def _redact_exact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: ("***" if k in _SENSITIVE_CONFIG_KEYS else _redact_exact(v)) for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact_exact(item) for item in obj]
    return obj


def _redact_sensitive(obj: Any) -> Any:
    """Recursively redact secrets in a template or tunnel config.

    The shared redactor (``redact_secrets``) knows the vendor-native names a
    template copied from a gateway carries (OPNsense ``privkey`` and ``psk``,
    camelCase ``presharedKey`` ...); this module's own exact set adds a bare
    ``key``. Six exact, case-sensitive names alone let ``server.privkey`` and
    ``peer.psk`` through to any ``vpn:read`` user.
    """
    from app.core.redaction import redact_secrets

    return redact_secrets(_redact_exact(obj))


class SiteToSiteTunnelResponse(BaseModel):
    id: UUID
    organization_id: UUID
    template_id: UUID | None = None
    site_a_id: UUID
    site_b_id: UUID
    gateway_a_device_id: UUID | None = None
    gateway_b_device_id: UUID | None = None
    status: str = "pending"
    config_a: dict[str, Any] = Field(default_factory=dict)
    config_b: dict[str, Any] = Field(default_factory=dict)
    provisioned_at: datetime | None = None
    last_health_check: datetime | None = None
    error_message: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    #: How the health task judges the tunnel: ``handshake`` (its gateways' WireGuard
    #: handshake reads), ``ping`` (its health check address), or ``not_checked``, never
    #: healthy and never failed, with why in ``health_check_reason`` (SORT row 102).
    health_check: Literal["handshake", "ping", "not_checked"] = "not_checked"
    health_check_reason: str | None = None

    class Config:
        from_attributes = True

    def model_post_init(self, __context: Any) -> None:
        """Recursively strip sensitive keys from config JSONB before returning, and
        FreeSDN's own record of where each side was pushed (not the tunnel's config)."""
        from app.services.vpn_orchestration import PUSHED_TO
        from app.services.vpn_tunnel_handshakes import tunnel_health_check

        # Read from the config as stored, before anything is hidden from it.
        self.health_check, self.health_check_reason = tunnel_health_check(self)
        self.config_a = {k: v for k, v in self.config_a.items() if k != PUSHED_TO}
        self.config_b = {k: v for k, v in self.config_b.items() if k != PUSHED_TO}
        self.config_a = _redact_sensitive(self.config_a)
        self.config_b = _redact_sensitive(self.config_b)


class SiteToSiteTunnelListResponse(BaseModel):
    tunnels: list[SiteToSiteTunnelResponse]
    total: int


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────


def _org_id(user: Any) -> UUID:
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return UUID(str(oid))


def _assert_tunnel_sites(user: Any, *site_ids: Any, detail: str = "Tunnel not found") -> None:
    """A site-to-site tunnel spans two sites; a site-limited operator must hold a
    grant for BOTH endpoints. No-op for super_admin / org_admin. 404 (not 403) to
    avoid an existence oracle. Org membership is still checked separately."""
    for sid in site_ids:
        if sid is not None:
            assert_can_access_site(user, sid, detail=detail)


# ─────────────────────────────────────────────────────────────────────────────
# Templates
# ─────────────────────────────────────────────────────────────────────────────


@router.get("/templates", response_model=VPNTunnelTemplateListResponse)
async def list_templates(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:read")),
) -> Any:
    """List VPN tunnel templates for the organisation."""
    org_id = _org_id(user)
    service = VPNOrchestrationService(db)
    templates, total = await service.list_templates(org_id, limit=limit, offset=offset)
    return VPNTunnelTemplateListResponse(
        templates=[VPNTunnelTemplateResponse.model_validate(t) for t in templates],
        total=total,
    )


@router.post(
    "/templates",
    response_model=VPNTunnelTemplateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_template(
    body: VPNTunnelTemplateCreate,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:write")),
) -> Any:
    """Create a new VPN tunnel template."""
    org_id = _org_id(user)
    service = VPNOrchestrationService(db)
    template = await service.create_template(
        org_id,
        body.model_dump(),
        created_by=user.id,
    )
    await db.commit()
    return VPNTunnelTemplateResponse.model_validate(template)


# ─────────────────────────────────────────────────────────────────────────────
# Tunnels
# ─────────────────────────────────────────────────────────────────────────────


@router.get("/tunnels", response_model=SiteToSiteTunnelListResponse)
async def list_tunnels(
    tunnel_status: str | None = Query(
        None, alias="status", pattern=r"^(pending|provisioning|active|error|disabled)$"
    ),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:read")),
) -> Any:
    """List site-to-site VPN tunnels."""
    org_id = _org_id(user)
    service = VPNOrchestrationService(db)
    tunnels, total = await service.list_tunnels(
        org_id,
        status=tunnel_status,
        limit=limit,
        offset=offset,
    )
    return SiteToSiteTunnelListResponse(
        tunnels=[SiteToSiteTunnelResponse.model_validate(t) for t in tunnels],
        total=total,
    )


@router.post(
    "/tunnels",
    response_model=SiteToSiteTunnelResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_tunnel(
    body: SiteToSiteTunnelCreate,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:write")),
) -> Any:
    """Create a site-to-site VPN tunnel from a template."""
    org_id = _org_id(user)
    _assert_tunnel_sites(user, body.site_a_id, body.site_b_id, detail="Site not found")
    service = VPNOrchestrationService(db)
    try:
        tunnel = await service.create_tunnel(
            org_id,
            body.template_id,
            body.site_a_id,
            body.site_b_id,
            gateway_a_device_id=body.gateway_a_device_id,
            gateway_b_device_id=body.gateway_b_device_id,
            created_by=user.id,
        )
    except TunnelRefused as exc:
        raise HTTPException(status_code=400, detail=reply_text(str(exc)))
    except ValueError as exc:
        logger.error("VPN tunnel creation failed: %s", exc, exc_info=True)
        raise HTTPException(status_code=400, detail="VPN tunnel creation failed")
    await db.commit()
    # The push changed the tunnel's status after its insert, and the database sets
    # updated_at on an update: read it back, or the answer was a 500 for every tunnel
    # created with a gateway (the tunnel was stored all the same).
    await db.refresh(tunnel)
    return SiteToSiteTunnelResponse.model_validate(tunnel)


@router.post(
    "/tunnels/mesh",
    response_model=list[SiteToSiteTunnelResponse],
    status_code=status.HTTP_201_CREATED,
)
async def create_mesh(
    body: MeshTunnelCreate,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:write")),
) -> Any:
    """Create full-mesh VPN tunnels among the provided sites."""
    org_id = _org_id(user)
    _assert_tunnel_sites(user, *body.site_ids, detail="Site not found")
    service = VPNOrchestrationService(db)
    try:
        tunnels = await service.create_mesh(
            org_id,
            body.template_id,
            body.site_ids,
            created_by=user.id,
        )
    except TunnelRefused as exc:
        raise HTTPException(status_code=400, detail=reply_text(str(exc)))
    except ValueError as exc:
        logger.error("VPN mesh creation failed: %s", exc, exc_info=True)
        raise HTTPException(status_code=400, detail="VPN mesh creation failed")
    await db.commit()
    for t in tunnels:  # as create_tunnel: updated_at is set by the database
        await db.refresh(t)
    return [SiteToSiteTunnelResponse.model_validate(t) for t in tunnels]


@router.delete(
    "/tunnels/{tunnel_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    # 204 when the tunnel is gone; a kept tunnel answers 200 with a JSON body.
    response_model=None,
)
async def teardown_tunnel(
    tunnel_id: UUID,
    local_only: bool = Query(
        False,
        description="Remove only FreeSDN's record and leave both gateways unchanged "
        "(for a tunnel a gateway refuses to remove or that FreeSDN no longer reaches).",
    ),
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:write")),
) -> Any:
    """Tear down (delete) a site-to-site VPN tunnel.

    The tunnel is removed from both gateways first (204 when it is gone). When
    a gateway refuses, or read-only mode is on, FreeSDN keeps the tunnel and
    answers 200 ``{"success": false, "record_kept": true, "reason": ...}``.
    """
    from sqlalchemy import select

    from app.models.vpn import SiteToSiteTunnel

    org_id = _org_id(user)
    # The tunnel's row is held until this request ends: a reprovision of the same
    # tunnel waits, and then finds it gone (tunnel_action).
    _t = (
        await db.execute(
            select(SiteToSiteTunnel)
            .where(
                SiteToSiteTunnel.id == tunnel_id,
                SiteToSiteTunnel.organization_id == org_id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if not _t:
        raise HTTPException(status_code=404, detail="Tunnel not found")
    _assert_tunnel_sites(user, _t.site_a_id, _t.site_b_id)
    service = VPNOrchestrationService(db)
    try:
        deleted = await service.teardown_tunnel(tunnel_id, org_id, local_only=local_only)
    except TunnelTeardownError as exc:
        # Keep the tunnel, with the reason recorded on it.
        await db.commit()
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=200,
            content={
                "success": False,
                "record_kept": True,
                "reason": (
                    reply_text(
                        f"The tunnel was not removed from every gateway, so FreeSDN kept it: "
                        f"{exc}. To remove only FreeSDN's record, delete again with "
                        "local_only=true."
                    )
                ),
            },
        )
    if not deleted:
        raise HTTPException(status_code=404, detail="Tunnel not found")
    await db.commit()


# ─────────────────────────────────────────────────────────────────────────────
# Tunnel Detail, Actions, and Health
# ─────────────────────────────────────────────────────────────────────────────


@router.get("/tunnels/{tunnel_id}", response_model=SiteToSiteTunnelResponse)
async def get_tunnel(
    tunnel_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:read")),
) -> Any:
    """Get a single site-to-site tunnel with full detail."""
    from sqlalchemy import select

    from app.models.vpn import SiteToSiteTunnel

    org_id = _org_id(user)
    result = await db.execute(
        select(SiteToSiteTunnel).where(
            SiteToSiteTunnel.id == tunnel_id,
            SiteToSiteTunnel.organization_id == org_id,
        )
    )
    tunnel = result.scalar_one_or_none()
    if not tunnel:
        raise HTTPException(status_code=404, detail="Tunnel not found")
    _assert_tunnel_sites(user, tunnel.site_a_id, tunnel.site_b_id)
    return SiteToSiteTunnelResponse.model_validate(tunnel)


class TunnelActionRequest(BaseModel):
    action: str = Field(..., pattern=r"^(enable|disable|reprovision)$")


class TunnelActionResponse(BaseModel):
    success: bool
    message: str
    tunnel_id: str
    new_status: str
    error_message: str | None = None


@router.post("/tunnels/{tunnel_id}/action", response_model=TunnelActionResponse)
async def tunnel_action(
    tunnel_id: UUID,
    body: TunnelActionRequest,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:write")),
) -> Any:
    """Perform an action on a site-to-site tunnel (enable/disable/reprovision)."""
    from sqlalchemy import select

    from app.models.vpn import SiteToSiteTunnel

    org_id = _org_id(user)
    # A push and a teardown of one tunnel are two change groups, each taking its
    # gateways' turns write by write, so nothing kept one from running between the
    # other's sides: a teardown removed side A, a reprovision put it back, the
    # teardown removed side B and the record, and A stayed configured. The tunnel's
    # row is held from here until this request ends; the other waits for it.
    result = await db.execute(
        select(SiteToSiteTunnel)
        .where(
            SiteToSiteTunnel.id == tunnel_id,
            SiteToSiteTunnel.organization_id == org_id,
        )
        .with_for_update()
    )
    tunnel = result.scalar_one_or_none()
    if not tunnel:
        raise HTTPException(status_code=404, detail="Tunnel not found")
    _assert_tunnel_sites(user, tunnel.site_a_id, tunnel.site_b_id)

    action = body.action

    async def _push() -> bool:
        tunnel.status = "provisioning"
        tunnel.error_message = None
        tunnel.provisioned_at = None
        await db.flush()
        try:
            return await VPNOrchestrationService(db)._reprovision_tunnel(tunnel)
        except Exception as exc:
            # Persist the error state for the tunnel, but do NOT mask the
            # failure: log it with a traceback and report success=False so the
            # client knows the push did not complete.
            logger.error("VPN tunnel %s push failed: %s", tunnel_id, exc, exc_info=True)
            tunnel.status = "error"
            tunnel.error_message = reply_text(str(exc))[:500]
            return False

    # "active" means the config reached both gateways and FreeSDN has no
    # evidence it is broken. Enable used to set it directly, so a tunnel whose
    # push had failed, or that was never pushed, turned green with nothing on
    # either gateway. Disable only changes FreeSDN's record (nothing removes the
    # config from the gateways), so its message says so instead of claiming the
    # traffic stopped.
    provisioned = await VPNOrchestrationService(db).provisioned(tunnel)
    if action == "enable":
        if not provisioned:
            success = await _push()
            message = (
                "Tunnel pushed to its gateways and enabled"
                if success
                else "Tunnel not enabled: the push to its gateways did not complete"
            )
        elif tunnel.status == "active":
            success, message = True, "Tunnel is already enabled"
        elif tunnel.status == "disabled":
            tunnel.status = "active"
            tunnel.error_message = None
            success = True
            message = (
                "Tunnel enabled. Its configuration was still on the gateways; "
                "the next health check confirms it is passing traffic."
            )
        else:
            success = False
            message = (
                "This tunnel is already on its gateways and its last health check "
                "failed. Enable does not change that: check the link between the sites."
            )
    elif action == "disable":
        # Not provisioned, yet pushed somewhere: a push or a teardown that stopped
        # partway (either may leave one side on its gateway).
        partly = not provisioned and bool(
            pushed_identities(tunnel.config_a)
            or pushed_identities(tunnel.config_b)
            or await VPNOrchestrationService(db)._ledger_destinations(tunnel)
        )
        tunnel.status = "disabled"
        success = True
        if provisioned:
            message = (
                "Tunnel marked disabled and no longer health-checked. Its configuration "
                "is still on the gateways, so traffic keeps flowing until you tear it down."
            )
        elif partly:
            message = (
                "Tunnel marked disabled and no longer health-checked. Its last push or "
                "removal did not complete, so part of it may still be on the gateways: "
                "tear it down to remove it, or enable it to push both sides again."
            )
        else:
            message = "Tunnel marked disabled. Nothing had been pushed to its gateways."
    else:  # reprovision
        success = await _push()
        message = "Tunnel reprovisioned" if success else "Tunnel reprovision failed"

    await db.commit()
    return TunnelActionResponse(
        success=success,
        message=message,
        tunnel_id=str(tunnel_id),
        new_status=tunnel.status,
        error_message=None if success else tunnel.error_message,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Tunnel Health History
# ─────────────────────────────────────────────────────────────────────────────


@router.get("/tunnels/{tunnel_id}/health-history")
async def get_tunnel_health_history(
    tunnel_id: UUID,
    hours: int = Query(24, ge=1, le=720),
    limit: int = Query(100, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    logdb: AsyncSession = Depends(get_logdb_session),
    user: CurrentUser = Depends(require_permissions("vpn:read")),
) -> Any:
    """Return time-series health data for a site-to-site tunnel.

    The health checks are in the LogDB, a separate server on every installed
    tier; the main database has no ``vpn.vpn_health_checks``.
    """
    from datetime import timedelta

    from sqlalchemy import select, text

    from app.models.vpn import SiteToSiteTunnel

    org_id = _org_id(user)
    result = await db.execute(
        select(SiteToSiteTunnel).where(
            SiteToSiteTunnel.id == tunnel_id,
            SiteToSiteTunnel.organization_id == org_id,
        )
    )
    _tunnel = result.scalar_one_or_none()
    if not _tunnel:
        raise HTTPException(status_code=404, detail="Tunnel not found")
    _assert_tunnel_sites(user, _tunnel.site_a_id, _tunnel.site_b_id)

    from datetime import datetime

    cutoff = datetime.now(UTC) - timedelta(hours=hours)
    rows = await logdb.execute(
        text("""
            SELECT time, is_healthy, latency_ms, status, error_message, rx_bytes, tx_bytes, peer_count
            FROM vpn.vpn_health_checks
            WHERE tunnel_id = :tunnel_id AND time >= :cutoff
            ORDER BY time DESC
            LIMIT :limit
        """),
        {"tunnel_id": tunnel_id, "cutoff": cutoff, "limit": limit},
    )
    return [dict(r._mapping) for r in rows.fetchall()]


# ─────────────────────────────────────────────────────────────────────────────
# Template Update (MTU/MSS Tuning)
# ─────────────────────────────────────────────────────────────────────────────


class VPNTunnelTemplateUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    config_template: dict[str, Any] | None = None
    default_subnets: list[Any] | None = None
    mtu: int | None = Field(default=None, ge=576, le=9000)
    mss_clamp: int | None = Field(default=None, ge=536, le=8960)

    @field_validator("config_template", mode="before")
    @classmethod
    def validate_config_size(cls, v: Any) -> Any:
        import json

        if v and len(json.dumps(v)) > 65536:
            raise ValueError("config_template too large (max 64KB)")
        return v

    @field_validator("default_subnets", mode="before")
    @classmethod
    def validate_subnets_size(cls, v: Any) -> Any:
        import json

        if v and len(json.dumps(v)) > 65536:
            raise ValueError("default_subnets too large (max 64KB)")
        return v


@router.put("/templates/{template_id}", response_model=VPNTunnelTemplateResponse)
async def update_template(
    template_id: UUID,
    body: VPNTunnelTemplateUpdate,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("vpn:write")),
) -> Any:
    """Update a VPN tunnel template (name, config, MTU/MSS settings)."""
    from sqlalchemy import select

    from app.models.vpn import VPNTunnelTemplate

    org_id = _org_id(user)
    result = await db.execute(
        select(VPNTunnelTemplate).where(
            VPNTunnelTemplate.id == template_id,
            VPNTunnelTemplate.organization_id == org_id,
            VPNTunnelTemplate.deleted_at.is_(None),
        )
    )
    template = result.scalar_one_or_none()
    if not template:
        raise HTTPException(status_code=404, detail="Template not found")

    updates = body.model_dump(exclude_none=True)
    for key, value in updates.items():
        setattr(template, key, value)

    await db.commit()
    await db.refresh(template)
    return VPNTunnelTemplateResponse.model_validate(template)
