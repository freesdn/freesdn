# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Firewall Module API Endpoints
===========================================

REST API endpoints for firewall and security management.
"""

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import CurrentUser, require_permissions
from app.core.required_fields import refuse_null
from app.core.site_access import reachable_site_ids
from app.db import get_session
from app.modules.firewall.models import NATRule, VPNTunnel
from app.modules.firewall.schemas import (
    FirewallLogListResponse,
    FirewallLogResponse,
    FirewallRuleListResponse,
    FirewallRuleResponse,
    IDSAlertListResponse,
    IDSAlertResponse,
    IDSAlertStatsResponse,
    NATRuleCreate,
    NATRuleListResponse,
    NATRuleResponse,
    NATRuleUpdate,
    VPNTunnelCreate,
    VPNTunnelListResponse,
    VPNTunnelResponse,
    VPNTunnelUpdate,
)
from app.modules.firewall.service import (
    FirewallError,
    FirewallService,
    NATNotFoundError,
    RuleNotFoundError,
    VPNNotFoundError,
)

router = APIRouter(tags=["Firewall"])


def _org_id(user: CurrentUser) -> UUID:
    """Extract organization_id from the current user, or raise 400."""
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(status_code=400, detail="Organization context required")
    return oid  # type: ignore[no-any-return]


def _get_service(session: AsyncSession, user: CurrentUser) -> FirewallService:
    """Build an organization-scoped FirewallService (+ per-user site grants)."""
    return FirewallService(
        db=session,
        organization_id=_org_id(user),
        accessible_site_ids=reachable_site_ids(user),
    )


# =============================================================================
# Firewall Rules Endpoints
# =============================================================================


@router.get("/rules", response_model=FirewallRuleListResponse)
async def list_rules(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    device_id: UUID | None = None,
    is_enabled: bool | None = None,
    action: str | None = None,
    site_id: UUID | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Any:
    """List firewall rules."""
    service = _get_service(session, current_user)
    rules, total = await service.list_rules(
        device_id=device_id,
        is_enabled=is_enabled,
        action=action,
        site_id=site_id,
        limit=limit,
        offset=offset,
    )
    items = [FirewallRuleResponse.model_validate(r) for r in rules]
    return FirewallRuleListResponse(items=items, total=total)


@router.get("/rules/{rule_id}", response_model=FirewallRuleResponse)
async def get_rule(
    rule_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a firewall rule by ID."""
    try:
        service = _get_service(session, current_user)
        rule = await service.get_rule(rule_id)
        return FirewallRuleResponse.model_validate(rule)
    except RuleNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Firewall rule not found",
        )


# The rule book is read-only since 27.01 (project decision, 2026-12-08). Its rules are
# FreeSDN's own records: nothing ever sent them to a gateway, and a rule book that takes
# edits reads like live rules. The list and one rule stay readable, and backup and
# restore keep carrying them (``backup.py``); a later release removes the rule book with
# an upgrade path. Gateway rules are edited on the gateway's own page, staged.
RULE_BOOK_READ_ONLY = (
    "The Firewall page's rule book is read-only: its rules are FreeSDN's own records "
    "and were never sent to any gateway, so they can no longer be created, changed, "
    "reordered or deleted. Edit a gateway's rules on that gateway's page, where they "
    "are staged and applied."
)
_RETIRED: dict[int | str, dict[str, Any]] = {
    status.HTTP_410_GONE: {"description": "The rule book is read-only"}
}


def _rule_book_read_only() -> HTTPException:
    return HTTPException(status_code=status.HTTP_410_GONE, detail=RULE_BOOK_READ_ONLY)


@router.post("/rules", deprecated=True, status_code=status.HTTP_410_GONE, responses=_RETIRED)
async def create_rule(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_rules"))],
) -> None:
    """Retired: the rule book takes no new rules (410)."""
    raise _rule_book_read_only()


@router.patch(
    "/rules/{rule_id}", deprecated=True, status_code=status.HTTP_410_GONE, responses=_RETIRED
)
async def update_rule(
    rule_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_rules"))],
) -> None:
    """Retired: a rule book rule is not changed any more (410)."""
    raise _rule_book_read_only()


@router.delete(
    "/rules/{rule_id}", deprecated=True, status_code=status.HTTP_410_GONE, responses=_RETIRED
)
async def delete_rule(
    rule_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_rules"))],
) -> None:
    """Retired: a rule book rule is not deleted through the API any more (410)."""
    raise _rule_book_read_only()


@router.post(
    "/rules/reorder", deprecated=True, status_code=status.HTTP_410_GONE, responses=_RETIRED
)
async def reorder_rules(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_rules"))],
) -> None:
    """Retired: the rule book's order is not changed any more (410)."""
    raise _rule_book_read_only()


# =============================================================================
# NAT Rules Endpoints
# =============================================================================


@router.get("/nat", response_model=NATRuleListResponse)
async def list_nat_rules(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    device_id: UUID | None = None,
    nat_type: str | None = None,
    is_enabled: bool | None = None,
    site_id: UUID | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Any:
    """List NAT rules."""
    service = _get_service(session, current_user)
    rules, total = await service.list_nat_rules(
        device_id=device_id,
        nat_type=nat_type,
        is_enabled=is_enabled,
        site_id=site_id,
        limit=limit,
        offset=offset,
    )
    items = [NATRuleResponse.model_validate(r) for r in rules]
    return NATRuleListResponse(items=items, total=total)


@router.get("/nat/{nat_id}", response_model=NATRuleResponse)
async def get_nat_rule(
    nat_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a NAT rule by ID."""
    try:
        service = _get_service(session, current_user)
        rule = await service.get_nat_rule(nat_id)
        return NATRuleResponse.model_validate(rule)
    except NATNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NAT rule not found",
        )


@router.post("/nat", response_model=NATRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_nat_rule(
    body: NATRuleCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_nat"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Create a NAT rule."""
    service = _get_service(session, current_user)
    rule = await service.create_nat_rule(body.model_dump())
    return NATRuleResponse.model_validate(rule)


@router.patch("/nat/{nat_id}", response_model=NATRuleResponse)
async def update_nat_rule(
    nat_id: UUID,
    body: NATRuleUpdate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_nat"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update a NAT rule."""
    try:
        service = _get_service(session, current_user)
        changes = body.model_dump(exclude_unset=True)
        refuse_null(changes, NATRule)
        rule = await service.update_nat_rule(nat_id, changes)
        return NATRuleResponse.model_validate(rule)
    except NATNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NAT rule not found",
        )


@router.delete("/nat/{nat_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_nat_rule(
    nat_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_nat"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> None:
    """Delete a NAT rule."""
    try:
        service = _get_service(session, current_user)
        await service.delete_nat_rule(nat_id)
    except NATNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NAT rule not found",
        )


# =============================================================================
# VPN Endpoints
# =============================================================================


@router.get("/vpn", response_model=VPNTunnelListResponse)
async def list_vpn_tunnels(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    device_id: UUID | None = None,
    vpn_type: str | None = None,
    vpn_status: str | None = None,
    site_id: UUID | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Any:
    """List VPN tunnels."""
    service = _get_service(session, current_user)
    tunnels, total = await service.list_vpn_tunnels(
        device_id=device_id,
        vpn_type=vpn_type,
        status=vpn_status,
        site_id=site_id,
        limit=limit,
        offset=offset,
    )
    items = [VPNTunnelResponse.model_validate(t) for t in tunnels]
    return VPNTunnelListResponse(items=items, total=total)


@router.get("/vpn/stats")
async def get_vpn_stats(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    site_id: UUID | None = None,
) -> Any:
    """Get VPN statistics."""
    service = _get_service(session, current_user)
    return await service.get_vpn_stats(site_id=site_id)


@router.get("/vpn/{vpn_id}", response_model=VPNTunnelResponse)
async def get_vpn_tunnel(
    vpn_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a VPN tunnel by ID."""
    try:
        service = _get_service(session, current_user)
        tunnel = await service.get_vpn_tunnel(vpn_id)
        return VPNTunnelResponse.model_validate(tunnel)
    except VPNNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="VPN tunnel not found",
        )


@router.post("/vpn", response_model=VPNTunnelResponse, status_code=status.HTTP_201_CREATED)
async def create_vpn_tunnel(
    body: VPNTunnelCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_vpn"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Create a VPN tunnel."""
    service = _get_service(session, current_user)
    tunnel = await service.create_vpn_tunnel(body.model_dump())
    return VPNTunnelResponse.model_validate(tunnel)


@router.patch("/vpn/{vpn_id}", response_model=VPNTunnelResponse)
async def update_vpn_tunnel(
    vpn_id: UUID,
    body: VPNTunnelUpdate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_vpn"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update a VPN tunnel."""
    try:
        service = _get_service(session, current_user)
        changes = body.model_dump(exclude_unset=True)
        refuse_null(changes, VPNTunnel)
        tunnel = await service.update_vpn_tunnel(vpn_id, changes)
        return VPNTunnelResponse.model_validate(tunnel)
    except VPNNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="VPN tunnel not found",
        )


@router.delete("/vpn/{vpn_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_vpn_tunnel(
    vpn_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_vpn"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> None:
    """Delete a VPN tunnel."""
    try:
        service = _get_service(session, current_user)
        await service.delete_vpn_tunnel(vpn_id)
    except VPNNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="VPN tunnel not found",
        )


# =============================================================================
# IDS/IPS Endpoints
# =============================================================================


@router.get("/ids/alerts", response_model=IDSAlertListResponse)
async def search_alerts(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    device_id: UUID | None = None,
    severity: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    is_acknowledged: bool | None = None,
    site_id: UUID | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> Any:
    """Search the IDS/IPS alerts FreeSDN holds itself. Nothing fills them yet, so the list is
    empty: read a device's alerts at ``/firewall/gateways/{gateway_id}/ids/alerts``."""
    service = _get_service(session, current_user)
    alerts, total = await service.search_alerts(
        device_id=device_id,
        severity=severity,
        start_time=start_time,
        end_time=end_time,
        is_acknowledged=is_acknowledged,
        site_id=site_id,
        limit=limit,
        offset=offset,
    )
    items = [IDSAlertResponse.model_validate(a) for a in alerts]
    sites = await service.sites_of_devices({a.device_id for a in items if a.device_id})
    for item in items:
        item.site_id = sites.get(item.device_id) if item.device_id else None
    return IDSAlertListResponse(items=items, total=total)


@router.get("/ids/alerts/stats", response_model=IDSAlertStatsResponse)
async def get_alert_stats(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    site_id: UUID | None = None,
) -> Any:
    """Count the IDS/IPS alerts FreeSDN holds itself. Nothing fills them yet: a zero says
    nothing about what the devices saw."""
    service = _get_service(session, current_user)
    stats = await service.get_alert_stats(
        start_time=start_time,
        end_time=end_time,
        site_id=site_id,
    )
    return IDSAlertStatsResponse(**stats)


@router.post("/ids/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.manage_ids"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Acknowledge an IDS alert."""
    try:
        service = _get_service(session, current_user)
        await service.acknowledge_alert(alert_id, current_user.id)
        return {"status": "ok", "alert_id": str(alert_id)}
    except FirewallError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found",
        )


# =============================================================================
# Firewall Logs Endpoints
# =============================================================================


@router.get("/logs", response_model=FirewallLogListResponse)
async def search_logs(
    current_user: Annotated[CurrentUser, Depends(require_permissions("firewall.view_logs"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    device_id: UUID | None = None,
    action: str | None = None,
    source_ip: str | None = None,
    dest_ip: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    site_id: UUID | None = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> Any:
    """Search the firewall log entries FreeSDN holds itself. Nothing fills them yet, so the
    list is empty: read a device's log at ``/firewall/gateways/{gateway_id}/logs/firewall``."""
    service = _get_service(session, current_user)
    logs, total = await service.search_logs(
        device_id=device_id,
        action=action,
        source_ip=source_ip,
        dest_ip=dest_ip,
        start_time=start_time,
        end_time=end_time,
        site_id=site_id,
        limit=limit,
        offset=offset,
    )
    items = [FirewallLogResponse.model_validate(l) for l in logs]
    return FirewallLogListResponse(items=items, total=total)
