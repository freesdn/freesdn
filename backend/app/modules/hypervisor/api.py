# mypy: disable-error-code=no-untyped-def
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN

"""
FreeSDN Hypervisor Module - API Endpoints
==========================================

REST API for Proxmox VE hypervisor management.
Mounted at /api/v1/hypervisor/.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import re
import tempfile
from contextlib import aclosing
from typing import Any, BinaryIO, Literal, cast
from uuid import UUID

from fastapi import (
    APIRouter,
    Body,
    Depends,
    HTTPException,
    Path,
    Query,
    Request,
    status,
)
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, ValidationError
from python_multipart.multipart import parse_options_header
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import FormData, UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from app.adapters.base import AdapterResult, validate_host
from app.adapters.exceptions import AdapterError
from app.adapters.proxmox.adapter import GUEST_AGENT_REFUSED
from app.api.v1.deps import get_db, require_min_role
from app.core.dependencies import (
    changes_nothing,
    is_unscoped_superuser,
    require_permissions,
)
from app.core.redaction import redact_secrets
from app.core.tenancy import tenant_filter
from app.core.url_secrets import reply_text
from app.models.core import Controller, Site, User
from app.modules.hypervisor.schemas import (
    AgentExecRequest,
    AgentFileReadRequest,
    AgentFileWriteRequest,
    BackupAgeResponse,
    BackupJobOperationRequest,
    BackupJobOperationResponse,
    BackupJobResponse,
    BackupJobReviewRequest,
    BackupJobReviewResponse,
    BackupRunRequest,
    BulkActionRequest,
    BulkActionResult,
    BulkMigrateRequest,
    CephDetailResponse,
    CephStatusResponse,
    CertificateOperationRequest,
    CertificateOperationResponse,
    CertificateReviewRequest,
    CertificateReviewResponse,
    CloneRequest,
    CloudInitConfig,
    ClusterOperationRequest,
    ClusterOperationResponse,
    ClusterOperationReview,
    ClusterResourceItem,
    ClusterStatusResponse,
    ConsoleProxyResponse,
    CreateContainerRequest,
    CreateVMRequest,
    CreateVMResponse,
    DeleteVMRequest,
    DiskInfoResponse,
    FirewallRuleResponse,
    FleetDashboardResponse,
    FleetTaskStatistics,
    GuestAgentInfoResponse,
    GuestAgentNetworkInterface,
    HAGroupCreateRequest,
    HAGroupResponse,
    HAResourceCreateRequest,
    HAResourceResponse,
    HARuleRequest,
    HARuleResponse,
    HypervisorDashboardResponse,
    HypervisorIntentRequest,
    HysteresisEvaluateRequest,
    HysteresisEvaluateResponse,
    MigrateRequest,
    NetworkInterfaceResponse,
    NextVMIDResponse,
    NodeResponse,
    NodeSensors,
    NodeServiceResponse,
    PreflightRequest,
    PreflightResponse,
    PruneBackupsRequest,
    RemoteMigrateContainerRequest,
    RemoteMigrateRequest,
    ResizeDiskRequest,
    ResourcePoolResponse,
    RestoreBackupRequest,
    RRDPointResponse,
    SnapshotCreateRequest,
    SnapshotResponse,
    StorageContentItem,
    StorageOperationRequest,
    StorageOperationResponse,
    StorageOperationReview,
    StorageResponse,
    StorageReviewRequest,
    SyslogEntry,
    TaskDetailResponse,
    TaskLogEntry,
    TaskResponse,
    TaskStopRequest,
    TaskStopResponse,
    TaskStopReviewResponse,
    TaskStopTarget,
    TemplateConversionRequest,
    UpdateConfigRequest,
    UploadCertificateRequest,
    VMActionRequest,
    VMActionResponse,
    VMResponse,
)
from app.modules.hypervisor.sdn_schemas import (
    SdnAttachmentInspection,
    SdnDependencyInspection,
    SdnDryRunObservation,
    SdnInspection,
)
from app.modules.hypervisor.service import HypervisorService, evaluate_with_hysteresis
from app.services.adapter_preflight_common import confirmation_required
from app.services.hypervisor_sdn import HypervisorSdnService
from app.services.public_host import refuse_a_blocked_name

logger = logging.getLogger(__name__)

router = APIRouter()


# ═══════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════


class GuestAgentError(HTTPException):
    """A failed call to a VM's guest agent. When Proxmox said that the VM's agent cannot be
    asked, the error's ``type`` says so (``guest_agent_not_running``,
    ``guest_agent_not_enabled``, ``guest_agent_vm_stopped``): the page tells what to do, not
    to try again (E732), and nothing was run or written (E779)."""

    def __init__(self, status_code: int, result: AdapterResult, otherwise: str) -> None:
        super().__init__(status_code, detail=reply_text(result.error) or otherwise)
        code = result.error_code
        self.error_type = code.lower() if code and code in GUEST_AGENT_REFUSED else None


async def _get_controller(
    controller_id: UUID,
    session: AsyncSession,
    current_user: User | None = None,
) -> Controller:
    """Fetch and validate a Proxmox controller with tenant scoping."""
    stmt = select(Controller).where(
        Controller.id == controller_id,
        Controller.deleted_at.is_(None),
    )
    # Tenant scoping: non-superadmin users can only access controllers
    # belonging to sites in their organization. super_admin bypasses (matches
    # the controllers-list global view; without this a super_admin in org A
    # got a 404 on org B's controller).
    # do NOT guard on a truthy organization_id — a scoped super_admin
    # key with organization_id=None would otherwise skip tenant scoping entirely.
    # A non-unscoped caller with no org yields ``Site.organization_id IS NULL``
    # (no rows) = fail-closed. Background callers (current_user None) stay org-wide.
    if current_user and not is_unscoped_superuser(current_user):
        stmt = stmt.join(Site, Controller.site_id == Site.id).where(
            Site.organization_id == current_user.organization_id,
        )
        # site-limited callers (non-admin with >=1 grant) may
        # only reach controllers in granted sites. Use is_org_admin (covers the
        # 'admin' role too, hierarchy level 80) — a literal == ORG_ADMIN check
        # wrongly site-limited org-wide 'admin' users.
        if not current_user.is_org_admin:
            from app.models.core import UserSiteAccess

            grants = (
                (
                    await session.execute(
                        select(UserSiteAccess.site_id).where(
                            UserSiteAccess.user_id == current_user.id
                        )
                    )
                )
                .scalars()
                .all()
            )
            if grants:
                stmt = stmt.where(Controller.site_id.in_(list(grants)))
    ctrl = (await session.execute(stmt)).scalar_one_or_none()
    if not ctrl:
        raise HTTPException(status_code=404, detail="Controller not found")
    if ctrl.controller_type not in ("proxmox", "pve"):
        raise HTTPException(
            status_code=400,
            detail=f"Controller type '{ctrl.controller_type}' is not a Proxmox controller",
        )
    return ctrl


# Safe-char regex patterns for Proxmox path parameters
_RE_NODE = re.compile(r"^[a-zA-Z0-9._-]+$")
_RE_SNAP = re.compile(r"^[a-zA-Z0-9_-]+$")
_RE_STORAGE = re.compile(r"^[a-zA-Z0-9._-]+$")
_RE_HA_SID = re.compile(r"^(vm|ct):\d+$")
_RE_VOLID = re.compile(r"^[a-zA-Z0-9_-]+:[a-zA-Z0-9_./-]+$")
_RE_UPID_SAFE = re.compile(r"^[^/]+$")  # UPIDs must not contain slashes
# Sensitive keys stripped from VM config responses
_SENSITIVE_CONFIG_KEYS = {"cipassword", "sshkeys", "args", "hookscript"}


def _hidden_in_a_guest(key: str) -> bool:
    """A setting the guest's configuration does not show either: the pending changes showed
    the address and the rest of its names (E1391)."""
    from app.core.redaction import key_is_sensitive

    return key in _SENSITIVE_CONFIG_KEYS or key_is_sensitive(key)


def _validate_path_param(value: str, pattern: re.Pattern[str], name: str) -> str:
    """Validate a path parameter against a regex pattern."""
    if not pattern.match(value):
        raise HTTPException(status_code=400, detail=f"Invalid {name}: {value!r}")
    return value


# ═══════════════════════════════════════════════════════════════════════════
# DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/dashboard",
    response_model=HypervisorDashboardResponse,
    summary="Get hypervisor dashboard summary",
)
async def get_dashboard(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_dashboard(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (conn->502, read-only->403); AdapterConnectionError is NOT a builtin ConnectionError
    except Exception as e:
        logger.error("Hypervisor dashboard error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to fetch hypervisor dashboard")


# ═══════════════════════════════════════════════════════════════════════════
# PRE-FLIGHT SAFETY (dry-run impact preview)
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/preflight",
    response_model=PreflightResponse,
    summary="Dry-run impact assessment for a prospective write (no mutation)",
)
async def preflight_preview(
    controller_id: UUID,
    body: PreflightRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    """Preview a prospective staged write's destructiveness and live impact
    BEFORE staging it. Strictly read-only — mutates nothing. Returns the risk
    class, whether the write will need ``confirmed=true`` to apply, and any
    device-observed warnings (running guests on a node, VM power state, the
    size of a volume about to be deleted). Gated to ``site_admin`` — the same
    role that can stage these writes — so it exposes nothing extra."""
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.preflight_preview(ctrl, body.feature, body.operation, body.payload)
        return PreflightResponse(**result)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (conn->502, read-only->403)
    except Exception as e:
        logger.error("Preflight preview error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to assess pre-flight impact")


# ═══════════════════════════════════════════════════════════════════════════
# CLUSTER
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/cluster/status",
    response_model=ClusterStatusResponse,
    summary="Get cluster status",
)
async def get_cluster_status(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_cluster_status(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (conn->502, read-only->403)
    except Exception as e:
        logger.error("Cluster status error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to fetch cluster status")


@router.get(
    "/controllers/{controller_id}/cluster/resources",
    response_model=list[ClusterResourceItem],
    summary="Get cluster resources",
)
async def get_cluster_resources(
    controller_id: UUID,
    type: Literal["node", "qemu", "lxc", "storage", "sdn"] | None = Query(
        None, description="Filter: node, qemu, lxc, storage, sdn"
    ),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_cluster_resources(ctrl, type)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# NODES
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes",
    response_model=list[NodeResponse],
    summary="List all cluster nodes",
)
async def get_nodes(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_nodes(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}",
    response_model=NodeResponse,
    summary="Get node detail",
)
async def get_node_detail(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_node_detail(ctrl, node)
    except (ConnectionError, ValueError) as e:  # not read, or not in a form we can read
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# VMs & CONTAINERS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/vms",
    response_model=list[VMResponse],
    summary="List all VMs across all nodes",
)
async def get_all_vms(
    controller_id: UUID,
    type: Literal["qemu", "lxc"] | None = Query(None, description="Filter by VM type"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_all_vms(ctrl, type)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/vms",
    response_model=list[VMResponse],
    summary="List VMs on a specific node",
)
async def get_node_vms(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_node_vms(ctrl, node)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/containers",
    response_model=list[VMResponse],
    summary="List containers on a specific node",
)
async def get_node_containers(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_node_containers(ctrl, node)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/config",
    response_model=dict,
    summary="Get VM/container configuration",
)
async def get_vm_config(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        config = await svc.get_vm_config(ctrl, node, vmid, vm_type=vm_type)
        # Use the central redact_secrets() — strips ~158 sensitive
        # key names + Proxmox cloud-init ``ipconfigN`` prefix patterns
        # (which can carry inline passwords). The previous 4-key
        # strip (_SENSITIVE_CONFIG_KEYS) missed ssh_key, private_key,
        # auth_key, snmp community, etc. that may appear in
        # operator-supplied VM custom fields.
        return redact_secrets(config) if isinstance(config, dict) else config
    except (ConnectionError, ValueError) as e:  # not read, or not in a form we can read
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/action",
    summary="Submit a durably tracked VM/container power action",
    response_model=VMActionResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def vm_action(
    controller_id: UUID,
    body: VMActionRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.vm_action(
            ctrl,
            node,
            vmid,
            body.action,
            vm_type,
            current_user=current_user,
            request_id=body.request_id,
            force=body.force,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# SNAPSHOTS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/snapshots",
    response_model=list[SnapshotResponse],
    summary="List snapshots",
)
async def get_snapshots(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_snapshots(ctrl, node, vmid, vm_type)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/snapshots",
    response_model=VMActionResponse,
    status_code=202,
    summary="Create a snapshot",
)
async def create_snapshot(
    controller_id: UUID,
    body: SnapshotCreateRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.create_snapshot(
            ctrl,
            node,
            vmid,
            body.snapname,
            body.description,
            vm_type,
            body.vmstate,
            current_user=current_user,
            request_id=body.request_id,
            force=body.force,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/snapshots/{snapname}/rollback",
    response_model=VMActionResponse,
    status_code=202,
    summary="Rollback to a snapshot",
)
async def rollback_snapshot(
    controller_id: UUID,
    body: HypervisorIntentRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    snapname: str = Path(..., min_length=1, max_length=40, pattern=r"^[a-zA-Z0-9_-]+$"),
    confirmed: bool = Query(
        False,
        description="Must be true to roll back (discards all guest state since the "
        "snapshot). The UI's type-to-confirm dialog sets this; without it the API "
        "returns 409.",
    ),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.rollback_snapshot(
            ctrl,
            node,
            vmid,
            snapname,
            vm_type,
            confirmed=confirmed,
            current_user=current_user,
            request_id=body.request_id,
            force=body.force,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.delete(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/snapshots/{snapname}",
    response_model=VMActionResponse,
    status_code=202,
    summary="Delete a snapshot",
)
async def delete_snapshot(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    snapname: str = Path(..., min_length=1, max_length=40, pattern=r"^[a-zA-Z0-9_-]+$"),
    request_id: UUID = Query(..., description="Stable intent ID; reuse on retries"),
    force: bool = Query(False),
    confirmed: bool = Query(False, description="Required: permanently removes the snapshot"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.delete_snapshot(
            ctrl,
            node,
            vmid,
            snapname,
            vm_type,
            confirmed=confirmed,
            current_user=current_user,
            request_id=request_id,
            force=force,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# STORAGE
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/storage",
    response_model=list[StorageResponse],
    summary="List storage pools",
)
async def get_storage(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_storage(ctrl, node)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/storage/{storage}/content",
    response_model=list[StorageContentItem],
    summary="List storage content",
)
async def get_storage_content(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    storage: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    content: Literal["images", "iso", "backup", "rootdir", "vztmpl", "snippets"] | None = Query(
        None, description="Filter: images, iso, backup, rootdir, vztmpl, snippets"
    ),
    vmid: int | None = Query(None, ge=100, le=999999999, description="Filter by VMID"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_storage_content(ctrl, node, storage, content, vmid=vmid)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# NETWORK
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/network",
    response_model=list[NetworkInterfaceResponse],
    summary="List node network interfaces",
)
async def get_node_network(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_node_network(ctrl, node)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# TASKS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/tasks",
    response_model=list[TaskResponse],
    summary="List recent tasks",
)
async def get_tasks(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    limit: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_tasks(ctrl, node, limit)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# MONITORING
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/rrd",
    response_model=list[RRDPointResponse],
    summary="Get node RRD monitoring data",
)
async def get_node_rrd(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    timeframe: Literal["hour", "day", "week", "month", "year"] = Query("hour"),
    max_points: int = Query(500, ge=10, le=5000, description="Max data points (LTTB downsampling)"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_node_rrd(ctrl, node, timeframe, max_points=max_points)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/rrd",
    response_model=list[RRDPointResponse],
    summary="Get VM RRD monitoring data",
)
async def get_vm_rrd(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    timeframe: Literal["hour", "day", "week", "month", "year"] = Query("hour"),
    max_points: int = Query(500, ge=10, le=5000, description="Max data points (LTTB downsampling)"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_vm_rrd(ctrl, node, vmid, timeframe, max_points=max_points)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# BACKUP
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/backup/jobs",
    response_model=list[BackupJobResponse],
    summary="List scheduled backup jobs",
)
async def get_backup_jobs(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_backup_jobs(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/backup",
    response_model=VMActionResponse,
    status_code=202,
    summary="Run a manual backup",
)
async def run_backup(
    controller_id: UUID,
    body: BackupRunRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.run_backup(
            ctrl,
            node,
            vmid,
            body.storage,
            body.mode,
            body.compress,
            vm_type=vm_type,
            current_user=current_user,
            request_id=body.request_id,
            force=body.force,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# CLONE / MIGRATE / RESIZE
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/clone",
    response_model=VMActionResponse,
    status_code=202,
    summary="Clone a VM or container",
)
async def clone_vm(
    controller_id: UUID,
    body: CloneRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.clone_vm(
            ctrl,
            node,
            vmid,
            body.newid,
            vm_type,
            name=body.name,
            target=body.target,
            full=body.full,
            storage=body.storage,
            description=body.description,
            current_user=current_user,
            request_id=body.request_id,
            force=body.force,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/migrate",
    response_model=VMActionResponse,
    status_code=202,
    summary="Migrate a VM or container to another node",
)
async def migrate_vm(
    controller_id: UUID,
    body: MigrateRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.migrate_vm(
            ctrl,
            node,
            vmid,
            body.target,
            vm_type,
            body.online,
            restart=body.restart,
            current_user=current_user,
            request_id=body.request_id,
            force=body.force,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.put(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/resize",
    summary="Submit a reviewed disk resize",
    response_model=VMActionResponse,
    status_code=202,
)
async def resize_disk(
    controller_id: UUID,
    body: ResizeDiskRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.resize_disk(ctrl, node, vmid, body, vm_type, current_user=current_user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.put(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/config",
    summary="Submit a reviewed VM/CT configuration change",
    response_model=VMActionResponse,
    status_code=202,
)
async def update_config(
    controller_id: UUID,
    body: UpdateConfigRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.update_config(ctrl, node, vmid, body, vm_type, current_user=current_user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/template",
    summary="Submit a confirmed template conversion",
    response_model=VMActionResponse,
    status_code=202,
)
async def convert_to_template(
    controller_id: UUID,
    body: TemplateConversionRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.convert_to_template(
            ctrl, node, vmid, body, vm_type, current_user=current_user
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# CONSOLE
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/console",
    response_model=ConsoleProxyResponse,
    summary="Get console proxy ticket",
)
async def get_console_proxy(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    console_type: Literal["vnc", "spice", "term"] = Query("vnc"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_console_proxy(ctrl, node, vmid, vm_type, console_type)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# TASK DETAILS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/tasks/{upid}/status",
    response_model=TaskDetailResponse,
    summary="Get task status detail",
)
async def get_task_status(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    upid: str = Path(..., min_length=10, pattern=r"^UPID:[^/]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_task_status(ctrl, node, upid)
    except (ConnectionError, ValueError) as e:  # not read, or not in a form we can read
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/tasks/{upid}/log",
    response_model=list[TaskLogEntry],
    summary="Get task log output",
)
async def get_task_log(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    upid: str = Path(..., min_length=10, pattern=r"^UPID:[^/]+$"),
    start: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_task_log(ctrl, node, upid, start, limit)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


def _task_stop_target(
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9-]+$"),
    upid: str = Path(..., min_length=10, max_length=512),
) -> TaskStopTarget:
    try:
        return TaskStopTarget(node=node, upid=upid)
    except ValueError:
        raise HTTPException(422, detail="Invalid task identity or node mismatch") from None


@router.post(
    "/controllers/{controller_id}/nodes/{node}/tasks/{upid}/stop-review",
    response_model=TaskStopReviewResponse,
    dependencies=[Depends(changes_nothing)],
    summary="Review termination of an exact running task",
)
async def review_task_stop(
    controller_id: UUID,
    target: TaskStopTarget = Depends(_task_stop_target),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_task_control import HypervisorTaskControlService

    return await HypervisorTaskControlService(session, current_user).review(
        controller_id, target.node, target.upid
    )


@router.delete(
    "/controllers/{controller_id}/nodes/{node}/tasks/{upid}",
    response_model=TaskStopResponse,
    status_code=202,
    summary="Submit a reviewed, tracked task-stop request",
)
async def stop_task(
    controller_id: UUID,
    body: TaskStopRequest,
    target: TaskStopTarget = Depends(_task_stop_target),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_task_control import HypervisorTaskControlService

    return await HypervisorTaskControlService(session, current_user).submit(
        controller_id, target.node, target.upid, body
    )


# ═══════════════════════════════════════════════════════════════════════════
# FIREWALL
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/firewall/rules",
    response_model=list[FirewallRuleResponse],
    summary="Get cluster firewall rules",
)
async def get_cluster_firewall_rules(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_firewall_rules(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/firewall/rules",
    response_model=list[FirewallRuleResponse],
    summary="Get node firewall rules",
)
async def get_node_firewall_rules(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_firewall_rules(ctrl, node=node)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# NODE EXTRAS
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/nodes/{node}/shutdown",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Shutdown a node",
)
async def shutdown_node(
    controller_id: UUID,
    body: ClusterOperationRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9.-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "node.shutdown", node, body
    )


@router.post(
    "/controllers/{controller_id}/nodes/{node}/reboot",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Reboot a node",
)
async def reboot_node(
    controller_id: UUID,
    body: ClusterOperationRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9.-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "node.reboot", node, body
    )


@router.get(
    "/controllers/{controller_id}/nodes/{node}/services",
    response_model=list[NodeServiceResponse],
    summary="Get node services",
)
async def get_node_services(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_node_services(ctrl, node)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/disks",
    response_model=list[DiskInfoResponse],
    summary="Get node physical disks",
)
async def get_node_disks(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_node_disks(ctrl, node)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/syslog",
    response_model=list[SyslogEntry],
    summary="Get the newest lines of a node's log",
)
async def get_node_syslog(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    limit: int = Query(50, ge=1, le=500),
    start: int = Query(
        0, ge=0, description="How many of the newest lines to leave out, to page back."
    ),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_node_syslog(ctrl, node, limit, start)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/storage/{storage}/review",
    response_model=StorageOperationReview,
    dependencies=[Depends(changes_nothing)],
    summary="Review a storage artifact upload or deletion",
)
async def review_storage_operation(
    controller_id: UUID,
    node: str,
    storage: str,
    body: StorageReviewRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_storage_operations import HypervisorStorageOperationService

    return await HypervisorStorageOperationService(session, current_user).review(
        controller_id, node, storage, body
    )


@router.delete(
    "/controllers/{controller_id}/nodes/{node}/storage/{storage}/content/{volume:path}",
    response_model=StorageOperationResponse,
    status_code=202,
    summary="Submit a reviewed storage artifact deletion",
)
async def delete_storage_volume(
    controller_id: UUID,
    body: StorageOperationRequest,
    node: str,
    storage: str,
    volume: str,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_storage_operations import HypervisorStorageOperationService

    if body.action != "delete" or body.volume != volume:
        raise HTTPException(400, detail="Storage action or volume differs from endpoint")
    return await HypervisorStorageOperationService(session, current_user).submit(
        controller_id, node, storage, body
    )


# ═══════════════════════════════════════════════════════════════════════════
# HA
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/ha/resources",
    response_model=list[HAResourceResponse],
    summary="Get HA resources",
)
async def get_ha_resources(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_ha_resources(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/ha/groups",
    response_model=list[HAGroupResponse],
    summary="Get HA groups",
)
async def get_ha_groups(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_ha_groups(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/ha/rules",
    response_model=list[HARuleResponse],
    summary="Get HA rules (Proxmox VE 9)",
)
async def get_ha_rules(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_ha_rules(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# RESOURCE POOLS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/pools",
    response_model=list[ResourcePoolResponse],
    summary="Get resource pools",
)
async def get_pools(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_pools(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# CEPH
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/ceph/status",
    response_model=CephStatusResponse,
    summary="Get Ceph cluster status",
)
async def get_ceph_status(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_ceph_status(ctrl, node)
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# VM/CT CREATION & DELETION
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nextid",
    response_model=NextVMIDResponse,
    summary="Get next available VMID",
)
async def get_next_vmid(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_next_vmid(ctrl)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/vms",
    response_model=CreateVMResponse,
    status_code=202,
    summary="Create a new QEMU virtual machine",
)
async def create_vm(
    controller_id: UUID,
    body: CreateVMRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_operations import HypervisorOperationService

    return await HypervisorOperationService(session, current_user).create(
        controller_id, "qemu", body
    )


@router.post(
    "/controllers/{controller_id}/containers",
    response_model=CreateVMResponse,
    status_code=202,
    summary="Create a new LXC container",
)
async def create_container(
    controller_id: UUID,
    body: CreateContainerRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_operations import HypervisorOperationService

    return await HypervisorOperationService(session, current_user).create(
        controller_id, "lxc", body
    )


# ORDER MATTERS: this literal route MUST stay above the
# "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}" DELETE below.
# Starlette answers with the first matching route, so while it was declared
# after that catch-all, DELETE .../nodes/{node}/certificates/custom dispatched
# to delete_vm with vm_type='certificates' and vmid='custom' -- a destructive
# handler reached with parameters it was never meant to see, and the real
# certificate handler unreachable. Found by
# tests/api/test_no_route_is_shadowed.py once it began probing parameterised
# routes rather than only literal ones.
@router.delete(
    "/controllers/{controller_id}/nodes/{node}/certificates/custom",
    response_model=CertificateOperationResponse,
    status_code=202,
    summary="Submit reviewed certificate delete",
)
async def delete_custom_certificate(
    controller_id: UUID,
    body: CertificateOperationRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_certificates import HypervisorCertificateService

    return await HypervisorCertificateService(session, current_user).submit(
        controller_id, node, "delete", body
    )


# ═══════════════════════════════════════════════════════════════════════════
# SUBSCRIPTION
# ═══════════════════════════════════════════════════════════════════════════


@router.delete(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}",
    response_model=VMActionResponse,
    status_code=202,
    summary="Submit a reviewed VM/container deletion",
)
async def delete_vm(
    controller_id: UUID,
    body: DeleteVMRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: Literal["qemu", "lxc"] = Path(...),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_operations import HypervisorOperationService

    return await HypervisorOperationService(session, current_user).delete(
        controller_id, node, vmid, vm_type, body
    )


# ═══════════════════════════════════════════════════════════════════════════
# HA MANAGEMENT (CREATE/DELETE)
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/ha/resources",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Add a VM/CT to HA management",
)
async def create_ha_resource(
    controller_id: UUID,
    body: HAResourceCreateRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "ha.resource.create", body.sid, body
    )


@router.delete(
    "/controllers/{controller_id}/ha/resources/{sid}",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Remove a VM/CT from HA management",
)
async def delete_ha_resource(
    controller_id: UUID,
    body: ClusterOperationRequest,
    sid: str = Path(..., pattern=r"^(vm|ct):[1-9][0-9]{2,8}$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "ha.resource.delete", sid, body
    )


@router.post(
    "/controllers/{controller_id}/ha/groups",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Create an HA group",
)
async def create_ha_group(
    controller_id: UUID,
    body: HAGroupCreateRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "ha.group.create", body.group, body
    )


@router.delete(
    "/controllers/{controller_id}/ha/groups/{group}",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Delete an HA group",
)
async def delete_ha_group(
    controller_id: UUID,
    body: ClusterOperationRequest,
    group: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9_-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "ha.group.delete", group, body
    )


@router.post(
    "/controllers/{controller_id}/ha/rules",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Create an HA rule (Proxmox VE 9)",
)
async def create_ha_rule(
    controller_id: UUID,
    body: HARuleRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "ha.rule.create", body.rule, body
    )


@router.put(
    "/controllers/{controller_id}/ha/rules/{rule}",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Change an HA rule (Proxmox VE 9): the body is the whole rule as it should be",
)
async def update_ha_rule(
    controller_id: UUID,
    body: HARuleRequest,
    rule: str = Path(..., pattern=r"^[A-Za-z][A-Za-z0-9_-]{1,62}$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    if body.rule != rule:
        raise HTTPException(400, detail="The body names another HA rule than the path")
    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "ha.rule.update", rule, body
    )


@router.delete(
    "/controllers/{controller_id}/ha/rules/{rule}",
    response_model=ClusterOperationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Delete an HA rule (Proxmox VE 9); its resources stay HA-managed",
)
async def delete_ha_rule(
    controller_id: UUID,
    body: ClusterOperationRequest,
    rule: str = Path(..., pattern=r"^[A-Za-z][A-Za-z0-9_-]{1,62}$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).submit(
        controller_id, "ha.rule.delete", rule, body
    )


# ═══════════════════════════════════════════════════════════════════════════
# BULK OPERATIONS
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/bulk-action",
    response_model=list[BulkActionResult],
    summary="Execute an action on multiple VMs/CTs",
)
async def bulk_action(
    controller_id: UUID,
    body: BulkActionRequest,
    confirmed: bool = Query(
        False,
        description="Required for action=delete (irreversible). The UI's "
        "type-to-confirm dialog sets this; without it each delete is refused. "
        "Ignored for non-destructive actions.",
    ),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        targets = [t.model_dump() for t in body.targets]
        results = await svc.bulk_action(
            ctrl,
            targets,
            body.action,
            confirmed=confirmed,
            current_user=current_user,
            force=body.force,
        )
        return [BulkActionResult(**r) for r in results]
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/bulk-migrate",
    response_model=list[BulkActionResult],
    summary="Migrate multiple VMs/CTs to a target node",
)
async def bulk_migrate(
    controller_id: UUID,
    body: BulkMigrateRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        targets = [t.model_dump() for t in body.targets]
        results = await svc.bulk_migrate(
            ctrl,
            targets,
            body.target_node,
            body.online,
            restart=body.restart,
            current_user=current_user,
            force=body.force,
        )
        return [BulkActionResult(**r) for r in results]
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# GUEST AGENT
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/agent/info",
    response_model=GuestAgentInfoResponse,
    summary="Get guest agent info for a QEMU VM",
)
async def get_guest_agent_info(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_guest_agent_info(ctrl, node, vmid)
        if not result.success:
            raise GuestAgentError(502, result, "Guest agent not available")
        raw = result.data
        # Parse guest agent network interfaces
        interfaces = []
        if isinstance(raw, dict):
            for iface in raw.get("result", []):
                if not isinstance(iface, dict):
                    continue
                ips = []
                for addr in iface.get("ip-addresses", []):
                    if isinstance(addr, dict) and addr.get("ip-address"):
                        ips.append(addr["ip-address"])
                interfaces.append(
                    GuestAgentNetworkInterface(
                        name=iface.get("name", ""),
                        mac_address=iface.get("hardware-address", ""),
                        ip_addresses=ips,
                    )
                )
        return GuestAgentInfoResponse(interfaces=interfaces)
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# BACKUP JOB CRUD
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/backup/jobs/review",
    response_model=BackupJobReviewResponse,
    dependencies=[Depends(changes_nothing)],
    summary="Review a backup schedule change without modifying the provider",
)
async def review_backup_job(
    controller_id: UUID,
    body: BackupJobReviewRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_backup_jobs import HypervisorBackupJobService

    return await HypervisorBackupJobService(session, current_user).review(controller_id, body)


@router.post(
    "/controllers/{controller_id}/backup/jobs",
    response_model=BackupJobOperationResponse,
    status_code=202,
    summary="Create a reviewed backup schedule",
)
async def create_backup_job(
    controller_id: UUID,
    body: BackupJobOperationRequest,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_backup_jobs import HypervisorBackupJobService

    if body.action != "create":
        raise HTTPException(400, detail="Action must match the create endpoint")
    return await HypervisorBackupJobService(session, current_user).submit(controller_id, body)


@router.put(
    "/controllers/{controller_id}/backup/jobs/{job_id}",
    response_model=BackupJobOperationResponse,
    status_code=202,
    summary="Update a reviewed backup schedule",
)
async def update_backup_job(
    controller_id: UUID,
    body: BackupJobOperationRequest,
    job_id: str = Path(..., min_length=1, max_length=50, pattern=r"^[A-Za-z0-9][A-Za-z0-9_:-]*$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_backup_jobs import HypervisorBackupJobService

    if body.action != "update" or body.job_id != job_id:
        raise HTTPException(400, detail="Action and job ID must match the update endpoint")
    return await HypervisorBackupJobService(session, current_user).submit(controller_id, body)


@router.delete(
    "/controllers/{controller_id}/backup/jobs/{job_id}",
    response_model=BackupJobOperationResponse,
    status_code=202,
    summary="Delete a reviewed schedule without deleting archives",
)
async def delete_backup_job(
    controller_id: UUID,
    body: BackupJobOperationRequest,
    job_id: str = Path(..., min_length=1, max_length=50, pattern=r"^[A-Za-z0-9][A-Za-z0-9_:-]*$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_backup_jobs import HypervisorBackupJobService

    if body.action != "delete" or body.job_id != job_id:
        raise HTTPException(400, detail="Action and job ID must match the delete endpoint")
    return await HypervisorBackupJobService(session, current_user).submit(controller_id, body)


# ═══════════════════════════════════════════════════════════════════════════
# CONTAINER RRD
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/lxc/{vmid}/rrd",
    response_model=list[RRDPointResponse],
    summary="Get container RRD monitoring data",
)
async def get_container_rrd(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    timeframe: Literal["hour", "day", "week", "month", "year"] = Query("hour"),
    max_points: int = Query(500, ge=10, le=5000, description="Max data points (LTTB downsampling)"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_container_rrd(ctrl, node, vmid, timeframe, max_points=max_points)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# STORAGE UPLOAD
# ═══════════════════════════════════════════════════════════════════════════


# The largest ISO or template the upload accepts (the UI's limit).
STORAGE_UPLOAD_MAX_BYTES = 4 * 1024**3


class _UploadVolumeParser(MultiPartParser):
    """Starlette's multipart parser, writing a file part to ``directory``.

    Starlette spools a file part to the temp directory, which in the API container is
    a tmpfs counted against its memory limit, so a large ISO ran it out of memory
    before the upload service copied it to the upload volume. The part's file is
    swapped for one on the volume as the part starts, before anything is written."""

    def __init__(self, *args: Any, directory: str, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._directory = directory
        self._created: list[BinaryIO] = []

    def on_headers_finished(self) -> None:
        super().on_headers_finished()
        upload = self._current_part.file
        if upload is not None:
            spooled = upload.file
            upload.file = cast(
                BinaryIO, tempfile.NamedTemporaryFile(dir=self._directory, prefix="incoming-form-")
            )
            self._created.append(upload.file)
            self._files_to_close_on_error[-1] = upload.file  # type: ignore[call-overload]
            spooled.close()

    def discard(self) -> None:
        """Close, and so remove, every file this parser made."""
        for file in self._created:
            try:
                file.close()
            except OSError:
                logger.warning("could not remove an unfinished upload file", exc_info=True)


async def _read_upload_form(request: Request, directory: str) -> FormData:
    """The request's form, its file written to ``directory``; an empty form for a body
    that is not multipart (every field is then reported missing)."""
    content_type, _ = parse_options_header(request.headers.get("Content-Type"))
    if content_type != b"multipart/form-data":
        return FormData()
    parser: _UploadVolumeParser | None = None
    try:
        async with aclosing(request.stream()) as stream:
            parser = _UploadVolumeParser(
                request.headers, stream, max_files=1, max_fields=8, directory=directory
            )
            return await parser.parse()
    except BaseException as exc:
        # A form not read to its end (a dropped client, a cancelled request, a full
        # volume) leaves no file behind on the volume.
        if parser is not None:
            parser.discard()
        if isinstance(exc, MultiPartException):
            raise HTTPException(400, detail=reply_text(exc.message)) from None
        if isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise HTTPException(507, detail="Insufficient local upload capacity") from None
        raise


class _StorageUploadFields(BaseModel):
    """The upload's form fields besides the file."""

    request_id: UUID
    expected_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    content: str = Field(pattern=r"^(iso|vztmpl)$")
    size: int = Field(gt=0, le=STORAGE_UPLOAD_MAX_BYTES)
    force: bool = False
    confirmed: bool = False


_STORAGE_UPLOAD_BODY = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file", "request_id", "expected_digest", "content", "size"],
                    "properties": {
                        "file": {"type": "string", "format": "binary"},
                        "request_id": {"type": "string", "format": "uuid"},
                        "expected_digest": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
                        "content": {"type": "string", "pattern": "^(iso|vztmpl)$"},
                        "size": {
                            "type": "integer",
                            "exclusiveMinimum": 0,
                            "maximum": STORAGE_UPLOAD_MAX_BYTES,
                        },
                        "force": {"type": "boolean", "default": False},
                        "confirmed": {"type": "boolean", "default": False},
                    },
                }
            }
        },
    }
}


@router.post(
    "/controllers/{controller_id}/nodes/{node}/storage/{storage}/upload",
    response_model=StorageOperationResponse,
    status_code=202,
    summary="Submit a reviewed ISO or template upload",
    openapi_extra=_STORAGE_UPLOAD_BODY,
)
async def upload_to_storage(
    controller_id: UUID,
    node: str,
    storage: str,
    request: Request,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    # Release gate 20: the body is read here, once the caller is authenticated. As File
    # and Form parameters it was parsed, and the ISO spooled to disk, before any
    # dependency ran, so the web edge could not let a real ISO through (it caps bodies at
    # 50 MB) without letting anyone send one.
    from app.services import hypervisor_upload_blobs as blobs
    from app.services.hypervisor_storage_operations import HypervisorStorageOperationService

    # The file is written to the upload volume as it arrives, then copied once more
    # when it is reviewed: refuse a body the volume cannot hold twice before reading it.
    # A body of unknown length (sent in chunks) could not be checked, and filled the
    # volume while it was parsed: it is refused. Browsers and API
    # clients send a form with its length.
    declared = request.headers.get("content-length", "")
    if not declared.isdigit():
        raise HTTPException(411, detail="An upload must declare its Content-Length")
    # The controller and its site first, too: a caller who cannot reach them never has
    # the file read.
    service = HypervisorStorageOperationService(session, current_user)
    await service.check_target(controller_id)
    # The caller's checks are done: end their transaction now, before the volume is
    # swept and its reservation awaited, so neither a slow volume nor another upload's
    # turn holds the database connection or the controller's and site's locks (12-18
    # review); nor does a slow upload hold an idle one (PgBouncer ends a transaction
    # idle for five minutes). The session starts a new one for the review.
    await session.commit()
    root = blobs._root()
    # A worker stopped mid-upload (a crash, a kill) leaves its file: remove old ones.
    await asyncio.to_thread(blobs.sweep_abandoned, root)
    # Held until the request ends: an upload running meanwhile counts it, and two at once
    # no longer both pass the check and fill the volume (SORT row 113).
    hold = await blobs.hold(root, 2 * int(declared) + blobs.RESERVE_BYTES)
    if hold is None:
        raise HTTPException(507, detail="Insufficient local upload capacity")
    try:
        form = await _read_upload_form(request, str(root))
        try:
            file = form.get("file")
            errors: list[dict[str, Any]] = []
            # A field sent twice took its last value unseen, and a file part sent as text
            # was reported missing: each is refused for what it is.
            for name in sorted({key for key, _ in form.multi_items()}):
                if len(form.getlist(name)) > 1:
                    errors.append(
                        {"type": "duplicate", "loc": ("body", name), "msg": "Field sent twice"}
                    )
            if file is None:
                errors.append({"type": "missing", "loc": ("body", "file"), "msg": "Field required"})
            elif not isinstance(file, UploadFile):
                errors.append(
                    {
                        "type": "file_type",
                        "loc": ("body", "file"),
                        "msg": "Expected a file, got text",
                    }
                )
            try:
                fields = _StorageUploadFields.model_validate(
                    {k: v for k, v in form.items() if k != "file"}
                )
            except ValidationError as exc:
                errors += [{**e, "loc": ("body", *e["loc"])} for e in exc.errors(include_url=False)]
            if errors or not isinstance(file, UploadFile):
                raise RequestValidationError(errors)
            if not file.filename or len(file.filename) > 255:
                raise HTTPException(400, detail="A filename of 1 to 255 characters is required")
            body = StorageOperationRequest(
                action="upload",
                filename=file.filename,
                content="iso" if fields.content == "iso" else "vztmpl",
                size=fields.size,
                request_id=fields.request_id,
                expected_digest=fields.expected_digest,
                force=fields.force,
                confirmed=fields.confirmed,
            )
            return await service.submit(controller_id, node, storage, body, file)
        finally:
            await form.close()
    finally:
        hold.release()


# ═══════════════════════════════════════════════════════════════════════════
# FLEET DASHBOARD (MULTI-CLUSTER)
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/fleet/dashboard",
    response_model=FleetDashboardResponse,
    summary="Get fleet-wide hypervisor dashboard across all Proxmox clusters",
)
async def get_fleet_dashboard(
    site_id: UUID | None = Query(None),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    """Aggregate hypervisor metrics across ALL registered Proxmox controllers."""
    stmt = select(Controller).where(
        Controller.controller_type.in_(("proxmox", "pve")),
        Controller.deleted_at.is_(None),
    )
    if site_id:
        stmt = stmt.where(Controller.site_id == site_id)
    # Tenant scoping (canonical helper: org-via-Site + per-user site grant).
    if current_user:
        stmt = stmt.where(tenant_filter(Controller, current_user))
    result = await session.execute(stmt)
    controllers = list(result.scalars().all())

    if not controllers:
        return FleetDashboardResponse()

    try:
        svc = HypervisorService(session)
        return await svc.get_fleet_dashboard(controllers)
    except Exception as e:
        logger.error("Fleet dashboard error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to fetch fleet dashboard")


# ═══════════════════════════════════════════════════════════════════════════
# APT / UPDATES
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/apt/updates",
    response_model=None,
    summary="Get available APT package updates",
)
async def get_node_apt_updates(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_node_apt_updates(ctrl, node)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get APT updates"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/apt/refresh",
    response_model=None,
    summary="Refresh APT package index",
)
async def refresh_node_apt(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.refresh_node_apt(ctrl, node)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to refresh APT"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/apt/versions",
    response_model=None,
    summary="Get installed package versions",
)
async def get_node_apt_versions(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_node_apt_versions(ctrl, node)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get APT versions"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# CERTIFICATES
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/certificates",
    response_model=None,
    summary="Get node TLS certificates",
)
async def get_node_certificates(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_node_certificates(ctrl, node)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get certificates"
            )
        # Cert listings include the certificate body (public) but
        # Proxmox CAN echo private-key fields on custom uploads.
        # redact_secrets covers private_key / tls_key / privkey /
        # ca_key keys.
        return redact_secrets(result.data) if isinstance(result.data, (dict, list)) else result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/certificates/review",
    response_model=CertificateReviewResponse,
    dependencies=[Depends(changes_nothing)],
    summary="Read and review certificate impact without writing to Proxmox",
)
async def review_node_certificate(
    controller_id: UUID,
    body: CertificateReviewRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_certificates import HypervisorCertificateService

    return await HypervisorCertificateService(session, current_user).review(
        controller_id, node, body
    )


@router.post(
    "/controllers/{controller_id}/nodes/{node}/certificates/acme/renew",
    response_model=CertificateOperationResponse,
    status_code=202,
    summary="Submit reviewed certificate renew",
)
async def renew_node_acme_certificate(
    controller_id: UUID,
    body: CertificateOperationRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_certificates import HypervisorCertificateService

    return await HypervisorCertificateService(session, current_user).submit(
        controller_id, node, "renew", body
    )


@router.post(
    "/controllers/{controller_id}/nodes/{node}/certificates/custom",
    response_model=CertificateOperationResponse,
    status_code=202,
    summary="Submit reviewed certificate upload",
)
async def upload_custom_certificate(
    controller_id: UUID,
    body: UploadCertificateRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_certificates import HypervisorCertificateService

    return await HypervisorCertificateService(session, current_user).submit(
        controller_id, node, "upload", body
    )


@router.get(
    "/controllers/{controller_id}/nodes/{node}/subscription",
    response_model=None,
    summary="Get node subscription status",
)
async def get_node_subscription(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_node_subscription(ctrl, node)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get subscription"
            )
        # Subscription key + signature are sensitive. redact_secrets
        # strips ``key``, ``signature``, plus the standard token /
        # secret family.
        return redact_secrets(result.data) if isinstance(result.data, dict) else result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# CROSS-CLUSTER MIGRATION
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/remote-migrate",
    response_model=None,
    summary="Remote-migrate a VM to another cluster",
)
async def remote_migrate_vm(
    controller_id: UUID,
    body: RemoteMigrateRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    await refuse_a_blocked_name("target_host", validate_host, body.target_host)
    # a source-destroying remote migration must be explicitly
    # confirmed — never silent. (The default is now delete_source=false; this
    # guards the case where an operator sets delete_source=true.)
    if body.delete_source and not body.confirmed:
        raise confirmation_required(
            "Remote migration with delete_source=true permanently destroys the "
            "source VM after transfer; resubmit with confirmed=true to proceed.",
            confirm_with="confirmed",
        )
    try:
        svc = HypervisorService(session)
        result = await svc.remote_migrate_vm(ctrl, node, vmid, body)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Remote migration failed"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/lxc/{vmid}/remote-migrate",
    response_model=None,
    summary="Remote-migrate a container to another cluster",
)
async def remote_migrate_container(
    controller_id: UUID,
    body: RemoteMigrateContainerRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    await refuse_a_blocked_name("target_host", validate_host, body.target_host)
    # a source-destroying remote migration must be explicitly
    # confirmed — never silent. (The default is now delete_source=false; this
    # guards the case where an operator sets delete_source=true.)
    if body.delete_source and not body.confirmed:
        raise confirmation_required(
            "Remote migration with delete_source=true permanently destroys the "
            "source container after transfer; resubmit with confirmed=true to proceed.",
            confirm_with="confirmed",
        )
    try:
        svc = HypervisorService(session)
        result = await svc.remote_migrate_container(ctrl, node, vmid, body)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Remote migration failed"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# SDN
# ═══════════════════════════════════════════════════════════════════════════


@router.get("/controllers/{controller_id}/sdn/attachments", response_model=SdnAttachmentInspection)
async def inspect_sdn_attachments(
    controller_id: UUID,
    current_user=Depends(require_permissions("hypervisor:read")),
    session: AsyncSession = Depends(get_db),
):
    return await HypervisorSdnService(session, current_user).attachments(controller_id)


@router.get("/controllers/{controller_id}/sdn/dependencies", response_model=SdnDependencyInspection)
async def inspect_sdn_dependencies(
    controller_id: UUID,
    current_user=Depends(require_permissions("hypervisor:read")),
    session: AsyncSession = Depends(get_db),
):
    return await HypervisorSdnService(session, current_user).dependencies(controller_id)


@router.get("/controllers/{controller_id}/sdn/inspection", response_model=SdnInspection)
async def inspect_sdn(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    return await HypervisorSdnService(session, current_user).inspect(controller_id)


@router.get(
    "/controllers/{controller_id}/sdn/nodes/{node}/dry-run", response_model=SdnDryRunObservation
)
async def inspect_sdn_dry_run(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[A-Za-z0-9][A-Za-z0-9.-]*$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    return await HypervisorSdnService(session, current_user).dry_run(controller_id, node)


@router.get(
    "/controllers/{controller_id}/sdn/zones",
    response_model=None,
    summary="Get SDN zones",
)
async def get_sdn_zones(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_sdn_zones(ctrl)
        if not result.success:
            raise HTTPException(  # Proxmox's failure, not the caller's (E1443)
                status_code=502, detail=reply_text(result.error) or "Failed to get SDN zones"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/sdn/vnets",
    response_model=None,
    summary="Get SDN vnets",
)
async def get_sdn_vnets(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_sdn_vnets(ctrl)
        if not result.success:
            raise HTTPException(  # Proxmox's failure, not the caller's (E1443)
                status_code=502, detail=reply_text(result.error) or "Failed to get SDN vnets"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/sdn/controllers",
    response_model=None,
    summary="Get SDN controllers",
)
async def get_sdn_controllers(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_sdn_controllers(ctrl)
        if not result.success:
            raise HTTPException(  # Proxmox's failure, not the caller's (E1443)
                status_code=502, detail=reply_text(result.error) or "Failed to get SDN controllers"
            )
        # a Proxmox SDN controller of type bgp/evpn carries a `password`
        # (BGP MD5 / TCP-AO neighbor auth secret). Redact before returning to a
        # hypervisor:read (viewer) caller — parity with get_node_certificates (:2284).
        return redact_secrets(result.data) if isinstance(result.data, (dict, list)) else result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# GUEST AGENT (EXEC / FILE)
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/agent/exec",
    response_model=None,
    summary="Execute a command via QEMU guest agent",
)
async def agent_exec(
    controller_id: UUID,
    body: AgentExecRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    confirmed: bool = Query(
        False,
        description="Must be true to run the command (arbitrary code execution in "
        "the guest). Submitting the command via the UI sets this; without it the API "
        "returns 409. Still refused while read-only mode is on.",
    ),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.agent_exec(
            ctrl, node, vmid, body.command, body.input_data, confirmed=confirmed
        )
        if not result.success:
            raise GuestAgentError(400, result, "Agent exec failed")
        # Guest output flows straight to the FE — whatever the
        # command printed (cat /etc/shadow, env, env | grep PASS)
        # would otherwise be returned verbatim.
        return redact_secrets(result.data)
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/agent/exec-status/{pid}",
    response_model=None,
    summary="Get guest agent exec status",
)
async def agent_exec_status(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    pid: int = Path(..., ge=0),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.agent_exec_status(ctrl, node, vmid, pid)
        if not result.success:
            raise GuestAgentError(400, result, "Agent exec status failed")
        # The exec-status payload carries stdout/stderr from the
        # finished command — redact the same way as agent_exec.
        return redact_secrets(result.data)
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/agent/file-read",
    response_model=None,
    summary="Read a file inside VM via guest agent",
)
async def agent_file_read(
    controller_id: UUID,
    body: AgentFileReadRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.agent_file_read(ctrl, node, vmid, body.file)
        if not result.success:
            raise GuestAgentError(400, result, "Agent file read failed")
        # File contents flow through unredacted otherwise — reading
        # /home/.bash_history, /etc/cloud/cloud.cfg, etc. would
        # surface secrets the guest has on disk.
        return redact_secrets(result.data)
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/agent/file-write",
    response_model=None,
    summary="Write a file inside VM via guest agent",
)
async def agent_file_write(
    controller_id: UUID,
    body: AgentFileWriteRequest,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    confirmed: bool = Query(
        False,
        description="Must be true to write the file (modifies the guest filesystem). "
        "Submitting via the UI sets this; without it the API returns 409. Still "
        "refused while read-only mode is on.",
    ),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.agent_file_write(
            ctrl, node, vmid, body.file, body.content, confirmed=confirmed
        )
        if not result.success:
            raise GuestAgentError(400, result, "Agent file write failed")
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# PENDING CONFIG
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/pending",
    response_model=None,
    summary="Get VM pending configuration changes",
)
async def get_vm_pending_config(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_vm_pending_config(ctrl, node, vmid)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get pending config"
            )
        # Strip sensitive keys from pending config entries
        data = result.data
        if isinstance(data, list):
            data = [
                e
                for e in data
                if not (isinstance(e, dict) and _hidden_in_a_guest(str(e.get("key") or "")))
            ]
        return data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/lxc/{vmid}/pending",
    response_model=None,
    summary="Get container pending configuration changes",
)
async def get_container_pending_config(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_container_pending_config(ctrl, node, vmid)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get pending config"
            )
        # Strip sensitive keys from pending config entries
        data = result.data
        if isinstance(data, list):
            data = [
                e
                for e in data
                if not (isinstance(e, dict) and _hidden_in_a_guest(str(e.get("key") or "")))
            ]
        return data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# CLUSTER EXTRAS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/cluster/options",
    response_model=None,
    summary="Get cluster-wide options",
)
async def get_cluster_options(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_cluster_options(ctrl)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get cluster options"
            )
        # Cluster options can hold notifications API tokens, mail
        # auth, etc. Apply central redact_secrets defense.
        return redact_secrets(result.data) if isinstance(result.data, dict) else result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/cluster/log",
    response_model=None,
    summary="Get cluster log",
)
async def get_cluster_log(
    controller_id: UUID,
    max_entries: int = Query(50, ge=1, le=5000),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_cluster_log(ctrl, max_entries)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get cluster log"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/cluster/config/nodes",
    response_model=None,
    summary="Get cluster corosync config nodes",
)
async def get_cluster_config_nodes(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_cluster_config_nodes(ctrl)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get config nodes"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/cluster/replication",
    response_model=None,
    summary="Get cluster replication jobs",
)
async def get_cluster_replication(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_cluster_replication(ctrl)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get replication jobs"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/cluster/replication/{replication_id}/log",
    response_model=None,
    summary="Get replication job log",
)
async def get_replication_log(
    controller_id: UUID,
    replication_id: str = Path(..., min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9._:-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        result = await svc.get_replication_log(ctrl, replication_id)
        if not result.success:
            raise HTTPException(
                status_code=400, detail=reply_text(result.error) or "Failed to get replication log"
            )
        return result.data
    except HTTPException:
        raise
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except AdapterError:
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# GUEST FIREWALL (per VM/CT)
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/firewall/rules",
    response_model=None,
    summary="Get guest firewall rules for a VM/CT",
)
async def get_guest_firewall_rules(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: str = Path(..., pattern=r"^(qemu|lxc)$"),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_guest_firewall_rules(ctrl, node, vm_type, vmid)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/nodes/{node}/{vm_type}/{vmid}/firewall/options",
    response_model=None,
    summary="Get guest firewall options for a VM/CT",
)
async def get_guest_firewall_options(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    vm_type: str = Path(..., pattern=r"^(qemu|lxc)$"),
    vmid: int = Path(..., ge=100, le=999999999),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_guest_firewall_options(ctrl, node, vm_type, vmid)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get(
    "/controllers/{controller_id}/cluster/firewall/options",
    response_model=None,
    summary="Get cluster firewall options",
)
async def get_cluster_fw_options(
    controller_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_cluster_firewall_options(ctrl)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# FLEET TASK STATISTICS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/fleet/task-statistics",
    response_model=FleetTaskStatistics,
    summary="Get cross-controller task statistics",
)
async def get_fleet_task_statistics(
    site_id: UUID | None = Query(None),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    """Aggregate task statistics across all registered Proxmox controllers."""
    stmt = select(Controller).where(
        Controller.controller_type.in_(("proxmox", "pve")),
        Controller.deleted_at.is_(None),
    )
    if site_id:
        stmt = stmt.where(Controller.site_id == site_id)
    # Tenant scoping (canonical helper: org-via-Site + per-user site grant).
    if current_user:
        stmt = stmt.where(tenant_filter(Controller, current_user))
    result = await session.execute(stmt)
    controllers = list(result.scalars().all())

    if not controllers:
        return FleetTaskStatistics()

    try:
        svc = HypervisorService(session)
        return await svc.get_fleet_task_statistics(controllers)
    except Exception as e:
        logger.error("Fleet task statistics error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to fetch fleet task statistics")


# ═══════════════════════════════════════════════════════════════════════════
# CEPH DETAIL
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/ceph/detail",
    response_model=CephDetailResponse,
    summary="Get full Ceph cluster detail",
)
async def get_ceph_detail(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_ceph_detail(ctrl, node)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# NODE SENSORS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/sensors",
    response_model=NodeSensors,
    summary="Get node sensor/temperature data",
)
async def get_node_sensors(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        data = await svc.get_node_sensors(ctrl, node)
        return NodeSensors(**data)
    except (ConnectionError, ValueError) as e:  # not read, or not in a form we can read
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# DISK SMART
# ═══════════════════════════════════════════════════════════════════════════


# Disk device paths accepted by the SMART endpoint.
#
# This was ``^/dev/[a-z]+[0-9]*$``, which cannot match an NVMe device: after
# ``nvme`` (letters) comes ``0`` (digits) and then ``n`` (a letter again), and
# the pattern allows no letters after the digits. So ``/dev/nvme0n1`` was
# rejected with "Invalid disk path" and SMART health was unreachable for every
# NVMe disk -- which on a modern Proxmox host is usually all of them. SATA
# worked, so the feature looked fine on older hardware.
#
# Kept as a strict allowlist rather than widened to ``[a-z0-9]+``: this value
# is a device path handed to the hypervisor, and an allowlist of the shapes
# Linux actually uses is the whole point of the check.
_RE_DISK = re.compile(
    r"^/dev/(?:"
    r"[sv]d[a-z]+"  # /dev/sda, /dev/vdb
    r"|hd[a-z]+"  # /dev/hda (legacy IDE)
    r"|xvd[a-z]+"  # /dev/xvda (Xen)
    r"|nvme\d+n\d+"  # /dev/nvme0n1
    r"|mmcblk\d+"  # /dev/mmcblk0
    r"|sg\d+"  # /dev/sg0 (SCSI generic)
    r")$"
)


@router.get(
    "/controllers/{controller_id}/nodes/{node}/disks/smart",
    summary="Get SMART health data for a specific disk",
)
async def get_disk_smart(
    controller_id: UUID,
    node: str = Path(..., min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9._-]+$"),
    disk: str = Query(..., description="Disk device path, e.g. /dev/sda"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    _validate_path_param(node, _RE_NODE, "node")
    if not _RE_DISK.match(disk):
        raise HTTPException(status_code=400, detail=f"Invalid disk path: {disk!r}")
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_disk_smart(ctrl, node, disk)
    except (ConnectionError, ValueError) as e:  # not read, or not in a form we can read
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (read-only->403, conn->502); HTTPExceptions pass through
    except Exception as e:
        logger.error("Hypervisor API error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


# ═══════════════════════════════════════════════════════════════════════════
# BACKUP AGE REPORT
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/backup/age-report",
    response_model=BackupAgeResponse,
    summary="Get backup age report across all VMs",
)
async def get_backup_age_report(
    controller_id: UUID,
    threshold_hours: int = Query(24, ge=1, le=8760, description="Stale threshold in hours"),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    ctrl = await _get_controller(controller_id, session, current_user)
    try:
        svc = HypervisorService(session)
        return await svc.get_backup_age_report(ctrl, threshold_hours)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (conn->502, read-only->403)
    except Exception as e:
        logger.error("Backup age report error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to generate backup age report")


# ═══════════════════════════════════════════════════════════════════════════
# BACKUP RESTORE
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/controllers/{controller_id}/backup/restore",
    response_model=None,
    summary="Restore a VM or container from a backup archive",
)
async def restore_backup(
    controller_id: UUID,
    body: RestoreBackupRequest = Body(...),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    """Restore a VM or container from a backup archive."""
    try:
        ctrl = await _get_controller(controller_id, session, current_user)
        svc = HypervisorService(session)
        result = await svc.restore_backup(
            ctrl,
            body.node,
            body.vm_type,
            body.archive,
            body.vmid,
            body.storage,
            body.start_after_restore,
            body.unique_mac,
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (conn->502, read-only->403)
    except Exception:
        logger.exception("Failed to restore backup")
        raise HTTPException(status_code=500, detail="Failed to restore backup")


# ═══════════════════════════════════════════════════════════════════════════
# PRUNE BACKUPS
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/storage/{storage}/prune-preview",
    response_model=None,
    summary="Get prune preview for backup storage",
)
async def get_prune_preview(
    controller_id: UUID,
    node: str = Path(..., pattern=r"^[a-zA-Z0-9._-]+$"),
    storage: str = Path(..., pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int | None = Query(None, ge=100),
    keep_last: int | None = Query(None, ge=1, le=100000),
    keep_hourly: int | None = Query(None, ge=1, le=100000),
    keep_daily: int | None = Query(None, ge=1, le=100000),
    keep_weekly: int | None = Query(None, ge=1, le=100000),
    keep_monthly: int | None = Query(None, ge=1, le=100000),
    keep_yearly: int | None = Query(None, ge=1, le=100000),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    """Which backups a prune would keep and remove (Proxmox's dry run).

    With keep options, a prune with those options (what a staged prune with the same
    options deletes); without, the storage's own retention.
    """
    try:
        ctrl = await _get_controller(controller_id, session, current_user)
        svc = HypervisorService(session)
        return await svc.get_prune_preview(
            ctrl,
            node,
            storage,
            vmid,
            keep_last=keep_last,
            keep_hourly=keep_hourly,
            keep_daily=keep_daily,
            keep_weekly=keep_weekly,
            keep_monthly=keep_monthly,
            keep_yearly=keep_yearly,
        )
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (conn->502, read-only->403)
    except Exception:
        logger.exception("Failed to get prune preview")
        raise HTTPException(status_code=500, detail="Failed to get prune preview")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/storage/{storage}/prune",
    response_model=None,
    summary="Execute backup pruning on storage",
)
async def prune_backups(
    controller_id: UUID,
    node: str = Path(..., pattern=r"^[a-zA-Z0-9._-]+$"),
    storage: str = Path(..., pattern=r"^[a-zA-Z0-9._-]+$"),
    body: PruneBackupsRequest = Body(...),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    """Execute backup pruning with the specified retention policy."""
    try:
        ctrl = await _get_controller(controller_id, session, current_user)
        svc = HypervisorService(session)
        return await svc.prune_backups(
            ctrl,
            node,
            storage,
            body.keep_last,
            body.keep_hourly,
            body.keep_daily,
            body.keep_weekly,
            body.keep_monthly,
            body.keep_yearly,
            body.vmid,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (conn->502, read-only->403)
    except Exception:
        logger.exception("Failed to prune backups")
        raise HTTPException(status_code=500, detail="Failed to prune backups")


# ═══════════════════════════════════════════════════════════════════════════
# CLOUDINIT
# ═══════════════════════════════════════════════════════════════════════════


@router.get(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/cloudinit",
    response_model=None,
    summary="Get CloudInit config for a QEMU VM",
)
async def get_cloudinit(
    controller_id: UUID,
    node: str = Path(..., pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permissions("hypervisor:read")),
):
    """Get the CloudInit configuration for a QEMU virtual machine."""
    try:
        ctrl = await _get_controller(controller_id, session, current_user)
        svc = HypervisorService(session)
        cfg = await svc.get_cloudinit_config(ctrl, node, vmid)
        # CloudInit may contain cipassword, sshkeys, ipconfigN with
        # inline credentials. redact_secrets() centralizes the
        # strip-list + handles the ipconfig prefix-match pattern.
        return redact_secrets(cfg) if isinstance(cfg, dict) else cfg
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        raise  # app-level handlers map these (conn->502, read-only->403)
    except Exception:
        logger.exception("Failed to get CloudInit config")
        raise HTTPException(status_code=500, detail="Failed to get CloudInit config")


@router.put(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/cloudinit",
    response_model=None,
    summary="Update CloudInit config for a QEMU VM",
)
async def update_cloudinit(
    controller_id: UUID,
    node: str = Path(..., pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100),
    body: CloudInitConfig = Body(...),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    """Update CloudInit configuration (ciuser, sshkeys, ipconfig, etc.).

    A setting left out is kept; an empty value removes it from the guest.
    """
    try:
        ctrl = await _get_controller(controller_id, session, current_user)
        svc = HypervisorService(session)
        config = {k: v for k, v in body.model_dump().items() if v is not None}
        return await svc.update_cloudinit_config(ctrl, node, vmid, config)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        # Read-only mode, device busy, controller not found: already the answer. An
        # adapter's error is mapped by the app-level handlers.
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except Exception:
        logger.exception("Failed to update CloudInit config")
        raise HTTPException(status_code=500, detail="Failed to update CloudInit config")


@router.post(
    "/controllers/{controller_id}/nodes/{node}/qemu/{vmid}/cloudinit/regenerate",
    response_model=None,
    summary="Regenerate CloudInit drive",
)
async def regenerate_cloudinit(
    controller_id: UUID,
    node: str = Path(..., pattern=r"^[a-zA-Z0-9._-]+$"),
    vmid: int = Path(..., ge=100),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    """Regenerate the CloudInit ISO drive after config changes."""
    try:
        ctrl = await _get_controller(controller_id, session, current_user)
        svc = HypervisorService(session)
        return await svc.regenerate_cloudinit(ctrl, node, vmid)
    except ConnectionError as e:
        raise HTTPException(status_code=502, detail=reply_text(e))
    except (AdapterError, HTTPException):
        # Read-only mode, device busy: already the answer. An adapter's error is
        # mapped by the app-level handlers.
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except Exception:
        logger.exception("Failed to regenerate CloudInit drive")
        raise HTTPException(status_code=500, detail="Failed to regenerate CloudInit drive")


# ═══════════════════════════════════════════════════════════════════════════
# ALERT HYSTERESIS
# ═══════════════════════════════════════════════════════════════════════════


@router.post(
    "/alerts/evaluate-hysteresis",
    response_model=HysteresisEvaluateResponse,
    summary="Evaluate alert hysteresis state machine",
)
async def evaluate_hysteresis(
    request: HysteresisEvaluateRequest,
    current_user=Depends(require_permissions("hypervisor:read")),
):
    try:
        new_state, should_fire, should_resolve = evaluate_with_hysteresis(
            current_value=request.current_value,
            threshold=request.threshold,
            operator=request.operator,
            state=request.state,
            config=request.config,
        )
        return HysteresisEvaluateResponse(
            state=new_state,
            should_fire=should_fire,
            should_resolve=should_resolve,
        )
    except Exception as e:
        logger.error("Hysteresis evaluation error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to evaluate hysteresis")


@router.get(
    "/controllers/{controller_id}/cluster-operations/review",
    response_model=ClusterOperationReview,
    summary="Review cluster impact before node power or HA configuration changes",
)
async def review_cluster_operation(
    controller_id: UUID,
    action: str = Query(..., max_length=32),
    target: str = Query(..., max_length=63),
    group: str = Query("", max_length=63),
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_min_role("site_admin")),
):
    from app.services.hypervisor_cluster_operations import HypervisorClusterOperationService

    return await HypervisorClusterOperationService(session, current_user).review(
        controller_id, action, target, group
    )


from app.modules.hypervisor.firewall_api import router as firewall_router

router.include_router(firewall_router)
