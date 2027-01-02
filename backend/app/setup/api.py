# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Setup Wizard API
==============================

FastAPI routes for setup wizard.
All endpoints are public (no JWT required) but guarded by a
"setup incomplete" dependency so they cannot be re-run after first use.
"""

import logging
from collections.abc import Sequence
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    status,
)
from pydantic import BaseModel, Field

from app.core.security_utils import MAX_BACKUP_IMPORT_BYTES
from app.core.upload_form import file_and_fields, form_schema, read_upload_form
from app.core.url_secrets import reply_text

logger = logging.getLogger(__name__)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import with_parent

from app.core.dependencies import (
    CurrentUser,
    get_current_user_optional,
    is_unscoped_superuser,
)
from app.db.session import get_session
from app.models.core import Organization, Site, User, UserRole
from app.setup.schemas import (
    AdminCreateRequest,
    AdminCreateResponse,
    ControllerAddRequest,
    ControllerAddResponse,
    ControllerTestResult,
    ControllerTypeInfo,
    DatabaseCheckResponse,
    ModuleOption,
    ModuleSelectionRequest,
    ModuleSelectionResponse,
    OrganizationCreateRequest,
    OrganizationCreateResponse,
    SampleDataRequest,
    SampleDataResponse,
    SetupCompleteRequest,
    SetupCompleteResponse,
    SetupStatus,
    WelcomeResponse,
)
from app.setup.service import SetupService
from app.setup.setup_code import (
    announce_setup_code,
    clear_setup_code,
    supplied_setup_code,
    verify_setup_code,
)

router = APIRouter(prefix="/setup", tags=["setup"])


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------


async def get_setup_service(db: AsyncSession = Depends(get_session)) -> SetupService:
    return SetupService(db)


# The read-only checks (GET /welcome, GET /database) were open before the setup
# code existed and change nothing; the wizard calls GET /welcome before it can
# show the code field, so requiring the code there locked every fresh install
# out of its own wizard (found in review of the 26.11.3 candidate).
_READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def setup_code_for_change(request: Request) -> str | None:
    """The setup code a CHANGING request carries; None for a read-only one."""
    if request.method in _READ_ONLY_METHODS:
        return None
    return supplied_setup_code(request)


async def require_setup_incomplete(
    service: SetupService = Depends(get_setup_service),
    setup_code: str | None = Depends(setup_code_for_change),
) -> SetupService:
    """Gate setup endpoints: only allow if no super_admin exists.

    A request that changes something must also carry the one-time setup code
    (``app.setup.setup_code``): without it, the first client to reach a
    fresh install became its administrator.

    Setup is complete IFF at least one non-deleted ``super_admin`` user
    exists in the database. This is the correct invariant: a fresh
    install has no super_admin, and the first POST /setup/admin creates
    one.

    IMPORTANT: Do NOT use the ``Organization.settings``
    JSONB ``setup_completed`` flag as the authorization gate. That flag
    lives on a user-mutable row and can be wiped by pg_dump/restore,
    seed scripts, mid-flight failures, or row deletion — any of which
    would re-open the unauthenticated setup endpoint and allow a single
    request to create a new ``super_admin``. The super_admin existence
    check is enforced at the database level and cannot be bypassed this
    way.
    """
    count_result = await service.db.execute(
        select(func.count())
        .select_from(User)
        .where(
            User.role == UserRole.SUPER_ADMIN,
            User.deleted_at.is_(None),
        )
    )
    count = count_result.scalar() or 0
    if count > 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Setup already complete. Login with existing credentials.",
        )
    if setup_code is not None:
        await verify_setup_code(setup_code)
    return service


async def require_setup_authorized(
    service: SetupService = Depends(get_setup_service),
    current_user: CurrentUser | None = Depends(get_current_user_optional),
    setup_code: str | None = Depends(setup_code_for_change),
) -> SetupService:
    """Gate the POST-admin wizard steps (enable-modules, controllers, complete).

    These run AFTER the admin + org are created in one transaction, so
    ``require_setup_incomplete`` (which 403s the moment a super_admin exists)
    would wrongly block the rest of the SAME wizard run. Authorize instead by
    EITHER:
      - no super_admin exists yet (fresh install, anonymous wizard still safe), OR
      - the request is the authenticated super_admin who just ran the wizard
        (it logs in immediately after POST /setup/admin).

    Admin CREATION itself keeps the strict ``require_setup_incomplete`` gate, so
    an UNauthenticated request can never create a
    second super_admin once one exists. This dependency only authorizes
    NON-privilege-granting configuration steps for the real, just-created admin.
    """
    count = (
        await service.db.scalar(
            select(func.count())
            .select_from(User)
            .where(User.role == UserRole.SUPER_ADMIN, User.deleted_at.is_(None))
        )
    ) or 0
    if count == 0:
        # Fresh install: the anonymous wizard may proceed with the setup code.
        if setup_code is not None:
            await verify_setup_code(setup_code)
        return service
    if current_user is not None and is_unscoped_superuser(current_user):
        return service  # the just-created super_admin finishing setup
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Setup already complete. Log in as an administrator to change configuration.",
    )


# ===========================================================================
# Status  (always accessible — even after setup)
# ===========================================================================


@router.get("/status", response_model=SetupStatus, summary="Get setup status")
async def get_setup_status(
    service: SetupService = Depends(get_setup_service),
) -> SetupStatus:
    result = await service.get_setup_status()
    if not result.is_complete:
        await announce_setup_code()
    return result


# ===========================================================================
# Restore branch — first-install "Restore from Backup" (UniFi/Home-Assistant model)
# ===========================================================================


class _VaultFields(BaseModel):
    """The form's fields besides the backup file."""

    passphrase: str = Field(min_length=1)
    org_name: str | None = None


@router.post(
    "/restore",
    summary="First-install restore: rebuild this instance from a .fsdnvault full backup",
    openapi_extra=form_schema(
        required=("file", "passphrase"),
        passphrase={"type": "string", "minLength": 1},
        org_name={"type": "string"},
    ),
)
async def restore_from_vault(
    request: Request,
    service: SetupService = Depends(require_setup_incomplete),
) -> dict[str, Any]:
    """Restore a fresh install from an uploaded secure (``.fsdnvault``) backup.

    Gated by ``require_setup_incomplete`` exactly like admin creation — only callable
    while no ``super_admin`` exists, so it can't be used to overwrite a live instance.
    The vault is decrypted with the operator passphrase (the salt rides in the file
    header — no origin DB row needed), the Organization is recreated with its original
    id, and every contributor is restored INCLUDING secrets (re-keyed onto this
    instance). The restored ``super_admin`` makes setup complete and the operator's
    old login works.
    """
    # The setup is open and its code is right: only now is the file read (E1910). A slow
    # upload does not hold the transaction of that check.
    await service.db.rollback()
    form = await read_upload_form(request, None, limit=MAX_BACKUP_IMPORT_BYTES)
    try:
        file, fields = file_and_fields(form, _VaultFields)
        raw = await file.read()
    finally:
        # The temp directory of the container is memory: free it before the decryption.
        await form.close()
    return await _rebuild_from_vault(raw, fields.passphrase, fields.org_name or None, service)


async def _rebuild_from_vault(
    raw: bytes, passphrase: str, org_name: str | None, service: SetupService
) -> dict[str, Any]:
    from app.services.backup import (
        BackupRecoveryError,
        BackupService,
        backup_failure_detail,
        capture_first_install_undo_point,
    )

    def _failed(exc: Exception) -> HTTPException:
        if isinstance(exc, BackupRecoveryError):
            return HTTPException(
                status.HTTP_409_CONFLICT,
                backup_failure_detail(
                    exc, "Vault restore did not complete; review archive compatibility."
                ),
            )
        if isinstance(exc, ValueError):
            return HTTPException(
                status.HTTP_400_BAD_REQUEST,
                backup_failure_detail(
                    exc, "Invalid vault archive or passphrase; verify the backup and retry."
                ),
            )
        # Parser/database failures can embed decrypted records and credentials.
        # Keep diagnostics to the error class, without provider text or traceback.
        logger.error("First-install vault restore failed (%s)", type(exc).__name__)
        return HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "Vault restore failed; check archive and database availability.",
        )

    backup = BackupService(service.db)
    try:
        # Read before the bootstrap lock: an organization this instance already
        # holds is snapshotted first, in a session of its own, because that commit
        # would let the transaction's lock go (row 55).
        vault = await backup.parse_fresh_vault(raw, passphrase=passphrase)
        undo_point = await capture_first_install_undo_point(service.db, vault.organization_id)
    except Exception as exc:
        await service.db.rollback()
        raise _failed(exc) from None

    # The initial dependency can become stale while another bootstrap commits.
    # Share administrator creation's transaction lock and recheck before restore.
    if not await service.lock_bootstrap_if_incomplete():
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Setup already complete. Login with existing credentials.",
        )

    try:
        result = await backup.restore_fresh_instance_from_vault(
            raw, passphrase=passphrase, org_name=org_name, vault=vault, undo_point=undo_point
        )
        await service.db.commit()
    except Exception as exc:
        await service.db.rollback()
        raise _failed(exc) from None
    await clear_setup_code()
    return {"success": True, **result}


# ===========================================================================
# Step 1: Welcome / System Requirements
# ===========================================================================


@router.get("/welcome", response_model=WelcomeResponse, summary="Check system requirements")
async def check_welcome(
    service: SetupService = Depends(require_setup_incomplete),
) -> WelcomeResponse:
    return await service.check_system_requirements()


# ===========================================================================
# Step 2: Database
# ===========================================================================


@router.get("/database", response_model=DatabaseCheckResponse, summary="Check database status")
async def check_database(
    service: SetupService = Depends(require_setup_incomplete),
) -> DatabaseCheckResponse:
    return await service.check_database()


@router.post("/database/migrate", summary="Run database migrations")
async def run_migrations(
    service: SetupService = Depends(require_setup_incomplete),
) -> dict[str, Any]:
    ok = await service.run_migrations()
    if not ok:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Migration failed")
    return {"success": True, "message": "Migrations applied successfully"}


# ===========================================================================
# Step 3: Admin User
# ===========================================================================


@router.post("/admin", response_model=AdminCreateResponse, summary="Create admin user")
async def create_admin(
    request: AdminCreateRequest,
    service: SetupService = Depends(require_setup_incomplete),
) -> AdminCreateResponse:
    resp = await service.create_admin_user(request)
    if not resp.success:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=reply_text(resp.error))
    await clear_setup_code()
    return resp


# ===========================================================================
# Step 4: Organization
# ===========================================================================


@router.post(
    "/organization",
    response_model=OrganizationCreateResponse,
    summary="Create organization",
)
async def create_organization(
    request: OrganizationCreateRequest,
    service: SetupService = Depends(require_setup_incomplete),
) -> OrganizationCreateResponse:
    resp = await service.create_organization(request)
    if not resp.success:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=reply_text(resp.error))
    return resp


# ===========================================================================
# Step 5: Modules
# ===========================================================================


@router.get("/modules", response_model=list[ModuleOption], summary="Get available modules")
async def get_modules(
    service: SetupService = Depends(get_setup_service),
) -> list[ModuleOption]:
    # Read-only metadata (static list of module options) — safe to expose
    # without the incomplete-gate so the post-admin Modules step can load it.
    return service.get_available_modules()


@router.post("/modules", response_model=ModuleSelectionResponse, summary="Enable modules")
async def enable_modules(
    request: ModuleSelectionRequest,
    service: SetupService = Depends(require_setup_authorized),
) -> ModuleSelectionResponse:
    """The wizard's module step. It switches off every module that is not named, for any
    organization and without an audit row, so it ends with the wizard."""
    if await service.is_finalized():
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="Setup is finished. Switch modules on and off under Settings > Modules.",
        )
    offered = {option.id for option in service.get_available_modules()}
    unknown = sorted(set(request.enabled_modules) - offered)
    if unknown:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=reply_text(f"Setup offers no such module: {', '.join(unknown)[:200]}"),
        )
    resp = await service.enable_modules(request)
    if not resp.success:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=reply_text(resp.error))
    return resp


# ===========================================================================
# Step 6: Controllers
# ===========================================================================

ConfirmPublicHost = Annotated[
    bool,
    Query(
        description="The answer to the 409 of type confirmation_required: this controller's "
        "host is a PUBLIC address and its credentials may be sent there."
    ),
]


@router.get(
    "/controllers/types",
    response_model=list[ControllerTypeInfo],
    summary="Get controller types",
)
async def get_controller_types(
    service: SetupService = Depends(get_setup_service),
) -> list[ControllerTypeInfo]:
    # Read-only metadata (static controller-type list).
    return service.get_available_controller_types()


@router.post(
    "/controllers/test",
    response_model=ControllerTestResult,
    summary="Test controller connection",
)
async def test_controller(
    request: ControllerAddRequest,
    service: SetupService = Depends(require_setup_authorized),
    confirm_public_host: ConfirmPublicHost = False,
) -> ControllerTestResult:
    return await service.test_controller_connection(
        request, confirm_public_host=confirm_public_host
    )


@router.post(
    "/controllers",
    response_model=ControllerAddResponse,
    summary="Add controller",
)
async def add_controller(
    request: ControllerAddRequest,
    service: SetupService = Depends(require_setup_authorized),
    confirm_public_host: ConfirmPublicHost = False,
) -> ControllerAddResponse:
    resp = await service.add_controller(request, confirm_public_host=confirm_public_host)
    if not resp.success:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=reply_text(resp.error))
    return resp


# ===========================================================================
# Step 7: Complete
# ===========================================================================


@router.post(
    "/complete",
    response_model=SetupCompleteResponse,
    summary="Complete setup",
)
async def complete_setup(
    request: SetupCompleteRequest,
    http_request: Request,
    service: SetupService = Depends(require_setup_authorized),
) -> SetupCompleteResponse:
    # Guard against double-FINALIZATION (TOCTOU). NOTE: is_complete is true the
    # moment admin+org exist (mid-wizard), so it cannot be the guard here; use
    # the finalized flag, which is set ONLY by a successful complete_setup.
    if await service.is_finalized():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Setup has already been finalized.",
        )
    # Finalizing before the admin step answered success, marked nothing (there
    # is no organization yet) and wrote a SETUP_COMPLETE audit row tagged
    # super_admin_created with no admin (seen on a fresh pro install whose admin
    # step had been refused). The admin step creates the admin and the
    # organization together, so the admin's existence is the precondition.
    if not await service.has_super_admin():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Create the administrator and the organization first (the admin step); "
                "nothing was finalized."
            ),
        )
    # Client IP + user agent, so complete_setup can write an audit log entry
    # identifying the anonymous actor who ran the one-shot setup wizard.
    #
    # From request.client only, NOT the X-Forwarded-For header. This endpoint is
    # pre-auth by definition, so the header is fully attacker-supplied, and this
    # particular audit row records who took ownership of a brand-new instance --
    # the one record you least want the actor to be able to write themselves.
    # uvicorn's ProxyHeadersMiddleware has already resolved XFF against the
    # operator's FORWARDED_ALLOW_IPS allowlist by this point, which is the
    # rule the rest of the codebase follows (provisioning_auth.py,
    # agent_downloads.py, endpoints/auth.py).
    client_ip = http_request.client.host if http_request.client else None
    user_agent = http_request.headers.get("user-agent")
    resp = await service.complete_setup(
        request,
        client_ip=client_ip,
        user_agent=user_agent,
    )
    if not resp.success:
        logger.error("Setup completion failed: %s", resp.error)
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Setup completion failed")
    return resp


# ===========================================================================
# Sample Data  (can also be invoked independently)
# ===========================================================================


@router.post(
    "/sample-data",
    response_model=SampleDataResponse,
    summary="Install sample / demo data",
)
async def install_sample_data_endpoint(
    request: SampleDataRequest,
    service: SetupService = Depends(require_setup_authorized),
) -> SampleDataResponse:
    """Install realistic sample data so users can explore the UI."""
    from app.setup.sample_data import SAMPLE_SITE_SLUGS, install_sample_data

    # Both answered 200 with success: false and a hidden reason (E1683).
    organization = await service.db.get(Organization, request.organization_id)
    sites: Sequence[Site] = []
    if organization is not None and organization.deleted_at is None:
        its_sites = select(Site).where(
            with_parent(organization, Organization.sites), Site.deleted_at.is_(None)
        )
        sites = (await service.db.scalars(its_sites)).all()
    if request.site_id not in {site.id for site in sites}:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            detail="There is no such site in this organization; nothing was installed.",
        )
    if any(site.slug in SAMPLE_SITE_SLUGS for site in sites):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=(
                "This organization already has one of the sites the sample data brings "
                f"({', '.join(SAMPLE_SITE_SLUGS)}); nothing was installed."
            ),
        )
    try:
        result = await install_sample_data(
            service.db,
            request.organization_id,
            request.site_id,
        )
        if not result.success:
            raise RuntimeError("the sample data was not installed")  # logged where it failed
        await service.db.commit()
        return result
    except Exception as exc:
        await service.db.rollback()
        logger.error("Sample data installation failed: %s", exc, exc_info=True)
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Sample data installation failed"
        )
