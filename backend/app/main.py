# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - FastAPI Main Application
======================================

Application factory with lifespan management, middleware, and router setup.
"""

import asyncio
import contextlib
import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

# Configure structured logging BEFORE any other imports that might log.
# Honors LOG_LEVEL and LOG_FORMAT from settings (json vs. colored text).
from app.core.config import settings  # noqa: E402
from app.core.logging import setup_logging  # noqa: E402

setup_logging(
    level=settings.LOG_LEVEL,
    json_format=(settings.LOG_FORMAT.lower() == "json"),
)

from fastapi import FastAPI  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

from app.api.v1 import api_router  # noqa: E402
from app.api.v1.endpoints.agent_release_operations import (  # noqa: E402
    ReleaseOperationPolicy,
    create_release_operation_router,
)
from app.api.v1.endpoints.agent_signing import router as agent_signing_router  # noqa: E402
from app.api.v1.endpoints.vault_export import (  # noqa: E402
    VaultConfirmationPolicy,
    create_vault_confirmation_router,
)
from app.core.agent_release_runtime_policy import ReleaseRuntimePolicy  # noqa: E402
from app.core.backup_download_lifetime import DownloadLifetimeMiddleware  # noqa: E402
from app.core.events import event_bus  # noqa: E402
from app.core.metrics import setup_metrics  # noqa: E402
from app.core.middleware import setup_middleware  # noqa: E402
from app.modules.api import router as modules_router  # noqa: E402
from app.modules.loader import ModuleLoader  # noqa: E402
from app.modules.registry import module_registry  # noqa: E402
from app.plugins.loader import plugin_loader  # noqa: E402
from app.services.agent_release_request import ReleaseReservationBudget  # noqa: E402
from app.setup.api import router as setup_router  # noqa: E402

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Subsystem health tracking
# ---------------------------------------------------------------------------
# Populated during lifespan startup.  Consumed by the /health endpoint to
# report degraded subsystems so operators get actionable signals instead of
# silent failures.  Defined in app.core.startup to avoid circular imports.
from app.core.startup import (  # noqa: E402
    MODULE_FAILURES,
    MODULE_FAILURES_ENABLED,
    SUBSYSTEM_STATUS,
)


async def _rehydrate_enabled_modules(db) -> int:
    """Re-start every enabled module for every active org at process boot.

    Module ``on_start`` side effects (e.g. the collector's UDP listeners) are
    otherwise only run on an explicit user toggle and silently stop after any
    redeploy/restart — modules, unlike plugins, were never re-hydrated at boot.
    Resilient: one module's failure is logged, never fatal. Returns the number
    of (module, org) pairs started.
    """
    from sqlalchemy import select

    from app.models.core import Organization
    from app.modules.models import OrganizationModule

    active_orgs = {
        row[0]
        for row in (
            await db.execute(select(Organization.id).where(Organization.is_active.is_(True)))
        ).all()
    }
    enabled = (
        await db.execute(
            select(OrganizationModule.module_id, OrganizationModule.organization_id).where(
                OrganizationModule.is_enabled.is_(True)
            )
        )
    ).all()
    started = 0
    for module_id, org_id in enabled:
        if org_id not in active_orgs:
            continue
        if module_id in MODULE_FAILURES:
            # Turned on, and lost at startup (B24): named by the health endpoint.
            MODULE_FAILURES_ENABLED.add(module_id)
        if module_id not in module_registry.modules:
            continue
        try:
            await module_registry.start_module_for_org(module_id, org_id, db)
            started += 1
        except Exception as exc:
            MODULE_FAILURES.setdefault(module_id, "start")
            MODULE_FAILURES_ENABLED.add(module_id)
            logger.warning(
                "Module %s failed to re-hydrate for org %s at startup: %s",
                module_id,
                org_id,
                exc,
                exc_info=True,
            )
    return started


#: The subsystems that subscribe to the announcements another process must receive
#: (``alert.resolved``): this process listens only once they are all running.
BUS_SUBSCRIBERS = ("automation", "webhooks")


def _bus_listen_ready(status: dict[str, Any]) -> bool:
    """Whether this process may listen to the bus: connected, and every subscriber of
    the announcements started."""
    return status.get("event_bus") == "healthy" and all(
        status.get(name) == "healthy" for name in BUS_SUBSCRIBERS
    )


#: How long the bus waits before it tries again to listen after a try failed; doubled
#: after each failure, up to :data:`_BUS_RETRY_MAX_SECONDS`.
_BUS_RETRY_SECONDS = 5.0
_BUS_RETRY_MAX_SECONDS = 60.0


async def _listen_when_valkey_answers() -> None:
    """Try again to listen to the bus until Valkey answers, then mark it healthy.

    A subscription that failed at startup (Valkey passed its health check, then did not
    answer the subscription moments later) left the API degraded for good: the
    listener, whose loop reconnects after a loss, is created only by a subscription
    that worked, and readiness counts the bus as critical (baseline review B23)."""
    import asyncio

    delay = _BUS_RETRY_SECONDS
    while True:
        await asyncio.sleep(delay)
        try:
            await event_bus.start_listening()
        except Exception:
            logger.debug("Event bus still cannot listen", exc_info=True)
            delay = min(delay * 2, _BUS_RETRY_MAX_SECONDS)
            continue
        SUBSYSTEM_STATUS["event_bus"] = "healthy"
        logger.info("Event bus listening after its first try failed")
        return


async def _start_bus_listening(app: Any) -> None:
    """Listen to the bus once its subscribers run. A failure is fatal on a strict
    startup; otherwise the bus is degraded and tried again in the background
    (:func:`_listen_when_valkey_answers`) until it listens."""
    import asyncio

    try:
        await event_bus.start_listening()
    except Exception as exc:
        SUBSYSTEM_STATUS["event_bus"] = "degraded"
        logger.warning("Event bus failed to listen: %s", exc, exc_info=True)
        if settings.STRICT_STARTUP:
            raise RuntimeError("Critical subsystem failed: event_bus") from exc
        app.state._bus_listen_retry = asyncio.create_task(_listen_when_valkey_answers())


async def _after(first: Any, then: Any) -> None:
    """Await ``then()`` once ``first`` (a task, or None) has ended, however it ended."""
    import asyncio

    if first is not None:
        await asyncio.wait({first})
    await then()


def _mount_plugin(app: FastAPI, plugin_id: str) -> bool:
    """Mount the routes of a loaded plugin; False when that failed. The fault of one ended the
    step for all of them: no plugin ran until the first reconcile pass."""
    try:
        plugin_loader.register_plugin_routes(app, plugin_id)
    except Exception as exc:
        logger.warning(
            "Plugin %s: its routes could not be mounted, so it is not started: %s",
            plugin_id,
            exc,
            exc_info=True,
        )
        return False
    return True


async def _start_plugin_for(plugin_id: str, org_ids: list[Any], db: Any) -> bool:
    """Start a loaded plugin for these organizations; False when a start failed. All starts
    share the session: what an on_start wrote is committed after it, and rolled back when it
    failed, or a database error in it fails every start that follows. One that cannot be
    committed is taken back.

    Together they have the time that a start after an install has in any case: a plugin that
    hung held the start of the whole API. The first reconcile pass starts it where it was cut
    off or not reached."""
    every_one = True
    until = plugin_loader.start_until(plugin_id)
    for org_id in org_ids:
        if asyncio.get_running_loop().time() >= until:
            logger.warning(
                "Plugin %s: its time to start is over; a reconcile pass starts it for the "
                "other organizations",
                plugin_id,
            )
            return False
        made: list[tuple[Any, Any]] = []
        try:
            await plugin_loader.start_for_org(plugin_id, org_id, db, created=made, until=until)
            await db.commit()
        except Exception as exc:
            every_one = False
            with contextlib.suppress(Exception):  # the runtime goes in any case
                await db.rollback()
            await plugin_loader.take_back(plugin_id, made)
            logger.warning(
                "Plugin %s failed to start for org %s: %s", plugin_id, org_id, exc, exc_info=True
            )
    return every_one


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """
    Application lifespan context manager.

    Handles startup and shutdown events including module loading.
    Non-critical subsystems are wrapped in try/except so that a Redis outage
    or broken module never prevents the API from serving — but the failure is
    recorded in SUBSYSTEM_STATUS and surfaced via the health endpoint.

    When ``settings.STRICT_STARTUP`` is True, **critical** subsystems
    (event_bus, modules) will re-raise and abort startup.
    """
    # Startup
    logger.info("Starting %s v%s", settings.APP_NAME, settings.APP_VERSION)
    logger.info("Environment: %s", settings.ENVIRONMENT)
    logger.info("Debug: %s", settings.DEBUG)

    # Independent observations, not blanket enablement or permission. Never
    # generate/adopt a signing key or repair a schema/root during startup.
    # Each actual release action must still revalidate its current prerequisites.
    from app.services.agent_release_startup import observe_release_startup

    app.state.agent_release_startup = None
    app.state.agent_release_startup = await observe_release_startup(app.state.agent_release_policy)

    # ── Credential key-canary ────────────────────────────────────────────
    # Confirm SECRET_KEY can still decrypt EXISTING stored credentials BEFORE
    # the app does anything that might re-encrypt new secrets. A changed
    # SECRET_KEY (e.g. the wrong env file) makes every stored credential
    # undecryptable; without this guard the app would silently re-encrypt NEW
    # secrets under a key that can't read the OLD ones (permanent, mixed-key
    # data loss). Refuses to boot in production on a mismatch; loud CRITICAL
    # elsewhere so dev/recovery isn't bricked. Override only for an intentional
    # rotation after re-encryption (ALLOW_CREDENTIAL_KEY_MISMATCH).
    try:
        from app.db import async_session_factory
        from app.services.credential_key_check import check_credential_key

        async with async_session_factory() as _db:
            canary = await check_credential_key(_db)
        if canary["status"] == "mismatch":
            logger.critical(
                "CREDENTIAL KEY MISMATCH: %d of %d stored credentials cannot be "
                "decrypted with the current SECRET_KEY and ENCRYPTION_SALT (%s). The app "
                "would encrypt NEW secrets under a key that cannot read the existing "
                "ones (silent data loss). Likely cause: wrong SECRET_KEY or "
                "ENCRYPTION_SALT / wrong env file (.env vs .env.dev). Set "
                "ALLOW_CREDENTIAL_KEY_MISMATCH=true ONLY after an intentional rotation, "
                "or to go on without these credentials: then delete what they belong to "
                "or enter them again, and take the setting out.",
                canary["failed"],
                canary["encrypted"],
                ", ".join(f"{kind}: {rows}" for kind, rows in canary["kinds"].items()),
            )
            SUBSYSTEM_STATUS["credential_key"] = "mismatch"
            if settings.ENVIRONMENT == "production" and not settings.ALLOW_CREDENTIAL_KEY_MISMATCH:
                raise RuntimeError(
                    "SECRET_KEY and ENCRYPTION_SALT cannot decrypt existing "
                    "credentials: refusing to start (see CRITICAL log; "
                    "ALLOW_CREDENTIAL_KEY_MISMATCH=true overrides for an intentional "
                    "rotation)."
                )
        elif canary["status"] == "unreadable":
            logger.critical(
                "%d of %d stored credentials asked cannot be decrypted with the current SECRET_KEY "
                "and ENCRYPTION_SALT. If they are left from an earlier key, enter them again. "
                "If a key was changed by mistake (wrong env file), restore it before saving "
                "new secrets.",
                canary["failed"],
                canary["encrypted"],
            )
            SUBSYSTEM_STATUS["credential_key"] = "unreadable"
        else:
            SUBSYSTEM_STATUS["credential_key"] = "healthy"
            if canary["encrypted"]:
                logger.info(
                    "Credential key-canary OK (%d/%d decrypt)",
                    canary["ok"],
                    canary["encrypted"],
                )
    except RuntimeError:
        raise  # deliberate production refuse — propagate
    except Exception as exc:  # noqa: BLE001 — the canary must never itself break boot
        SUBSYSTEM_STATUS["credential_key"] = "skipped"
        logger.warning("Credential key-canary check skipped: %s", exc, exc_info=True)

    # Connect event bus (critical when STRICT_STARTUP — API works without Redis pub/sub)
    try:
        # Connected to publish; it listens below, once its subscribers run.
        await event_bus.connect(listen=False)
        SUBSYSTEM_STATUS["event_bus"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["event_bus"] = "degraded"
        logger.warning("Event bus failed to connect: %s", exc, exc_info=True)
        if settings.STRICT_STARTUP:
            raise RuntimeError("Critical subsystem failed: event_bus") from exc

    # Start the adapter connection pool's background cleanup loop. The
    # singleton ``adapter_pool`` is populated on first use by
    # ``GatewayServiceBase._get_client``, but the eviction loop only
    # runs after ``start()`` is awaited — without this call idle pooled
    # sessions never get evicted and the UniFi-OS rate-limit cascade
    # the pool's own code comments warn about becomes possible. The
    # matching ``stop()`` is wired at the bottom of this lifespan.
    try:
        from app.adapters.pool import adapter_pool

        await adapter_pool.start()
        SUBSYSTEM_STATUS["adapter_pool"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["adapter_pool"] = "degraded"
        logger.warning("Adapter connection pool failed to start: %s", exc, exc_info=True)

    # Connect cross-instance WebSocket pubsub (degraded-only — single-pod
    # deployments still work, just without targeted-send fan-out across
    # pods). Broadcast fan-out already goes through the event bus.
    try:
        from app.api.v1.endpoints.websocket import handle_ws_control
        from app.api.v1.endpoints.websocket import manager as ws_manager
        from app.services.websocket_pubsub import get_ws_pubsub

        ws_pubsub = get_ws_pubsub()
        await ws_pubsub.connect(
            on_targeted=ws_manager._deliver_remote_to_user, on_control=handle_ws_control
        )
        SUBSYSTEM_STATUS["ws_pubsub"] = "healthy" if ws_pubsub.connected else "single_pod"
    except Exception as exc:
        SUBSYSTEM_STATUS["ws_pubsub"] = "degraded"
        logger.warning("WS cross-instance pubsub failed: %s", exc, exc_info=True)

    # Load modules (critical when STRICT_STARTUP — core API works without optional modules)
    loader = ModuleLoader()
    try:
        logger.info("Loading modules...")
        discovered = loader.discover_modules()
        logger.info("Discovered %d modules: %s", len(discovered), discovered)

        if discovered:
            await loader.load_all_modules()
            loader.register_routes(app, prefix=settings.API_V1_PREFIX)

        logger.info("Module registry initialized with %d modules", len(module_registry.modules))
        SUBSYSTEM_STATUS["modules"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["modules"] = "degraded"
        logger.error("Module loading failed: %s", exc, exc_info=True)
        if settings.STRICT_STARTUP:
            raise RuntimeError("Critical subsystem failed: modules") from exc

    # Re-hydrate enabled modules so their on_start side effects (e.g. the
    # collector's UDP listeners) survive a restart — modules, unlike plugins,
    # were never restarted at boot, so a module silently stopped after redeploy.
    try:
        from app.db import async_session_factory

        async with async_session_factory() as db:
            n = await _rehydrate_enabled_modules(db)
        logger.info("Re-hydrated %d enabled module(s) at startup", n)
    except Exception as exc:
        logger.warning("Module re-hydration at startup failed: %s", exc, exc_info=True)

    # Start automation engine (subscribes to the event bus + loads active rules)
    try:
        from app.services.automation import AutomationService, automation_engine

        await automation_engine.start()
        # start() only SUBSCRIBES to the bus; without loading the active rules
        # here, EVENT-triggered automation is cold-start-inert after every
        # restart until an admin happens to browse the rules list.
        from app.db import async_session_factory

        async with async_session_factory() as db:
            await AutomationService(db, engine=automation_engine)._load_rules_from_db()
        logger.info("Automation engine started")
        SUBSYSTEM_STATUS["automation"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["automation"] = "degraded"
        logger.warning("Automation engine failed to start: %s", exc, exc_info=True)

    # Wire the Fabric negotiator to the live event bus (non-critical): configure
    # its RBAC permission-checker, DB session factory, and ConnectionRun audit
    # recorder, prime enabled Connections from the DB, and subscribe to the bus.
    try:
        from app.core.fabric.runtime import wire_and_start

        primed = await wire_and_start()
        logger.info("Fabric negotiator live (%d connection(s) primed)", primed)
        SUBSYSTEM_STATUS["fabric"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["fabric"] = "degraded"
        logger.warning("Fabric negotiator failed to start: %s", exc, exc_info=True)

    # Forward bus events to the organisations' webhooks (non-critical). Without
    # this subscriber no configured webhook or integration ever received a real
    # event, only the deliveries an operator triggered with "Test".
    try:
        from app.services.webhook_events import webhook_event_forwarder

        await webhook_event_forwarder.start()
        SUBSYSTEM_STATUS["webhooks"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["webhooks"] = "degraded"
        logger.warning("Webhook event forwarder failed to start: %s", exc, exc_info=True)

    # This process listens to the other processes' events only once its subscribers
    # (automation, webhooks) are in place: listening earlier, it counted as a receiver
    # of a publish that must reach another process (an ``alert.resolved``), and had no
    # handler for it yet. Until then Valkey counts no
    # subscription here, and such a publish is retried.
    if not _bus_listen_ready(SUBSYSTEM_STATUS):
        # A subscriber of the announcements failed to start: listening, this process
        # would count as their receiver with no handler.
        # It does not listen; a publish that must reach another process is
        # retried until one that can take it does.
        if SUBSYSTEM_STATUS.get("event_bus") == "healthy":
            SUBSYSTEM_STATUS["event_bus"] = "degraded"
            logger.warning("Event bus not listening: a subscriber failed to start")
        elif all(SUBSYSTEM_STATUS.get(name) == "healthy" for name in BUS_SUBSCRIBERS):
            # Only the bus's connect failed (a strict startup stopped there): tried again
            # like a failed subscription (B23).
            import asyncio as _asyncio

            app.state._bus_listen_retry = _asyncio.create_task(_listen_when_valkey_answers())
    else:
        await _start_bus_listening(app)

    # Load third-party plugins from PLUGIN_DIR (non-critical)
    try:
        from app.db import async_session_factory

        async with async_session_factory() as db:
            loaded_plugins = await plugin_loader.load_all_plugins(db)
            mounted = [p for p in loaded_plugins if _mount_plugin(app, p.manifest.id)]
            plugin_start_failures = len(mounted) < len(loaded_plugins)
            if loaded_plugins:
                from sqlalchemy import select

                from app.models.core import Organization
                from app.models.plugins import PluginOrganizationState

                result = await db.execute(
                    select(Organization.id).where(Organization.is_active.is_(True))
                )
                org_ids = [row[0] for row in result.all()]
                for plugin in mounted:
                    disabled_result = await db.execute(
                        select(PluginOrganizationState.organization_id).where(
                            PluginOrganizationState.plugin_id == plugin.manifest.id,
                            PluginOrganizationState.is_enabled.is_(False),
                        )
                    )
                    disabled_org_ids = {row[0] for row in disabled_result.all()}
                    wanted = [org_id for org_id in org_ids if org_id not in disabled_org_ids]
                    if not await _start_plugin_for(plugin.manifest.id, wanted, db):
                        plugin_start_failures = True
            if loaded_plugins:
                logger.info("Loaded %d third-party plugins", len(loaded_plugins))
            if plugin_loader.missing_on_disk:
                logger.error(
                    "%d plugin(s) are active in the database but absent from disk and will "
                    "not run: %s. Their routes are gone and their event handlers are dead "
                    "while the UI still shows them enabled.",
                    len(plugin_loader.missing_on_disk),
                    ", ".join(plugin_loader.missing_on_disk),
                )
        # A plugin the database calls active but whose files are missing is a
        # degraded subsystem, not a healthy one. This was reported healthy, so a
        # restart that lost PLUGIN_DIR looked like a clean boot and the only
        # symptom was 404s on the plugin's own routes.
        SUBSYSTEM_STATUS["plugins"] = (
            "degraded"
            if plugin_loader.missing_on_disk or (loaded_plugins and plugin_start_failures)
            else "healthy"
        )
    except Exception as exc:
        SUBSYSTEM_STATUS["plugins"] = "degraded"
        logger.warning("Plugin loading failed: %s", exc, exc_info=True)

    # Run manifest-declared plugin schedules. Its own subsystem rather than part
    # of "plugins": a scheduler that failed to start leaves every plugin looking
    # perfectly healthy while nothing periodic runs, which is the failure mode
    # an operator is least likely to notice on their own.
    try:
        from app.plugins.scheduler import plugin_scheduler

        await plugin_scheduler.start()
        SUBSYSTEM_STATUS["plugin_scheduler"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["plugin_scheduler"] = "degraded"
        logger.warning("Plugin scheduler failed to start: %s", exc, exc_info=True)

    # Each worker brings its running plugins in line with the database: a plugin
    # turned on or off on another worker was otherwise changed only there until a
    # restart (12-18).
    try:
        import asyncio as _asyncio

        from app.plugins.reconcile import run_plugin_reconciler

        app.state._plugin_reconcile_task = _asyncio.create_task(run_plugin_reconciler(app))
        SUBSYSTEM_STATUS["plugin_reconcile"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["plugin_reconcile"] = "degraded"
        logger.warning("Plugin reconciler failed to start: %s", exc, exc_info=True)

    # Sync module-managed devices (NVRs, phones, firewalls) into core devices
    # table AND create firmware status records so Device Inventory, Topology,
    # and Firmware Management pages all show every device type immediately.
    #
    # Run in the BACKGROUND (not awaited in the lifespan): a slow/large sync — or
    # this growing to make live adapter calls — must never block startup or trip
    # the Gunicorn worker boot timeout into an API crash-loop.
    # Startup completes immediately; data populates a moment later and pages
    # refetch. Strong ref on app.state so the task isn't GC'd.
    async def _initial_device_sync() -> None:
        try:
            from app.db import async_session_factory
            from app.services.device_sync import DeviceSyncService
            from app.services.firmware import PersistentFirmwareService as fw_svc

            async with async_session_factory() as session:
                sync_result = await DeviceSyncService.sync_all(session)
                logger.info("Initial device sync: %s", sync_result)
                # Create/update firmware status records for all devices
                fw_result = await fw_svc.check_updates(session, sync_registry=False)
                await session.commit()
                logger.info("Initial firmware check: %s", fw_result)
            SUBSYSTEM_STATUS["device_sync"] = "healthy"
        except Exception as exc:
            SUBSYSTEM_STATUS["device_sync"] = "degraded"
            logger.warning("Initial device sync failed: %s", exc, exc_info=True)

    import asyncio as _asyncio

    SUBSYSTEM_STATUS["device_sync"] = "pending"
    app.state._initial_sync_task = _asyncio.create_task(_initial_device_sync())

    # Seed built-in DPI classification rules (idempotent)
    try:
        from app.db import async_session_factory
        from app.modules.collector.services.classifier import seed_builtin_rules

        async with async_session_factory() as session:
            await seed_builtin_rules(session)
            await session.commit()
            logger.info("DPI classification rules seeded")
        SUBSYSTEM_STATUS["dpi_rules"] = "healthy"
    except Exception as exc:
        SUBSYSTEM_STATUS["dpi_rules"] = "degraded"
        logger.warning("DPI rule seeding failed: %s", exc, exc_info=True)

    # Only the elected local HLS coordinator owns media Process handles. Keep
    # its reaper in the API process; follower workers have an empty local table.
    try:
        import asyncio as _asyncio

        from app.modules.cameras.coordinator import begin_coordinator_lifecycle
        from app.modules.cameras.service import HLSStreamService

        begin_coordinator_lifecycle()

        _hls_svc = HLSStreamService()

        async def _hls_reaper() -> None:
            while True:
                try:
                    await _asyncio.sleep(15)
                    await _hls_svc.cleanup_stale_sessions()
                except _asyncio.CancelledError:
                    break
                except Exception:  # pragma: no cover - never let the reaper die
                    logger.debug("HLS reaper iteration failed", exc_info=True)

        app.state._hls_reaper_task = _asyncio.create_task(_hls_reaper())
        logger.info("HLS session reaper started (in-process)")
    except Exception:
        logger.warning("Failed to start HLS reaper", exc_info=True)

    # From here on agents can connect (app/core/api_uptime.py).
    try:
        import asyncio as _asyncio

        from app.core.api_uptime import keep_api_up_since

        app.state._api_up_since_task = _asyncio.create_task(keep_api_up_since())
    except Exception:
        logger.warning("Failed to start the API's sign of life", exc_info=True)

    yield

    # Shutdown
    # No agent can connect any more, however long the rest of the stop takes.
    up_since_task = getattr(app.state, "_api_up_since_task", None)
    if up_since_task is not None:
        up_since_task.cancel()
    # Durable automation takes no new work first: a delayed run waking during the
    # teardown entered its handler only to be cancelled.
    # Its stop starts here too, beside the rest of the teardown: its drivers' last
    # steps (an action's result) are bounded to fit gunicorn's graceful timeout from
    # here; started after the plugin scheduler and the camera streams (up to fifteen
    # seconds), they ran past it. Nothing is awaited before this.
    # No longer a receiver of the other processes' events once its subscribers stop
    # (gate 11, High 1): a publish that must reach a handler is retried. It
    # stops first, and automation leaves the bus only after it: an event received
    # meanwhile reaches automation, which records its run for the next start (
    # High 1).
    import asyncio as _asyncio

    automation_stopping: Any = None
    listening_stopped: Any = None
    # A retry of a failed first subscription would start listening during the stop.
    bus_retry = getattr(app.state, "_bus_listen_retry", None)
    if bus_retry is not None:
        bus_retry.cancel()
    try:
        listening_stopped = _asyncio.ensure_future(
            _asyncio.wait_for(event_bus.stop_listening(), timeout=2)
        )
    except Exception:
        logger.debug("Error stopping the event bus listener", exc_info=True)
    try:
        from app.services.automation import automation_engine as _automation

        _automation.begin_stop()
        automation_stopping = _asyncio.ensure_future(_after(listening_stopped, _automation.stop))
    except Exception:
        logger.debug("Error stopping automation intake", exc_info=True)
    if listening_stopped is not None:
        try:
            await listening_stopped
        except Exception:
            logger.debug("Error stopping the event bus listener", exc_info=True)
    app.state.agent_release_startup = None
    # Stop the scheduler FIRST, before plugins are stopped below. The other
    # order lets a run that is already in flight call into a runtime whose
    # on_stop has torn down its context, so the last thing in the log before a
    # clean shutdown is a plugin crash.
    try:
        from app.plugins.scheduler import plugin_scheduler

        await plugin_scheduler.stop()
    except Exception:
        logger.debug("Error stopping the plugin scheduler", exc_info=True)

    # Stop the HLS reaper and kill any sessions still alive so a redeploy leaves
    # no orphan ffmpeg subprocesses behind.
    try:
        import asyncio as _asyncio
        import contextlib as _contextlib

        from app.modules.cameras.coordinator import shutdown_coordinator
        from app.modules.cameras.service import HLSStreamService

        task = getattr(app.state, "_hls_reaper_task", None)
        if task is not None:
            task.cancel()
            with _contextlib.suppress(Exception, _asyncio.CancelledError):
                await task
        await shutdown_coordinator(permanent=True)
        async with HLSStreamService._lock:
            await HLSStreamService()._kill_all()
    except Exception:
        logger.debug("Error stopping HLS reaper / draining sessions", exc_info=True)

    logger.info("Unloading modules...")
    for module_id in list(module_registry.modules.keys()):
        try:
            await loader.unload_module(module_id)
        except Exception:
            logger.debug("Error unloading module %s", module_id, exc_info=True)

    reconcile_task = getattr(app.state, "_plugin_reconcile_task", None)
    if reconcile_task is not None:
        import asyncio as _asyncio
        import contextlib as _contextlib

        reconcile_task.cancel()
        with _contextlib.suppress(Exception, _asyncio.CancelledError):
            await reconcile_task

    try:
        await plugin_loader.stop_all_plugins()
    except Exception:
        logger.debug("Error stopping plugins", exc_info=True)

    try:
        if automation_stopping is not None:
            await automation_stopping
    except Exception:
        logger.debug("Error stopping automation engine", exc_info=True)

    # A write that must not end half way goes on after its request was cancelled. It needs
    # what is stopped from here on (events, the adapter pool, the database).
    try:
        from app.core.owned_async import admitted_work_done

        await admitted_work_done()
    except Exception:
        logger.debug("Error waiting for the writes under way", exc_info=True)

    try:
        from app.services.webhook_events import webhook_event_forwarder

        await webhook_event_forwarder.stop()
    except Exception:
        logger.debug("Error stopping webhook event forwarder", exc_info=True)

    # Cancel the Fabric background sweep started in wire_and_start().
    try:
        from app.core.fabric.runtime import stop_fabric_runtime

        await stop_fabric_runtime()
    except Exception:
        logger.debug("Error stopping Fabric runtime", exc_info=True)

    try:
        from app.services.websocket_pubsub import get_ws_pubsub

        await get_ws_pubsub().disconnect()
    except Exception:
        logger.debug("Error disconnecting WS pubsub", exc_info=True)

    try:
        await event_bus.disconnect()
    except Exception:
        logger.debug("Error disconnecting event bus", exc_info=True)

    # Drain the adapter connection pool: close all pooled httpx clients
    # so we don't leak open sockets at process exit. The pool is
    # populated on first use by ``GatewayServiceBase._get_client``.
    try:
        from app.adapters.pool import adapter_pool

        await adapter_pool.stop()
    except Exception:
        logger.debug("Error stopping adapter pool", exc_info=True)
    from app.db.session import dispose_api_engines

    await dispose_api_engines()
    logger.info("Shutting down %s", settings.APP_NAME)


def create_application() -> FastAPI:
    """
    Application factory.

    Creates and configures the FastAPI application.
    """
    # Disable OpenAPI/Swagger in production AND staging unless explicitly enabled
    # (the codebase treats staging == production for security posture).
    enable_docs = settings.ENABLE_DOCS and settings.ENVIRONMENT not in ("production", "staging")

    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="Unified Network Management Platform",
        openapi_url=f"{settings.API_V1_PREFIX}/openapi.json" if enable_docs else None,
        docs_url=f"{settings.API_V1_PREFIX}/docs" if enable_docs else None,
        redoc_url=f"{settings.API_V1_PREFIX}/redoc" if enable_docs else None,
        # FastAPI natively serializes via Pydantic (ORJSONResponse is deprecated)
        lifespan=lifespan,
        # Disable trailing-slash redirects. Behind a reverse proxy (Vite
        # dev / nginx / Traefik / k8s ingress) FastAPI's 307 carries the
        # internal hostname (``http://api:8000/...``) in the Location
        # header — the browser cannot resolve that and the request hangs
        # forever as "pending". A path-normalize ASGI middleware (see
        # ``setup_middleware`` below) strips trailing slashes BEFORE
        # routing so ``/foo`` and ``/foo/`` both reach the same handler
        # without any client-visible redirect.
        redirect_slashes=False,
    )
    # Capture deployment input once per application, before routes or lifespan.
    # Constructing the app performs no filesystem or database provisioning.
    app.state.agent_release_policy = ReleaseRuntimePolicy.from_settings(settings)
    app.state.agent_release_startup = None
    app.state.vault_confirmation_policy = VaultConfirmationPolicy(
        oidc_redirect_uri=settings.VAULT_OIDC_REDIRECT_URI or None,
    )

    # Innermost on purpose (added before every other middleware): a live device
    # read that finds the device busy is answered here with its last response,
    # or a 503 (app/services/device_live_read.py), and the signal it raises
    # inside the endpoint must reach it without crossing another middleware.
    from app.services.device_live_read import (
        FRESHNESS_HEADERS,
        SITE_HEADER,
        DeviceReadTurnMiddleware,
    )

    app.add_middleware(DeviceReadTurnMiddleware)

    # Setup middleware (request ID, logging, rate limiting, exception handlers)
    setup_middleware(app, auth_path_prefix=settings.API_V1_PREFIX + "/auth/")

    # Outside body-forwarding middleware, inside transparent CORS/metrics send
    # wrappers: keep slots through actual sends, including safe pre-header 504s.
    app.add_middleware(DownloadLifetimeMiddleware)

    # Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Request-ID",
            "X-API-Key",
            "X-CSRF-Token",
            "X-FreeSDN-Setup-Code",
            "X-FreeSDN-Release-Actor",
            "X-FreeSDN-Release-Organization",
            "X-FreeSDN-Vault-Proof",
            "X-FreeSDN-Vault-Actor",
            "X-FreeSDN-Vault-Organization",
            "X-FreeSDN-Storage-Probe-Actor",
            "X-FreeSDN-Storage-Probe-Organization",
            "Accept",
            "Origin",
        ],
        expose_headers=[
            "X-Request-ID",
            "X-Response-Time",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-FreeSDN-Artifact-Integrity",
            "Content-Disposition",
            "X-Export-Truncated",
            *FRESHNESS_HEADERS,
            SITE_HEADER,
        ],
    )

    # Include API router
    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    # Existing auth-prefix middleware remains in front of fresh confirmation.
    # Registration performs no IdP exchange or archive access.
    app.include_router(
        create_vault_confirmation_router(app.state.vault_confirmation_policy),
        prefix=settings.API_V1_PREFIX + "/auth/vault-export",
        tags=["Vault export confirmation"],
    )
    # Explicit platform-authorized setup/recovery. Registration itself must
    # never initialize, adopt or rotate a signing key.
    app.include_router(
        agent_signing_router,
        prefix=settings.API_V1_PREFIX + "/auth/agent-signing",
        tags=["Agent signing"],
    )

    # Each application captures one deployment policy; request metadata and
    # later settings changes cannot replace its root or reservation budgets.
    release_policy = app.state.agent_release_policy
    app.include_router(
        create_release_operation_router(
            ReleaseOperationPolicy(
                root=release_policy.managed_root,
                budget=ReleaseReservationBudget(
                    global_history=release_policy.global_history,
                    organization_history=release_policy.organization_history,
                    global_owned_bytes=release_policy.global_owned_bytes,
                    organization_owned_bytes=release_policy.organization_owned_bytes,
                ),
            )
        ),
        prefix=settings.API_V1_PREFIX + "/agents",
        tags=["Agents"],
    )

    # Include modules management router
    app.include_router(modules_router, prefix=settings.API_V1_PREFIX)

    # Include setup wizard router (public, no JWT required)
    app.include_router(setup_router, prefix=settings.API_V1_PREFIX)

    # Install Prometheus /metrics endpoint (no-op when ENABLE_METRICS=false).
    # Mounted after routes so path templates are already registered when
    # the instrumentator middleware inspects each request.
    setup_metrics(app)

    return app


# Create application instance
app = create_application()


@app.get("/health", tags=["Health"])
async def health_check() -> dict[str, Any]:
    """Health check endpoint for container orchestration."""
    degraded = [k for k, v in SUBSYSTEM_STATUS.items() if v != "healthy"]
    status = "degraded" if degraded else "healthy"
    response: dict[str, Any] = {
        "status": status,
        "app": settings.APP_NAME,
    }
    if degraded:
        response["degraded_subsystems"] = degraded
    return response


@app.get("/", tags=["Root"])
async def root() -> dict[str, Any]:
    """Root endpoint with API information."""
    return {
        "app": settings.APP_NAME,
        # None where they are off: production and staging, whatever ENABLE_DOCS says.
        "docs": app.docs_url,
        "api": settings.API_V1_PREFIX,
    }
