# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Device Control Service
=====================================

Unified interface for device control operations including:
- Device actions (reboot, locate, factory reset)
- PoE port control
- SSID/Wireless management
- Port configuration
- Configuration backup/restore
"""

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters import exceptions as adapter_errors
from app.adapters.base import AdapterResult, BaseAdapter
from app.adapters.capabilities import Capability
from app.adapters.exceptions import (
    AdapterError,
)
from app.adapters.registry import adapter_registry
from app.core.events import device_event, get_event_bus
from app.core.url_secrets import reply_text
from app.models import Controller, Device

logger = logging.getLogger(__name__)


# Adapter diagnostics can include controller credentials or upstream response
# bodies. Only these fixed identifiers/messages cross the service boundary;
# arbitrary result text and exception representations must not reach HTTP,
# events, or logs. Keep the existing identifiers used by the HTTP status mapper.
_PUBLIC_ACTION_ERRORS = {
    "AdapterConnectionError": "Unable to communicate with the device controller",
    "AdapterAuthenticationError": "Device controller authentication failed",
    "AdapterTimeoutError": "Device action timed out; check device state before retrying",
    "AdapterRateLimitError": "Device controller rate limit reached",
    "AdapterReadOnlyError": "Device actions are disabled by the read-only policy",
    "READ_ONLY": "Device actions are disabled by the read-only policy",
    "read_only": "Device actions are disabled by the read-only policy",
    "AdapterConfirmationRequiredError": "This device action requires confirmation",
    "confirmation_required": "This device action requires confirmation",
    "CapabilityNotSupportedError": "The device does not support this action",
    "capability_not_supported": "The device does not support this action",
    "DeviceNotFoundError": "Device not found",
    "device_not_found": "Device not found",
    "AdapterNotFoundError": "No compatible device adapter found",
    "no_adapter": "No compatible device adapter found",
    "DeviceOfflineError": "The device is offline",
    "ConfigurationError": "Device action configuration is invalid",
    "AdapterOutcomeUnknownError": (
        "Device action outcome is unknown; check device state before retrying"
    ),
    "adapter_error": "Device action failed; check device state before retrying",
    "action_failed": "Device action failed; check device state before retrying",
}


def _public_action_error(value: object, fallback: str = "adapter_error") -> tuple[str, str]:
    """Return only an allowlisted identifier and its server-owned message."""
    code = value if isinstance(value, str) and value in _PUBLIC_ACTION_ERRORS else fallback
    return code, _PUBLIC_ACTION_ERRORS[code]


_RESULT_POLICY_ERRORS = {
    "READ_ONLY": "AdapterReadOnlyError",
    "CONFIRMATION_REQUIRED": "AdapterConfirmationRequiredError",
    "CONFIRM": "AdapterConfirmationRequiredError",
    "NOT_SUPPORTED": "CapabilityNotSupportedError",
    "NOT_IMPLEMENTED": "CapabilityNotSupportedError",
    "INVALID_CONFIG": "ConfigurationError",
    "SERVICE_NOT_ALLOWED": "CapabilityNotSupportedError",
}


def _public_exception_code(exc: AdapterError) -> str:
    """Recognize trusted base types, including vendor-specific subclasses."""
    for error_type in (
        adapter_errors.AdapterOutcomeUnknownError,
        adapter_errors.AdapterReadOnlyError,
        adapter_errors.AdapterConfirmationRequiredError,
        adapter_errors.CapabilityNotSupportedError,
        adapter_errors.DeviceNotFoundError,
        adapter_errors.AdapterNotFoundError,
        adapter_errors.AdapterConnectionError,
        adapter_errors.AdapterAuthenticationError,
        adapter_errors.AdapterTimeoutError,
        adapter_errors.AdapterRateLimitError,
        adapter_errors.DeviceOfflineError,
        adapter_errors.ConfigurationError,
    ):
        if isinstance(exc, error_type):
            return error_type.__name__
    return "adapter_error"


# =============================================================================
# Enums
# =============================================================================


class ActionType(StrEnum):
    """Types of device actions."""

    # General
    REBOOT = "reboot"
    LOCATE = "locate"
    FACTORY_RESET = "factory_reset"

    # PoE
    POE_ENABLE = "poe_enable"
    POE_DISABLE = "poe_disable"
    POE_CYCLE = "poe_cycle"

    # Ports
    PORT_ENABLE = "port_enable"
    PORT_DISABLE = "port_disable"
    PORT_CONFIGURE = "port_configure"

    # WiFi
    SSID_ENABLE = "ssid_enable"
    SSID_DISABLE = "ssid_disable"
    SSID_UPDATE = "ssid_update"
    CLIENT_DISCONNECT = "client_disconnect"
    CLIENT_BLOCK = "client_block"
    CLIENT_UNBLOCK = "client_unblock"

    # Camera
    CAMERA_SNAPSHOT = "camera_snapshot"
    CAMERA_PTZ = "camera_ptz"
    CAMERA_REBOOT = "camera_reboot"

    # Configuration
    CONFIG_BACKUP = "config_backup"
    CONFIG_RESTORE = "config_restore"

    # Firmware
    FIRMWARE_CHECK = "firmware_check"
    FIRMWARE_UPGRADE = "firmware_upgrade"


# Action to capability mapping
ACTION_CAPABILITIES: dict[ActionType, Capability] = {
    ActionType.REBOOT: Capability.DEVICE_REBOOT,
    ActionType.LOCATE: Capability.DEVICE_LOCATE,
    ActionType.FACTORY_RESET: Capability.DEVICE_FACTORY_RESET,
    ActionType.POE_ENABLE: Capability.POE_CONTROL,
    ActionType.POE_DISABLE: Capability.POE_CONTROL,
    ActionType.POE_CYCLE: Capability.POE_CONTROL,
    ActionType.PORT_ENABLE: Capability.SWITCH_PORT_CONFIG,
    ActionType.PORT_DISABLE: Capability.SWITCH_PORT_CONFIG,
    ActionType.PORT_CONFIGURE: Capability.SWITCH_PORT_CONFIG,
    ActionType.SSID_ENABLE: Capability.WIFI_SSID_MANAGEMENT,
    ActionType.SSID_DISABLE: Capability.WIFI_SSID_MANAGEMENT,
    ActionType.SSID_UPDATE: Capability.WIFI_SSID_MANAGEMENT,
    ActionType.CLIENT_DISCONNECT: Capability.WIFI_CLIENT_KICK,
    ActionType.CLIENT_BLOCK: Capability.WIFI_CLIENT_BLOCK,
    ActionType.CLIENT_UNBLOCK: Capability.WIFI_CLIENT_BLOCK,
    ActionType.CAMERA_SNAPSHOT: Capability.CAMERA_SNAPSHOT,
    ActionType.CAMERA_PTZ: Capability.CAMERA_PTZ,
    ActionType.CAMERA_REBOOT: Capability.DEVICE_REBOOT,
    ActionType.CONFIG_BACKUP: Capability.DEVICE_BACKUP,
    ActionType.CONFIG_RESTORE: Capability.DEVICE_RESTORE,
    ActionType.FIRMWARE_CHECK: Capability.DEVICE_FIRMWARE_CHECK,
    ActionType.FIRMWARE_UPGRADE: Capability.DEVICE_FIRMWARE_UPGRADE,
}


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class ActionRequest:
    """Request for a device action."""

    device_id: UUID
    action_type: ActionType
    parameters: dict[str, Any] = field(default_factory=dict)
    initiated_by: str = "system"


@dataclass
class ActionResponse:
    """Response from a device action."""

    success: bool
    message: str
    action_type: ActionType
    device_id: UUID
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    duration_ms: float = 0

    def complete(self) -> None:
        """Mark the action as complete and calculate duration."""
        self.completed_at = datetime.now(UTC)
        if self.started_at:
            delta = self.completed_at - self.started_at
            self.duration_ms = delta.total_seconds() * 1000


# =============================================================================
# Device Control Service
# =============================================================================


class DeviceControlService:
    """
    Unified device control service.

    Handles all device control operations through the appropriate adapter,
    with proper error handling, logging, and event publishing.
    """

    def __init__(self, db: AsyncSession):
        self.db = db
        self.event_bus = get_event_bus()

    # =========================================================================
    # Core Methods
    # =========================================================================

    async def get_device(self, device_id: UUID) -> Device | None:
        """Get a device by ID."""
        result = await self.db.execute(
            select(Device).where(Device.id == device_id, Device.deleted_at.is_(None))
        )
        return result.scalar_one_or_none()

    async def get_controller(self, controller_id: UUID) -> Controller | None:
        """Get a controller by ID."""
        result = await self.db.execute(
            select(Controller).where(
                Controller.id == controller_id, Controller.deleted_at.is_(None)
            )
        )
        return result.scalar_one_or_none()

    async def get_adapter_for_device(self, device: Device) -> BaseAdapter | None:
        """
        Get the appropriate adapter instance for a device.

        Handles both controller-managed and standalone devices.
        Forwards all connection config (SSL, cloud credentials, etc.) to the adapter.
        """
        if device.controller_id:
            controller = await self.get_controller(device.controller_id)
            if not controller:
                return None

            adapter_id = controller.type.lower()

            # Build kwargs from controller config for adapter factory
            kwargs: dict[str, Any] = {
                "port": controller.port,
                "use_ssl": controller.use_ssl,
                "verify_ssl": controller.verify_ssl,
            }

            # Forward cloud-mode config if present
            if controller.connection_mode == "cloud":
                kwargs["mode"] = "cloud"
                if controller.client_id:
                    kwargs["client_id"] = controller.client_id
                if controller.client_secret:
                    kwargs["client_secret"] = controller.client_secret
                if controller.omada_id:
                    kwargs["omada_id"] = controller.omada_id
                if controller.cloud_region:
                    kwargs["cloud_region"] = controller.cloud_region
            else:
                kwargs["mode"] = "local"

            try:
                return adapter_registry.create_adapter(
                    adapter_id=adapter_id,
                    host=controller.host,
                    username=controller.username or "",
                    password=controller.password or "",
                    **kwargs,
                )
            except Exception:
                logger.error(
                    "Device adapter initialization failed",
                    extra={
                        "device_id": str(device.id),
                        "error_code": "adapter_initialization_failed",
                    },
                )
                return None

        # Standalone device - try to find adapter by vendor
        adapter_vendor = getattr(device, "vendor", None) or getattr(device, "manufacturer", None)
        adapter_id = adapter_vendor.lower() if adapter_vendor else None
        if adapter_id and device.ip_address:
            try:
                return adapter_registry.create_adapter(
                    adapter_id=adapter_id,
                    host=device.ip_address,
                    username=getattr(device, "username", "") or "",
                    password=getattr(device, "password", "") or "",
                )
            except Exception:
                logger.error(
                    "Standalone device adapter initialization failed",
                    extra={
                        "device_id": str(device.id),
                        "error_code": "adapter_initialization_failed",
                    },
                )

        return None

    def check_capability(
        self,
        adapter: BaseAdapter,
        action_type: ActionType,
        device: Device | None = None,
    ) -> bool:
        """Check if the adapter supports the required capability."""
        required_cap = ACTION_CAPABILITIES.get(action_type)
        if not required_cap:
            return True  # No specific capability required

        device_type = str(device.device_type).lower() if device and device.device_type else None
        return adapter.has_capability(required_cap, device_type=device_type)

    # =========================================================================
    # Action Execution
    # =========================================================================

    async def execute_action(self, request: ActionRequest) -> ActionResponse:
        """
        Execute a device action.

        Main entry point for all device control operations.
        """
        response = ActionResponse(
            success=False,
            message="",
            action_type=request.action_type,
            device_id=request.device_id,
        )

        try:
            # Get device
            device = await self.get_device(request.device_id)
            if not device:
                response.message = "Device not found"
                response.error = "device_not_found"
                response.complete()
                return response

            # Get adapter
            adapter = await self.get_adapter_for_device(device)
            if not adapter:
                response.message = "No compatible adapter found"
                response.error = "no_adapter"
                response.complete()
                return response

            # Check capability
            if not self.check_capability(adapter, request.action_type, device):
                cap = ACTION_CAPABILITIES.get(request.action_type)
                response.message = f"Device does not support {cap.value if cap else 'this action'}"
                response.error = "capability_not_supported"
                response.complete()
                return response

            from app.core.controller_reach import live_action_scope

            # A task runs this too: the PTZ hold on the read-only switch lasts the
            # session, not the task (RO-2).
            async with live_action_scope():
                if request.action_type == ActionType.CAMERA_PTZ:
                    # Read-only mode refuses a PTZ move before the camera is connected to
                    # (the dispatcher checks again, for a switch during the session); a
                    # stop alone goes through (owner, 2026-12-17 night).
                    from app.adapters.apply_context import is_ptz_stop, refuse_live_action_now

                    if not is_ptz_stop((request.parameters or {}).get("command")):
                        await refuse_live_action_now("PTZ move")
                await self._run_action_session(adapter, device, request, response)

            # A notification failure must not rewrite an already obtained device
            # outcome or cause the device command to be issued again.
            from app.core.events import org_id_for_site

            try:
                org_id = await org_id_for_site(self.db, device.site_id)
                await self.event_bus.publish(
                    device_event(
                        "action_completed" if response.success else "action_failed",
                        device_id=str(device.id),
                        site_id=str(device.site_id) if device.site_id else None,
                        organization_id=org_id,
                        device_name=device.name,
                        action=request.action_type.value,
                        success=response.success,
                        message=response.message,
                    )
                )
            except Exception:
                logger.error(
                    "Device action notification failed; device outcome retained",
                    extra={
                        "device_id": str(request.device_id),
                        "action": request.action_type.value,
                    },
                )

        except AdapterError as e:
            response.error, response.message = _public_action_error(_public_exception_code(e))
            logger.error(
                "Device adapter action failed",
                extra={"device_id": str(request.device_id), "error_code": response.error},
            )
        except Exception:
            response.error, response.message = _public_action_error("action_failed")
            logger.error(
                "Device action failed",
                extra={"device_id": str(request.device_id), "error_code": response.error},
            )

        response.complete()
        return response

    async def _run_action_session(
        self,
        adapter: BaseAdapter,
        device: Device,
        request: ActionRequest,
        response: ActionResponse,
    ) -> None:
        """Retain a validated acknowledgement before cleanup; never replay a command.

        Cancellation must escape even when an adapter suppresses it or raises
        another exception during exit. Failed entry needs explicit cleanup
        because Python does not call __aexit__ when __aenter__ raises.
        """
        entered = False
        recorded = False
        interrupted: BaseException | None = None
        try:
            async with adapter:
                entered = True
                try:
                    result = await self._execute_action_with_adapter(adapter, device, request)
                    if not isinstance(result, AdapterResult) or type(result.success) is not bool:
                        response.error, response.message = _public_action_error(
                            "AdapterOutcomeUnknownError"
                        )
                    elif result.success:
                        response.success = True
                        response.message = "Device action accepted"
                        response.data = result.data or {}
                        response.error = None
                    else:
                        code = (
                            _RESULT_POLICY_ERRORS.get(result.error_code)
                            if isinstance(result.error_code, str)
                            else None
                        )
                        response.error, response.message = _public_action_error(
                            code or result.error, fallback="AdapterOutcomeUnknownError"
                        )
                        # Failed payloads are diagnostics, not successful action data.
                        response.data = {}
                    recorded = True
                except BaseException as exc:
                    interrupted = exc
                    raise
        except BaseException as exc:
            if interrupted is None:
                if not recorded or not isinstance(exc, Exception):
                    interrupted = exc
            elif isinstance(interrupted, Exception) and not isinstance(exc, Exception):
                interrupted = exc
            logger.warning(
                "Device adapter session did not complete normally",
                extra={"device_id": str(request.device_id)},
            )
        finally:
            if not entered:
                try:
                    await adapter.disconnect()
                except BaseException as exc:
                    if interrupted is None or (
                        isinstance(interrupted, Exception) and not isinstance(exc, Exception)
                    ):
                        interrupted = exc
                    logger.warning(
                        "Device adapter cleanup failed",
                        extra={"device_id": str(request.device_id)},
                    )
        if interrupted is not None:
            raise interrupted

    async def _audited_device_action(
        self,
        device: Device,
        action: str,
        parameters: dict[str, Any],
        *,
        perform: Callable[[], Awaitable[AdapterResult]],
    ) -> AdapterResult:
        """An operational action: audited once the device accepts it."""
        from app.services.device_writes import device_action, request_actor_id

        return await device_action(
            self.db,
            device,
            actor_id=request_actor_id(),
            action=action,
            parameters=parameters,
            perform=perform,
        )

    async def _staged_device_write(
        self,
        device: Device,
        feature: str,
        payload: dict[str, Any],
        *,
        perform: Callable[[], Awaitable[AdapterResult]],
    ) -> AdapterResult:
        """A configuration write, through the staging chokepoint.

        Refused while read-only mode is on; recorded in the staging ledger. A
        refusal comes back as the failed result the caller already maps.
        """
        from fastapi import HTTPException

        from app.services.device_writes import request_actor_id, write_device_config

        try:
            return await write_device_config(
                self.db,
                device,
                actor_id=request_actor_id(),
                feature=feature,
                operation="update",
                payload=payload,
                perform=perform,
            )
        except HTTPException as exc:
            return AdapterResult(
                success=False, error=reply_text(str(exc.detail)), error_code="READ_ONLY"
            )

    async def _execute_action_with_adapter(
        self,
        adapter: BaseAdapter,
        device: Device,
        request: ActionRequest,
    ) -> AdapterResult:
        """Execute the specific action with the adapter."""
        action_type = request.action_type
        params = request.parameters

        # Device identifier for adapter calls
        device_id = device.external_id or str(device.id)

        # Route to appropriate method
        match action_type:
            # General actions
            case ActionType.REBOOT:
                return await self._audited_device_action(
                    device, "reboot_device", {}, perform=lambda: adapter.reboot_device(device_id)
                )
            case ActionType.LOCATE:
                duration = params.get("duration", 30)
                # The adapter's gate acts on read-only mode as it is now (RO-1),
                # with the switch held until the action's
                # session ends (``execute_action``'s scope): read-only mode turned on
                # after the check waits for the locate (RO-2, SORT row 73).
                from app.core.controller_reach import hold_switch_for_live_action
                from app.core.runtime_flags import refresh_adapter_read_only

                await hold_switch_for_live_action()
                await refresh_adapter_read_only()
                return await adapter.locate_device(device_id, duration)
            case ActionType.FACTORY_RESET:
                # `if not params.get("confirm")` was a truthiness check, so the
                # STRING "false" -- which is what a JSON client sends when it
                # serialises a boolean badly, and what an attacker sends on
                # purpose -- passed the gate and factory-reset the device. The
                # branch is currently unreachable (nothing outside this module
                # names ActionType.FACTORY_RESET, and the two entry points taking
                # a caller-supplied ActionType have no external callers), so this
                # is a landmine rather than a live bypass. It is still the most
                # destructive operation here, and it should not be armed the day
                # someone wires it up.
                from app.services.adapter_preflight_common import affirmative

                if not affirmative(params.get("confirm")):
                    return AdapterResult(
                        success=False,
                        error="Factory reset requires confirmation",
                        error_code="CONFIRMATION_REQUIRED",
                    )
                return await self._audited_device_action(
                    device, "factory_reset", {}, perform=lambda: adapter.factory_reset(device_id)
                )

            # PoE actions
            case ActionType.POE_ENABLE:
                port = params.get("port")
                if port is None:
                    return AdapterResult(
                        success=False, error="Port required", error_code="INVALID_CONFIG"
                    )
                return await self._staged_device_write(
                    device,
                    "device.port.poe",
                    {"port": port, "enabled": True},
                    perform=lambda: adapter.set_port_poe(device_id, port, True),
                )
            case ActionType.POE_DISABLE:
                port = params.get("port")
                if port is None:
                    return AdapterResult(
                        success=False, error="Port required", error_code="INVALID_CONFIG"
                    )
                return await self._staged_device_write(
                    device,
                    "device.port.poe",
                    {"port": port, "enabled": False},
                    perform=lambda: adapter.set_port_poe(device_id, port, False),
                )
            case ActionType.POE_CYCLE:
                port = params.get("port")
                duration = params.get("duration", 5)
                if port is None:
                    return AdapterResult(
                        success=False, error="Port required", error_code="INVALID_CONFIG"
                    )
                return await self._audited_device_action(
                    device,
                    "cycle_poe_port",
                    {"port": port, "duration": duration},
                    perform=lambda: adapter.cycle_poe_port(device_id, port, duration),
                )

            # Port actions
            case ActionType.PORT_ENABLE:
                port = params.get("port")
                if port is None:
                    return AdapterResult(
                        success=False, error="Port required", error_code="INVALID_CONFIG"
                    )
                return await self._staged_device_write(
                    device,
                    "device.port.enabled",
                    {"port": port, "enabled": True},
                    perform=lambda: adapter.set_port_enabled(device_id, port, True),
                )
            case ActionType.PORT_DISABLE:
                port = params.get("port")
                if port is None:
                    return AdapterResult(
                        success=False, error="Port required", error_code="INVALID_CONFIG"
                    )
                return await self._staged_device_write(
                    device,
                    "device.port.enabled",
                    {"port": port, "enabled": False},
                    perform=lambda: adapter.set_port_enabled(device_id, port, False),
                )
            case ActionType.PORT_CONFIGURE:
                port = params.get("port")
                config = params.get("config")
                if port is None:
                    return AdapterResult(
                        success=False, error="Port required", error_code="INVALID_CONFIG"
                    )
                if not isinstance(config, dict):
                    return AdapterResult(
                        success=False, error="Port config required", error_code="INVALID_CONFIG"
                    )
                configure_port = getattr(adapter, "configure_switch_port", None)
                if callable(configure_port):
                    return await configure_port(device_id, port, config)
                return AdapterResult(
                    success=False,
                    error="Port configuration not supported",
                    error_code="NOT_SUPPORTED",
                )

            # WiFi actions
            case ActionType.SSID_ENABLE:
                ssid_id = params.get("ssid_id")
                if not ssid_id:
                    return AdapterResult(
                        success=False, error="SSID ID required", error_code="INVALID_CONFIG"
                    )
                return await self._staged_device_write(
                    device,
                    "device.ssid.toggle",
                    {"ssid_id": ssid_id, "enabled": True},
                    perform=lambda: adapter.toggle_ssid(ssid_id, True),
                )
            case ActionType.SSID_DISABLE:
                ssid_id = params.get("ssid_id")
                if not ssid_id:
                    return AdapterResult(
                        success=False, error="SSID ID required", error_code="INVALID_CONFIG"
                    )
                return await self._staged_device_write(
                    device,
                    "device.ssid.toggle",
                    {"ssid_id": ssid_id, "enabled": False},
                    perform=lambda: adapter.toggle_ssid(ssid_id, False),
                )
            case ActionType.SSID_UPDATE:
                ssid_id = params.get("ssid_id")
                if not ssid_id:
                    return AdapterResult(
                        success=False, error="SSID ID required", error_code="INVALID_CONFIG"
                    )
                config = params.get("config")
                if not isinstance(config, dict):
                    return AdapterResult(
                        success=False, error="SSID config required", error_code="INVALID_CONFIG"
                    )
                update_ssid = getattr(adapter, "update_ssid", None)
                if callable(update_ssid):
                    return await update_ssid(ssid_id, config)
                return AdapterResult(
                    success=False, error="SSID update not supported", error_code="NOT_SUPPORTED"
                )
            case ActionType.CLIENT_DISCONNECT:
                client_mac = params.get("client_mac")
                if not client_mac:
                    return AdapterResult(
                        success=False, error="Client MAC required", error_code="INVALID_CONFIG"
                    )
                return await self._audited_device_action(
                    device,
                    "kick_client",
                    {"client_mac": client_mac},
                    perform=lambda: adapter.kick_client(client_mac),
                )
            case ActionType.CLIENT_BLOCK:
                client_mac = params.get("client_mac")
                if not client_mac:
                    return AdapterResult(
                        success=False, error="Client MAC required", error_code="INVALID_CONFIG"
                    )
                return await self._staged_device_write(
                    device,
                    "device.client.block",
                    {"client_mac": client_mac},
                    perform=lambda: adapter.block_client(client_mac),
                )
            case ActionType.CLIENT_UNBLOCK:
                client_mac = params.get("client_mac")
                if not client_mac:
                    return AdapterResult(
                        success=False, error="Client MAC required", error_code="INVALID_CONFIG"
                    )
                return await self._staged_device_write(
                    device,
                    "device.client.unblock",
                    {"client_mac": client_mac},
                    perform=lambda: adapter.unblock_client(client_mac),
                )

            # Camera actions
            case ActionType.CAMERA_SNAPSHOT:
                return await adapter.get_snapshot(device_id)
            case ActionType.CAMERA_PTZ:
                from app.adapters.apply_context import is_ptz_stop, refuse_live_action_now
                from app.core.controller_reach import live_action_scope

                async with live_action_scope():
                    command = params.get("command")
                    if not is_ptz_stop(command):
                        await refuse_live_action_now("PTZ move")
                    speed = params.get("speed", 50)
                    return await adapter.ptz_control(device_id, command, speed)
            case ActionType.CAMERA_REBOOT:
                return await self._audited_device_action(
                    device, "reboot_device", {}, perform=lambda: adapter.reboot_device(device_id)
                )

            # Firmware actions
            case ActionType.FIRMWARE_CHECK:
                get_firmware_info = getattr(adapter, "get_firmware_info", None)
                if callable(get_firmware_info):
                    return AdapterResult.ok(await get_firmware_info(device_id))
                return AdapterResult(
                    success=False, error="Firmware check not supported", error_code="NOT_SUPPORTED"
                )
            case ActionType.FIRMWARE_UPGRADE:
                upgrade_firmware = getattr(adapter, "upgrade_firmware", None)
                if callable(upgrade_firmware):
                    return await upgrade_firmware(device_id)
                return AdapterResult(
                    success=False,
                    error="Firmware upgrade not supported",
                    error_code="NOT_SUPPORTED",
                )

            # Configuration actions
            case ActionType.CONFIG_BACKUP:
                backup_config = getattr(adapter, "backup_config", None)
                if callable(backup_config):
                    return await backup_config(device_id)
                return AdapterResult(
                    success=False,
                    error="Configuration backup not supported",
                    error_code="NOT_SUPPORTED",
                )
            case ActionType.CONFIG_RESTORE:
                backup_id = params.get("backup_id")
                if not backup_id:
                    return AdapterResult(
                        success=False, error="Backup ID required", error_code="INVALID_CONFIG"
                    )
                restore_config = getattr(adapter, "restore_config", None)
                if callable(restore_config):
                    return await restore_config(device_id, backup_id)
                return AdapterResult(
                    success=False,
                    error="Configuration restore not supported",
                    error_code="NOT_SUPPORTED",
                )

            case _:
                return AdapterResult(success=False, error=f"Unknown action type: {action_type}")

    # =========================================================================
    # Convenience Methods
    # =========================================================================

    async def reboot_device(self, device_id: UUID, initiated_by: str = "api") -> ActionResponse:
        """Reboot a device."""
        return await self.execute_action(
            ActionRequest(
                device_id=device_id,
                action_type=ActionType.REBOOT,
                initiated_by=initiated_by,
            )
        )

    async def locate_device(
        self,
        device_id: UUID,
        duration: int = 30,
        initiated_by: str = "api",
    ) -> ActionResponse:
        """Blink LED on a device for identification."""
        return await self.execute_action(
            ActionRequest(
                device_id=device_id,
                action_type=ActionType.LOCATE,
                parameters={"duration": duration},
                initiated_by=initiated_by,
            )
        )

    async def set_poe_state(
        self,
        device_id: UUID,
        port: int,
        enabled: bool,
        initiated_by: str = "api",
    ) -> ActionResponse:
        """Enable or disable PoE on a port."""
        return await self.execute_action(
            ActionRequest(
                device_id=device_id,
                action_type=ActionType.POE_ENABLE if enabled else ActionType.POE_DISABLE,
                parameters={"port": port},
                initiated_by=initiated_by,
            )
        )

    async def cycle_poe(
        self,
        device_id: UUID,
        port: int,
        duration: int = 5,
        initiated_by: str = "api",
    ) -> ActionResponse:
        """Cycle PoE power on a port."""
        return await self.execute_action(
            ActionRequest(
                device_id=device_id,
                action_type=ActionType.POE_CYCLE,
                parameters={"port": port, "duration": duration},
                initiated_by=initiated_by,
            )
        )

    async def get_camera_snapshot(
        self,
        device_id: UUID,
        initiated_by: str = "api",
    ) -> ActionResponse:
        """Get a snapshot from a camera."""
        return await self.execute_action(
            ActionRequest(
                device_id=device_id,
                action_type=ActionType.CAMERA_SNAPSHOT,
                initiated_by=initiated_by,
            )
        )

    async def ptz_control(
        self,
        device_id: UUID,
        command: str,
        speed: int = 50,
        initiated_by: str = "api",
    ) -> ActionResponse:
        """Control camera PTZ."""
        return await self.execute_action(
            ActionRequest(
                device_id=device_id,
                action_type=ActionType.CAMERA_PTZ,
                parameters={"command": command, "speed": speed},
                initiated_by=initiated_by,
            )
        )

    # =========================================================================
    # Bulk Operations
    # =========================================================================

    async def bulk_execute(
        self,
        device_ids: list[UUID],
        action_type: ActionType,
        parameters: dict[str, Any] | None = None,
        initiated_by: str = "api",
    ) -> list[ActionResponse]:
        """
        Execute an action on multiple devices.
        """
        responses = []
        for device_id in device_ids:
            response = await self.execute_action(
                ActionRequest(
                    device_id=device_id,
                    action_type=action_type,
                    parameters=parameters or {},
                    initiated_by=initiated_by,
                )
            )
            responses.append(response)
        return responses

    async def bulk_reboot(
        self,
        device_ids: list[UUID],
        initiated_by: str = "api",
    ) -> list[ActionResponse]:
        """Reboot multiple devices."""
        return await self.bulk_execute(
            device_ids=device_ids,
            action_type=ActionType.REBOOT,
            initiated_by=initiated_by,
        )
