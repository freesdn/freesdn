# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - RADIUS / 802.1X Service
=====================================

Business logic for RADIUS server profiles, 802.1X configuration
deployment, auth-event synchronisation, and health checking.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.crypto import decrypt_credential, is_encrypted
from app.core.url_secrets import reply_text
from app.models.core import Controller, Site
from app.models.radius import Dot1xAuthEvent, Dot1xPortConfig, RadiusServerProfile
from app.modules.network.models import PortProfile, WifiNetwork
from app.services.adapter_factory import build_adapter_for_controller, choose_site
from app.services.device_writes import adapter_has
from app.services.radius_probe import probe_status_server, probe_timeout

# Epoch numbers above this are milliseconds (a second count this large is past 5000 AD).
_EPOCH_MS_FROM = 100_000_000_000
# A time given as text is no longer than this (ISO with microseconds and an offset is 32).
_TIME_TEXT_MAX = 64


def _event_time(value: Any) -> datetime:
    """An 802.1X event's time as a datetime in UTC.

    Omada gives epoch milliseconds, and the adapter passed the number on: the column
    takes a timezone-aware datetime, so the flush failed (OM-2, piece OM).
    Seconds, milliseconds, ASCII digits as text, ISO text and datetimes are taken;
    anything else, text longer than 64 characters, or a time out of range is the time
    of the sync. It never raises: an event is kept whatever its time (OM-2).
    """
    return _known_event_time(value) or datetime.now(UTC)


def _known_event_time(value: Any) -> datetime | None:
    """The time an 802.1X event gives, in UTC, or None when it cannot be read."""
    try:
        at = _read_event_time(value)
        return at.astimezone(UTC) if at else None
    except (ArithmeticError, OSError, ValueError, TypeError):
        return None


def _read_event_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        text = value.strip()
        if not text or len(text) > _TIME_TEXT_MAX:
            return None
        if not (text.isascii() and text.isdigit()):
            if text[-1] in "Zz":  # only a final Z is UTC
                text = text[:-1] + "+00:00"
            parsed = datetime.fromisoformat(text)
            return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
        value = int(text)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = value / 1000 if value >= _EPOCH_MS_FROM else value
        return datetime.fromtimestamp(seconds, UTC)
    return None


logger = logging.getLogger(__name__)


def _safe_decrypt(value: str | None) -> str:
    """Decrypt a credential, falling back to the raw value if not encrypted."""
    if not value:
        return ""
    if not is_encrypted(value):
        return value
    try:
        return decrypt_credential(value)
    except ValueError:
        raise ValueError("Stored controller credential could not be decrypted") from None


class RadiusProfileService:
    """
    Service layer for RADIUS profiles, 802.1X config push,
    auth-event sync, and RADIUS server health checks.
    """

    def __init__(self, db: AsyncSession):
        self.db = db

    # -----------------------------------------------------------------
    # Push 802.1X config to controller
    # -----------------------------------------------------------------

    async def push_dot1x_config(
        self, config_id: UUID, organization_id: UUID | None = None
    ) -> dict[str, Any]:
        """
        Push 802.1X settings to the target controller via its adapter.

        Loads the Dot1xPortConfig, its RadiusServerProfile, and the
        associated controller.  If the adapter exposes an
        ``update_dot1x_config()`` method the config is sent; otherwise
        the push is marked as unsupported.

        Parameters
        ----------
        config_id : UUID
            The Dot1xPortConfig to push.
        organization_id : UUID | None
            When provided, verifies the config belongs to this org
            by joining through Controller -> Site.
        """
        # Load config with org ownership verification
        query = select(Dot1xPortConfig).where(
            Dot1xPortConfig.id == config_id,
            Dot1xPortConfig.deleted_at.is_(None),
        )
        if organization_id:
            query = (
                query.join(Controller, Dot1xPortConfig.controller_id == Controller.id)
                .join(Site, Controller.site_id == Site.id)
                .where(Site.organization_id == organization_id)
            )
        result = await self.db.execute(query)
        config = result.scalar_one_or_none()
        if not config:
            return {"success": False, "error": "Dot1xPortConfig not found"}

        # Load RADIUS profile
        rp_result = await self.db.execute(
            select(RadiusServerProfile).where(
                RadiusServerProfile.id == config.radius_profile_id,
                RadiusServerProfile.deleted_at.is_(None),
            )
        )
        radius_profile = rp_result.scalar_one_or_none()
        if not radius_profile:
            config.push_status = "failed"
            await self.db.flush()
            return {"success": False, "error": "RADIUS profile not found"}

        # Load controller
        ctrl_result = await self.db.execute(
            select(Controller).where(
                Controller.id == config.controller_id,
                Controller.deleted_at.is_(None),
            )
        )
        controller = ctrl_result.scalar_one_or_none()
        if not controller:
            config.push_status = "failed"
            await self.db.flush()
            return {"success": False, "error": "Controller not found"}

        # Built from the row, so a cloud-connected controller gets its mode and
        # OAuth2 fields. A local-mode adapter aimed at a cloud controller could
        # never authenticate, so every 802.1X push to one failed.
        try:
            adapter = build_adapter_for_controller(controller)
        except Exception:
            logger.exception("Cannot create adapter for controller %s", controller.id)
            config.push_status = "failed"
            await self.db.flush()
            return {"success": False, "error": "Failed to initialize controller adapter"}

        # Push via adapter if method exists
        if not adapter_has(adapter, "update_dot1x_config"):
            config.push_status = "failed"
            await self.db.flush()
            return {
                "success": False,
                "error": "Controller does not support 802.1X config push",
            }

        # The controller's site of the port profile or SSID that the configuration is for.
        of_profile = select(PortProfile.site_id).where(
            PortProfile.id == config.port_profile_id, PortProfile.deleted_at.is_(None)
        )
        of_wifi = select(WifiNetwork.site_id).where(
            WifiNetwork.id == config.wifi_network_id, WifiNetwork.deleted_at.is_(None)
        )
        its_site = await self.db.scalar(of_profile) or await self.db.scalar(of_wifi)
        await choose_site(self.db, adapter, controller, its_site)

        payload = {
            "auth_mode": config.auth_mode,
            "radius_host": radius_profile.host,
            "radius_port": radius_profile.port,
            "shared_secret": decrypt_credential(radius_profile.shared_secret_encrypted),
            "auth_protocol": radius_profile.auth_protocol,
            "guest_vlan_id": config.guest_vlan_id,
            "dynamic_vlan": config.dynamic_vlan,
            "reauthentication_interval": config.reauthentication_interval,
        }

        from fastapi import HTTPException

        from app.services.device_writes import request_actor_id, write_controller_config

        async def _push() -> Any:
            async with adapter:
                return await adapter.update_dot1x_config(payload)

        try:
            # Staged and applied in this request (``direct.radius.dot1x``, the
            # shared secret masked): refused in read-only mode before the
            # controller is contacted, and run in the controller's turn.
            result = await write_controller_config(
                self.db,
                controller.id,
                actor_id=request_actor_id(),
                feature="radius.dot1x",
                operation="update",
                target_id=str(config_id),
                payload=payload,
                perform=_push,
            )
            if not getattr(result, "success", False):
                # The controller refused: this used to be ignored, and a refused
                # push was recorded as "pushed".
                config.push_status = "failed"
                await self.db.flush()
                return {
                    "success": False,
                    "error": getattr(result, "error", None)
                    or "The controller refused the 802.1X configuration",
                }

            config.push_status = "pushed"
            config.pushed_at = datetime.now(UTC)
            logger.info(
                "Pushed 802.1X config %s to controller %s",
                config_id,
                controller.id,
            )
            return {"success": True, "pushed_at": config.pushed_at.isoformat()}

        except HTTPException as exc:
            # Read-only mode or a busy controller: nothing was sent.
            config.push_status = "failed"
            await self.db.flush()
            return {"success": False, "error": reply_text(str(exc.detail))}
        except Exception:
            logger.exception(
                "Failed to push 802.1X config %s",
                config_id,
            )
            config.push_status = "failed"
            await self.db.flush()
            return {"success": False, "error": "Failed to push 802.1X configuration to controller"}

    # -----------------------------------------------------------------
    # Sync auth events from controller
    # -----------------------------------------------------------------

    async def sync_auth_events(self, controller_id: UUID) -> dict[str, Any]:
        """
        Pull recent 802.1X authentication events from a controller.

        The adapter must expose ``get_dot1x_auth_events()`` returning a
        list of dicts with at least ``client_mac``, ``auth_result``, and
        ``timestamp``.
        """
        ctrl_result = await self.db.execute(
            select(Controller)
            .options(selectinload(Controller.site))
            .where(
                Controller.id == controller_id,
                Controller.deleted_at.is_(None),
            )
        )
        controller = ctrl_result.scalar_one_or_none()
        if not controller:
            return {"success": False, "error": "Controller not found", "synced": 0}

        # From the row, as the push above: built by hand it had no cloud login, so a
        # cloud-connected controller's events were never read (E390).
        try:
            adapter = build_adapter_for_controller(controller)
        except Exception:
            logger.exception("Cannot create adapter for controller %s", controller.id)
            return {
                "success": False,
                "error": "Failed to initialize controller adapter",
                "synced": 0,
            }

        if not adapter_has(adapter, "get_dot1x_auth_events"):
            return {
                "success": False,
                "error": "Controller does not support auth-event sync",
                "synced": 0,
            }

        try:
            async with adapter:
                events: list[dict[str, Any]] = await adapter.get_dot1x_auth_events()
        except Exception:
            logger.exception(
                "Failed to fetch auth events from controller %s",
                controller.id,
            )
            return {
                "success": False,
                "error": "Failed to fetch auth events from controller",
                "synced": 0,
            }

        # Determine the organization_id from the controller's site
        org_id = getattr(controller, "organization_id", None)
        if not org_id and controller.site:
            org_id = getattr(controller.site, "organization_id", None)

        if not org_id:
            logger.warning(
                "Cannot determine org_id for controller %s, skipping sync", controller.id
            )
            return {
                "success": False,
                "error": "Cannot determine organization for controller",
                "synced": 0,
            }

        # Pre-load valid RADIUS profile IDs for this org to validate external data
        valid_profile_ids: set[UUID] = set()
        rp_result = await self.db.execute(
            select(RadiusServerProfile.id).where(
                RadiusServerProfile.organization_id == org_id,
                RadiusServerProfile.deleted_at.is_(None),
            )
        )
        valid_profile_ids = {row[0] for row in rp_result.all()}

        # The controller gives its recent events again on every sync, and each was
        # stored again every five minutes (E390). One without a readable time got a new time
        # at each sync, so it is known by everything else it says, and kept once.
        times: set[datetime] = set()
        undated: set[str] = set()
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if read_at := _known_event_time(ev.get("timestamp")):
                times.add(read_at)
            elif isinstance(mac := ev.get("client_mac"), str):
                undated.add(mac)
        known_result = await self.db.execute(
            select(
                Dot1xAuthEvent.client_mac,
                Dot1xAuthEvent.auth_result,
                Dot1xAuthEvent.timestamp,
                Dot1xAuthEvent.username,
                Dot1xAuthEvent.reject_reason,
            ).where(
                Dot1xAuthEvent.controller_id == controller.id,
                or_(Dot1xAuthEvent.timestamp.in_(times), Dot1xAuthEvent.client_mac.in_(undated)),
            )
        )
        known: set[tuple[Any, ...]] = set()
        for mac, result, at, username, reason in known_result.all():
            known |= {(mac, result, at), (mac, result, username, reason)}

        synced = 0
        for ev in events:
            try:
                # Validate radius_profile_id belongs to the org
                ev_radius_profile_id = ev.get("radius_profile_id")
                if ev_radius_profile_id and ev_radius_profile_id not in valid_profile_ids:
                    logger.warning(
                        "Skipping auth event with radius_profile_id %s not belonging to org %s",
                        ev_radius_profile_id,
                        org_id,
                    )
                    continue

                key: tuple[Any, ...] = (ev["client_mac"], ev["auth_result"])
                if read_at := _known_event_time(ev.get("timestamp")):
                    key = (*key, read_at)
                else:
                    key = (*key, ev.get("username"), ev.get("reject_reason"))
                if key in known:
                    continue
                known.add(key)
                event = Dot1xAuthEvent(
                    organization_id=org_id,
                    controller_id=controller.id,
                    device_id=ev.get("device_id"),
                    client_mac=ev["client_mac"],
                    username=ev.get("username"),
                    auth_result=ev["auth_result"],
                    reject_reason=ev.get("reject_reason"),
                    assigned_vlan=ev.get("assigned_vlan"),
                    radius_profile_id=ev_radius_profile_id,
                    timestamp=read_at or datetime.now(UTC),
                )
                self.db.add(event)
                synced += 1
            except Exception as exc:
                logger.warning("Skipping malformed auth event: %s", exc)

        if synced:
            await self.db.flush()

        logger.info(
            "Synced %d auth events from controller %s",
            synced,
            controller.id,
        )
        return {"success": True, "synced": synced}

    # -----------------------------------------------------------------
    # RADIUS health check (Status-Server over UDP)
    # -----------------------------------------------------------------

    async def health_check(self, profile_id: UUID) -> dict[str, Any]:
        """
        Ask the RADIUS server for its status (see ``health_check_profile``).
        Updates ``is_healthy`` and ``last_health_check`` on the profile.
        """
        result = await self.db.execute(
            select(RadiusServerProfile).where(
                RadiusServerProfile.id == profile_id,
                RadiusServerProfile.deleted_at.is_(None),
            )
        )
        profile = result.scalar_one_or_none()
        if not profile:
            return {"success": False, "error": "RADIUS profile not found"}

        return await self.health_check_profile(profile)

    async def health_check_profile(self, profile: RadiusServerProfile) -> dict[str, Any]:
        """
        Ask the RADIUS server for its status (a Status-Server request over UDP, RFC
        5997). Accepts an already-loaded profile object to avoid redundant queries
        (N+1).

        It used to TCP-connect to the auth port, which a RADIUS server (UDP) never
        accepts, so every profile was stored as unhealthy every two minutes (found
        on fsdn-lab, 2026-12-11).

        Updates ``is_healthy`` and ``last_health_check`` on the profile.
        """
        try:
            secret = _safe_decrypt(profile.shared_secret_encrypted)
        except ValueError:
            secret = ""
        if secret:
            error_msg = await probe_status_server(
                profile.host,
                profile.port,
                secret,
                timeout=probe_timeout(profile),
                retries=profile.retry_count,
            )
        else:
            error_msg = "The stored shared secret could not be read"
        is_healthy = error_msg is None

        now = datetime.now(UTC)
        profile.is_healthy = is_healthy
        profile.last_health_check = now

        logger.info(
            "RADIUS health check %s (%s:%d) -> %s",
            profile.name,
            profile.host,
            profile.port,
            "healthy" if is_healthy else error_msg,
        )

        return {
            "success": True,
            "profile_id": str(profile.id),
            "is_healthy": is_healthy,
            "checked_at": now.isoformat(),
            "error": error_msg,
        }
