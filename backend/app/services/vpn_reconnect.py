# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VPN Reconnect Service
==========================================

Auto-reconnect logic with exponential backoff.
Called by Celery task ``vpn.auto_reconnect`` every 1 minute.
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.url_secrets import reply_text
from app.models.vpn import (
    VPNConnectionRecord,
    VPNReconnectState,
    VPNReconnectStatus,
    VPNStatus,
)

logger = logging.getLogger(__name__)

#: The attempt's error when nothing answers on tailscaled's LocalAPI socket.
TAILSCALE_NOT_RUNNING = (
    "Tailscale is not running: nothing answers on its socket, so no reconnect was "
    "attempted. Check that the tailscale container (in VPN sidecar mode, the vpn "
    "container) is running."
)

#: The attempt's error when the node is logged out of its tailnet.
TAILSCALE_NEEDS_LOGIN = (
    "Tailscale needs to log in again, which a reconnect cannot do. Log in from the "
    "Tailscale page with an auth key or in the browser."
)


class VPNReconnectService:
    """
    State machine for reconnecting a dropped Tailscale connection.

    Who may bring a saved connection back up:

    * The user's Disconnect always wins. It sets the record to "disconnected", and
      nothing retries a disconnected record: not this service, not the status sync,
      not the VPN sidecar (its desired-state marker is gone).
    * "error" is a connection the user wants up and whose daemon says it is down.
      ``PersistentVPNService.sync_live_connections`` sets it and sends the one down
      alert, for every type.
    * OpenVPN and WireGuard: the VPN sidecar starts a wanted tunnel again itself.
      This service runs in a worker without NET_ADMIN or systemd and cannot.
    * NetBird: its daemon reconnects by itself until it is told to go down.
    * Tailscale: its daemon does too, except for a node stopped outside FreeSDN. A
      bare ``tailscale up`` brings that one back; it is the only retry made here.

    One provider coming up never makes another provider's record "connected".

    Backoff schedule: 30s → 60s → 120s → 240s → 480s → 960s → 1920s → 3600s (cap)
    After MAX_ATTEMPTS failures → state='exhausted', CRITICAL alert. The state starts
    afresh when the connection is up again or its user connects or disconnects it.
    """

    INITIAL_BACKOFF = 30
    MAX_BACKOFF = 3600
    MAX_ATTEMPTS = 10
    BACKOFF_MULTIPLIER = 2

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def check_and_reconnect(self) -> dict[str, Any]:
        """
        Main loop: find connections needing reconnect, attempt each.
        Returns summary dict with counts.
        """
        now = datetime.now(UTC)
        attempted = 0
        succeeded = 0
        failed = 0
        exhausted_count = 0

        await self._forget_settled_attempts()
        conns = await self._get_reconnectable_connections()

        # Pre-fetch all reconnect states in bulk (avoid N+1)
        conn_ids = [c.id for c in conns]
        states_by_conn: dict[UUID, VPNReconnectState] = {}
        if conn_ids:
            state_result = await self._session.execute(
                select(VPNReconnectState).where(VPNReconnectState.connection_id.in_(conn_ids))
            )
            for s in state_result.scalars().all():
                states_by_conn[s.connection_id] = s

        for conn in conns:
            state = states_by_conn.get(conn.id)
            if not state:
                state = await self._get_or_create_state(conn.id)
                states_by_conn[conn.id] = state

            # Skip exhausted connections
            if state.state == VPNReconnectStatus.EXHAUSTED:
                continue

            # Skip if not due yet
            if state.next_retry_at and state.next_retry_at > now:
                continue

            # The attempts before this one took up to 30 s each, and the list is older still:
            # who disconnected meanwhile was connected again (E1383).
            await self._session.refresh(conn, ["status"])
            if conn.status != VPNStatus.ERROR:
                continue
            attempted += 1

            # Fire alert service event
            alert_svc = await self._get_alert_service()
            if alert_svc:
                await alert_svc.on_reconnect_started(
                    conn,
                    state.attempt_count + 1,
                    state.max_attempts,
                )

            # Attempt reconnect
            success, error = await self._attempt_reconnect(conn)

            # The attempt takes up to 30 s. What the user did meanwhile wins.
            await self._session.refresh(conn, with_for_update=True)
            if conn.status != VPNStatus.ERROR:
                if success and conn.status == VPNStatus.DISCONNECTED:
                    await self._down_again(conn)
                continue

            if success:
                succeeded += 1
                actual_attempts = state.attempt_count + 1
                state.state = VPNReconnectStatus.SUCCESS
                state.attempt_count = 0
                state.backoff_seconds = self.INITIAL_BACKOFF
                state.next_retry_at = None
                state.last_error = None
                conn.status = VPNStatus.CONNECTED
                conn.connected_at = now

                if alert_svc:
                    await alert_svc.on_reconnect_success(conn, actual_attempts)
            else:
                failed += 1
                state.attempt_count += 1
                state.last_error = (error or "Unknown error")[:1000]
                state.state = VPNReconnectStatus.RETRYING

                # Calculate next backoff
                new_backoff = min(
                    state.backoff_seconds * self.BACKOFF_MULTIPLIER,
                    self.MAX_BACKOFF,
                )
                state.backoff_seconds = new_backoff
                state.next_retry_at = now + timedelta(seconds=new_backoff)

                if state.attempt_count >= state.max_attempts:
                    state.state = VPNReconnectStatus.EXHAUSTED
                    state.next_retry_at = None
                    exhausted_count += 1

                    if alert_svc:
                        await alert_svc.on_reconnect_exhausted(conn, state.attempt_count)

            state.updated_at = now
            await self._session.flush()

        return {
            "attempted": attempted,
            "succeeded": succeeded,
            "failed": failed,
            "exhausted": exhausted_count,
            "timestamp": now.isoformat(),
        }

    async def reset_reconnect_state(self, connection_id: UUID) -> bool:
        """
        Reset an exhausted reconnect state for manual retry.
        Returns True if state was found and reset.
        """
        result = await self._session.execute(
            select(VPNReconnectState)
            .where(
                VPNReconnectState.connection_id == connection_id,
            )
            .with_for_update()
        )
        state = result.scalar_one_or_none()
        if not state:
            return False

        state.state = VPNReconnectStatus.IDLE
        state.attempt_count = 0
        state.backoff_seconds = self.INITIAL_BACKOFF
        state.next_retry_at = datetime.now(UTC) + timedelta(seconds=5)
        state.last_error = None
        state.updated_at = datetime.now(UTC)
        await self._session.flush()
        return True

    async def get_reconnect_status(self, connection_id: UUID) -> dict[str, Any] | None:
        """Return current reconnect state for a connection."""
        result = await self._session.execute(
            select(VPNReconnectState).where(
                VPNReconnectState.connection_id == connection_id,
            )
        )
        state = result.scalar_one_or_none()
        if not state:
            return None

        return {
            "connection_id": str(state.connection_id),
            "attempt_count": state.attempt_count,
            "max_attempts": state.max_attempts,
            "next_retry_at": state.next_retry_at.isoformat() if state.next_retry_at else None,
            "backoff_seconds": state.backoff_seconds,
            "state": state.state,
            "last_error": reply_text(state.last_error),
        }

    # ── internal helpers ─────────────────────────────────────────────────

    @staticmethod
    async def _tailscale_preflight() -> tuple[str | None, bool]:
        """Before a bare ``tailscale up``: (why it must not run, already connected).

        Nothing answers on tailscaled's socket: its runtime container is
        stopped, restarting or was never started. The CLI then spends about two
        seconds failing, with an error about a socket, on every retry; a
        connect to the socket says the same in milliseconds.

        The node is logged out (NeedsLogin): a bare ``tailscale up`` is then not
        a reconnect but a fresh login with default settings. It asks Tailscale
        for a browser login URL nobody opens, blocks until the 30 s timeout,
        and resets the node's hostname, routes and other preferences (Tailscale
        1.104.5 ``cmd/tailscale/cli/up.go``: only a node that has logged in and
        is not NeedsLogin gets the "just set WantRunning" path).
        """
        from app.services.vpn_integration import _tailscaled_answers, get_vpn_manager

        if not await _tailscaled_answers():
            return TAILSCALE_NOT_RUNNING, False
        status = await get_vpn_manager().tailscale.get_status(refresh=True)
        if getattr(status, "is_connected", False):
            return None, True
        if getattr(status, "backend_state", None) == "NeedsLogin":
            return TAILSCALE_NEEDS_LOGIN, False
        return None, False

    @staticmethod
    async def _run_cmd(*args: str, timeout: float = 30.0) -> tuple[int, str]:
        """Run a VPN helper, ALWAYS killing+reaping the child on timeout/error.

        asyncio.wait_for only cancels the communicate() coroutine — it does NOT
        terminate the spawned OS process, so a hung wg-quick/systemctl/tailscale/
        netbird left an orphan process + 2 leaked pipe FDs every time.
        Returns (returncode, stderr_text); returncode == -1 on timeout.
        """
        import contextlib

        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return proc.returncode or 0, (stderr or b"").decode(errors="replace")[:500]
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()  # reap zombie + close pipe transports
            return -1, "command timed out"

    async def _forget_settled_attempts(self) -> None:
        """Clear the failed attempts of connections that are up again or that their user
        disconnected, so the next drop is retried: "exhausted" used to last for good.
        And those of any other type than Tailscale: nothing here retries it any more, and
        its page went on showing the attempts of an earlier version."""
        await self._session.execute(
            update(VPNReconnectState)
            .where(
                VPNReconnectState.state.in_(
                    [VPNReconnectStatus.RETRYING, VPNReconnectStatus.EXHAUSTED]
                ),
                VPNReconnectState.connection_id.in_(
                    select(VPNConnectionRecord.id).where(
                        or_(
                            VPNConnectionRecord.status.in_(
                                [VPNStatus.CONNECTED, VPNStatus.DISCONNECTED]
                            ),
                            VPNConnectionRecord.vpn_type != "tailscale",
                        )
                    )
                ),
            )
            .values(
                state=VPNReconnectStatus.IDLE,
                attempt_count=0,
                backoff_seconds=self.INITIAL_BACKOFF,
                next_retry_at=None,
                last_error=None,
            )
        )

    async def _get_reconnectable_connections(self) -> list[VPNConnectionRecord]:
        """The dropped connections to retry here (see the class docstring). They must
        have an organization, for tenant isolation."""
        result = await self._session.execute(
            select(VPNConnectionRecord).where(
                VPNConnectionRecord.status == VPNStatus.ERROR,
                VPNConnectionRecord.vpn_type == "tailscale",
                VPNConnectionRecord.organization_id.isnot(None),
            )
        )
        return list(result.scalars().all())

    async def _get_or_create_state(self, connection_id: UUID) -> VPNReconnectState:
        result = await self._session.execute(
            select(VPNReconnectState).where(
                VPNReconnectState.connection_id == connection_id,
            )
        )
        state = result.scalar_one_or_none()
        if state:
            return state

        now = datetime.now(UTC)
        state = VPNReconnectState(
            connection_id=connection_id,
            attempt_count=0,
            max_attempts=self.MAX_ATTEMPTS,
            backoff_seconds=self.INITIAL_BACKOFF,
            next_retry_at=now,
            state=VPNReconnectStatus.IDLE,
            created_at=now,
            updated_at=now,
        )
        self._session.add(state)
        try:
            await self._session.flush()
        except Exception:
            # TOCTOU race — another worker may have inserted; re-fetch
            await self._session.rollback()
            result = await self._session.execute(
                select(VPNReconnectState).where(
                    VPNReconnectState.connection_id == connection_id,
                )
            )
            state = result.scalar_one_or_none()
            if not state:
                raise  # Genuine error, not a race
        return state

    async def _attempt_reconnect(
        self,
        connection: VPNConnectionRecord,
    ) -> tuple[bool, str | None]:
        """
        One reconnect of a Tailscale connection.
        Returns (success, error_message).
        """
        try:
            if connection.vpn_type == "tailscale":
                refused, connected = await self._tailscale_preflight()
                if connected:
                    return True, None
                if refused:
                    return False, refused
                rc, err = await self._run_cmd(
                    "tailscale",
                    "up",
                    timeout=30,
                )
                return (True, None) if rc == 0 else (False, err)

            return False, f"Unsupported VPN type for auto-reconnect: {connection.vpn_type}"

        except TimeoutError:
            return False, "Reconnect attempt timed out (30s)"
        except Exception as exc:
            logger.warning("Reconnect attempt failed for %s: %s", connection.name, exc)
            return False, str(exc)[:500]

    async def _down_again(self, connection: VPNConnectionRecord) -> None:
        """Its user disconnected it while an attempt ran, which may have undone that (E1383)."""
        try:
            code, error = await self._run_cmd("tailscale", "down", timeout=30)
        except Exception as exc:
            code, error = -1, str(exc)
        if code != 0:
            logger.warning("%s was not taken down again: %s", connection.name, error[:200])

    async def _get_alert_service(self) -> Any:
        try:
            from app.services.vpn_alerts import VPNAlertService

            return VPNAlertService(self._session)
        except Exception:
            return None
