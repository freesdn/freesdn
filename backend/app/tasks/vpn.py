# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VPN Celery Tasks
================================

Background tasks for VPN integration:
- sync_vpn_connections: Sync live VPN state into the database
- check_vpn_health: Record health checks + detect state transitions + alert
- auto_reconnect: Auto-reconnect failed VPN connections with backoff
- check_tunnel_health: Monitor site-to-site tunnel health
- purge_old_vpn_health_checks: Clean up old health check data
- purge_old_vpn_events: Clean up old VPN event log entries
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.db.session import get_logdb_celery_factory
from app.tasks.base import FreeSDNTask

logger = logging.getLogger(__name__)

# LogDB session factory for time-series writes (mandatory — requires LOGDB_URL)
# Lazy: defers RuntimeError to task execution, not module import
_logdb_factory = None


def _get_logdb():
    global _logdb_factory
    if _logdb_factory is None:
        _logdb_factory = get_logdb_celery_factory()
    return _logdb_factory


#: A ping that was not sent because another poller had the target's turn.
_SKIPPED = object()

#: Why a pushed tunnel is in error once a write of a side may have reached a gateway
#: since its last push (VPNOrchestrationService.provisioned).
CHANGED_SINCE_PUSHED = (
    "A side of this tunnel may have been removed or replaced on its gateway since it "
    "was pushed: enable it to push both sides again, or tear it down"
)


def _health_target(conn: Any) -> tuple[str, str] | None:
    """How and where a connection's health check pings: ("tailscale" | "icmp", host).

        It pinged every connection's endpoint with ``tailscale ping``, which answers only
        for tailnet nodes: with Tailscale not running, or for any WireGuard, OpenVPN or
        IPsec far side, every check failed, and for IPsec (whose ping decides its status)
        a working tunnel went down with an alert each cycle (fsdn-lab, 2026-12-10). A
        tunnel's far side is pinged at its tunnel address (``remote_ip``) when known: a
        public endpoint often drops pings and says nothing about the tunnel.

        An address no far side has (loopback, link-local and cloud metadata, multicast,
        reserved, unspecified: ``is_ssrf_blocked_ip``) is not pinged: a saved address is
        the caller's, and its answer made the check a probe of the server's own network.
    A private one is a tunnel's far side."""
    from app.core.security_utils import is_ssrf_blocked_ip

    if conn.vpn_type == "tailscale":
        host = conn.endpoint or conn.remote_ip
        kind = "tailscale"
    else:
        host = conn.remote_ip or conn.endpoint
        kind = "icmp"
    if not host or is_ssrf_blocked_ip(str(host)):
        return None
    return (kind, host)


async def _still_pinged_there(session: Any, conn: Any, target: str) -> bool:
    """The record read again and held until ``session`` ends, after the pings. False when
    somebody removed it, gave it another address or saves it now: the answer of the old
    address was written over the new record (E885). It is due again at the next run."""
    from sqlalchemy import select

    from app.models.vpn import VPNConnectionRecord

    current = await session.scalar(
        select(VPNConnectionRecord)
        .where(VPNConnectionRecord.id == conn.id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    return current is not None and _health_target(current) == tuple(target.split(":", 1))


async def _ping_targets(targets: list[str], ping: Any, holder: str) -> dict[str, Any]:
    """Ping each distinct target once, in its device's turn.

    A tunnel endpoint or health address is very often a managed gateway, which
    the gateway sync, the health poll and the drift checks also talk to. Every
    ping takes the target's slot (app/core/device_slot.py) like those pollers do;
    while another one holds it the target is not pinged this cycle and its
    connections keep their last state (``_SKIPPED``). Two tunnels that share a
    target share one ping.
    """
    from app.core.device_poll import device_poll
    from app.core.device_slot import host_slot_key

    async def one(target: str) -> Any:
        async with device_poll(
            slot_key=host_slot_key(target, fallback=f"vpn-target:{target}"),
            breaker=None,
            breaker_key=None,
            holder=holder,
        ) as turn:
            if turn.skipped:
                logger.info("%s: %s skipped: %s", holder, target, turn.reason)
                return _SKIPPED
            return await ping(target)

    unique = sorted(set(targets))
    results = await asyncio.gather(*(one(t) for t in unique), return_exceptions=True)
    return dict(zip(unique, results, strict=True))


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="vpn.sync_vpn_connections",
    soft_time_limit=120,
    time_limit=180,
)
def sync_vpn_connections(self) -> dict[str, Any]:
    """
    Copy each saved OpenVPN / WireGuard / Tailscale / NetBird connection's state,
    as its tunnel daemon reports it, onto its record (every two minutes).
    """

    async def _run() -> dict[str, Any]:
        from app.services.vpn_integration import PersistentVPNService as svc

        synced = 0
        errors = 0

        async with AsyncSessionLocal() as session:
            try:
                # sync_live_connections returns an INT (the number of rows it
                # synced), not a list. `len()` on it raised TypeError -- caught
                # below, rolled back -- so the sync only ever "succeeded" when
                # the count was 0 and the falsy branch short-circuited. Any run
                # that actually had something to sync threw away its own work,
                # and live VPN telemetry never reached the database.
                synced = await svc.sync_live_connections(session)
                await session.commit()
                logger.info("Synced %d VPN connections", synced)
            except Exception as e:
                logger.error("Failed to sync VPN connections: %s", e)
                errors += 1
                await session.rollback()

        return {
            "synced": synced,
            "errors": errors,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    return asyncio.run(_run())


@celery_app.task(
    bind=True, base=FreeSDNTask, name="vpn.check_vpn_health", soft_time_limit=120, time_limit=180
)
def check_vpn_health(self) -> dict[str, Any]:
    """
    Record health checks for all active VPN connections.
    Detects state transitions (healthy→unhealthy, unhealthy→healthy)
    and fires alerts via VPNAlertService.
    """
    # Skip if another instance is already running
    from app.core.redis_client import get_sync_redis

    _lock_redis = None
    _lock_acquired = False
    try:
        _lock_redis = get_sync_redis()
        if not _lock_redis.set("vpn:check_vpn_health:lock", "1", nx=True, ex=300):
            _lock_redis.close()
            return {"skipped": True, "reason": "lock_held"}
        _lock_acquired = True
    except Exception:
        pass

    async def _run() -> dict[str, Any]:
        from app.services import vpn_integration
        from app.services.vpn_alerts import VPNAlertService
        from app.services.vpn_integration import (
            DAEMON_STATUS_VPN_TYPES,
            TailscaleService,
        )
        from app.services.vpn_integration import (
            PersistentVPNService as svc,
        )

        checked = 0
        errors = 0
        alerts_fired = 0

        async with AsyncSessionLocal() as session:
            try:
                # Only process connections with org_id set (tenant isolation)
                from sqlalchemy import select as sa_select

                from app.models.vpn import VPNConnectionRecord as ConnModel

                stmt = sa_select(ConnModel).where(ConnModel.organization_id.isnot(None))
                conn_result = await session.execute(stmt)
                connections = list(conn_result.scalars().all())
                ts = TailscaleService()
                alert_svc = VPNAlertService(session)
                now = datetime.now(UTC)

                # Filter to connections that are due for a health check
                eligible: list[tuple[Any, str]] = []  # (conn, "how:host")
                for conn in connections:
                    how_where = _health_target(conn)
                    if how_where is None:
                        continue
                    target = f"{how_where[0]}:{how_where[1]}"
                    # Respect per-connection health_check_interval
                    if conn.extra_data and conn.extra_data.get("last_health_check_at"):
                        try:
                            last_check = datetime.fromisoformat(
                                conn.extra_data["last_health_check_at"]
                            )
                            interval = conn.extra_data.get("health_check_interval", 300)
                            # Half a minute of slack, as the gateway and controller syncs
                            # have: a run that starts a moment sooner after its beat than
                            # the last one did found 299.9 s of 300 and checked nothing
                            # for ten minutes, about every third time (E1153).
                            if (now - last_check).total_seconds() < interval - 30:
                                continue
                        except (ValueError, TypeError):
                            pass
                    eligible.append((conn, target))

                # Phase 1: Parallel pings (bounded concurrency)
                sem = asyncio.Semaphore(20)

                # Each host is pinged once, in its turn (the slot key is the host),
                # the way its connection needs (a Tailscale node by tailscale ping).
                how_of: dict[str, str] = {}
                for _, how_target in eligible:
                    how, host = how_target.split(":", 1)
                    how_of.setdefault(host, how)

                async def _ping(host: str) -> float | None:
                    async with sem:
                        if how_of[host] == "tailscale":
                            return await ts.ping(host)
                        return await vpn_integration.icmp_ping(host)

                by_host = await _ping_targets(list(how_of), _ping, "VPN health ping")
                ping_results = [by_host[t.split(":", 1)[1]] for _, t in eligible]

                # Phase 2: Sequential DB updates (shared session)
                # Write health check records to LogDB (time-series)
                async with _get_logdb()() as logdb:
                    for (conn, how_target), ping_result in zip(
                        eligible, ping_results, strict=False
                    ):
                        if ping_result is _SKIPPED:
                            continue  # not checked this cycle; due again next run
                        target = how_target.split(":", 1)[1]
                        try:
                            if not await _still_pinged_there(session, conn, how_target):
                                continue
                            latency = None if isinstance(ping_result, Exception) else ping_result
                            ping_decides = conn.vpn_type not in DAEMON_STATUS_VPN_TYPES
                            failure = f"Ping to {target} failed"
                            if (
                                latency is not None
                                and not ping_decides
                                and conn.vpn_type != "tailscale"
                                and conn.status != "connected"
                            ):
                                # The answer came another way, over the internet or a second
                                # route: it recorded the tunnel as healthy, with that way's
                                # round trip (E866). ``tailscale ping`` answers through the
                                # tailnet only, so its answer is a tunnel that is up.
                                latency = None
                                failure = (
                                    f"The tunnel is not up ({conn.status}); "
                                    f"{target} answers another way"
                                )
                            # Only the far side's public endpoint is known: without its answer
                            # the tunnel cannot be up, but it answers with the tunnel down too.
                            # That was "connected"; nobody checked the tunnel (E866).
                            endpoint_only = ping_decides and not conn.remote_ip
                            unchecked = endpoint_only and latency is not None
                            if unchecked:
                                failure = f"{target} answers; the tunnel itself was not checked"
                            found = "not_configured" if unchecked else "error"
                            # A tunnel its daemon reports up is healthy even when its far
                            # side drops pings; the record said "error" every cycle.
                            is_healthy = (latency is not None and not unchecked) or (
                                not ping_decides and conn.status == "connected"
                            )

                            was_healthy = conn.status == "connected"
                            latency_threshold = float(
                                (conn.extra_data or {}).get("latency_threshold_ms", 200)
                            )
                            was_degraded = conn.latency_ms and conn.latency_ms > latency_threshold

                            # Write health check to LogDB (time-series)
                            await svc.record_health_check(
                                logdb,
                                connection_id=conn.id,
                                site_id=None,
                                is_healthy=is_healthy,
                                latency_ms=latency,
                                status="connected" if is_healthy else found,
                                error_message=None if is_healthy else failure,
                                rx_bytes=conn.rx_bytes or 0,
                                tx_bytes=conn.tx_bytes or 0,
                            )
                            checked += 1

                            # Track last check time (primary DB)
                            extra = dict(conn.extra_data or {})
                            extra["last_health_check_at"] = now.isoformat()
                            # An endpoint that answered the last time may drop one ping: only
                            # the second miss in a row is an outage.
                            missed_before = extra.pop("endpoint_missed", False)
                            missed_first = (
                                endpoint_only
                                and latency is None
                                and (
                                    was_healthy
                                    or (
                                        conn.status == "not_configured"
                                        and conn.latency_ms is not None
                                    )
                                )
                            )
                            if missed_first:
                                extra["endpoint_missed"] = True
                            conn.extra_data = extra

                            # Detect state transitions and fire alerts (primary DB).
                            # Reaching the endpoint is NOT the tunnel being up for
                            # OpenVPN, WireGuard, NetBird and Tailscale: the endpoint
                            # answers (or, behind a firewall that drops pings,
                            # doesn't) whatever the tunnel does. Their status and
                            # their down/restored alerts come from the tunnel daemon
                            # (PersistentVPNService.sync_live_connections). Letting
                            # this ping decide flipped a working tunnel to "error"
                            # every cycle, and the sync flipped it back.
                            if unchecked:
                                if conn.status == "error":
                                    await alert_svc.on_connection_restored(
                                        conn,
                                        latency_ms=latency,
                                        message="the endpoint answers again; "
                                        "the tunnel itself was not checked",
                                    )
                                    alerts_fired += 1
                                conn.status = found
                            elif missed_first:
                                conn.status = "not_configured"
                            elif endpoint_only and missed_before:
                                conn.status = "error"
                                await alert_svc.on_connection_down(
                                    conn,
                                    f"{target} did not answer two health checks in a row",
                                    message="the endpoint does not answer",
                                )
                                alerts_fired += 1
                            elif ping_decides and was_healthy and not is_healthy:
                                conn.status = "error"
                                await alert_svc.on_connection_down(
                                    conn,
                                    f"Health check failed: ping to {target} timed out",
                                )
                                alerts_fired += 1
                            elif ping_decides and not was_healthy and is_healthy:
                                conn.status = "connected"
                                conn.connected_at = datetime.now(UTC)
                                await alert_svc.on_connection_restored(conn, latency_ms=latency)
                                alerts_fired += 1
                            elif (
                                is_healthy
                                and latency
                                and latency > latency_threshold
                                and not was_degraded
                            ):
                                await alert_svc.on_health_degraded(conn, latency, latency_threshold)
                                alerts_fired += 1
                            # The latest round trip, for the dashboard (it was never set).
                            conn.latency_ms = latency

                        except Exception as e:
                            logger.warning(
                                "Health check failed for connection %s: %s",
                                conn.id,
                                e,
                            )
                            errors += 1

                    await logdb.commit()

                await session.commit()
                logger.info(
                    "VPN health checks: %d ok, %d errors, %d alerts",
                    checked,
                    errors,
                    alerts_fired,
                )
            except Exception as e:
                logger.error("VPN health check task failed: %s", e)
                await session.rollback()

        return {
            "checked": checked,
            "errors": errors,
            "alerts_fired": alerts_fired,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    try:
        return asyncio.run(_run())
    finally:
        if _lock_redis:
            try:
                if _lock_acquired:
                    _lock_redis.delete("vpn:check_vpn_health:lock")
                _lock_redis.close()
            except Exception:
                pass


@celery_app.task(
    bind=True, base=FreeSDNTask, name="vpn.auto_reconnect", soft_time_limit=120, time_limit=180
)
def auto_reconnect(self) -> dict[str, Any]:
    """
    Auto-reconnect failed VPN connections with exponential backoff.
    Runs every 1 minute. Manages backoff state per connection.
    """

    async def _run() -> dict[str, Any]:
        from app.services.vpn_reconnect import VPNReconnectService

        # Skip-if-running guard to prevent duplicate reconnect attempts
        _lock_redis = None
        try:
            from app.core.redis_client import get_sync_redis

            _lock_redis = get_sync_redis()
            if not _lock_redis.set("vpn:auto_reconnect:lock", "1", nx=True, ex=120):
                logger.debug("auto_reconnect: skipped, another instance is running")
                return {"skipped": True, "reason": "lock_held"}
        except Exception:
            pass  # If Redis unavailable, proceed without lock

        try:
            async with AsyncSessionLocal() as session:
                try:
                    reconnect_svc = VPNReconnectService(session)
                    result = await reconnect_svc.check_and_reconnect()
                    await session.commit()
                    logger.info(
                        "VPN auto-reconnect: %d attempted, %d succeeded, %d failed, %d exhausted",
                        result.get("attempted", 0),
                        result.get("succeeded", 0),
                        result.get("failed", 0),
                        result.get("exhausted", 0),
                    )
                    return result
                except Exception as e:
                    logger.error("VPN auto-reconnect task failed: %s", e)
                    await session.rollback()
                    return {"error": reply_text(e), "timestamp": datetime.now(UTC).isoformat()}
        finally:
            # Release lock and close Redis client
            if _lock_redis:
                try:
                    _lock_redis.delete("vpn:auto_reconnect:lock")
                    _lock_redis.close()
                except Exception:
                    pass

    return asyncio.run(_run())


async def _held_as_observed(session: Any, tunnel_id: Any, observed: Any) -> bool:
    """The tunnel read again and held until ``session`` ends. False when a request
    holds it (its push, enable or teardown is running) or it changed since the health
    check observed it (``observed``: its status and push time then): a verdict on an
    earlier state is not written over a later one."""
    from sqlalchemy import select

    from app.models.vpn import SiteToSiteTunnel

    current = await session.scalar(
        select(SiteToSiteTunnel)
        .where(SiteToSiteTunnel.id == tunnel_id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    return current is not None and (current.status, current.provisioned_at) == observed


@celery_app.task(
    bind=True, base=FreeSDNTask, name="vpn.check_tunnel_health", soft_time_limit=120, time_limit=180
)
def check_tunnel_health(self) -> dict[str, Any]:
    """
    Monitor site-to-site tunnel health.
    Pings remote gateways for active tunnels, updates status on failure.
    """

    async def _run() -> dict[str, Any]:
        from sqlalchemy import select

        # Skip-if-running guard (same pattern as check_vpn_health)
        from app.core.redis_client import get_sync_redis
        from app.models.vpn import SiteToSiteTunnel
        from app.services.vpn_alerts import VPNAlertService

        _lock_redis_t = None
        _lock_acquired_t = False
        try:
            _lock_redis_t = get_sync_redis()
            if not _lock_redis_t.set("vpn:check_tunnel_health:lock", "1", nx=True, ex=300):
                _lock_redis_t.close()
                return {"skipped": True, "reason": "lock_held"}
            _lock_acquired_t = True
        except Exception:
            pass

        checked = 0
        errors = 0
        status_changes = 0

        # A keyed WireGuard tunnel is judged by its gateways' handshake reads, taken
        # before the session below opens (app/services/vpn_tunnel_handshakes.py).
        from app.services.vpn_tunnel_handshakes import tunnel_handshake_verdicts

        try:
            handshake_verdicts = await tunnel_handshake_verdicts(AsyncSessionLocal)
        except Exception as e:
            logger.warning("Tunnel handshake reads failed: %s", type(e).__name__)
            handshake_verdicts = {}

        from app.services.vpn_tunnel_handshakes import tunnel_ping_target

        async with AsyncSessionLocal() as session:
            try:
                # Tenant isolation: only process tunnels with org_id
                result = await session.execute(
                    select(SiteToSiteTunnel).where(
                        SiteToSiteTunnel.status.in_(["active", "error"]),
                        SiteToSiteTunnel.organization_id.isnot(None),
                    )
                )
                tunnels = list(result.scalars().all())
                # Each tunnel as this check observed it: a verdict is written only on a
                # tunnel still in that state. A push, an enable or a teardown that
                # committed meanwhile made the observation stale.
                observed = {t.id: (t.status, t.provisioned_at) for t in tunnels}
                alert_svc = VPNAlertService(session)
                from app.services.vpn_orchestration import VPNOrchestrationService

                orchestration = VPNOrchestrationService(session)

                # Collect eligible tunnels and their health check IPs
                eligible_tunnels: list[tuple[Any, str]] = []
                # (tunnel, healthy, why not, rx bytes, tx bytes)
                outcomes: list[tuple[Any, bool, str | None, int, int]] = []
                for tunnel in tunnels:
                    if (
                        tunnel.status == "active"
                        and tunnel.provisioned_at is not None
                        and not await orchestration.provisioned(tunnel)
                    ):
                        # A write of a side since the last push (a teardown or a push
                        # that stopped partway): one side may be gone, whatever a
                        # ping or a handshake read says, and with both gone there
                        # may be no health result at all.
                        outcomes.append((tunnel, False, CHANGED_SINCE_PUSHED, 0, 0))
                        continue
                    verdict = handshake_verdicts.get(tunnel.id)
                    if (
                        verdict is not None
                        and verdict.observed is not None
                        and verdict.observed != observed[tunnel.id]
                    ):
                        # Read for an earlier state: a push, an enable or a teardown
                        # committed between the gateway reads and this check. Its
                        # verdict is not written over the later state (a failed
                        # handshake marked a tunnel just pushed again as error);
                        # the next check reads it again.
                        continue
                    if verdict is not None:
                        outcomes.append(
                            (
                                tunnel,
                                verdict.healthy,
                                verdict.message,
                                verdict.rx_bytes,
                                verdict.tx_bytes,
                            )
                        )
                        continue
                    # The one rule the reply says it by (``tunnel_health_check``):
                    # a tunnel with no address to ping is shown not checked, with why
                    # (SORT row 102).
                    health_ip, not_pinged = tunnel_ping_target(tunnel)
                    if health_ip is None:
                        logger.info("S2S tunnel %s: not pinged: %s", tunnel.id, not_pinged)
                        continue
                    eligible_tunnels.append((tunnel, health_ip))

                # Phase 1: Parallel pings (bounded concurrency)
                sem = asyncio.Semaphore(10)

                async def _ping_ip(ip: str) -> bool:
                    async with sem:
                        try:
                            proc = await asyncio.create_subprocess_exec(
                                "ping",
                                "-c",
                                "1",
                                "-W",
                                "3",
                                ip,
                                stdout=asyncio.subprocess.PIPE,
                                stderr=asyncio.subprocess.PIPE,
                            )
                            await asyncio.wait_for(proc.communicate(), timeout=5)
                            return proc.returncode == 0
                        except Exception:
                            return False

                by_ip = await _ping_targets(
                    [ip for _, ip in eligible_tunnels], _ping_ip, "S2S tunnel health ping"
                )
                ping_results = [by_ip[ip] for _, ip in eligible_tunnels]

                # Phase 2: Sequential DB updates
                from app.models.vpn import VPNHealthCheck

                for (tunnel, health_ip), ping_result in zip(
                    eligible_tunnels, ping_results, strict=False
                ):
                    if ping_result is _SKIPPED:
                        continue  # its status stands until the next cycle
                    pinged = ping_result is True
                    outcomes.append(
                        (tunnel, pinged, None if pinged else f"Ping to {health_ip} failed", 0, 0)
                    )

                async with _get_logdb()() as logdb:
                    for tunnel, is_healthy, why_not, rx_bytes, tx_bytes in outcomes:
                        try:
                            if not await _held_as_observed(
                                session, tunnel.id, observed.get(tunnel.id)
                            ):
                                continue
                            if not is_healthy and tunnel.provisioned_at is not None:
                                # Whether a side was written since its push, read again
                                # under the tunnel's hold:
                                # a one-side key push records the side, not the
                                # push time, so a failure read before it is of the
                                # earlier state; and a side write seen at the first look
                                # that the gateway then refused left the tunnel as
                                # pushed, so "changed" no longer holds and the next
                                # check reads it again.
                                written = not await orchestration.provisioned(tunnel)
                                if why_not == CHANGED_SINCE_PUSHED and not written:
                                    continue
                                if written:
                                    why_not, rx_bytes, tx_bytes = CHANGED_SINCE_PUSHED, 0, 0
                            checked += 1
                            old_status = tunnel.status
                            new_status = "active" if is_healthy else "error"
                            # The ping target falls back to the far gateway's
                            # public endpoint, so a reply proves the gateway is
                            # up, not that a tunnel exists. One whose push failed
                            # (provisioned_at unset) used to turn active here.
                            # A handshake proves more, but FreeSDN's "active"
                            # still means FreeSDN pushed it.
                            if new_status == "active" and not await orchestration.provisioned(
                                tunnel
                            ):
                                if tunnel.provisioned_at is None or old_status != "active":
                                    new_status = old_status
                                    if old_status != "active":
                                        # Recorded as what it stays: a reply does not
                                        # make it active.
                                        is_healthy = False
                                        why_not = (
                                            why_not or tunnel.error_message or CHANGED_SINCE_PUSHED
                                        )
                                        if tunnel.provisioned_at is not None:
                                            # Written since the read: its counters are
                                            # the earlier state's.
                                            rx_bytes, tx_bytes = 0, 0
                                else:
                                    # Written since the check above began: one side may
                                    # be gone, whatever answers the ping. Its counters are
                                    # the earlier state's.
                                    new_status, is_healthy = "error", False
                                    why_not, rx_bytes, tx_bytes = CHANGED_SINCE_PUSHED, 0, 0

                            # Recorded in LogDB (time-series) as the check concluded.
                            logdb.add(
                                VPNHealthCheck(
                                    time=datetime.now(UTC),
                                    connection_id=None,
                                    tunnel_id=tunnel.id,
                                    site_id=tunnel.site_a_id,
                                    is_healthy=is_healthy,
                                    latency_ms=None,
                                    status="active" if is_healthy else "error",
                                    error_message=None if is_healthy else why_not,
                                    rx_bytes=rx_bytes,
                                    tx_bytes=tx_bytes,
                                    peer_count=0,
                                )
                            )

                            if old_status != new_status:
                                tunnel.status = new_status
                                tunnel.last_health_check = datetime.now(UTC)
                                tunnel.error_message = None if is_healthy else why_not

                                await alert_svc.on_tunnel_status_change(
                                    tunnel_id=tunnel.id,
                                    organization_id=tunnel.organization_id,
                                    old_status=old_status,
                                    new_status=new_status,
                                    error_message=tunnel.error_message,
                                )
                                status_changes += 1
                            else:
                                tunnel.last_health_check = datetime.now(UTC)

                        except Exception as e:
                            logger.warning("Tunnel health check failed for %s: %s", tunnel.id, e)
                            errors += 1

                    await logdb.commit()

                await session.commit()
                logger.info(
                    "S2S tunnel health: %d checked, %d errors, %d status changes",
                    checked,
                    errors,
                    status_changes,
                )
            except Exception as e:
                logger.error("Tunnel health check task failed: %s", e)
                await session.rollback()

        try:
            return {
                "checked": checked,
                "errors": errors,
                "status_changes": status_changes,
                "timestamp": datetime.now(UTC).isoformat(),
            }
        finally:
            if _lock_redis_t:
                try:
                    if _lock_acquired_t:
                        _lock_redis_t.delete("vpn:check_tunnel_health:lock")
                    _lock_redis_t.close()
                except Exception:
                    pass

    return asyncio.run(_run())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="vpn.purge_old_vpn_health_checks",
    soft_time_limit=300,
    time_limit=360,
)
def purge_old_vpn_health_checks(self, retention_days: int = 30) -> dict[str, Any]:
    """
    Delete VPN health check data older than retention period.
    TimescaleDB retention policy handles this, but we add an explicit fallback.
    """

    async def _run() -> dict[str, Any]:
        from app.services.vpn_integration import PersistentVPNService as svc

        async with _get_logdb()() as logdb:
            try:
                purged = await svc.purge_old_health_checks(
                    logdb,
                    retention_days=retention_days,
                )
                await logdb.commit()
                logger.info("Purged %d old VPN health checks", purged)
                return {
                    "purged": purged,
                    "retention_days": retention_days,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            except Exception as e:
                logger.error("VPN health check purge failed: %s", e)
                await logdb.rollback()
                return {"error": reply_text(e)}

    return asyncio.run(_run())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="vpn.scan_vpn_certificates",
    soft_time_limit=120,
    time_limit=180,
)
def scan_vpn_certificates(self) -> dict[str, Any]:
    """
    Scan all VPN configs for X.509 certificates and update metadata.
    Runs daily to keep cert expiry tracking up-to-date.
    """

    async def _run() -> dict[str, Any]:
        from sqlalchemy import select as _select

        from app.models.vpn import SiteVPNConfiguration
        from app.services.vpn_cert_lifecycle import VPNCertLifecycleService

        total_scanned = 0
        total_updated = 0
        total_errors = 0

        async with AsyncSessionLocal() as session:
            try:
                # Collect all distinct org IDs that have cert-bearing VPN configs (single query)
                org_result = await session.execute(
                    _select(SiteVPNConfiguration.organization_id)
                    .where(SiteVPNConfiguration.vpn_type.in_(["openvpn", "ipsec"]))
                    .distinct()
                )
                org_ids = [row[0] for row in org_result.all() if row[0]]

                cert_svc = VPNCertLifecycleService(session)
                for org_id in org_ids:
                    result = await cert_svc.scan_certificates(org_id)
                    total_scanned += result.get("scanned", 0)
                    total_updated += result.get("updated", 0)
                    total_errors += result.get("errors", 0)

                await session.commit()
                logger.info(
                    "VPN cert scan: %d scanned, %d updated, %d errors",
                    total_scanned,
                    total_updated,
                    total_errors,
                )
                return {
                    "scanned": total_scanned,
                    "updated": total_updated,
                    "errors": total_errors,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            except Exception as e:
                logger.error("VPN cert scan task failed: %s", e)
                await session.rollback()
                return {"error": reply_text(e)}

    return asyncio.run(_run())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="vpn.purge_old_vpn_events",
    soft_time_limit=300,
    time_limit=360,
)
def purge_old_vpn_events(self, retention_days: int = 90) -> dict[str, Any]:
    """
    Delete VPN event log entries older than retention period.
    Default: 90 days.
    """

    async def _run() -> dict[str, Any]:
        from sqlalchemy import text

        async with AsyncSessionLocal() as session:
            try:
                cutoff = datetime.now(UTC) - timedelta(days=retention_days)
                result = await session.execute(
                    text("DELETE FROM vpn.vpn_events WHERE created_at < :cutoff"),
                    {"cutoff": cutoff},
                )
                purged = int(result.rowcount or 0)
                await session.commit()
                logger.info("Purged %d old VPN events", purged)
                return {
                    "purged": purged,
                    "retention_days": retention_days,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            except Exception as e:
                logger.error("VPN event purge failed: %s", e)
                await session.rollback()
                return {"error": reply_text(e)}

    return asyncio.run(_run())
