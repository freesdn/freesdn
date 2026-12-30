# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Collector Manager
================================

Starts, stops, and reloads the SNMP/Syslog/NetFlow collector services
based on per-org configuration. Provides graceful degradation when a
port is already in use.
"""

from __future__ import annotations

import ipaddress
import logging
import time
from collections.abc import Callable
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.collector.services.events import CollectorEventPublisher

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Source-IP → (organization_id, device_id) resolver
# ─────────────────────────────────────────────────────────────────────────────
# NOTE(C2): Per-packet DB lookups would tank ingest. Cache resolution
# with a 60s TTL. Misses are cached too (as None) so a flood of unknown
# sources can't hammer the DB. A lookup that failed is no miss: the answer from before it
# holds, and it is not repeated for a few seconds, since every packet that waits for the
# database is a task (NetFlow has no limit on them).

_RESOLVER_TTL_SECONDS = 60.0
_RETRY_SECONDS = 5.0


class _LookupFailed(Exception):
    """The database did not say whose address it is."""


class SourceResolver:
    """Resolve a source IP to (organization_id, device_id) via Device.ip_address.

    Lookup chain: Device.ip_address == source_ip → Device.site → Site.organization_id.
    Caches both hits and misses for ``_RESOLVER_TTL_SECONDS``. A database error is
    neither: kept as a miss, it dropped a known device's records for a minute (E1155).
    ``unanswered`` has the addresses that no lookup has succeeded for yet.

    Private addresses repeat from site to site. One that devices of several sites have
    belongs to none of them: whoever sees the one device would read what the other sends.
    ``ambiguous`` counts those records by their address.
    """

    def __init__(self, session_factory: Callable[[], AsyncSession]) -> None:
        self._session_factory = session_factory
        # Until when an answer holds, and the answer.
        self._cache: dict[tuple[Any, ...], tuple[float, tuple[UUID, UUID] | None]] = {}
        self.ambiguous: dict[str, int] = {}
        self.unanswered: set[str] = set()

    async def resolve(
        self,
        source_ip: str,
        organization_id: UUID | None = None,
        site_id: UUID | None = None,
    ) -> tuple[UUID, UUID] | None:
        """``organization_id`` and ``site_id`` are those of the agent that forwards the
        record: it names a device of that site or none (E1576). Two sites may use the
        same addresses, so a device of another site is no better guess than none. A
        record sent straight to this server says nothing of its site."""
        now = time.monotonic()
        key = (source_ip, organization_id, site_id)
        entry = self._cache.get(key)
        if entry is not None and now < entry[0]:
            value = entry[1]
        else:
            if entry is not None:
                # The packets that come in meanwhile go by the last answer.
                self._cache[key] = (now + _RETRY_SECONDS, entry[1])
            try:
                value = await self._lookup(source_ip, organization_id, site_id)
                self._cache[key] = (now + _RESOLVER_TTL_SECONDS, value)
                self.unanswered.discard(source_ip)
            except _LookupFailed:
                if key not in self._cache:
                    self.unanswered.add(source_ip)
                value = self._cache.get(key, (0.0, None))[1]
                self._cache[key] = (time.monotonic() + _RETRY_SECONDS, value)
            # Cheap LRU-ish bound: drop oldest if cache balloons
            if len(self._cache) > 4096:
                for k in list(self._cache)[:1024]:
                    self._cache.pop(k, None)
                    self.unanswered.discard(k[0])
        if value is None and source_ip in self.ambiguous:
            self.ambiguous[source_ip] += 1
        return value

    async def _lookup(
        self, source_ip: str, organization_id: UUID | None, site_id: UUID | None
    ) -> tuple[UUID, UUID] | None:
        try:
            from app.models.core import Site  # local import: avoid cycles
            from app.models.devices import Device
        except Exception:  # pragma: no cover — model import failure is fatal
            logger.warning("SourceResolver: Device model import failed", exc_info=True)
            return None
        try:
            async with self._session_factory() as db:
                result = await db.execute(
                    select(Site.organization_id, Device.site_id, Device.id)
                    .join(Site, Device.site_id == Site.id)
                    .where(
                        Device.ip_address == source_ip,
                        Device.deleted_at.is_(None),
                        Site.deleted_at.is_(None),
                    )
                    # A firewall may be a device of its module and one from a scan: two of
                    # one site, and always the same one of them.
                    .order_by(Device.created_at, Device.id)
                )
                found = [tuple(row) for row in result.all()]
        except Exception as exc:
            logger.debug("SourceResolver DB lookup failed for %s: %s", source_ip, exc)
            raise _LookupFailed from exc
        if organization_id is not None:
            found = [known for known in found if known[0] == organization_id]
        if site_id is not None:
            found = [known for known in found if known[1] == site_id]
        if not found:
            return None
        if len({known[1] for known in found}) > 1:
            if source_ip not in self.ambiguous:
                self.ambiguous[source_ip] = 0
                logger.warning(
                    "Devices of several sites have the address %s: the logs, traps and flows "
                    "that come from it are given to none of them",
                    source_ip,
                )
            return None
        organization, _site, device_id = found[0]
        return (organization, device_id)


def _lost_after_admission(receiver: Any) -> dict[str, int]:
    """Packets from an allowed address that no device was found for, by the reason."""
    return {
        "dropped_unknown_source": getattr(receiver, "_dropped_unknown_source", 0),
        "dropped_ambiguous_source": getattr(receiver, "_dropped_ambiguous_source", 0),
        "dropped_lookup_failed": getattr(receiver, "_dropped_lookup_failed", 0),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Allowlist helper
# ─────────────────────────────────────────────────────────────────────────────


def build_allowlist(cidrs: list[str] | None) -> list[ipaddress._BaseNetwork]:
    """Compile a list of CIDR strings into ``ip_network`` objects.

    Invalid entries are skipped with a warning. ``None`` and empty list
    both yield an empty allowlist (which means "block all" — secure
    default per C3).
    """
    nets: list[ipaddress._BaseNetwork] = []
    if not cidrs:
        return nets
    for raw in cidrs:
        try:
            nets.append(ipaddress.ip_network(raw, strict=False))
        except (ValueError, TypeError):
            logger.warning("Collector allowlist: ignoring invalid CIDR %r", raw)
    return nets


def ip_allowed(source_ip: str, allowlist: list[ipaddress._BaseNetwork]) -> bool:
    """Return True if ``source_ip`` falls inside any of the CIDRs."""
    if not allowlist:
        return False
    try:
        ip = ipaddress.ip_address(source_ip)
    except ValueError:
        return False
    return any(ip in net for net in allowlist)


class CollectorManager:
    """
    Manages all collector UDP services (SNMP trap, Syslog, NetFlow).

    Services are started according to the CollectorConfig stored in the
    database.  The manager keeps track of running service instances so
    they can be stopped or reconfigured at runtime without a full restart.
    """

    # NOTE(C1): ``session_factory`` is now REQUIRED. Without it the
    # receivers cannot persist anything (this was the historical bug —
    # the module-level singleton was instantiated with None).
    def __init__(self, session_factory: Callable[[], AsyncSession]) -> None:
        if session_factory is None:
            raise ValueError("CollectorManager requires a session_factory")
        self._session_factory = session_factory
        self._resolver = SourceResolver(session_factory)
        # One publisher shared by both receivers: the rate cap is per
        # (org, device, app, severity), and a device that logs AND traps
        # about the same fault should not get two separate budgets.
        self._publisher = CollectorEventPublisher()
        self._snmp_receiver: Any | None = None
        self._syslog_receiver: Any | None = None
        self._netflow_receiver: Any | None = None
        self._running = False

    # ─────────────────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────────────────

    async def start(self, config: Any) -> None:
        """
        Start enabled collector services according to *config*.

        If a service fails to bind (e.g. port already in use), a warning is
        logged and the remaining services continue to start. One that runs already is
        left alone, so a second call starts what is missing only.
        """
        self._running = True
        # NOTE(C3): compile the per-org CIDR allowlist once at start.
        # Empty list = block all (secure default).
        allowlist = build_allowlist(getattr(config, "allowed_source_ips", None))

        if config.snmp_enabled and self._snmp_receiver is None:
            await self._start_snmp(config.snmp_port, config.snmp_community, allowlist)

        if config.syslog_enabled and self._syslog_receiver is None:
            await self._start_syslog(config.syslog_port, allowlist)

        if config.netflow_enabled and self._netflow_receiver is None:
            await self._start_netflow(config.netflow_port, allowlist)

    async def stop(self) -> None:
        """Stop all running collector services."""
        self._running = False

        if self._snmp_receiver:
            try:
                await self._snmp_receiver.stop()
            except Exception as exc:
                logger.warning("Error stopping SNMP receiver: %s", exc)
            self._snmp_receiver = None

        if self._syslog_receiver:
            try:
                await self._syslog_receiver.stop()
            except Exception as exc:
                logger.warning("Error stopping syslog receiver: %s", exc)
            self._syslog_receiver = None

        if self._netflow_receiver:
            try:
                await self._netflow_receiver.stop()
            except Exception as exc:
                logger.warning("Error stopping NetFlow receiver: %s", exc)
            self._netflow_receiver = None

        logger.info("CollectorManager: all services stopped")

    async def reload_config(self, config: Any) -> None:
        """
        Apply new configuration without a full restart.

        Services that change port or enabled status are restarted;
        services whose config is unchanged are left running.
        """
        # Stop everything, then re-start with new config for simplicity.
        await self.stop()
        await self.start(config)

    def event_stats(self) -> dict[str, Any]:
        """Counters from the shared event publisher, for GET /collector/status.

        ``CollectorEventPublisher.stats()`` had no caller: the publisher is
        built here, handed to the receivers, and never inspected again, so
        published / suppressed_by_severity / suppressed_by_rate /
        suppressed_no_org were incremented into an object no endpoint could
        reach. That defeated the reason they exist (events.py module docstring:
        an operator whose rule never fires "needs to be able to tell 'no
        message matched' from 'your device is shouting and we muted it'"), and
        two of the three suppression paths log nothing at all, so from the UI
        all three causes of silence looked identical.

        Deliberately a sibling of ``status()`` rather than a key inside it:
        ``CollectorModule.health_check`` and the frontend both iterate/index
        that dict as "one entry per UDP service".
        """
        return self._publisher.stats()

    def status(self) -> dict[str, Any]:
        """Return the running status of each collector service.

        The ``dropped_*`` numbers are packets from an allowed address that were not stored:
        no device has it, or devices of several sites do, or the database did not say, or
        too many came at once. They were counted and shown nowhere: "Running", nothing
        refused, an empty log (E1155).
        """
        return {
            "snmp_trap": {
                "running": self._snmp_receiver is not None,
                "port": getattr(self._snmp_receiver, "port", None),
                "rejected": getattr(self._snmp_receiver, "_rejected_packets", 0),
                "rejected_community": getattr(self._snmp_receiver, "_rejected_community", 0),
                **_lost_after_admission(self._snmp_receiver),
                "dropped_overload": getattr(self._snmp_receiver, "_dropped_overload", 0),
            },
            "syslog": {
                "running": self._syslog_receiver is not None,
                "port": getattr(self._syslog_receiver, "port", None),
                "rejected": getattr(self._syslog_receiver, "_rejected_packets", 0),
                **_lost_after_admission(self._syslog_receiver),
                "dropped_overload": getattr(self._syslog_receiver, "_dropped_overload", 0),
            },
            "netflow": {
                "running": self._netflow_receiver is not None,
                "port": getattr(self._netflow_receiver, "port", None),
                "rejected": getattr(self._netflow_receiver, "_rejected_packets", 0),
                "dropped": getattr(self._netflow_receiver, "_dropped_packets", 0),
                **_lost_after_admission(self._netflow_receiver),
            },
        }

    # ─────────────────────────────────────────────────────────────────────────
    # Private helpers
    # ─────────────────────────────────────────────────────────────────────────

    async def _start_snmp(
        self,
        port: int,
        community: str,
        allowlist: list[ipaddress._BaseNetwork],
    ) -> None:
        from app.modules.collector.services.snmp_trap import SNMPTrapReceiver

        receiver = SNMPTrapReceiver(
            port=port,
            session_factory=self._session_factory,
            resolver=self._resolver,
            allowlist=allowlist,
            publisher=self._publisher,
            # This argument existed here and went nowhere: the parameter was
            # declared, the constructor had no ``community`` to receive it, and
            # the trap path never compared a packet against it. The Community
            # box on the Observability page was therefore inert while sitting
            # next to a port and an enable toggle that both work.
            community=community,
        )
        try:
            await receiver.start()
            self._snmp_receiver = receiver
            logger.info("SNMP trap receiver started on port %s/udp", port)
        except (OSError, OverflowError) as exc:  # the second: no such port
            logger.warning(
                f"Could not bind SNMP trap receiver on port {port}: {exc}. "
                "Service disabled — check port availability or run as root."
            )

    async def _start_syslog(
        self,
        port: int,
        allowlist: list[ipaddress._BaseNetwork],
    ) -> None:
        from app.modules.collector.services.syslog import SyslogReceiver

        receiver = SyslogReceiver(
            port=port,
            session_factory=self._session_factory,
            resolver=self._resolver,
            allowlist=allowlist,
            publisher=self._publisher,
        )
        try:
            await receiver.start()
            self._syslog_receiver = receiver
            logger.info("Syslog receiver started on port %s/udp", port)
        except (OSError, OverflowError) as exc:  # the second: no such port
            logger.warning(
                f"Could not bind syslog receiver on port {port}: {exc}. "
                "Service disabled — check port availability."
            )

    async def _start_netflow(
        self,
        port: int,
        allowlist: list[ipaddress._BaseNetwork],
    ) -> None:
        from app.modules.collector.services.netflow import NetFlowReceiver

        receiver = NetFlowReceiver(
            port=port,
            session_factory=self._session_factory,
            resolver=self._resolver,
            allowlist=allowlist,
        )
        try:
            await receiver.start()
            self._netflow_receiver = receiver
            logger.info("NetFlow receiver started on port %s/udp", port)
        except (OSError, OverflowError) as exc:  # the second: no such port
            logger.warning(
                f"Could not bind NetFlow receiver on port {port}: {exc}. "
                "Service disabled — check port availability."
            )


# NOTE(C1): The historical module-level singleton was constructed with
# session_factory=None which made every receiver's persistence path a
# no-op (``if self._session_factory:`` was always False). The singleton
# is now lazy: ``get_collector_manager()`` instantiates it on first use
# with the real ``AsyncSessionLocal`` factory.

_collector_manager: CollectorManager | None = None


def get_collector_manager() -> CollectorManager:
    """Return the process-wide collector manager, creating it if needed."""
    global _collector_manager
    if _collector_manager is None:
        from app.db.session import AsyncSessionLocal

        _collector_manager = CollectorManager(session_factory=AsyncSessionLocal)
    return _collector_manager


class _CollectorManagerProxy:
    """Thin proxy preserving the legacy ``collector_manager`` import path.

    Existing callers used ``from ... import collector_manager`` and then
    awaited ``collector_manager.start(config)`` etc.  Keeping that import
    site stable avoids touching the rest of the codebase while still
    enforcing the session_factory contract under the hood.
    """

    def __getattr__(self, name: str) -> Any:
        return getattr(get_collector_manager(), name)


collector_manager = _CollectorManagerProxy()
