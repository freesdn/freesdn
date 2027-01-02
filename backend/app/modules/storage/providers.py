# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which controllers count as storage, and how each reports its health.

The storage module was the TrueNAS module. ``_fabric_storage_health_handler``
selected controllers with ``Controller.controller_type == "truenas"`` and called
``build_truenas_adapter`` directly, so "storage health across the org" meant
"health of the org's TrueNAS boxes" and a second vendor could not be added
without rewriting the handler.

That is the actual barrier to storage being an ecosystem rather than one
appliance, so this is the seam: a provider knows how to turn one controller into
the three things ``summarize_health`` consumes, and the handler iterates the
registry instead of naming a vendor.

Proxmox is the second provider, chosen deliberately over a NAS nobody here can
test. Its storage reads are already implemented and already exercised against
the maintainer's live cluster, so this is a vendor whose numbers can be checked
rather than one whose adapter would ship mock-only and unproven. It is
read-only, which also respects the standing rule that Proxmox writes stay off.

``summarize_health`` is duck-typed -- it reads ``.name``, ``.status`` and
``.usage.size``/``.allocated`` -- so a provider adapts its vendor's shape to
that rather than the summariser growing a branch per vendor.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import UUID

logger = logging.getLogger(__name__)

__all__ = [
    "STORAGE_PROVIDERS",
    "StorageProvider",
    "StorageReading",
    "storage_controller_types",
]


# The datasets of every pool are one answer, and all appliances share one round's time.
_DATASETS_SECONDS = 10


@dataclass(frozen=True)
class _Usage:
    size: int
    allocated: int


@dataclass(frozen=True)
class _Pool:
    """The shape ``summarize_health`` reads, whatever the vendor calls it."""

    name: str
    status: str
    usage: _Usage


@dataclass(frozen=True)
class StorageReading:
    """One controller's contribution to the org-wide rollup."""

    pools: list[Any]
    #: None when the appliance did not give them: not the same as none active.
    alerts: list[dict[str, Any]] | None
    disk_temps: dict[str, Any] | None
    #: The usable space was not read: the pools have the raw size of their disks, which
    #: says less about how full they are than an earlier reading.
    raw_capacity: bool = False


class StorageProvider(Protocol):
    """Turns one controller into a :class:`StorageReading`."""

    async def read(self, controller: Any) -> StorageReading: ...


class _TrueNASProvider:
    """ZFS appliances. The original behaviour, unchanged in substance."""

    async def _usable(self, adapter: Any, pools: list[Any]) -> bool:
        """Give the pools the space the page shows: the warning counted from the raw size of
        the disks, and named another percentage than the page (E979). False when the
        datasets were not read; the raw numbers stand then."""
        from app.modules.storage.health import pool_space

        if not pools:
            return True
        try:
            async with asyncio.timeout(_DATASETS_SECONDS):
                datasets = await adapter.get_datasets([pool.name for pool in pools])
        except Exception as exc:
            logger.info("Storage: datasets not read, capacity from the raw sizes: %s", exc)
            return False
        for pool in pools:
            size, used, free = pool_space(pool, datasets)
            pool.usage = pool.usage.model_copy(
                update={"size": size, "allocated": used, "free": free}
            )
        return True

    async def read(self, controller: Any) -> StorageReading:
        from app.services.adapter_truenas_storage import build_truenas_adapter

        adapter = await build_truenas_adapter(controller)
        try:
            pools: list[Any] = await adapter.get_pools()
            alerts = await adapter.get_alerts()
            temps = await adapter.get_disk_temperatures()
            # Last: an answer that is too large closes the connection, and the alerts were
            # not read after it.
            usable = await self._usable(adapter, pools)
            return StorageReading(
                pools=pools, alerts=alerts, disk_temps=temps, raw_capacity=not usable
            )
        finally:
            import contextlib

            with contextlib.suppress(Exception):
                await adapter.disconnect()


class _ProxmoxProvider:
    """Hypervisor-attached storage, per node.

    A Proxmox storage has no ZFS-style status word -- it reports capacity plus
    ``active`` and ``enabled`` flags. Those map onto the same vocabulary the
    summariser already understands, which is what lets one rollup span both
    vendors:

    * not ``enabled`` -> ``OFFLINE``. The operator turned it off; it is not a
      fault, but a storage that is administratively down is not holding
      anything either, and silently reporting it healthy is how a backup target
      turns out to have been disabled for a month.
    * enabled but not ``active`` -> ``UNAVAIL``. Configured and not answering,
      which is the ZFS meaning of that word almost exactly.
    * otherwise ``ONLINE``, and capacity does the rest.

    Read-only by construction: nothing here writes, which keeps the standing
    rule that Proxmox writes stay off.
    """

    async def read(self, controller: Any) -> StorageReading:
        from app.services.adapter_proxmox_vm import build_proxmox_adapter

        adapter = await build_proxmox_adapter(controller)
        pools: list[Any] = []
        limited: dict[str, set[str]] | None = None
        try:
            nodes_result = await adapter.get_nodes()
            # The adapter reports timeouts, transport errors and an open breaker
            # as AdapterResult.fail rather than raising. Treating that as "no
            # nodes" summarised an unreachable cluster as healthy (and the
            # monitor never emitted storage.appliance.unreachable). Raise, so
            # read_controller_storage counts it as an appliance that did not
            # answer. Fixed text only: adapter errors can carry URLs.
            if getattr(nodes_result, "success", False) is not True:
                raise RuntimeError("Proxmox node listing failed")
            nodes = getattr(nodes_result, "data", None) or []
            for node in nodes:
                node_name = getattr(node, "node", None) or (
                    node.get("node") if isinstance(node, dict) else None
                )
                if not node_name:
                    continue
                result = await adapter.get_storage(str(node_name))
                if getattr(result, "success", False) is not True:
                    # One node not answering is a degraded cluster, not an empty
                    # one: report its storage as unavailable instead of absent.
                    pools.append(
                        _Pool(
                            name=f"{node_name}/*",
                            status="UNAVAIL",
                            usage=_Usage(size=0, allocated=0),
                        )
                    )
                    continue
                for row in getattr(result, "data", None) or []:
                    pool = self._to_pool(str(node_name), row)
                    if pool.status == "OFFLINE":
                        # Proxmox also lists a storage as not enabled on the nodes it is not
                        # meant for: a local disk of one node made the health of a cluster
                        # "error" for good (E1423). Not read: it stays offline.
                        if limited is None:
                            meant = await adapter.get_storage_nodes()
                            limited = (meant.data if meant.success else None) or {}
                        storage = pool.name.removeprefix(f"{node_name}/")
                        if str(node_name) not in limited.get(storage, {str(node_name)}):
                            continue
                    pools.append(pool)
        finally:
            import contextlib

            with contextlib.suppress(Exception):
                await adapter.disconnect()

        # Proxmox exposes no per-disk SMART temperature through this path and
        # its alerts are not storage-scoped, so both are empty rather than
        # fabricated. A zero that means "not reported" is worse than an absence.
        return StorageReading(pools=pools, alerts=[], disk_temps={})

    @staticmethod
    def _to_pool(node_name: str, row: Any) -> _Pool:
        def field(name: str, default: Any = 0) -> Any:
            if isinstance(row, dict):
                return row.get(name, default)
            return getattr(row, name, default)

        enabled = bool(field("enabled", True))
        active = bool(field("active", True))
        status = "ONLINE" if (enabled and active) else ("UNAVAIL" if enabled else "OFFLINE")

        total = int(field("total", 0) or 0)
        used = int(field("used", 0) or 0)
        # Namespaced by node: two nodes commonly both have "local-lvm", and
        # collapsing them would report one pool's capacity for both.
        name = f"{node_name}/{field('storage', '') or 'storage'}"
        return _Pool(name=name, status=status, usage=_Usage(size=total, allocated=used))


#: controller_type -> provider. Adding a vendor is an entry here plus a class;
#: the Fabric handler and the monitoring task both read this and neither names
#: a vendor.
STORAGE_PROVIDERS: dict[str, StorageProvider] = {
    "truenas": _TrueNASProvider(),
    "proxmox": _ProxmoxProvider(),
}


def storage_controller_types() -> list[str]:
    """Controller types the storage rollup covers.

    Used to build the query filter, so a newly registered provider is picked up
    without touching the query -- which is where the hardcoded ``"truenas"``
    lived.
    """
    return sorted(STORAGE_PROVIDERS)


async def read_controller_storage(controller: Any) -> StorageReading | None:
    """Read one controller through its provider, or None if it is not storage.

    One unreachable appliance must not empty an org-wide rollup, so an error is None. The
    caller counts what it got against what it asked for, so a partial
    answer is visible as a partial answer.

    The one error it raises is TrueNASLoginLimitError: an appliance that takes no more
    logins this minute did answer, and nothing was learned about its pools (E1877).
    """
    from app.adapters.truenas.client import TrueNASLoginLimitError

    provider = STORAGE_PROVIDERS.get(str(getattr(controller, "controller_type", "")).lower())
    if provider is None:
        return None
    try:
        return await provider.read(controller)
    except TrueNASLoginLimitError:
        raise
    except Exception as exc:
        logger.warning(
            "storage: controller %s (%s) did not answer: %s",
            getattr(controller, "id", "?"),
            getattr(controller, "controller_type", "?"),
            exc,
        )
        return None


def controller_id_of(controller: Any) -> UUID | None:
    raw = getattr(controller, "id", None)
    return raw if isinstance(raw, UUID) else None
