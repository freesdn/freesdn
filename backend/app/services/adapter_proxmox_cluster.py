# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway Proxmox Cluster service
==========================================

Read-and-stage for Proxmox VE cluster-wide config: status, log,
resources, options, replication, config nodes, tasks (list/status/log/
stop) and cluster-level firewall options. Mirrors the shape of
``adapter_opnsense_firewall.py`` so the same Pending Changes UX works
for Proxmox.

Production-safety contract:

- Reads run live against the cluster.
- Writes are STAGED in ``core.adapter_pending_changes`` (table is
  vendor-agnostic despite the historical name).
- Apply uses the existing dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    proxmox.cluster.task_stop          create  (target_id = upid)
    proxmox.cluster.firewall_options   update  (no target_id)

Subscription is exposed as a read endpoint folded into this domain
since it's a cluster-level read-only concern. Cluster (extended)
methods (``get_cluster_options``, ``get_cluster_log``,
``get_cluster_config_nodes``, ``get_cluster_replication``) are also
folded in here.

The applier passes ``force=True`` to the Proxmox client so the write
actually reaches the cluster — every write outside the applier is
refused at the client layer by the ``ADAPTER_READ_ONLY`` gate.
"""

from __future__ import annotations

import logging
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.adapters.validation import validate_id, validate_upid
from app.core.url_secrets import reply_text
from app.models.core import Controller
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_proxmox_vm import build_proxmox_adapter
from app.services.adapter_redaction import redact_list, redact_secrets

logger = logging.getLogger(__name__)

# (feature, operation) → bound adapter method name. The applier uses
# this to dispatch — same pattern as the OPNsense services.
_REDACTED = "***"

# Task-identity fields we strip before surfacing the task list. Keep
# enough metadata that operators see "what's running" on the cluster
# (type/status/start_time/end_time) but mask the operator-identity
# columns that other tenants don't need to see. The ``user`` and
# ``saved`` fields commonly carry ``operator@pam`` / mail target
# addresses respectively.
_TASK_ACTOR_FIELDS: frozenset[str] = frozenset(
    {
        "user",
        "saved",
    }
)


def _mask_task_actor(task: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of *task* with operator-identity fields masked.

    Defense-in-depth for multi-tenant Proxmox visibility. Today every
    FreeSDN controller is single-tenant so the basic exposure is
    closed by the
    ``_get_proxmox_adapter`` org check, but stripping the actor
    metadata means future shared-Proxmox deployments don't leak
    operator account names + realms across tenants.
    """
    masked = dict(task)
    for k in _TASK_ACTOR_FIELDS:
        if k in masked and masked[k]:
            masked[k] = _REDACTED
    return masked


_APPLY: dict[tuple[str, str], str] = {
    ("proxmox.cluster.task_stop", "create"): "stop_task",
    ("proxmox.cluster.firewall_options", "update"): "update_cluster_firewall_options",
}


class GatewayProxmoxClusterService(GatewayServiceBase):
    """Live reads + staged writes for Proxmox cluster-wide config."""

    SUPPORTED_CONTROLLER_TYPE = "proxmox"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10: a proxmox.ceph.* change
    # staged with 201 although Ceph has no writes).
    STAGED_WRITES = _APPLY

    # ── Adapter helper ──────────────────────────────────────────────

    async def _get_proxmox_adapter(
        self, controller_id: UUID, organization_id: UUID
    ) -> ProxmoxAdapter:
        ctrl = await self._get_controller(controller_id, organization_id)
        return await self._build_adapter(ctrl)

    @staticmethod
    async def _build_adapter(ctrl: Controller) -> ProxmoxAdapter:
        """Item 9: forwards to the shared ``build_proxmox_adapter`` helper."""
        return await build_proxmox_adapter(ctrl)

    # ── Live reads ──────────────────────────────────────────────────

    async def get_status(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_cluster_status()
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "ok": result.success,
            "data": redact_secrets(result.data),
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_log(
        self,
        controller_id: UUID,
        organization_id: UUID,
        max_entries: int = 200,
    ) -> dict[str, Any]:
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_cluster_log(max_entries=max_entries)
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "ok": result.success,
            "items": redact_list(result.data) if result.success else [],
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_resources(
        self,
        controller_id: UUID,
        organization_id: UUID,
        resource_type: str | None = None,
    ) -> dict[str, Any]:
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_cluster_resources(resource_type=resource_type)
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "ok": result.success,
            "items": redact_list(result.data) if result.success else [],
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_options(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_cluster_options()
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "ok": result.success,
            "data": redact_secrets(result.data) if result.success else {},
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_replication(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_cluster_replication()
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "ok": result.success,
            "items": redact_list(result.data) if result.success else [],
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_config_nodes(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_cluster_config_nodes()
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "ok": result.success,
            "items": redact_list(result.data) if result.success else [],
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_tasks(
        self,
        controller_id: UUID,
        organization_id: UUID,
        node: str,
        limit: int = 50,
    ) -> dict[str, Any]:
        node = validate_id(node, label="node")
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_tasks(node=node, limit=limit)
        finally:
            await adapter.disconnect()
        if not result.success:
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )

        # Multi-tenant filter. On a
        # shared Proxmox cluster the task list cuts across every
        # tenant that uses the box — exposing other operators' user
        # identifiers (``user@realm``), their VM/CT ids in task UPIDs,
        # and the timing of their operations. FreeSDN's controller is
        # already org-scoped via Site→Org FK so the basic cross-org
        # exposure is closed, but defense in depth says we strip the
        # operator-identity fields anyway — those leak operator
        # account names + realms even within the same org.
        #
        # We keep the task type / status / start time / end time
        # because operators legitimately need to see "what's running"
        # on the cluster; we mask ``user`` and ``saved`` (mail endpoint).
        # The ``upid`` stays whole: the status and log routes are asked by it.
        #
        # The adapter answers task objects, not dicts; only dicts were kept
        # here, so the list was always empty.
        items = [_mask_task_actor(t) for t in redact_list([asdict(t) for t in result.data or []])]
        return {
            "controller_id": controller_id,
            "node": node,
            "ok": result.success,
            "items": items,
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_task_status(
        self,
        controller_id: UUID,
        organization_id: UUID,
        node: str,
        upid: str,
    ) -> dict[str, Any]:
        node = validate_id(node, label="node")
        # validate_upid (wider charset + longer cap) — generic
        # validate_id refuses real Proxmox UPIDs because they contain
        # ``@`` and exceed 64 chars. Same fix as cluster.task_stop.
        upid = validate_upid(upid, label="upid")
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_task_status(node=node, upid=upid)
        finally:
            await adapter.disconnect()
        if not result.success or result.data is None:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "node": node,
            "upid": upid,
            "ok": result.success,
            # A task object: as a dict its ``user`` is masked, as in the list above.
            "data": _mask_task_actor(redact_secrets(asdict(result.data))),
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_task_log(
        self,
        controller_id: UUID,
        organization_id: UUID,
        node: str,
        upid: str,
        start: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        node = validate_id(node, label="node")
        upid = validate_upid(upid, label="upid")
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_task_log(node=node, upid=upid, start=start, limit=limit)
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "node": node,
            "upid": upid,
            "ok": result.success,
            "items": redact_list(result.data) if result.success else [],
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_firewall_options(
        self, controller_id: UUID, organization_id: UUID
    ) -> dict[str, Any]:
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_cluster_firewall_options()
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "ok": result.success,
            "data": redact_secrets(result.data) if result.success else {},
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    async def get_subscription(
        self,
        controller_id: UUID,
        organization_id: UUID,
        node: str,
    ) -> dict[str, Any]:
        """Read-only subscription status for a node — folded into cluster
        domain since it's a per-node read but not a write surface."""
        node = validate_id(node, label="node")
        adapter = await self._get_proxmox_adapter(controller_id, organization_id)
        try:
            result = await adapter.get_node_subscription(node=node)
        finally:
            await adapter.disconnect()
        if not result.success:
            # REST semantics: an upstream cluster-read failure is a gateway
            # error, not a 200 with ok=false in the body (which clients silently
            # treated as success). Mirrors adapter_proxmox_node.py.
            raise HTTPException(
                status_code=502, detail=reply_text(result.error) or "Proxmox cluster query failed"
            )
        return {
            "controller_id": controller_id,
            "node": node,
            "ok": result.success,
            "data": redact_secrets(result.data) if result.success else {},
            "error": reply_text(result.error),
            "fetched_at": datetime.now(UTC),
        }

    # ── Apply path ──────────────────────────────────────────────────

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that pushes ``change`` to the cluster.

        Every call passes ``force=True`` to the Proxmox client so it
        satisfies the client-layer read-only check — that gate is
        the bottom-of-stack safety; this applier is the top of the
        sanctioned write path. The dispatcher (``gateway_vpn.apply_change``)
        is what actually opens the gate via
        ``AdapterStagingService.apply_change``'s dual-gate check.
        """

        async def _apply(c: Any) -> Any:
            if c.feature == "proxmox.cluster.firewall_options":
                raise HTTPException(400, detail="Use a reviewed firewall operation")
            if c.feature == "proxmox.cluster.task_stop":
                from app.services.hypervisor_task_control import apply_task_stop

                return await apply_task_stop(self, c)
            raise HTTPException(400, detail="Unsupported cluster operation")

        return _apply
