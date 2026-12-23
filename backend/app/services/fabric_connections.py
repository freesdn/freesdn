# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN Fabric — Connection persistence + lifecycle service.

CRUD for ``fabric.connections`` plus the helpers the Negotiator needs to go
live: load enabled wires into the engine, map DB rows to the engine's
``Connection`` dataclass, and record per-firing ``ConnectionRun`` audit rows.

Security: every mutation is org-scoped (fail-closed multi-tenancy), and a
Connection is validated at CREATE/UPDATE time — the authoring operator MUST hold
the RBAC permission each step Operation declares (mirroring the engine's runtime
gate so a wire can never be authored that the author couldn't run). Plugin /
write operations that declare no permission are refused at authoring time (they
would always be denied at runtime).

A Connection acts as its ``created_by``. A save by somebody else that leaves it on makes it
theirs: they are asked for every step it keeps, and then ``created_by`` is them, with whose
it was in the audit log. Until 27.01 a rename wrote ``updated_by`` alone, so that column
says nothing about whose rights a stored Connection uses.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import func, select, update

from app.models.fabric import Connection, ConnectionRun

if TYPE_CHECKING:
    from collections.abc import Sequence

    from sqlalchemy.ext.asyncio import AsyncSession

    from app.core.dependencies import CurrentUser
    from app.core.fabric.negotiator import Connection as EngineConnection
    from app.core.fabric.operations import Operation

logger = logging.getLogger(__name__)

# Bounds (DoS hygiene on operator-authored specs).
_MAX_STEPS = 25
_MAX_NAME = 255


class ConnectionValidationError(ValueError):
    """Malformed Connection spec (bad steps/conditions/source)."""


class ConnectionPermissionError(PermissionError):
    """Author lacks a permission a step Operation requires."""


class FabricConnectionService:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    # ── validation ────────────────────────────────────────────────────────

    def _validate_spec(
        self,
        *,
        source_event: str,
        steps: list[dict[str, Any]],
        conditions: dict[str, Any] | None,
        current_user: CurrentUser,
    ) -> None:
        from app.core.fabric.registry import fabric_registry

        if not source_event or not isinstance(source_event, str):
            raise ConnectionValidationError("source_event is required")
        # A pattern no event can match is refused. A name the catalog does not list is not:
        # the bus carries many it does not, and a plugin's come and go with the plugin.
        named = source_event[:-2] if source_event.endswith((".*", ".#")) else source_event
        if source_event != "*" and (
            not named or named != named.strip() or "*" in named or "#" in named
        ):
            raise ConnectionValidationError(
                "source_event matches no event: name one ('device.status.changed'), or end "
                "it with '.*' (one more part) or '.#' (any), or use '*' for every event"
            )
        if not steps or not isinstance(steps, list):
            raise ConnectionValidationError("at least one step is required")
        if len(steps) > _MAX_STEPS:
            raise ConnectionValidationError(f"too many steps (max {_MAX_STEPS})")

        for i, step in enumerate(steps):
            if not isinstance(step, dict):
                raise ConnectionValidationError(f"step {i} must be an object")
            op_id = step.get("operation_id")
            if not op_id or not isinstance(op_id, str):
                raise ConnectionValidationError(f"step {i} missing operation_id")
            if not isinstance(step.get("params", {}), dict):
                raise ConnectionValidationError(f"step {i} params must be an object")
            op = fabric_registry.get_operation(op_id)
            if op is None:
                raise ConnectionValidationError(f"step {i}: unknown operation {op_id!r}")
            self._check_permission(i, op, current_user)

        # Parse to validate shape + nesting depth (raises on malformed, naming the
        # form: one without a "conditions" list was read as "every event", E481).
        from app.services.automation import ConditionGroup

        if conditions and not ConditionGroup.asks_nothing(conditions):
            ConditionGroup.from_dict(conditions)

    @staticmethod
    def _check_permission(i: int, op: Operation, current_user: CurrentUser) -> None:
        """Mirror the runtime permission gate at authoring time."""
        from app.core.fabric.operations import OperationTier

        if op.permission is None:
            if op.tier is not OperationTier.NATIVE or op.write:
                raise ConnectionPermissionError(
                    f"step {i}: operation {op.id!r} cannot be wired "
                    "(no declared permission for a plugin/write operation)"
                )
        elif not current_user.has_permission(op.permission):
            raise ConnectionPermissionError(
                f"step {i}: you lack permission {op.permission!r} required by {op.id!r}"
            )

    async def _check_author(
        self, steps: Sequence[dict[str, Any]], current_user: CurrentUser
    ) -> None:
        """The steps against the one who saves them, who is their author from then on: the
        permission of each, and their own site grants on the sites the steps name. The
        engine holds every run to both, so what fails here would fail on every event.

        An operation that is gone (its plugin is not loaded) is no reason to refuse a new
        name; its run says so. A target taken from the event is known at the run only."""
        from app.core.fabric.registry import fabric_registry
        from app.core.site_access import reachable_site_ids
        from app.models.core import Controller
        from app.modules.cameras.models import Camera
        from app.modules.voip.models import PBX, Phone

        at_a_site: dict[str, Any] = {
            "controller_id": Controller,
            "camera_id": Camera,
            "pbx_id": PBX,
            "phone_id": Phone,
        }
        for i, step in enumerate(steps):
            op = fabric_registry.get_operation(str(step.get("operation_id")))
            if op is None:
                continue
            self._check_permission(i, op, current_user)
            granted = reachable_site_ids(
                current_user, need="write" if op.write or op.live_action else "read"
            )
            if granted is None:
                continue
            for name, value in (step.get("params") or {}).items():
                model = at_a_site.get(name)
                if model is None and name != "site_id":
                    continue
                try:
                    site_id: UUID | None = UUID(str(value))
                except ValueError:
                    continue
                if model is not None:
                    site_id = await self.db.scalar(select(model.site_id).where(model.id == site_id))
                if site_id not in granted:
                    raise ConnectionPermissionError(
                        f"step {i}: your access does not include the site of its {name}"
                    )

    # ── CRUD (org-scoped) ─────────────────────────────────────────────────

    async def create(
        self,
        *,
        organization_id: UUID,
        current_user: CurrentUser,
        name: str,
        source_event: str,
        steps: list[dict[str, Any]],
        conditions: dict[str, Any] | None = None,
        description: str | None = None,
        enabled: bool = True,
        cooldown_seconds: int = 0,
    ) -> Connection:
        if not name or len(name) > _MAX_NAME:
            raise ConnectionValidationError("name is required (≤255 chars)")
        self._validate_spec(
            source_event=source_event, steps=steps, conditions=conditions, current_user=current_user
        )
        await self._check_author(steps, current_user)
        conn = Connection(
            organization_id=organization_id,
            name=name,
            description=description,
            enabled=enabled,
            source_event=source_event,
            conditions=conditions,
            steps=steps,
            cooldown_seconds=max(0, int(cooldown_seconds)),
            created_by=current_user.id,
            updated_by=current_user.id,
        )
        self.db.add(conn)
        await self.db.flush()
        await self.db.refresh(conn)
        return conn

    async def list(self, organization_id: UUID, *, enabled: bool | None = None) -> list[Connection]:
        q = select(Connection).where(Connection.organization_id == organization_id)
        if enabled is not None:
            q = q.where(Connection.enabled == enabled)
        q = q.order_by(Connection.created_at.desc())
        return list((await self.db.execute(q)).scalars().all())

    async def get(
        self, connection_id: UUID, organization_id: UUID, *, for_save: bool = False
    ) -> Connection | None:
        query = select(Connection).where(
            Connection.id == connection_id,
            Connection.organization_id == organization_id,
        )
        if for_save:
            # As committed, and held until the save commits: another save meanwhile could
            # put steps in this one's name that nobody asked its author for.
            query = query.with_for_update(key_share=True).execution_options(populate_existing=True)
        return (await self.db.execute(query)).scalar_one_or_none()

    async def update(
        self,
        connection_id: UUID,
        organization_id: UUID,
        current_user: CurrentUser,
        **changes: Any,
    ) -> Connection | None:
        conn = await self.get(connection_id, organization_id, for_save=True)
        if conn is None:
            return None
        # Re-validate when the spec-bearing fields change.
        new_source = changes.get("source_event", conn.source_event)
        new_steps = changes.get("steps", conn.steps)
        new_conditions = changes.get("conditions", conn.conditions)
        if any(k in changes for k in ("source_event", "steps", "conditions")):
            self._validate_spec(
                source_event=new_source,
                steps=new_steps,
                conditions=new_conditions,
                current_user=current_user,
            )
        if changes.get("enabled", conn.enabled):
            # Left off, it acts as nobody, so anyone who may edit it can stop it, and it
            # stays whose it is. Turning it on is a save too.
            await self._check_author(new_steps, current_user)
            if conn.created_by != current_user.id:
                await self._record_new_author(conn, current_user)
                conn.created_by = current_user.id
        for field in (
            "name",
            "description",
            "enabled",
            "source_event",
            "conditions",
            "steps",
            "cooldown_seconds",
        ):
            if field in changes:
                setattr(conn, field, changes[field])
        conn.updated_by = current_user.id
        await self.db.flush()
        await self.db.refresh(conn)
        return conn

    async def _record_new_author(self, conn: Connection, current_user: CurrentUser) -> None:
        """Whose the Connection was, which its own row no longer says after this save."""
        from app.services.audit import AuditAction, AuditService

        await AuditService(self.db).log(
            action=AuditAction.UPDATE,
            resource_type="fabric_connection",
            resource_id=conn.id,
            resource_name=conn.name,
            organization_id=conn.organization_id,
            actor_id=current_user.id,
            changes={
                "created_by": {
                    "old": str(conn.created_by) if conn.created_by else None,
                    "new": str(current_user.id),
                }
            },
            strict=True,
        )

    async def delete(self, connection_id: UUID, organization_id: UUID) -> bool:
        conn = await self.get(connection_id, organization_id)
        if conn is None:
            return False
        await self.db.delete(conn)
        await self.db.flush()
        return True

    # ── engine integration ───────────────────────────────────────────────

    async def load_all_enabled(self) -> list[Connection]:
        """All enabled connections across orgs (used to prime the engine at boot)."""
        return list(
            (await self.db.execute(select(Connection).where(Connection.enabled.is_(True))))
            .scalars()
            .all()
        )

    @staticmethod
    def to_engine_connection(c: Connection) -> EngineConnection:
        from app.core.fabric.negotiator import Connection as EngineConnection
        from app.core.fabric.negotiator import ConnectionStep

        steps = [
            ConnectionStep(
                operation_id=str(s.get("operation_id")),
                params=dict(s.get("params") or {}),
                continue_on_error=bool(s.get("continue_on_error", True)),
            )
            for s in (c.steps or [])
            if isinstance(s, dict) and s.get("operation_id")
        ]
        return EngineConnection(
            id=str(c.id),
            organization_id=c.organization_id,
            name=c.name,
            source_event=c.source_event,
            steps=steps,
            enabled=c.enabled,
            conditions=c.conditions,
            actor_id=c.created_by,
            cooldown_seconds=int(c.cooldown_seconds or 0),
        )

    # ── run audit ─────────────────────────────────────────────────────────

    async def record_run(
        self,
        *,
        organization_id: UUID,
        connection_id: UUID,
        source_event_type: str,
        trigger_payload: dict[str, Any],
        run: dict[str, Any],
        duration_ms: int = 0,
    ) -> None:
        """Persist a ConnectionRun and bump the parent's lightweight stats."""
        rec = ConnectionRun(
            connection_id=connection_id,
            organization_id=organization_id,
            source_event_type=source_event_type,
            trigger_payload=trigger_payload or {},
            success=bool(run.get("success")),
            steps=run.get("steps") or [],
            error=run.get("error"),
            duration_ms=max(0, int(duration_ms)),
        )
        self.db.add(rec)
        # Atomic increment at the DB level — a Python read-modify-write
        # (run_count = run_count + 1) loses increments when the same Connection
        # fires concurrently (multi-worker fan-out, or Redis-fail-open at-most-once
        # not deduping), drifting run_count below the true ConnectionRun count.
        await self.db.execute(
            update(Connection)
            .where(
                Connection.id == connection_id,
                Connection.organization_id == organization_id,
            )
            .values(
                run_count=func.coalesce(Connection.run_count, 0) + 1,
                last_run_at=datetime.now(UTC),
            )
        )
        await self.db.flush()

    async def list_runs(
        self, connection_id: UUID, organization_id: UUID, *, limit: int = 50
    ) -> list[ConnectionRun]:
        q = (
            select(ConnectionRun)
            .where(
                ConnectionRun.connection_id == connection_id,
                ConnectionRun.organization_id == organization_id,
            )
            .order_by(ConnectionRun.created_at.desc())
            .limit(max(1, min(limit, 200)))
        )
        return list((await self.db.execute(q)).scalars().all())
