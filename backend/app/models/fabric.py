# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN Fabric — persistence models.

A ``Connection`` is an operator-authored wire in the universal interconnect:
*source event → conditions → step chain*. ``ConnectionRun`` is the per-firing
audit record. Both are org-scoped (fail-closed multi-tenancy); the Connection's
``created_by`` is the operator whose RBAC permissions and site grants the engine enforces
for every step (a plugin can never author a Connection). Somebody else's save moves it to
them.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import AuditMixin, Base, TimestampMixin, UUIDMixin


class Connection(Base, UUIDMixin, AuditMixin):
    """An operator-authored Fabric wire."""

    __tablename__ = "connections"
    # The composite is declared here, not only in migration 005, because a FRESH
    # install never runs that migration -- scripts/migrate.py detects an empty
    # database and takes the create_all + stamp path. Names match 005 exactly so
    # the two bring-up paths converge on one schema (tests/deploy/
    # test_fresh_and_migrated_schemas_match.py).
    __table_args__ = (
        Index("ix_fabric_conn_org_enabled", "organization_id", "enabled"),
        {"schema": "fabric"},
    )

    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")

    # Trigger: a bus event pattern (exact, ``a.b.*``, ``a.b.#`` or ``*``).
    source_event: Mapped[str] = mapped_column(String(255), nullable=False)
    # Optional ConditionGroup (app.services.automation.ConditionGroup.from_dict shape).
    conditions: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    # Ordered steps: [{"operation_id", "params", "continue_on_error"}].
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)

    cooldown_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")

    # Lightweight run stats (full history lives in ConnectionRun).
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    run_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")


class ConnectionRun(Base, UUIDMixin, TimestampMixin):
    """Audit record of a single Connection firing."""

    __tablename__ = "connection_runs"
    # Run history is read org-scoped and newest-first; see the note on Connection.
    __table_args__ = (
        Index("ix_fabric_run_org_time", "organization_id", "created_at"),
        {"schema": "fabric"},
    )

    connection_id: Mapped[UUID] = mapped_column(
        ForeignKey("fabric.connections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_event_type: Mapped[str] = mapped_column(String(255), nullable=False)
    trigger_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
