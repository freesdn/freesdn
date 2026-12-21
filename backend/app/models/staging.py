# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Adapter staging models
=================================

When the deployment is gated read-only against an upstream controller
(Omada, OPNsense, MikroTik, UniFi, Hikvision, …), every UI-authored
write becomes an :class:`AdapterPendingChange` row. The change can later
be reviewed, edited, discarded, or explicitly applied — only the apply
step touches the real device.

The table was originally named ``omada_pending_changes`` because Omada
was the first adapter wired to the staging pattern. Migration 019
renamed it to ``adapter_pending_changes`` once the table became
adapter-agnostic (MikroTik, UniFi, OPNsense, pfSense, Proxmox all stage
through it). The class follows the same rename; ``OmadaPendingChange``
is kept as a deprecated alias for in-flight callers.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.staged_secrets import SealedSecretsJSONB
from app.db.base import AuditMixin, Base, UUIDMixin


class AdapterPendingChange(Base, UUIDMixin, AuditMixin):
    """A staged write operation against a managed controller.

    Created when the UI submits a CRUD operation while the system is in
    read-only mode (``settings.ADAPTER_READ_ONLY`` or the legacy
    ``settings.OMADA_READ_ONLY`` True). The change accumulates here
    until an operator explicitly applies it, at which point the adapter
    is invoked and the row is updated with the controller's response.

    Lifecycle:
        ``pending``    — created, not yet applied
        ``applying``   — apply in-flight (atomic FOR UPDATE claim)
        ``applied``    — successfully pushed to the controller
        ``discarded``  — operator chose not to apply
        ``failed``     — apply attempted and the controller REJECTED it
        ``reconciliation_required``
                       — the apply left ``applying`` without reaching a terminal
                         state and the outcome on the controller is UNKNOWN

    ``failed`` is a positive assertion that the device did not change. Do not
    use it for "we lost track". ``apply_change`` commits ``applying`` before
    invoking the remote applier, so if the worker dies between the device write
    and the terminal commit, no ``except`` block runs and the row is stranded —
    the write may well have succeeded. Those rows become
    ``reconciliation_required`` (see
    ``AdapterStagingService._recover_stale_applying``) so an operator is told to
    verify the device rather than being invited to re-run a non-idempotent
    create/delete/reboot. It is refused by the apply guard and by unforced
    discard; ``discard(force=True)`` resolves it after manual verification.
    """

    __tablename__ = "adapter_pending_changes"
    __table_args__ = (
        Index("ix_adapter_pending_org_status", "organization_id", "status"),
        Index("ix_adapter_pending_controller", "controller_id", "status"),
        Index("ix_adapter_pending_feature", "feature", "status"),
        Index("ix_adapter_pending_task_poll", "provider_task_next_poll_at"),
        Index("ix_adapter_pending_group", "group_id"),
        {"schema": "core"},
    )

    # ── Tenancy / target ────────────────────────────────────────────────
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    # Nullable ONLY for appliance-local daemon writes (the ``overlay.*`` feature
    # family — Tailscale/NetBird/WireGuard/OpenVPN connect/disconnect), which have
    # no vendor controller but still ride the staging chokepoint. Enforced at the
    # app layer: AdapterStagingService.stage_change refuses a NULL controller_id for
    # any non-``overlay.`` feature, so every controller-bound write keeps the
    # "every staged change targets a controller" invariant. See migration 004.
    controller_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("core.controllers.id", ondelete="CASCADE"),
        nullable=True,
    )
    site_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("core.sites.id", ondelete="SET NULL"),
        nullable=True,
    )
    # External (vendor-side) site identifier used in the API path.
    # Historically named ``omada_site_id`` — kept under that name for
    # schema stability since renaming a column requires a deeper
    # migration and the value is opaque to non-Omada adapters.
    omada_site_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # ── What this change is ─────────────────────────────────────────────
    # Dotted string. New features add their own value without a migration:
    #   "vpn.ipsec.policy"
    #   "vpn.wireguard.peer"
    #   "firmware.upgrade"
    #   "firmware.schedule"
    #   "firewall.urlfilter.rule"
    #   "wifi.ssid.advanced"
    #   "unifi.clients.block"
    #   "mikrotik.system.reboot"
    feature: Mapped[str] = mapped_column(String(128), nullable=False)

    operation: Mapped[str] = mapped_column(
        String(16), nullable=False
    )  # "create" | "update" | "delete"

    # Entity ID being modified (UPDATE / DELETE). NULL for CREATE.
    target_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # The payload that will be sent to the controller when applied. Values under
    # secret-named keys are encrypted in the database and opened on load
    # (app/core/staged_secrets.py): readers see plaintext, the row does not.
    payload: Mapped[dict[str, Any]] = mapped_column(SealedSecretsJSONB, nullable=False)

    # ── Lifecycle ───────────────────────────────────────────────────────
    # 32, not 16: ``reconciliation_required`` is 23 characters. At String(16)
    # every attempt to record it raised "value too long for type character
    # varying(16)" on PostgreSQL, so the recovery paths could not persist and the
    # row stayed ``applying`` forever -- the state machine was widened without
    # widening its storage. Migration 007 widens deployed databases; this line
    # covers a fresh create_all. Leave headroom for future states.
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pending", server_default="pending"
    )
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # What a controller echoed back may hold the secret it was sent: sealed at rest as
    # the payload is (security review 2026-12-12).
    applied_response: Mapped[dict[str, Any] | None] = mapped_column(
        SealedSecretsJSONB, nullable=True
    )
    # Acknowledgement is distinct from asynchronous provider completion. These
    # fields survive worker restarts; observers only GET the recorded task ID.
    provider_task: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    provider_task_next_poll_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The status a discard ended: ``pending`` was never sent, so a tunnel's teardown
    # does not wait for it as for a push that may have reached the gateway. NULL on a
    # row discarded before this was recorded, read as one that may have. Migration 062.
    discarded_from: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # A change to several devices at once (a site-to-site tunnel's two
    # gateways, a VLAN distributed to several controllers) is one group: a row
    # per device, all preflighted before any is applied. NULL for a change to
    # one device. Migration 034.
    group_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)

    def __repr__(self) -> str:
        return f"<AdapterPendingChange {self.feature} {self.operation} status={self.status}>"


class AdapterChangeGroup(Base, UUIDMixin, AuditMixin):
    """A change to several devices as one plan, and how far it got, across restarts.

    Its members are the :class:`AdapterPendingChange` rows whose ``group_id`` is this
    id; their statuses are the per-device outcomes. The plan and every member row are
    written in one transaction. ``phase``: ``staged`` (written, being preflighted),
    ``applying``, ``compensating`` (undoing what was applied after a member failed),
    then one of ``finished`` (every member accounted for, nothing left half done),
    ``needs_reconciliation`` (a member's outcome is unknown, or an applied member was
    not undone) or ``interrupted`` (its request stopped; the stale-change sweep closed
    the members it never reached, and undid or retried nothing). Each step refreshes
    ``updated_at``, which is how the sweep tells a stopped request from a slow one.
    Migration 053.
    """

    __tablename__ = "adapter_change_groups"
    __table_args__ = (
        Index("ix_adapter_change_groups_phase", "phase", "updated_at"),
        UniqueConstraint("operation_key", name="uq_adapter_change_groups_operation_key"),
        {"schema": "core"},
    )

    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    phase: Mapped[str] = mapped_column(String(32), nullable=False)
    member_count: Mapped[int] = mapped_column(Integer, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Why it ended as it did (needs_reconciliation, interrupted).
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: The operation this group carries out, when its caller can be run again for the
    #: same one (a Celery task's id): a second group for it is refused.
    operation_key: Mapped[str | None] = mapped_column(String(200), nullable=True)

    def __repr__(self) -> str:
        return f"<AdapterChangeGroup {self.id} phase={self.phase}>"


# Deprecated alias. Kept so external code that imported the old class
# name (third-party plugins, downstream forks) keeps working through
# the rename. New code MUST use ``AdapterPendingChange``.
OmadaPendingChange = AdapterPendingChange
