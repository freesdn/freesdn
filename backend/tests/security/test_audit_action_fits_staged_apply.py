# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every staged apply's audit row fits ``audit.audit_logs.action``.

A staged apply is audited as ``apply:<feature>:<operation>``. The column held 50
characters while a feature may hold 128, so Postgres refused the row of every apply
with a feature over 37 characters, and the apply went through unaudited: on fsdn-lab
(2026-12-09) not one VLAN distribution step had an audit row (77 device writes).
"""

from __future__ import annotations

from app.models.security_audit import AuditLogRecord
from app.models.staging import AdapterPendingChange

LONGEST_DISTRIBUTION_STEP = "direct.gateway.distribution.delete_vlan_interface"


def _width(column) -> int:
    return int(column.type.length)


def test_the_longest_possible_apply_action_fits_the_audit_column() -> None:
    feature = _width(AdapterPendingChange.__table__.c.feature)
    operation = _width(AdapterPendingChange.__table__.c.operation)
    longest = len("apply:") + feature + len(":") + operation

    assert _width(AuditLogRecord.__table__.c.action) >= longest


def test_a_distribution_steps_action_fits() -> None:
    action = f"apply:{LONGEST_DISTRIBUTION_STEP}:delete"

    assert len(action) > 50
    assert len(action) <= _width(AuditLogRecord.__table__.c.action)
