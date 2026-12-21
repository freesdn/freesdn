# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An in-memory change-group runner for tests whose database is a stub.

``AdapterStagingService.apply_group_now`` writes ledger rows, so it needs a
real session. Tests that drive a multi-device write with a fake database (and
are about something else: call shapes, status honesty, messages) replace
``device_writes.apply_group_through_staging`` with :func:`run_group`, which
follows the same rules without the rows: every member preflighted first, a
refusal anywhere applies nothing, the first failure stops the group, and the
members already applied are compensated, unless the failing member's outcome is
unknown (then nothing is undone). A failed result with an unsettled code
(``UNSETTLED_RESULT_CODES``) is an unknown outcome, and an undo is checked as the
real one checks it. tests/services/test_change_groups.py covers the
real one.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from app.core.adapter_result import adapter_result_field


async def run_group(_db: Any, members: list[Any], **_kwargs: Any) -> Any:
    from app.adapters.base import UNSETTLED_RESULT_CODES
    from app.services.adapter_staging import GroupOutcome, MemberOutcome, outcome_is_unknown

    outcome = GroupOutcome(group_id=uuid4())
    refusals: dict[str, str] = {}
    for member in members:
        if member.preflight is not None:
            reason = await member.preflight()
            if reason:
                refusals[member.key] = reason
    if refusals:
        outcome.preflight_refused = True
        outcome.members = [
            MemberOutcome(m.key, None, "not_applied", refusals.get(m.key) or "not applied")
            for m in members
        ]
        return outcome
    applied: list[tuple[Any, Any]] = []
    failed_key = None
    unknown = False
    for member in members:
        if failed_key is not None:
            reason = (
                f"not applied: the outcome on {failed_key} is unknown"
                if unknown
                else f"not applied: {failed_key} failed first"
            )
            outcome.members.append(MemberOutcome(member.key, None, "not_applied", reason))
            continue
        try:
            result = await member.perform()
        except Exception as exc:  # noqa: BLE001 - mirrors apply_change
            unknown = outcome_is_unknown(exc)
            outcome.members.append(
                MemberOutcome(
                    member.key,
                    None,
                    "reconciliation_required" if unknown else "failed",
                    type(exc).__name__,
                )
            )
            failed_key = member.key
            continue
        if adapter_result_field(result, "success") is False:
            unknown = adapter_result_field(result, "error_code") in UNSETTLED_RESULT_CODES
            outcome.members.append(
                MemberOutcome(
                    member.key,
                    None,
                    "reconciliation_required" if unknown else "failed",
                    adapter_result_field(result, "error"),
                )
            )
            failed_key = member.key
            continue
        outcome.members.append(MemberOutcome(member.key, None, "applied", result=result))
        applied.append((member, result))
    if failed_key is not None and not unknown:
        for member, result in applied:
            if member.compensate is None:
                continue
            try:
                undone = await member.compensate(result)
            except Exception as exc:  # noqa: BLE001 - mirrors apply_change
                status, why = (
                    ("reconciliation_required", "undo outcome unknown")
                    if outcome_is_unknown(exc)
                    else ("applied", f"still applied: undoing it failed ({type(exc).__name__})")
                )
            else:
                if adapter_result_field(undone, "success") is not False:
                    status, why = "compensated", f"undone because {failed_key} failed"
                elif adapter_result_field(undone, "error_code") in UNSETTLED_RESULT_CODES:
                    status, why = "reconciliation_required", "undo outcome unknown"
                else:
                    status, why = "applied", "still applied: undoing it failed"
            for existing in outcome.members:
                if existing.key == member.key:
                    existing.status = status
                    existing.reason = why
    return outcome
