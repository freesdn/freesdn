# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A pfSense VLAN undo that removed the assignment and then had its VLAN delete
refused is finished by its retry (SORT row 44).

The undo removes the VLAN's interface assignment, applies that, then deletes the VLAN.
When pfSense refused that last delete, the retry found the VLAN unassigned and refused
it as a replacement (CONFLICT): an unassigned VLAN with the same description is what a
replacement looks like (gate 10 piece 8), and nothing told the retry that its
own first attempt had removed the assignment. The operator finished by hand. The first
attempt's failure now says which assignment it removed, the failed step keeps it, and
the retry asks for the VLAN only, unassigned; an assignment made since is still refused.
"""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.pfsense.adapter import PfSenseAdapter
from app.adapters.pfsense.client import PfSenseAPIError
from app.modules.gateway.services import distribution_service as ds
from app.modules.gateway.services.distribution_service import (
    DistributionError,
    DistributionService,
)
from app.services.adapter_staging import MemberOutcome

PF = SimpleNamespace(id=uuid4(), vendor="pfsense", host="192.0.2.2", port=443)
IDENTITY = "pfsense|192.0.2.2|443"
REAL_IF = "igb0.40"


class _Box:
    """A pfSense with VLAN 40 on igb0 ("iot"), assigned as opt4; a VLAN delete it
    refuses while ``refuse`` is set."""

    def __init__(self) -> None:
        self.vlans: list[dict[str, Any]] = [{"id": 0, "if": "igb0", "tag": 40, "descr": "iot"}]
        self.assigned: dict[str, str] = {REAL_IF: "opt4"}
        self.refuse = True
        self.calls: list[str] = []

    async def get_vlans(self) -> list[dict[str, Any]]:
        return [dict(v) for v in self.vlans]

    async def get_dhcp_servers(self) -> list[dict[str, Any]]:
        return []

    async def delete_interface(self, iface: str, **_kw: Any) -> None:
        self.calls.append(f"delete_interface {iface}")
        self.assigned = {k: v for k, v in self.assigned.items() if v != iface}

    async def pending_interfaces(self) -> list[str]:
        return []

    async def apply_interface_changes(self, **_kw: Any) -> None:
        self.calls.append("apply")

    async def delete_vlan(self, match: dict[str, Any], **_kw: Any) -> None:
        self.calls.append(f"delete_vlan {match['if']}.{match['tag']}")
        if self.refuse:
            raise PfSenseAPIError("VLAN cannot be deleted", status_code=400)
        self.vlans = [
            v for v in self.vlans if (v["if"], int(v["tag"])) != (match["if"], match["tag"])
        ]


def _adapter(box: _Box) -> PfSenseAdapter:
    adapter = PfSenseAdapter(host="192.0.2.2", username="key", password="secret")
    adapter._api = box  # type: ignore[assignment]

    async def _assigned(real_if: str) -> str | None:
        return box.assigned.get(real_if)

    adapter._assigned_interface_id = _assigned  # type: ignore[method-assign]
    return adapter


# ── the adapter ─────────────────────────────────────────────────────────────

MADE = {"parent_if": "igb0", "descr": "iot", "assigned_as": "opt4"}


async def test_a_vlan_delete_refused_after_the_assignment_says_it_was_removed() -> None:
    box = _Box()
    result = await _adapter(box).delete_vlan(40, **MADE)
    assert not result.success
    assert result.data == {"assignment_removed": "opt4"}
    assert box.calls == ["delete_interface opt4", "apply", "delete_vlan igb0.40"]


async def test_the_vlan_page_delete_says_nothing_of_the_assignment() -> None:
    """Not an undo: the page's delete names no assignment, and its retry needs none."""
    box = _Box()
    result = await _adapter(box).delete_vlan("40")
    assert not result.success and result.data is None


async def test_a_retry_deletes_the_vlan_only_once_its_assignment_was_removed() -> None:
    box = _Box()
    box.assigned, box.refuse = {}, False
    result = await _adapter(box).delete_vlan(40, **MADE, assignment_removed="opt4")
    assert result.success, result.error
    assert box.calls == ["delete_vlan igb0.40"]
    assert box.vlans == []


async def test_a_retry_refused_again_still_says_the_assignment_was_removed() -> None:
    box = _Box()
    box.assigned = {}
    result = await _adapter(box).delete_vlan(40, **MADE, assignment_removed="opt4")
    assert not result.success
    assert result.data == {"assignment_removed": "opt4"}


@pytest.mark.parametrize("since", ["opt7", "opt4"])
async def test_a_retry_leaves_an_assignment_made_since(since: str) -> None:
    """Assigned by hand after the first attempt removed opt4: even as opt4 again, it is
    not the create's (before, an opt4 made by hand passed the retry and was deleted)."""
    box = _Box()
    box.assigned, box.refuse = {REAL_IF: since}, False
    result = await _adapter(box).delete_vlan(40, **MADE, assignment_removed="opt4")
    assert not result.success and result.error_code == "CONFLICT"
    assert "made after an earlier attempt" in (result.error or "")
    assert box.calls == [] and len(box.vlans) == 1


async def test_a_retry_still_checks_the_vlans_description() -> None:
    box = _Box()
    box.assigned, box.refuse = {}, False
    box.vlans[0]["descr"] = "renamed"
    result = await _adapter(box).delete_vlan(40, **MADE, assignment_removed="opt4")
    assert not result.success and result.error_code == "CONFLICT"
    assert "description changed" in (result.error or "")
    assert box.calls == []


@pytest.mark.parametrize(
    "kw",
    [
        {**MADE, "assignment_removed": "opt9"},
        {**MADE, "assignment_removed": ""},
        {"parent_if": "igb0", "descr": "iot", "assignment_removed": "opt4"},
    ],
)
async def test_what_was_removed_is_the_creates_assignment(kw: dict[str, Any]) -> None:
    box = _Box()
    box.assigned, box.refuse = {}, False
    result = await _adapter(box).delete_vlan(40, **kw)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert box.calls == []


async def test_an_assignment_delete_takes_no_progress() -> None:
    box = _Box()
    result = await _adapter(box).delete_vlan_interface(iface_id="opt4", assignment_removed="opt4")
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert box.calls == []


# ── the undo and its retry ──────────────────────────────────────────────────


def _made_vlan() -> dict[str, Any]:
    return {
        "tier": 1,
        "device_id": str(PF.id),
        "action": "create_vlan",
        "params": {"vlan_id": 40},
        "status": "success",
        "created": True,
        "device_identity": IDENTITY,
        "item": {"parent": "igb0", "descr": "iot", "interface_id": "opt4"},
    }


@pytest.fixture
def svc(monkeypatch: pytest.MonkeyPatch) -> tuple[DistributionService, Any, _Box]:
    """The undo as ``_run_undo`` runs it, each step sent to the fake box by the real
    adapter and its outcome read by the real ``_take_outcome``."""
    import app.services.device_writes as dw

    box = _Box()
    pf = _adapter(box)
    monkeypatch.setattr(ds, "build_adapter", lambda _gw: pf)
    monkeypatch.setattr(dw, "adapter_implements", lambda a, name: hasattr(a, name))
    service = DistributionService.__new__(DistributionService)

    async def _flush() -> None:
        return None


    async def _no_later_runs(_query: Any) -> Any:
        return SimpleNamespace(tuples=lambda: SimpleNamespace(all=list))

    service.db = SimpleNamespace(  # type: ignore[assignment]
        flush=_flush, execute=_no_later_runs
    )
    original = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        resource_type="vlan",
        resource_id=uuid4(),
        status=ds.DistributionStatus.COMPLETED,
        rollback_executed=False,
        created_at=datetime.now(UTC),
        plan={},
        step_results=[_made_vlan()],
    )

    async def _chain(_record: Any) -> list[Any]:
        return [original]

    async def _gateways(_results: Any, **_kwargs: Any) -> dict[Any, Any]:
        return {PF.id: PF}

    @contextlib.asynccontextmanager
    async def _lock(_site: Any, _undo: Any) -> Any:
        yield

    async def _committed(record_id: Any, **fields: Any) -> Any:
        return SimpleNamespace(id=record_id, step_results=[], **fields)

    async def _execute(undo: Any, *_args: Any, **_kwargs: Any) -> None:
        ordered = sorted(undo.plan["steps"], key=lambda step: step["tier"])
        members: list[Any] = []
        by_key: dict[int, str] = {}
        for index, step in enumerate(ordered):
            if step["action"] in ("verify_reachable", "verify_all"):
                continue
            key = f"{index}:{step['action']}:{step['device_id']}"
            by_key[id(step)] = key
            result = await getattr(pf, step["action"])(**step["params"])
            members.append(
                MemberOutcome(
                    key,
                    None,
                    "applied" if result.success else "failed",
                    reason=None if result.success else result.error,
                    result=result,
                )
            )
        outcome = SimpleNamespace(
            members=members,
            applied=all(m.status == "applied" for m in members),
            preflight_refused=False,
        )
        results: list[dict[str, Any]] = []
        try:
            service._take_outcome(
                ordered,
                outcome,
                by_key,
                {},
                {},
                {PF.id: PF},
                results,
                [],
                has_members=True,
                carried=None,
                carried_all=None,
            )
            undo.status = ds.DistributionStatus.COMPLETED
        except DistributionError:
            undo.status = ds.DistributionStatus.FAILED
        undo.step_results = results

    async def _publish(_record: Any) -> None:
        return None

    monkeypatch.setattr(service, "_whole_retry_chain", _chain)
    monkeypatch.setattr(service, "_preload_gateways", _gateways)
    monkeypatch.setattr(service, "_site_lock", _lock)
    monkeypatch.setattr(service, "_committed_record", _committed)
    monkeypatch.setattr(service, "_execute_plan", _execute)
    monkeypatch.setattr(service, "_publish_lifecycle", _publish)
    return service, original, box


def _removed_by(removal: Any) -> frozenset[str]:
    """What ``retry_removal`` passes: the undo keys the removal's own steps removed."""
    return frozenset(str(k) for k in removal.plan.get("removed") or []) | frozenset(
        str(r["undo_key"])
        for r in removal.step_results
        if r.get("status") == "success" and r.get("undo_key")
    )


def _vlan_step(removal: Any) -> dict[str, Any]:
    return next(r for r in removal.step_results if r.get("action") == "delete_vlan")


async def test_a_retried_undo_finishes_the_vlan_whose_assignment_it_removed(svc) -> None:
    service, original, box = svc
    first = await service._run_undo(original, frozenset(), None)
    assert first.status == ds.DistributionStatus.FAILED
    assert box.assigned == {} and len(box.vlans) == 1

    box.refuse = False
    retry = await service._run_undo(original, _removed_by(first), None, retries=first)

    # Before: CONFLICT, "assigned as nothing, not as opt4"; finished by hand.
    assert retry.status == ds.DistributionStatus.COMPLETED, _vlan_step(retry).get("error")
    assert box.vlans == []
    assert box.calls[-1] == "delete_vlan igb0.40"
    assert "delete_interface opt4" not in box.calls[3:]
    assert original.status == ds.DistributionStatus.ROLLED_BACK
    assert _vlan_step(first)["assignment_removed"] == "opt4"


@pytest.mark.parametrize("since", ["opt7", "opt4"])
async def test_a_retry_leaves_an_assignment_made_between_the_attempts(svc, since: str) -> None:
    service, original, box = svc
    first = await service._run_undo(original, frozenset(), None)
    assert first.status == ds.DistributionStatus.FAILED

    box.refuse = False
    box.assigned = {REAL_IF: since}  # assigned by hand after the first attempt
    retry = await service._run_undo(original, _removed_by(first), None, retries=first)

    assert retry.status == ds.DistributionStatus.FAILED
    assert "nothing was deleted" in (_vlan_step(retry).get("error") or "")
    assert len(box.vlans) == 1 and box.assigned == {REAL_IF: since}
    assert original.status == ds.DistributionStatus.COMPLETED


async def test_a_retry_of_a_retry_keeps_what_the_first_attempt_removed(svc) -> None:
    service, original, box = svc
    first = await service._run_undo(original, frozenset(), None)
    second = await service._run_undo(original, _removed_by(first), None, retries=first)
    assert second.status == ds.DistributionStatus.FAILED

    box.refuse = False
    third = await service._run_undo(original, _removed_by(second), None, retries=second)

    assert third.status == ds.DistributionStatus.COMPLETED, _vlan_step(third).get("error")
    assert box.vlans == []
    assert _vlan_step(second)["assignment_removed"] == "opt4"


def test_a_retry_whose_vlan_step_never_ran_still_carries_it() -> None:
    """A retry that stopped before its VLAN delete ran recorded no step for it; its
    plan's step carries what the attempt it retried removed."""
    run = SimpleNamespace(
        plan={
            "steps": [
                {
                    "tier": 3,
                    "action": "delete_vlan",
                    "undo_key": "k-vlan",
                    "params": {"vlan_id": 40, **MADE, "assignment_removed": "opt4"},
                },
                {"tier": 3, "action": "delete_vlan", "undo_key": "k-other", "params": {}},
            ]
        },
        step_results=[{"tier": 0, "action": "verify_reachable", "status": "failed"}],
    )
    assert ds._carried_progress(run) == {"k-vlan": "opt4"}  # type: ignore[arg-type]


def test_progress_is_given_only_to_the_step_with_that_assignment() -> None:
    steps = [
        {"undo_key": "k1", "params": {"vlan_id": 40, **MADE}},
        {"undo_key": "k2", "params": {"vlan_id": 41, **MADE, "assigned_as": "opt5"}},
        {"undo_key": "k3", "params": {"vlan_id": 42}},
    ]
    ds._with_progress(steps, {"k1": "opt4", "k2": "opt4", "k3": "opt4"})
    assert steps[0]["params"]["assignment_removed"] == "opt4"
    assert "assignment_removed" not in steps[1]["params"]
    assert "assignment_removed" not in steps[2]["params"]
