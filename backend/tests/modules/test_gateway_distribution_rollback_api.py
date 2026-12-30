# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN distribution's rollback removes only what its own steps created.

Paused in 26.12.0: the rollback removed the VLAN by its number and name on the
devices, not what the distribution created, so it could remove a VLAN that was
there before (MikroTik reported an existing VLAN as created, and its bridge row
can carry other VLANs), follow a gateway edited to point at new hardware, or run
again from a completed removal; a retry of a failed removal ran a fresh
distribution. Since 27.01 each create records whether it made the thing and on
which device (``created``, ``device_identity``), and the undo is built from that
(``_build_undo_plan``); the DB-backed flows are in
``test_gateway_distribution_groups.py``. These are the route and the planner.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.modules.gateway.api import distribution_api as api
from app.modules.gateway.schemas import DistributionStepResult
from app.modules.gateway.services import distribution_service as ds
from app.modules.gateway.services.distribution_service import (
    UNDO_UNRECORDED,
    DistributionError,
    DistributionLockError,
    DistributionService,
    DistributionUnconfirmedError,
)


def _record(action: str, status: str) -> Any:
    now = "2026-12-07T00:00:00+00:00"
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        resource_type="vlan",
        resource_id=uuid4(),
        action=action,
        status=status,
        started_at=None,
        completed_at=None,
        error_message=None,
        rollback_executed=False,
        created_at=now,
    )


class _Svc:
    def __init__(self, record: Any, raises: Exception | None = None) -> None:
        self.record, self.raises = record, raises
        self.called: list[str] = []
        self.confirmed: list[bool] = []

    async def get_distribution(self, _record_id: Any, *, org_id: Any) -> Any:
        return self.record

    async def _answer(self, name: str, confirmed: bool) -> Any:
        self.called.append(name)
        self.confirmed.append(confirmed)
        if self.raises is not None and not confirmed:
            raise self.raises
        return _record("delete", "completed")

    async def rollback_distribution(
        self, record: Any, *, triggered_by: Any, confirmed: bool = False
    ) -> Any:
        return await self._answer("rollback_distribution", confirmed)

    async def retry_removal(
        self, record: Any, *, triggered_by: Any, confirmed: bool = False
    ) -> Any:
        return await self._answer("retry_removal", confirmed)

    async def distribute_vlan(self, *args: Any, confirmed: bool = False, **kwargs: Any) -> Any:
        return await self._answer("distribute_vlan", confirmed)


USER = SimpleNamespace(id=uuid4(), organization_id=uuid4())


@pytest.fixture(autouse=True)
def _site_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api, "assert_can_access_site", lambda *_a, **_k: None)


async def test_a_rollback_runs_the_services_undo_and_answers_its_record() -> None:
    svc = _Svc(_record("create", "completed"))
    answer = await api.rollback_distribution(uuid4(), USER, svc)
    assert svc.called == ["rollback_distribution"]
    assert answer.action == "delete"


@pytest.mark.parametrize(
    ("raised", "code"),
    [(DistributionError("Nothing was removed"), 400), (DistributionLockError("locked"), 409)],
)
async def test_a_refused_rollback_says_why(raised: Exception, code: int) -> None:
    svc = _Svc(_record("create", "completed"), raises=raised)
    with pytest.raises(HTTPException) as refused:
        await api.rollback_distribution(uuid4(), USER, svc)
    assert refused.value.status_code == code
    assert refused.value.detail == str(raised)


class _Known:
    """The VLAN and the role map the routes look up."""

    async def get_vlan(self, *_a: Any, **_k: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def get_role_map(self, *_a: Any, **_k: Any) -> Any:
        return SimpleNamespace(assignments=[])


@pytest.mark.parametrize(
    ("route", "record", "called"),
    [
        ("trigger", _record("create", "completed"), "distribute_vlan"),
        ("retry", _record("create", "failed"), "distribute_vlan"),
        ("retry", _record("delete", "failed"), "retry_removal"),
        ("rollback", _record("create", "completed"), "rollback_distribution"),
    ],
)
async def test_a_run_that_may_cut_freesdn_off_is_asked_about(
    route: str, record: Any, called: str
) -> None:
    """E529: each of the three routes answers it with the one 409 that ``confirmed=true``
    in the same request settles, a retry of either kind too; any other refusal of a run is
    no question."""
    svc = _Svc(record, raises=DistributionUnconfirmedError("This could cut FreeSDN off"))

    async def send(**answer: bool) -> Any:
        known = {"canon": _Known(), "roles": _Known()}
        if route == "trigger":
            body = SimpleNamespace(vlan_id=uuid4(), site_id=uuid4())
            return await api.trigger_distribution(body, USER, svc, **known, **answer)
        if route == "retry":
            return await api.retry_distribution(uuid4(), USER, svc, **known, **answer)
        return await api.rollback_distribution(uuid4(), USER, svc, **answer)

    with pytest.raises(HTTPException) as asked:
        await send()
    assert (type(asked.value).__name__, asked.value.status_code) == (
        "ConfirmationRequiredError",
        409,
    )
    assert asked.value.detail == (
        "This could cut FreeSDN off. Nothing was written; send it again with confirmed=true "
        "to proceed"
    )
    assert (await send(confirmed=True)).status == "completed"
    assert svc.called == [called] * 2 and svc.confirmed == [False, True]


async def test_a_rollback_of_an_unknown_record_is_still_a_404() -> None:
    with pytest.raises(HTTPException) as missing:
        await api.rollback_distribution(uuid4(), USER, _Svc(None))
    assert missing.value.status_code == 404


async def test_a_failed_removal_is_retried_as_a_removal() -> None:
    svc = _Svc(_record("delete", "failed"))
    await api.retry_distribution(uuid4(), USER, svc, canon=None, roles=None)
    assert svc.called == ["retry_removal"]


async def test_only_a_failed_distribution_is_retried() -> None:
    svc = _Svc(_record("create", "completed"))
    with pytest.raises(HTTPException) as refused:
        await api.retry_distribution(uuid4(), USER, svc, canon=None, roles=None)
    assert refused.value.status_code == 400
    assert "Only a failed distribution" in refused.value.detail
    assert svc.called == []


async def test_another_record_is_not_retried() -> None:
    svc = _Svc(_record("suppress", "failed"))
    with pytest.raises(HTTPException) as refused:
        await api.retry_distribution(uuid4(), USER, svc, canon=None, roles=None)
    assert "Nothing was written" in refused.value.detail
    assert svc.called == []


# ── the step results the Distribution Log shows ──────────────────────────────


def test_every_step_result_fits_the_detail_shape() -> None:
    """A completed distribution's last step, ``verify_all``, names no device: the
    required ``device_id`` failed the detail route's response validation."""
    DistributionStepResult.model_validate(
        {"tier": 5, "action": "verify_all", "params": {}, "status": "success"}
    )
    kept = DistributionStepResult.model_validate(
        {"tier": 1, "device_id": "g", "action": "create_vlan", "status": "kept", "reason": "r"}
    )
    assert kept.reason == "r"


# ── the planner ──────────────────────────────────────────────────────────────


GW = SimpleNamespace(id=uuid4(), vendor="opnsense", host="192.0.2.1", port=443)
IDENTITY = "opnsense|192.0.2.1|443"


def _made(action: str, params: dict[str, Any], **extra: Any) -> dict[str, Any]:
    # An OPNsense VLAN create records the item it made.
    item = (
        {"item": {"uuid": f"u-{action}", "parent": "igb0"}}
        if action in ("create_vlan", "create_vlan_interface")
        else {}
    )
    return {
        "tier": 1,
        "device_id": str(GW.id),
        "action": action,
        "params": params,
        "status": "success",
        "created": True,
        "device_identity": IDENTITY,
        **item,
        **extra,
    }


@pytest.fixture
def adapter(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    has = SimpleNamespace(methods={"delete_vlan", "delete_alias", "delete_vlan_interface"})
    monkeypatch.setattr(ds, "build_adapter", lambda _gw: has)
    import app.services.device_writes as dw

    monkeypatch.setattr(dw, "adapter_implements", lambda a, name: name in a.methods)
    return has


def test_each_create_is_undone_by_its_delete_in_the_retractions_order(adapter) -> None:
    results = [
        _made("create_vlan_interface", {"vlan_id": 40, "subnet": "10.40.0.0/24"}),
        _made("create_alias", {"name": "FreeSdn_VLAN40_net", "members": ["10.40.0.0/24"]}),
        _made("create_vlan", {"vlan_id": 40, "name": "iot"}),
        {"tier": 5, "action": "verify_all", "params": {}, "status": "success"},
    ]
    plan = DistributionService._build_undo_plan(results, {GW.id: GW})
    assert [(s["tier"], s["action"], s.get("params")) for s in plan["steps"]] == [
        (0, "verify_reachable", {}),
        (
            4,
            "delete_vlan_interface",
            {"vlan_id": 40, "uuid": "u-create_vlan_interface", "parent_if": "igb0"},
        ),
        (1, "delete_alias", {"name": "FreeSdn_VLAN40_net"}),
        (3, "delete_vlan", {"vlan_id": 40, "uuid": "u-create_vlan", "parent_if": "igb0"}),
        (5, "verify_all", {}),
    ]
    assert plan["kept"] == []


@pytest.mark.parametrize(
    ("result", "gws", "reason"),
    [
        (_made("create_vlan", {"vlan_id": 40}, created=False), "same", "there before"),
        (_made("create_vlan", {"vlan_id": 40}), "none", "no longer in FreeSDN"),
        (
            _made("create_vlan", {"vlan_id": 40}, device_identity="opnsense|192.0.2.9|443"),
            "same",
            "other hardware",
        ),
        (_made("create_dhcp_scope", {"interface": "vlan40"}), "same", "has no delete_dhcp"),
        (_made("create_vlan", {}), "same", "no vlan_id"),
        (_made("suppress_dhcp", {"vlan_id": 40}), "same", "DHCP stays as it is"),
    ],
)
def test_what_cannot_be_proven_is_kept_with_why(adapter, result, gws, reason) -> None:
    plan = DistributionService._build_undo_plan([result], {GW.id: GW} if gws == "same" else {})
    assert plan["steps"] == []
    assert len(plan["kept"]) == 1 and reason in plan["kept"][0]["reason"]


def test_steps_that_did_not_run_are_not_undone(adapter) -> None:
    failed = _made("create_vlan", {"vlan_id": 40}, status="failed")
    assert DistributionService._build_undo_plan([failed], {GW.id: GW}) == {
        "steps": [],
        "kept": [],
    }


def test_what_an_earlier_undo_removed_is_not_removed_again(adapter) -> None:
    made = _made("create_vlan", {"vlan_id": 40})
    removed = frozenset({f"{GW.id}:delete_vlan:40:u-create_vlan"})
    assert DistributionService._build_undo_plan([made], {GW.id: GW}, removed)["steps"] == []


def test_a_record_that_does_not_say_what_it_created_is_not_undone(adapter) -> None:
    old = {k: v for k, v in _made("create_vlan", {"vlan_id": 40}).items() if k != "created"}
    with pytest.raises(DistributionError) as refused:
        DistributionService._build_undo_plan([old], {GW.id: GW})
    assert str(refused.value) == UNDO_UNRECORDED


async def test_a_retry_names_the_failed_run_it_takes_over() -> None:
    failed = _record("create", "failed")
    seen: dict[str, Any] = {}

    class _Retrying(_Svc):
        async def distribute_vlan(self, *args: Any, **kwargs: Any) -> Any:
            seen.update(kwargs)
            return _record("create", "completed")

    class _Canon:
        async def get_vlan(self, *_a: Any, **_k: Any) -> Any:
            return SimpleNamespace(id=failed.resource_id)

    class _Roles:
        async def get_role_map(self, *_a: Any, **_k: Any) -> Any:
            return SimpleNamespace(assignments=[])

    await api.retry_distribution(uuid4(), USER, _Retrying(failed), canon=_Canon(), roles=_Roles())
    assert seen["retries"] is failed


# a RouterOS limb VLAN is a bridge entry or an L3 interface,
# and its undo took only the tag: with the entry gone it deleted an independent L3
# interface carrying the same tag.
ROUTEROS = SimpleNamespace(id=uuid4(), vendor="mikrotik", host="192.0.2.7", port=443)


def _routeros_made(**extra: Any) -> dict[str, Any]:
    return {
        "tier": 3,
        "device_id": str(ROUTEROS.id),
        "action": "create_vlan",
        "params": {"vlan_id": 40},
        "status": "success",
        "created": True,
        "device_identity": "mikrotik|192.0.2.7|443",
        **extra,
    }


ENTRY = {"id": "*9", "bridge": "bridge1"}
IFACE = {"id": "*3", "parent": "ether2"}


@pytest.mark.parametrize(
    ("made", "step"),
    [
        (
            {"made": "bridge_vlan", "entry": ENTRY},
            (
                3,
                "delete_vlan",
                {"vlan_id": 40, "bridge_only": True, "bridge": "bridge1", "entry_id": "*9"},
            ),
        ),
        (
            {"made": "vlan_interface", "entry": IFACE},
            (4, "delete_vlan_interface", {"vlan_id": 40, "iface_id": "*3", "parent": "ether2"}),
        ),
    ],
)
def test_a_routeros_limb_vlan_is_undone_as_what_it_was_made(adapter, made, step) -> None:
    plan = DistributionService._build_undo_plan([_routeros_made(**made)], {ROUTEROS.id: ROUTEROS})

    assert [(s["tier"], s["action"], s["params"]) for s in plan["steps"][1:-1]] == [step]
    assert plan["kept"] == []


def test_a_routeros_limb_vlan_recorded_without_what_it_made_is_kept(adapter) -> None:
    plan = DistributionService._build_undo_plan([_routeros_made()], {ROUTEROS.id: ROUTEROS})

    assert plan["steps"] == []
    assert "bridge VLAN or a VLAN interface" in plan["kept"][0]["reason"]


# the undo removed the one bridge entry carrying the tag on
# any bridge, not the entry it made; and its key took a bridge entry and an L3
# interface with the same tag (made by two runs of a retry chain) as one removal.


def test_a_routeros_bridge_vlan_recorded_without_its_entry_is_kept(adapter) -> None:
    plan = DistributionService._build_undo_plan(
        [_routeros_made(made="bridge_vlan")], {ROUTEROS.id: ROUTEROS}
    )

    assert plan["steps"] == []
    # The router's answer named no usable id (the run itself recorded ``made``).
    assert "did not name the bridge VLAN entry" in plan["kept"][0]["reason"]


def test_a_bridge_entry_and_an_interface_with_one_tag_are_two_removals(adapter) -> None:
    plan = DistributionService._build_undo_plan(
        [
            _routeros_made(made="vlan_interface", entry=IFACE),
            _routeros_made(made="bridge_vlan", entry=ENTRY),
        ],
        {ROUTEROS.id: ROUTEROS},
    )

    assert sorted(s["action"] for s in plan["steps"][1:-1]) == [
        "delete_vlan",
        "delete_vlan_interface",
    ]


def test_an_interface_and_an_entry_recorded_without_its_id_are_told_apart(adapter) -> None:
    """The interface's removal does not stand in for an older bridge entry with the
    same tag: that one is listed as kept, with what to do on the router."""
    plan = DistributionService._build_undo_plan(
        [_routeros_made(made="vlan_interface", entry=IFACE), _routeros_made(made="bridge_vlan")],
        {ROUTEROS.id: ROUTEROS},
    )

    assert [s["action"] for s in plan["steps"][1:-1]] == ["delete_vlan_interface"]
    assert ["did not name the bridge VLAN entry" in k["reason"] for k in plan["kept"]] == [True]


def test_two_bridge_entries_with_one_tag_are_two_removals(adapter) -> None:
    plan = DistributionService._build_undo_plan(
        [
            _routeros_made(made="bridge_vlan", entry={"id": "*5", "bridge": "bridge1"}),
            _routeros_made(made="bridge_vlan", entry=ENTRY),
        ],
        {ROUTEROS.id: ROUTEROS},
    )

    assert [s["params"]["entry_id"] for s in plan["steps"][1:-1]] == ["*5", "*9"]


# the L3 interface's undo still went by its tag; with the
# interface it made replaced by another carrying the tag, the undo removed the
# replacement and its addresses.


def test_a_routeros_vlan_interface_recorded_without_its_id_is_kept(adapter) -> None:
    plan = DistributionService._build_undo_plan(
        [_routeros_made(made="vlan_interface")], {ROUTEROS.id: ROUTEROS}
    )

    assert plan["steps"] == []
    assert "did not name the VLAN interface" in plan["kept"][0]["reason"]


def test_two_interfaces_with_one_tag_are_two_removals(adapter) -> None:
    plan = DistributionService._build_undo_plan(
        [
            _routeros_made(made="vlan_interface", entry={"id": "*1", "parent": "ether2"}),
            _routeros_made(made="vlan_interface", entry=IFACE),
        ],
        {ROUTEROS.id: ROUTEROS},
    )

    assert [s["params"]["iface_id"] for s in plan["steps"][1:-1]] == ["*1", "*3"]


# a RouterOS brain's VLAN interface was undone by its
# tag alone: with it replaced, the undo removed the replacement and its addresses.


def test_a_routeros_brain_interface_is_undone_by_its_id_and_parent(adapter) -> None:
    made = _routeros_made(
        tier=1, action="create_vlan_interface", made="vlan_interface", entry=IFACE
    )
    plan = DistributionService._build_undo_plan([made], {ROUTEROS.id: ROUTEROS})

    assert [(s["action"], s["params"]) for s in plan["steps"][1:-1]] == [
        ("delete_vlan_interface", {"vlan_id": 40, "iface_id": "*3", "parent": "ether2"})
    ]
    assert plan["kept"] == []


def test_a_routeros_brain_interface_recorded_without_its_id_is_kept(adapter) -> None:
    # A run from before ``made`` was recorded, and one whose answer named no usable id.
    for made, said in (
        ({}, "recorded which VLAN interface"),
        ({"made": "vlan_interface"}, "did not name the VLAN interface"),
    ):
        step = _routeros_made(tier=1, action="create_vlan_interface", **made)
        plan = DistributionService._build_undo_plan([step], {ROUTEROS.id: ROUTEROS})

        assert plan["steps"] == []
        assert said in plan["kept"][0]["reason"]


@pytest.mark.parametrize("made", ["bridge_vlan", "vlan_interface"])
def test_a_routeros_entry_id_with_space_around_it_is_kept_for_the_operator(made) -> None:
    """an id recorded as ``*B `` names no row of the
    router's listing, and the undo took the entry for gone. Such an id is no entry
    the undo can name: the step is kept for the operator."""
    from app.modules.gateway.services.distribution_service import _MADE_AT, _made_entry

    at_id, at_where = _MADE_AT[made]

    def answer(row_id: str) -> object:
        return SimpleNamespace(data={"made": made, at_id: row_id, at_where: "bridge1"})

    assert _made_entry(answer("*B")) == {"id": "*B", at_where: "bridge1"}
    for padded in ("*B ", " *B", "*B\n"):
        assert _made_entry(answer(padded)) is None


def test_an_opnsense_vlan_recorded_without_the_item_it_made_is_kept(adapter) -> None:
    """by its tag, the undo resolved the VLAN on
    the parent the gateway was set to by then, and deleted one that was there before.
    One recorded without the item its create made is kept, for the operator."""
    old = _made("create_vlan", {"vlan_id": 40})
    del old["item"]

    plan = DistributionService._build_undo_plan([old], {GW.id: GW})

    assert plan["steps"] == []
    assert "which VLAN it made on this firewall" in plan["kept"][0]["reason"]


PF = SimpleNamespace(id=uuid4(), vendor="pfsense", host="192.0.2.2", port=443)


def _pf_made(action: str, **extra: Any) -> dict[str, Any]:
    return {
        "tier": 1 if action == "create_vlan" else 4,
        "device_id": str(PF.id),
        "action": action,
        "params": {"vlan_id": 40},
        "status": "success",
        "created": True,
        "device_identity": "pfsense|192.0.2.2|443",
        "item": {"parent": "igb0", "descr": "iot", "interface_id": "opt4"},
        **extra,
    }


def test_a_pfsense_vlan_is_undone_on_the_parent_it_was_made_on(adapter) -> None:
    """by the tag alone, a pfSense undo took
    the VLAN with the tag on another parent once the one it made was gone."""
    plan = DistributionService._build_undo_plan(
        [_pf_made("create_vlan_interface"), _pf_made("create_vlan")], {PF.id: PF}
    )
    made = {"vlan_id": 40, "parent_if": "igb0", "descr": "iot", "assigned_as": "opt4"}
    assert [(s["action"], s.get("params")) for s in plan["steps"]][1:3] == [
        ("delete_vlan_interface", made),
        ("delete_vlan", made),
    ]
    assert plan["kept"] == []


def test_a_pfsense_vlan_recorded_without_its_parent_is_kept(adapter) -> None:
    old = _pf_made("create_vlan")
    del old["item"]

    plan = DistributionService._build_undo_plan([old], {PF.id: PF})

    assert plan["steps"] == []
    assert "which parent interface it made this VLAN on" in plan["kept"][0]["reason"]


def test_a_create_records_the_pfsense_parent_it_made_the_vlan_on() -> None:
    from app.modules.gateway.services.distribution_service import _made_item

    # without the VLAN's own description an undo
    # would skip that check; its interface's ("Guest_WiFi") is not the VLAN's.
    made = SimpleNamespace(data={"vlan_id": 40, "parent": "igb0", "descr": "Guest_WiFi"})
    assert _made_item(made) is None
    full = {
        "parent": "igb0",
        "descr": "Guest_WiFi",
        "vlan_descr": "Guest WiFi",
        "interface_id": "opt4",
        "vlan_if": "igb0.40",
    }
    assert _made_item(SimpleNamespace(data=full)) == {
        "parent": "igb0",
        "descr": "Guest WiFi",
        "interface_id": "opt4",
    }
    # The create always assigns: an answer without the id leaves it unknown,
    # and the undo is kept.
    assert _made_item(SimpleNamespace(data={**full, "interface_id": None})) is None
    assert _made_item(SimpleNamespace(data={**full, "interface_id": ""})) is None
    assert _made_item(SimpleNamespace(data={**full, "interface_id": " opt4"})) is None
    assert _made_item(SimpleNamespace(data={"vlan_id": 40, "parent": " igb0"})) is None
    assert _made_item(SimpleNamespace(data={"vlan_id": 40})) is None


def test_a_pfsense_vlan_recorded_with_no_assignment_is_kept(adapter) -> None:
    """a record saved with interface_id "" passed an
    unassigned replacement; whatever recorded it, it is no evidence."""
    step = _pf_made("create_vlan", item={"parent": "igb0", "descr": "iot", "interface_id": ""})

    plan = DistributionService._build_undo_plan([step], {PF.id: PF})

    assert plan["steps"] == []
    assert "which parent interface" in plan["kept"][0]["reason"]


def _pf_scope(**extra: Any) -> dict[str, Any]:
    return {
        "tier": 3,
        "device_id": str(PF.id),
        "action": "create_dhcp_scope",
        "params": {"interface": "vlan40", "range_start": "10.40.0.10"},
        "status": "success",
        "created": True,
        "device_identity": "pfsense|192.0.2.2|443",
        "scope": {
            "server": "opt4",
            "range": "10.40.0.10-10.40.0.99",
            "real_if": "igb0.40",
            "vlan_descr": "iot",
        },
        **extra,
    }


def test_a_pfsense_dhcp_scope_is_undone_on_the_server_it_set(adapter) -> None:
    """by vlanN the undo resolved the tag again."""
    adapter.methods.add("delete_dhcp_scope")

    plan = DistributionService._build_undo_plan([_pf_scope()], {PF.id: PF})

    assert [(s["action"], s.get("params")) for s in plan["steps"]][1:2] == [
        (
            "delete_dhcp_scope",
            {
                "interface": "vlan40",
                "server": "opt4",
                "range": "10.40.0.10-10.40.0.99",
                "real_if": "igb0.40",
                "vlan_descr": "iot",
            },
        )
    ]


def test_a_pfsense_dhcp_scope_recorded_without_its_server_is_kept(adapter) -> None:
    adapter.methods.add("delete_dhcp_scope")
    old = _pf_scope()
    del old["scope"]

    plan = DistributionService._build_undo_plan([old], {PF.id: PF})

    assert plan["steps"] == []
    assert "which DHCP server it set" in plan["kept"][0]["reason"]


def test_an_openwrt_dhcp_scope_is_undone_with_the_range_it_set(adapter) -> None:
    """E1608: the undo named the interface alone, so a range changed by hand on the router
    was removed with nothing said. A VLAN without a range got the router's usual one: the
    record has none, and its undo took whatever was there (review of 12-29, L5)."""
    adapter.methods.add("delete_dhcp_scope")
    router = SimpleNamespace(id=uuid4(), vendor="openwrt", host="192.0.2.3", port=443)
    asked = {
        "interface": "vlan40",
        "range_start": "198.51.100.100",
        "range_end": "198.51.100.149",
        "subnet": "198.51.100.0/24",
    }

    def params(recorded: dict[str, Any]) -> dict[str, Any]:
        step = _made(
            "create_dhcp_scope",
            recorded,
            device_id=str(router.id),
            device_identity="openwrt|192.0.2.3|443",
        )
        plan = DistributionService._build_undo_plan([step], {router.id: router})
        assert plan["kept"] == []
        [undo] = [s for s in plan["steps"] if s["action"] == "delete_dhcp_scope"]
        assert undo["undo_key"] == f"{router.id}:delete_dhcp_scope:vlan40"
        return undo["params"]

    assert params(asked) == {
        "interface": "vlan40",
        "range": "198.51.100.100-198.51.100.149",
        "subnet": "198.51.100.0/24",
    }
    usual = {**asked, "range_start": None, "range_end": None}
    assert params(usual) == {"interface": "vlan40", "range": "-", "subnet": "198.51.100.0/24"}


def test_a_dhcp_create_records_the_server_and_range_it_set() -> None:
    from app.modules.gateway.services.distribution_service import _made_scope

    data = {
        "interface": "opt4",
        "real_if": "igb0.4",
        "vlan_descr": "",
        "range": "10.4.0.2-10.4.0.9",
    }
    assert _made_scope(SimpleNamespace(data=data)) == {
        "server": "opt4",
        "range": "10.4.0.2-10.4.0.9",
        "real_if": "igb0.4",
        "vlan_descr": "",
    }
    assert _made_scope(SimpleNamespace(data={**data, "vlan_descr": None})) is None
    assert _made_scope(SimpleNamespace(data={"interface": "opt4"})) is None
    assert _made_scope(SimpleNamespace(data={**data, "interface": " opt4"})) is None
    assert _made_scope(SimpleNamespace(data={**data, "real_if": None})) is None
    # a range pfSense never answers is not kept.
    assert _made_scope(SimpleNamespace(data={**data, "range": "10.4.0.2 - 10.4.0.9"})) is None


def test_a_create_records_the_opnsense_item_it_made() -> None:
    from app.modules.gateway.services.distribution_service import _made_item

    made = SimpleNamespace(data={"uuid": "u1", "tag": 40, "parent": "igb0", "device": "vlan01"})
    assert _made_item(made) == {"uuid": "u1", "parent": "igb0"}
    assert _made_item(SimpleNamespace(data={"uuid": " u1", "parent": "igb0"})) is None
    assert _made_item(SimpleNamespace(data={"uuid": "u1"})) is None
    assert (
        _made_item(SimpleNamespace(data={"made": "bridge_vlan", "uuid": "u1", "parent": "b"}))
        is None
    )


def test_a_create_whose_outcome_was_unknown_is_kept_for_the_operator(adapter) -> None:
    """12-17 evening logic review (Medium): a RouterOS add answered with an id it could
    not use left its outcome unknown. Once the operator discarded that change the undo
    skipped the step, and the run read rolled back while the VLAN stayed."""
    unknown = _made(
        "create_vlan",
        {"vlan_id": 40},
        status="failed",
        error=f"outcome unknown: AdapterOutcomeUnknownError; {ds.UNRESOLVED_HINT}",
    )

    plan = DistributionService._build_undo_plan([unknown], {GW.id: GW})

    assert plan["steps"] == []
    assert [k["action"] for k in plan["kept"]] == ["create_vlan"]
    assert "outcome was left unknown" in plan["kept"][0]["reason"]
    assert plan["kept"][0]["reason"] not in ds._KEPT_ON_PURPOSE


def test_a_run_with_an_unknown_create_left_does_not_read_rolled_back() -> None:
    undo = SimpleNamespace(
        status=ds.DistributionStatus.COMPLETED,
        step_results=[],
        plan={
            "kept": [{"tier": 3, "device_id": "g", "action": "create_vlan", "reason": "unknown"}]
        },
    )
    run = SimpleNamespace(status=ds.DistributionStatus.FAILED, rollback_executed=False)

    DistributionService._close_removal(undo, [run])  # type: ignore[arg-type]

    assert run.rollback_executed is True
    assert run.status == ds.DistributionStatus.FAILED


def test_a_removal_step_that_left_networks_in_place_does_not_read_rolled_back() -> None:
    """A MikroTik scope removal kept networks it could not tell from another segment's
    (the address on its interface disabled since): the step completed with the reason,
    and the run read rolled back with its own network still on the router."""
    left = {
        "tier": 3,
        "device_id": "g",
        "action": "delete_dhcp_scope",
        "status": "success",
        "reason": "the DHCP networks named for vlan40 (*N1) were left alone",
    }
    undo = SimpleNamespace(status=ds.DistributionStatus.COMPLETED, step_results=[left], plan={})
    run = SimpleNamespace(status=ds.DistributionStatus.COMPLETED, rollback_executed=False)

    DistributionService._close_removal(undo, [run])  # type: ignore[arg-type]

    assert run.rollback_executed is True
    assert run.status == ds.DistributionStatus.COMPLETED
    assert undo.step_results == [left]


def test_a_removal_whose_steps_left_nothing_reads_rolled_back() -> None:
    done = {"tier": 3, "device_id": "g", "action": "delete_dhcp_scope", "status": "success"}
    undo = SimpleNamespace(status=ds.DistributionStatus.COMPLETED, step_results=[done], plan={})
    run = SimpleNamespace(status=ds.DistributionStatus.COMPLETED, rollback_executed=False)

    DistributionService._close_removal(undo, [run])  # type: ignore[arg-type]

    assert run.status == ds.DistributionStatus.ROLLED_BACK


_LEFT_REASON = "the DHCP networks named for vlan40 (*N1) were left alone"


def test_a_removal_carries_what_it_and_the_removals_it_retried_left() -> None:
    first = SimpleNamespace(
        plan={},
        step_results=[
            {
                "device_id": "g",
                "action": "delete_dhcp_scope",
                "status": "success",
                "undo_key": "k1",
                "reason": _LEFT_REASON,
            },
            {"device_id": "g", "action": "delete_vlan", "status": "failed"},
            {"device_id": "g", "action": "delete_alias", "status": "success"},
        ],
    )
    carried = ds._carried_left(first)  # type: ignore[arg-type]
    assert carried == [{"device_id": "g", "action": "delete_dhcp_scope", "reason": _LEFT_REASON}]

    # A retry of a retry keeps the first attempt's, with its own.
    second = SimpleNamespace(
        plan={"carried_left_in_place": carried},
        step_results=[{"device_id": "h", "action": "delete_vlan", "status": "failed"}],
    )
    assert ds._carried_left(second) == carried  # type: ignore[arg-type]


def test_a_removal_carrying_what_an_earlier_attempt_left_does_not_read_rolled_back() -> None:
    carried = [{"device_id": "g", "action": "delete_dhcp_scope", "reason": _LEFT_REASON}]
    done = {"tier": 3, "device_id": "g", "action": "delete_vlan", "status": "success"}
    undo = SimpleNamespace(
        status=ds.DistributionStatus.COMPLETED,
        step_results=[done],
        plan={"carried_left_in_place": carried},
    )
    run = SimpleNamespace(status=ds.DistributionStatus.COMPLETED, rollback_executed=False)

    DistributionService._close_removal(undo, [run])  # type: ignore[arg-type]

    assert run.rollback_executed is True
    assert run.status == ds.DistributionStatus.COMPLETED


async def test_a_retried_removal_keeps_what_the_attempt_it_retries_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A DHCP delete that left the distribution's network in place succeeded; the VLAN
    delete after it failed. The retry skips the DHCP delete, runs the VLAN delete, and
    completed: the distribution read rolled back with its network on the router, since
    the retry's own steps named nothing left."""
    import contextlib

    original = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        resource_type="vlan",
        resource_id=uuid4(),
        status=ds.DistributionStatus.COMPLETED,
        rollback_executed=True,
        plan={},
        step_results=[],
    )
    failed = SimpleNamespace(
        id=uuid4(),
        plan={"rolls_back": str(original.id)},
        step_results=[
            {
                "tier": 2,
                "device_id": "g",
                "action": "delete_dhcp_scope",
                "status": "success",
                "undo_key": "k1",
                "reason": _LEFT_REASON,
            },
            {"tier": 3, "device_id": "g", "action": "delete_vlan", "status": "failed"},
        ],
    )
    svc = DistributionService.__new__(DistributionService)

    async def _flush() -> None:
        return None

    svc.db = SimpleNamespace(flush=_flush)  # type: ignore[assignment]

    async def _chain(_record: Any) -> list[Any]:
        return [original]

    async def _gateways(_results: Any, **_kwargs: Any) -> dict[Any, Any]:
        return {}

    def _undo_plan(_results: Any, _gws: Any, removed: frozenset[str]) -> dict[str, Any]:
        assert removed == frozenset({"k1"})
        return {"steps": [{"tier": 3, "device_id": "g", "action": "delete_vlan"}], "kept": []}

    @contextlib.asynccontextmanager
    async def _lock(_site: Any, _undo: Any) -> Any:
        yield

    async def _committed(record_id: Any, **fields: Any) -> Any:
        return SimpleNamespace(id=record_id, step_results=[], **fields)

    async def _execute(undo: Any, *_args: Any, **_kwargs: Any) -> None:
        undo.status = ds.DistributionStatus.COMPLETED
        undo.step_results = [
            {"tier": 3, "device_id": "g", "action": "delete_vlan", "status": "success"}
        ]

    async def _publish(_record: Any) -> None:
        return None

    monkeypatch.setattr(svc, "_whole_retry_chain", _chain)
    monkeypatch.setattr(svc, "_preload_gateways", _gateways)
    monkeypatch.setattr(svc, "_build_undo_plan", _undo_plan)
    monkeypatch.setattr(svc, "_site_lock", _lock)
    monkeypatch.setattr(svc, "_committed_record", _committed)
    monkeypatch.setattr(svc, "_execute_plan", _execute)
    monkeypatch.setattr(svc, "_publish_lifecycle", _publish)

    undo = await svc._run_undo(original, frozenset({"k1"}), None, retries=failed)  # type: ignore[arg-type]

    assert undo.status == ds.DistributionStatus.COMPLETED
    assert original.status == ds.DistributionStatus.COMPLETED
    assert undo.plan["carried_left_in_place"] == [
        {"device_id": "g", "action": "delete_dhcp_scope", "reason": _LEFT_REASON}
    ]


async def test_the_list_says_which_runs_were_rolled_back() -> None:
    """A run whose rollback left something in place stays "completed": the list offered
    to roll it back once more."""
    runs = [_record("create", "completed"), _record("create", "completed")]
    runs[0].rollback_executed = True
    svc = SimpleNamespace(list_distributions=AsyncMock(return_value=(runs, 2)))
    user = SimpleNamespace(organization_id=uuid4())

    page = await api.list_distributions(user, svc, None, 50, 0)  # type: ignore[arg-type]

    assert [item.rollback_executed for item in page.items] == [True, False]
