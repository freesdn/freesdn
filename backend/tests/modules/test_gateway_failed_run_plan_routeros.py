# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The plan a failed distribution keeps names the RouterOS step an undo would run.

A RouterOS limb's VLAN is a bridge VLAN entry or an L3 VLAN interface, and the undo
removes what the create's answer said it made, by its id. The plan a failed run keeps
(``rollback_plan``, shown to the operator) inverted every limb create to ``delete_vlan``
by the tag: for an L3 interface it named a step the undo never runs, and for a bridge
entry it left out the entry it would remove (gate 10, tracked Medium). Both plans now
take the step from the same place (``_routeros_undo``).
"""

from __future__ import annotations

from uuid import uuid4

from app.modules.gateway.services import distribution_service as ds

DEVICE = str(uuid4())


def _limb(**extra):
    return {
        "tier": 2,
        "device_id": DEVICE,
        "action": "create_vlan",
        "params": {"vlan_id": 40, "name": "iot"},
        **extra,
    }


def _plan(*steps):
    return ds.DistributionService._build_compensation_plan(list(steps), {})["steps"]


def test_an_l3_interface_a_limb_made_is_removed_as_one() -> None:
    (step,) = _plan(_limb(made="vlan_interface", entry={"id": "*1A", "parent": "ether2"}))

    assert step["action"] == "delete_vlan_interface"
    assert step["params"] == {"vlan_id": 40, "iface_id": "*1A", "parent": "ether2"}


def test_a_bridge_entry_a_limb_made_is_removed_by_its_id() -> None:
    (step,) = _plan(_limb(made="bridge_vlan", entry={"id": "*2B", "bridge": "bridge1"}))

    assert step["action"] == "delete_vlan"
    assert step["params"] == {
        "vlan_id": 40,
        "bridge_only": True,
        "bridge": "bridge1",
        "entry_id": "*2B",
    }


def test_an_answer_that_named_nothing_is_left_to_the_operator() -> None:
    (step,) = _plan(_limb(made="vlan_interface"))

    assert step["action"] == "manual_review"
    assert step["original_action"] == "create_vlan"


def test_another_vendor_s_limb_is_inverted_as_before() -> None:
    (step,) = _plan(_limb())

    assert step["action"] == "delete_vlan"
    assert step["params"] == {"vlan_id": 40, "name": "iot"}


def test_the_undo_and_the_kept_plan_take_the_routeros_step_from_one_place() -> None:
    assert ds._routeros_undo("vlan_interface", {"id": "*1", "parent": "ether2"}) == (
        "delete_vlan_interface",
        {"iface_id": "*1", "parent": "ether2"},
    )
    assert ds._routeros_undo("bridge_vlan", None) == (None, {})
    assert ds._routeros_undo(None, {"id": "*1"}) == (None, {})
