# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A push its own group undid again does not count as hardware the side reached.

A tunnel's teardown reads, from the staging ledger, the hardware each side's pushes
may have reached. When one side of a pushed pair failed, the group undid the other
side's push (a ``.compensate`` row naming the member it ``undoes``); that push's own
row stays ``applied``. Counted as reached, it refused the teardown after the gateway's
address changed, until someone reconciled it (gate 10, tracked Medium). An undo that
applied takes its push out; one whose outcome is unknown, or that failed, does not.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio

from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.vpn_orchestration import VPNOrchestrationService

PUSH = "direct.vpn.s2s.push"
SIDE_A = {"side": "a", "destination": "aa:bb"}
SIDE_B = {"side": "b", "destination": "cc:dd"}


@pytest_asyncio.fixture
async def scope(db_session):
    org = Organization(name="undone-push", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="opnsense", host="127.0.0.1", port=443
    )
    db_session.add(ctrl)
    await db_session.commit()
    return SimpleNamespace(org=org, site=site, ctrl=ctrl, tunnel=SimpleNamespace(id=uuid4()))


def _row(scope, feature: str, status: str, payload: dict, group_id=None, answer=None):
    return AdapterPendingChange(
        organization_id=scope.org.id,
        site_id=scope.site.id,
        controller_id=scope.ctrl.id,
        feature=feature,
        operation="update",
        target_id=str(scope.tunnel.id),
        payload=payload,
        status=status,
        group_id=group_id,
        applied_response=answer,
    )


async def _reached(db_session, scope) -> dict:
    await db_session.commit()
    return await VPNOrchestrationService(db_session)._ledger_destinations(scope.tunnel)


@pytest.mark.parametrize(
    "feature", ["direct.vpn.s2s.push", "direct.vpn.s2s.wireguard"], ids=["openvpn", "wireguard"]
)
async def test_a_push_its_group_undid_is_not_reached(db_session, scope, feature) -> None:
    group = uuid4()
    db_session.add_all(
        [
            _row(scope, feature, "applied", {"side": "a", "destination": "aa:bb"}, group),
            _row(
                scope,
                feature + ".compensate",
                "applied",
                {"undoes": "Side a", "destination": "aa:bb"},
                group,
            ),
        ]
    )

    assert await _reached(db_session, scope) == {}


@pytest.mark.parametrize("undo_status", ["reconciliation_required", "failed", "pending"])
async def test_an_undo_not_applied_leaves_the_push_reached(db_session, scope, undo_status) -> None:
    group = uuid4()
    db_session.add_all(
        [
            _row(scope, PUSH, "applied", SIDE_A, group),
            _row(
                scope,
                "direct.vpn.s2s.push.compensate",
                undo_status,
                {"undoes": "Side a", "destination": "aa:bb"},
                group,
            ),
        ]
    )

    assert await _reached(db_session, scope) == {"a": {"aa:bb"}}


async def test_an_undo_of_the_other_side_or_another_group_leaves_it(db_session, scope) -> None:
    group, other = uuid4(), uuid4()
    db_session.add_all(
        [
            _row(scope, PUSH, "applied", SIDE_A, group),
            _row(scope, PUSH, "applied", SIDE_B, other),
            _row(
                scope,
                "direct.vpn.s2s.push.compensate",
                "applied",
                {"undoes": "Side b", "destination": "aa:bb"},
                group,
            ),
            _row(
                scope,
                "direct.vpn.s2s.push.compensate",
                "applied",
                {"undoes": "Side a", "destination": "aa:bb"},
                other,
            ),
        ]
    )

    reached = await _reached(db_session, scope)

    assert reached == {"a": {"aa:bb"}, "b": {"cc:dd"}}


def _undone(scope, feature: str, group, answer: dict, config: dict) -> list:
    """A push of side a that recorded ``answer``, and its group's undo, applied."""
    return [
        _row(scope, feature, "applied", {**SIDE_A, "config": config}, group, answer),
        _row(
            scope,
            feature + ".compensate",
            "applied",
            {"undoes": "Side a", "destination": "aa:bb"},
            group,
        ),
    ]


async def test_an_undone_openvpn_push_names_no_instance(db_session, scope) -> None:
    """12-17 evening logic review (High): the undone push's uuid still went to the
    side's removal, which deletes an instance by its uuid alone, on the gateway that
    replaced the one it was made on."""
    answer = {"data": {"uuid": "6f0e3a52-0d7c-4c8e-9a51-1f2b3c4d5e6f"}}
    db_session.add_all(_undone(scope, PUSH, uuid4(), answer, {"vpn_type": "openvpn"}))
    await db_session.commit()

    made = await VPNOrchestrationService(db_session)._ledger_made(scope.tunnel)

    assert made == ({}, set(), set())


async def test_an_undone_wireguard_push_with_one_id_leaves_its_side_whole(
    db_session, scope
) -> None:
    """12-17 evening logic review (High): an undone WireGuard push that recorded one id
    of two counted as a side part named, which refuses its teardown for good."""
    answer = {"data": {"server": "s-1"}}
    feature = "direct.vpn.s2s.wireguard"
    db_session.add_all(_undone(scope, feature, uuid4(), answer, {"vpn_type": "wireguard"}))
    await db_session.commit()

    made = await VPNOrchestrationService(db_session)._ledger_wireguard_made(scope.tunnel)

    assert made == ({}, set())
