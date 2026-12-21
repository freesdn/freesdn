# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The overlay VPN applier's table covers every overlay op the Fabric stages.

The Fabric executor stages each ``overlay.*`` op as a create (``_execute_overlay_write``);
the applier acts on those eight. The irreversible Tailscale ``up`` and ``logout`` are not
Fabric ops and are refused when staged.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.modules.network.module import NetworkModule
from app.services import adapter_overlay_vpn
from app.services.adapter_overlay_vpn import OverlayVPNApplierService

FABRIC_OVERLAY = sorted(
    op.feature
    for op in NetworkModule().get_operations()
    if (op.feature or "").startswith("overlay.")
)


def _stage(feature: str, operation: str) -> object:
    svc = OverlayVPNApplierService.__new__(OverlayVPNApplierService)
    return svc.prepare_staged_change(
        feature=feature, operation=operation, payload={}, target_id=None
    )


def test_the_table_is_declared_and_holds_the_fabric_overlay_ops() -> None:
    assert OverlayVPNApplierService.STAGED_WRITES is adapter_overlay_vpn._APPLY
    assert len(FABRIC_OVERLAY) == 8
    assert sorted(f for f, _ in adapter_overlay_vpn._APPLY) == FABRIC_OVERLAY
    assert {op for _, op in adapter_overlay_vpn._APPLY} == {"create"}


@pytest.mark.parametrize("feature", FABRIC_OVERLAY)
def test_each_fabric_overlay_op_is_staged_as_the_executor_stages_it(feature: str) -> None:
    assert _stage(feature, "create") == ({}, None)


@pytest.mark.parametrize("feature", ["overlay.tailscale.up", "overlay.tailscale.logout"])
def test_the_irreversible_tailscale_ops_are_refused(feature: str) -> None:
    with pytest.raises(HTTPException) as exc:
        _stage(feature, "create")
    assert exc.value.status_code == 400
