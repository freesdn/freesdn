# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1491: what the gateway pages refuse is answered as a refusal, not as a server error."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.modules.gateway.api import canonical_api, role_map_api
from app.modules.gateway.schemas import DHCPScopeCreate, SiteRoleMapUpdate
from app.modules.gateway.services.canonical_service import CanonicalService
from app.modules.gateway.services.role_map_service import RoleMapService
from tests.modules.test_gateway_import_wizard import _admin, _site


@pytest.mark.parametrize("wrong", ["twice", "removed", "unknown"])
async def test_a_role_map_with_a_wrong_device_is_refused_with_the_reason(
    db_session, wrong: str
) -> None:
    org, site, [gw] = await _site(db_session, "mikrotik")
    if wrong == "removed":
        gw.deleted_at = datetime.now(UTC)
        await db_session.flush()
    device = uuid4() if wrong == "unknown" else gw.id
    rows = [{"gateway_id": device, "device_type": "gateway", "role": "limb"}]
    body = SiteRoleMapUpdate(assignments=rows * (2 if wrong == "twice" else 1))

    with pytest.raises(HTTPException) as refused:
        await role_map_api.upsert_role_map(
            site.id, body, current_user=_admin(org.id), svc=RoleMapService(db_session)
        )

    assert refused.value.status_code == 422
    reason = "Duplicate device" if wrong == "twice" else "not found"
    assert reason in str(refused.value.detail) and str(device) in str(refused.value.detail)


async def test_a_dhcp_scope_for_a_vlan_that_is_not_there_is_a_404(db_session) -> None:
    org, _site_row, _gws = await _site(db_session)
    body = DHCPScopeCreate(
        vlan_id=uuid4(),
        range_start="192.0.2.100",
        range_end="192.0.2.150",
        subnet_mask="255.255.255.0",
        gateway="192.0.2.1",
    )
    with pytest.raises(HTTPException) as refused:
        await canonical_api.create_dhcp_scope(
            body, current_user=_admin(org.id), svc=CanonicalService(db_session)
        )
    assert (refused.value.status_code, refused.value.detail) == (404, "VLAN not found")
