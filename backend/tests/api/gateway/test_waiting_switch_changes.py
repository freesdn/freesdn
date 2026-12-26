# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What waits for an Omada switch is listed, also a change nobody can apply any more.

The settings of the former page Advanced Switching are gone: no tested controller has them
(E1418). The list that page shared with Pending Changes is the only one that shows a waiting
port change, and the only way to discard a change stored for one of those settings.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

import app.core.runtime_flags as rf
from app.api.v1.endpoints.adapter_omada_switch_advanced import list_pending_switch_advanced
from app.api.v1.endpoints.adapter_omada_vpn import apply_change, discard_change
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.schemas.gateway_vpn import ApplyPendingChangeRequest
from tests.account_helpers import account


@pytest_asyncio.fixture
async def waiting(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    org = Organization(name="switches", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="omada", host="192.0.2.9", port=8043
    )
    db_session.add(ctrl)
    await db_session.flush()
    rows = {
        feature: AdapterPendingChange(
            organization_id=org.id,
            controller_id=ctrl.id,
            site_id=site.id,
            feature=feature,
            operation="update",
            target_id="aa:bb:cc:00:00:01",
            payload={"mac": "aa:bb:cc:00:00:01", "config": {"enabled": True}},
            status="pending",
        )
        for feature in ("switch.port.poe", "switch.sflow", "network.vlan")
    }
    db_session.add_all(rows.values())
    await db_session.commit()
    person = await account(db_session, org, role="admin")
    user = CurrentUser(
        person, permissions=list(DEFAULT_ROLE_PERMISSIONS["admin"]), accessible_site_ids=set()
    )
    return SimpleNamespace(site=site, ctrl=ctrl, rows=rows, user=user)


async def _listed(db_session: Any, waiting: Any) -> set[str]:
    changes = await list_pending_switch_advanced(
        waiting.ctrl.id,
        waiting.site.id,
        user=waiting.user,
        session=db_session,
        status_filter="pending",
        limit=200,
    )
    return {change.feature for change in changes}


async def test_what_waits_for_a_switch_is_listed(db_session: Any, waiting: Any) -> None:
    assert await _listed(db_session, waiting) == {"switch.port.poe", "switch.sflow"}


async def test_a_change_of_a_removed_setting_can_only_be_discarded(
    db_session: Any, waiting: Any
) -> None:
    """E1418: it is refused before anything is sent, stays as it was, and can be discarded."""
    row = waiting.rows["switch.sflow"]
    with pytest.raises(HTTPException) as refused:
        await apply_change(
            row.id,
            ApplyPendingChangeRequest(force=True, confirmed=True),
            user=waiting.user,
            session=db_session,
        )
    assert refused.value.status_code == 409
    assert "Nothing was sent. Discard this change." in str(refused.value.detail)
    await db_session.refresh(row)
    assert row.status == "pending"

    await discard_change(row.id, user=waiting.user, session=db_session, force=False)

    await db_session.refresh(row)
    assert row.status == "discarded"
    assert await _listed(db_session, waiting) == {"switch.port.poe"}
