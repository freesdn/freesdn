# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A site's pending changes are not hidden by another site's (G16; E1167).

The list took the controller's newest changes up to its limit, then kept the asked
site's: with a hundred newer changes on another site of the controller, a site's own
waiting change read as none, and the pending-changes page showed an empty inbox. The
site is now in the query, before the limit. The firewall's and the profiles' lists had the
same form (E1167).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.api.v1.endpoints import (
    adapter_omada_firewall,
    adapter_omada_firmware,
    adapter_omada_profiles,
)

CONTROLLER = uuid4()
HERE, ELSEWHERE = uuid4(), uuid4()
LISTS = [
    (adapter_omada_firmware, "list_pending_changes"),
    (adapter_omada_firewall, "list_pending_firewall_changes"),
    (adapter_omada_profiles, "list_pending_profile_changes"),
]


@pytest.fixture
def staged(monkeypatch: pytest.MonkeyPatch) -> list[SimpleNamespace]:
    """The controller's pending changes, newest first, and a listing that narrows and
    limits them as the staging service's query does."""
    rows = [SimpleNamespace(id=f"other-{i}", site_id=ELSEWHERE) for i in range(3)] + [
        SimpleNamespace(id="ours", site_id=HERE)  # the oldest
    ]

    async def _list_pending(
        _self: Any, *, site_id: UUID | None = None, limit: int = 200, **_kw: Any
    ) -> list[SimpleNamespace]:
        return [r for r in rows if site_id is None or r.site_id == site_id][:limit]

    for page, _name in LISTS:
        monkeypatch.setattr(page.AdapterStagingService, "list_pending", _list_pending)
        monkeypatch.setattr(page.PendingChangeResponse, "from_model", staticmethod(lambda c: c))
    monkeypatch.setattr(adapter_omada_firewall, "assert_can_access_site", lambda *_a, **_kw: None)
    return rows


@pytest.mark.parametrize(("page", "name"), LISTS, ids=["firmware", "firewall", "profiles"])
async def test_a_sites_change_is_listed_past_newer_ones_of_another_site(
    staged, page: Any, name: str
) -> None:
    """G16 and E1167."""
    listed = await getattr(page, name)(
        CONTROLLER,
        HERE,
        user=SimpleNamespace(organization_id=uuid4()),
        session=None,  # type: ignore[arg-type]
        status_filter="pending",
        limit=3,
    )

    assert [c.id for c in listed] == ["ours"]
