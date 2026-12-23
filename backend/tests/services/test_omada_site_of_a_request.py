# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which Omada site a request for a FreeSDN site goes to (SORT E247).

With no site mapping the request went out with an empty site in its path
(``/sites//setting/...``). The controller answers such a path as one it does not serve, so
the page said the firmware has no such feature, and a staged change failed the same way.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_omada_bulk import GatewayBulkService
from app.services.adapter_omada_system import GatewaySystemService
from app.services.adapter_omada_vpn import GatewayVPNService

ORG, HOME, SIBLING = uuid4(), uuid4(), uuid4()


class _Client:
    """An Omada controller with the given sites, noting what it is asked."""

    def __init__(self, *sites: str) -> None:
        self.sites = [{"id": site, "name": site} for site in sites]
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    async def get_sites(self) -> list[dict[str, Any]]:
        return self.sites

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)

        async def _call(*args: Any, **_kwargs: Any) -> dict[str, Any]:
            self.calls.append((name, args))
            return {}

        return _call


def _service(cls: type, client: _Client, mappings: dict[str, str] | None = None) -> Any:
    svc = cls(AsyncMock())
    ctrl = SimpleNamespace(
        id=uuid4(),
        site_id=HOME,
        organization_id=ORG,
        controller_type="omada",
        site_mappings=mappings,
    )

    async def _site(_model: Any, site_id: UUID) -> Any:
        return SimpleNamespace(id=site_id, organization_id=ORG, deleted_at=None)

    svc.db.get = _site
    svc._get_controller = AsyncMock(return_value=ctrl)
    svc._get_client = AsyncMock(return_value=client)
    return svc


def _change(feature: str, operation: str, site_id: UUID | None = HOME, **fields: Any) -> Any:
    values = {"omada_site_id": None, "target_id": None, "payload": {}, **fields}
    return SimpleNamespace(
        controller_id=uuid4(),
        organization_id=ORG,
        site_id=site_id,
        feature=feature,
        operation=operation,
        **values,
    )


async def test_the_mapped_site_is_asked() -> None:
    client = _Client("om-1", "om-2")
    svc = _service(GatewaySystemService, client, {"om-2": str(HOME)})

    await svc.list_reboot_schedules(uuid4(), ORG, HOME)

    assert client.calls == [("list_reboot_schedules", ("om-2",))]


async def test_the_only_site_of_a_controller_needs_no_mapping() -> None:
    """E247: a controller with one site has nothing to choose from."""
    client = _Client("om-1")
    svc = _service(GatewaySystemService, client)

    await svc.list_reboot_schedules(uuid4(), ORG, HOME)
    change = _change("site.reboot_schedule", "create", payload={"name": "n"})
    await svc.build_applier(change)(change)

    assert client.calls == [
        ("list_reboot_schedules", ("om-1",)),
        ("create_reboot_schedule", ("om-1", {"name": "n"})),
    ]


@pytest.mark.parametrize(
    ("sites", "mappings", "asked"),
    [
        pytest.param(["om-1", "om-2"], None, HOME, id="two sites"),
        pytest.param(["om-1", "om-2"], {"om-1": str(SIBLING)}, HOME, id="the other is mapped"),
        pytest.param([], None, HOME, id="no site"),
        # The only Omada site is another FreeSDN site's: an operator of this one must
        # not read or change it.
        pytest.param(["om-1"], {"om-1": str(SIBLING)}, HOME, id="mapped to a sibling"),
        pytest.param(["om-1"], None, SIBLING, id="not the controller's own site"),
    ],
)
async def test_a_site_that_cannot_be_told_is_refused_with_the_way_out(
    sites: list[str], mappings: dict[str, str] | None, asked: UUID
) -> None:
    """E247: 409 with what to do, for a read and for a staged change; nothing is sent."""
    client = _Client(*sites)
    svc = _service(GatewayVPNService, client, mappings)
    change = _change("vpn.gre.tunnel", "delete", asked, target_id="t1")

    with pytest.raises(HTTPException) as read:
        await svc._resolve_site_context(uuid4(), ORG, asked)
    with pytest.raises(HTTPException) as applied:
        await svc.build_applier(change)(change)

    for refused in (read.value, applied.value):
        assert refused.status_code == 409
        assert "site mapping" in refused.detail and "/site-mappings" in refused.detail
    assert client.calls == []


async def test_a_change_staged_before_the_site_was_mapped_goes_to_the_mapped_site() -> None:
    """E247: mapping the site, as the refusal says, is enough; the change stays usable."""
    client = _Client("om-1", "om-2")
    svc = _service(GatewayVPNService, client, {"om-2": str(HOME)})
    change = _change("vpn.gre.tunnel", "delete", target_id="t1")

    await svc.build_applier(change)(change)

    assert client.calls == [("delete_gre_tunnel", ("om-2", "t1"))]


@pytest.mark.parametrize(
    ("cls", "change", "call"),
    [
        (
            GatewaySystemService,
            _change("system.smtp.test", "create", payload={"recipient": "noc@example.org"}),
            ("test_controller_smtp", ("noc@example.org",)),
        ),
        (
            GatewayBulkService,
            _change("site.template.delete", "delete", target_id="tpl-1"),
            ("delete_site_template", ("tpl-1",)),
        ),
    ],
)
async def test_a_change_of_the_controller_itself_needs_no_site(
    cls: type, change: Any, call: tuple[str, tuple[Any, ...]]
) -> None:
    client = _Client("om-1", "om-2")
    svc = _service(cls, client)

    await svc.build_applier(change)(change)

    assert client.calls == [call]
