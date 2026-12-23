# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A cached router list is answered only to somebody who may see the router (E260).

The MikroTik system and security lists keep a router's answer for 30 seconds, OPNsense's
rules and aliases for 10. The organization and site-grant check ran where the answer was
fetched, so only when nothing was cached: for those seconds after an administrator opened
the tab, a user without a grant on that site got the router's users, files, logs or rules.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import adapter_mikrotik_security as security_api
from app.api.v1.endpoints import adapter_mikrotik_system as system_api
from app.services import adapter_opnsense_firewall as fw
from app.services.adapter_mikrotik_security import GatewayMikrotikSecurityService
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService

SYSTEM = [
    "list_services",
    "list_files",
    "list_logs",
    "list_switch_chips",
    "list_switch_ports",
    "list_switch_vlans",
    "list_switch_rules",
]
SECURITY = ["list_users", "list_certificates", "list_snmp_communities", "list_radius_servers"]


@pytest.mark.parametrize(
    ("api", "service", "read"),
    [(system_api, GatewayMikrotikSystemService, r) for r in SYSTEM]
    + [(security_api, GatewayMikrotikSecurityService, r) for r in SECURITY],
    ids=SYSTEM + SECURITY,
)
async def test_a_cached_list_is_not_answered_without_a_site_grant(
    api: Any, service: Any, read: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E260: the first caller may see the router and fills the cache; the second has no
    grant on its site, for which the resolver answers 404."""
    system_api._paginate_cache.clear()
    allowed = True

    async def resolve(self: Any, *_a: Any, **_k: Any) -> Any:
        if not allowed:
            raise HTTPException(404, detail="Controller not found")
        return SimpleNamespace()

    async def rows(self: Any, *_a: Any, **_k: Any) -> dict[str, Any]:
        return {"items": [{"name": "secret-row"}]}

    monkeypatch.setattr(service, "_resolve_controller_or_gateway", resolve)
    monkeypatch.setattr(service, read, rows)
    user = SimpleNamespace(organization_id=uuid4(), is_superuser=False)
    controller_id = uuid4()

    async def ask() -> Any:
        return await getattr(api, read)(controller_id, user, None, limit=10, offset=0)

    try:
        assert (await ask())["items"] == [{"name": "secret-row"}]
        allowed = False
        with pytest.raises(HTTPException) as refused:
            await ask()
        assert refused.value.status_code == 404
    finally:
        system_api._paginate_cache.clear()


@pytest.mark.parametrize("read", ["list_rules", "list_aliases"])
async def test_cached_opnsense_rows_are_not_answered_without_a_site_grant(read: str) -> None:
    """E260, the same fault in OPNsense's rule and alias lists."""
    controller_id = uuid4()
    svc = fw.GatewayOpnsenseFirewallService.__new__(fw.GatewayOpnsenseFirewallService)

    async def resolve(*_a: Any, **_k: Any) -> Any:
        raise HTTPException(404, detail="Controller not found")

    svc._resolve_controller_or_gateway = resolve  # type: ignore[method-assign]
    fw._cache_put(controller_id, read, [{"uuid": "a", "description": "secret-row"}])
    try:
        with pytest.raises(HTTPException) as refused:
            await getattr(svc, read)(controller_id, uuid4())
        assert refused.value.status_code == 404
    finally:
        fw._cache_invalidate(controller_id)


async def test_the_file_list_leaves_out_what_is_in_the_files() -> None:
    """E261: RouterOS puts a small text file's text on its row. An export with passwords
    or a private key was in the list, which needs only ``network:read``."""

    class _Client:
        async def get_files(self) -> list[dict[str, Any]]:
            return [
                {
                    ".id": "*1",
                    "name": "export.rsc",
                    "type": "script",
                    "size": "42",
                    "creation-time": "2026-12-01 10:00:00",
                    "contents": "/ppp secret add name=u password=hunter2",
                }
            ]

    svc = GatewayMikrotikSystemService.__new__(GatewayMikrotikSystemService)

    async def resolve(*_a: Any, **_k: Any) -> Any:
        return SimpleNamespace()

    async def client(_ctrl: Any) -> Any:
        return _Client()

    svc._resolve_controller_or_gateway = resolve  # type: ignore[method-assign]
    svc._get_client = client  # type: ignore[method-assign]
    [row] = (await svc.list_files(uuid4(), uuid4()))["items"]
    assert row == {
        ".id": "*1",
        "name": "export.rsc",
        "type": "script",
        "size": "42",
        "creation-time": "2026-12-01 10:00:00",
    }
