# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Changes that showed a secret, or asked for less than what they do (E1364 to E1371).

Everything goes through HTTP with real rows: who may stage, what the list of changes shows,
what is stored, and what applying asks for. Only the device's client is a double.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select, text

from app.api.v1.endpoints.adapter_omada_vpn import (
    _required_apply_permission,
    _required_apply_role,
)
from app.core.redaction import _key_is_sensitive, redact_secrets
from app.core.staged_secrets import open_secrets, seal_secrets
from app.models.staging import AdapterPendingChange
from app.services import adapter_omada_system
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_mikrotik_security import GatewayMikrotikSecurityService
from app.services.adapter_preflight_common import change_requires_confirmation
from tests.account_helpers import account, organization, signed_in, use_session
from tests.api.test_controller_host_address import _stored
from tests.api.test_controller_host_address import page as page

KEY = "-----BEGIN PRIVATE KEY----- MIIEvQIBADAN"
MIKROTIK = "/api/v1/gateway-mikrotik-{}/{}/changes/{}?operation={}"


async def _count(page: Any, row: Any) -> int:
    changes = select(func.count()).select_from(AdapterPendingChange)
    return await page.db.scalar(changes.where(AdapterPendingChange.controller_id == row.id))


async def _raw(page: Any, row: Any) -> str:
    """The payload as the database holds it."""
    query = text("SELECT payload::text FROM core.adapter_pending_changes WHERE controller_id = :c")
    return str(await page.db.scalar(query, {"c": row.id}))


def test_what_is_written_into_a_guest_is_hidden_and_sealed() -> None:
    """E1393: the input of a guest's command (a password for ``chpasswd``) and the content of
    a file stood in the list of changes for every reader, and in the database as they were."""
    guest = {"node": "pve1", "vmid": 101}
    command = {**guest, "command": "chpasswd", "input_data": "ops:a new login"}
    file = {**guest, "file": "/opt/app/env", "content": "KEY=a value"}
    for payload, key in ((command, "input_data"), (file, "content")):
        assert redact_secrets(payload) == {**payload, key: "***"}
        stored = seal_secrets(payload)
        assert payload[key] not in str(stored) and stored["node"] == "pve1"
        assert open_secrets(stored) == payload
    # Nothing beside it that says so: a note, a rule's text, a page.
    assert redact_secrets({"content": "text"}) == {"content": "text"}
    assert redact_secrets({**command, "input_data": ""}) == {**command, "input_data": ""}


def test_every_name_a_service_hides_is_hidden_in_the_changes_too() -> None:
    """E1364: the services' own reads knew names that the shared list did not."""
    assert [n for n in adapter_omada_system._SENSITIVE_KEYS if not _key_is_sensitive(n)] == []
    shown = redact_secrets(
        {"security.passphrase": "a wifi key", "security.authentication-types": "wpa2-psk"}
    )
    assert shown == {
        "security.passphrase": "***",
        "security.authentication-types": "wpa2-psk",
    }  # E1370


@pytest.mark.parametrize(
    ("feature", "payload", "secret"),
    [
        ("system.ssl_cert", {"cert_pem": "x", "key_pem": KEY}, KEY),
        ("monitoring.snmp", {"communityString": "lab-community"}, "lab-community"),
    ],
)
async def test_an_omada_change_does_not_show_its_secret(
    page: Any, feature: str, payload: dict[str, Any], secret: str
) -> None:
    row = await _stored(page, "omada", "10.77.0.5", 8043)
    scope = "" if feature.startswith("system.") else f"/sites/{page.site.id}"
    base = f"/api/v1/gateway-system/{row.id}"
    async with signed_in(page.admin) as client:
        staged = await client.post(
            f"{base}{scope}/changes/{feature}?operation=update", json={"payload": payload}
        )
        listed = await client.get(f"{base}/changes?feature_prefix={feature}")
    assert staged.status_code == 201, staged.text
    assert [c["feature"] for c in listed.json()] == [feature]
    assert secret not in staged.text + listed.text
    assert secret not in await _raw(page, row)


async def test_an_snmp_community_is_no_name_to_show(page: Any, monkeypatch: Any) -> None:
    """E1368: RouterOS calls it ``name``, and the change showed it."""
    row = await _stored(page, "mikrotik", "10.77.0.6", 443)
    feature = "mikrotik.security.snmp_community"
    async with signed_in(page.admin) as client:
        staged = await client.post(
            MIKROTIK.format("security", row.id, feature, "create"),
            json={"payload": {"name": "lab-community", "addresses": "192.0.2.0/24"}},
        )
    assert staged.status_code == 201, staged.text
    assert staged.json()["payload"] == {"community": "***", "addresses": "192.0.2.0/24"}
    assert "lab-community" not in await _raw(page, row)

    # The router gets it under its own name, and its answer is kept like the change.
    add = AsyncMock(side_effect=lambda data, **_: {".id": "*2", **data})
    monkeypatch.setattr(GatewayServiceBase, "_resolve_controller_or_gateway", AsyncMock())
    router = SimpleNamespace(add_snmp_community=add)
    monkeypatch.setattr(GatewayServiceBase, "_get_client", AsyncMock(return_value=router))
    change = await page.db.scalar(
        select(AdapterPendingChange).where(AdapterPendingChange.controller_id == row.id)
    )
    answer = await GatewayMikrotikSecurityService(page.db).build_applier(change)(change)
    assert add.await_args.args == ({"name": "lab-community", "addresses": "192.0.2.0/24"},)
    assert answer == {".id": "*2", "community": "lab-community", "addresses": "192.0.2.0/24"}


@pytest.mark.parametrize(
    ("area", "feature", "payload"),
    [
        ("dhcp", "mikrotik.dhcp.server", {"name": "lan", "lease-script": "/log info x"}),
        ("ppp", "mikrotik.ppp.profile", {"name": "p", "on-up": "/log info x"}),
        ("ppp", "mikrotik.ppp.profile", {"name": "p", "on_down": "/log info x"}),
        ("hotspot", "mikrotik.hotspot.user_profile", {"name": "p", "on-login": "/log info x"}),
    ],
)
async def test_no_change_gives_a_router_a_script(
    page: Any, area: str, feature: str, payload: dict[str, Any]
) -> None:
    """E1365: with the right for an ordinary DHCP change the router ran any command."""
    row = await _stored(page, "mikrotik", "10.77.0.6", 443)
    script = next(key for key in payload if key != "name")
    async with signed_in(page.admin) as client:
        refused = await client.post(
            MIKROTIK.format(area, row.id, feature, "create"), json={"payload": payload}
        )
        assert refused.status_code == 400, refused.text
        assert repr(script) in refused.text and "nothing was staged" in refused.text
        assert await _count(page, row) == 0
        plain = await client.post(
            MIKROTIK.format(area, row.id, feature, "create"), json={"payload": {"name": "lan"}}
        )
    assert plain.status_code == 201, plain.text


def test_what_a_change_does_decides_what_it_asks_for() -> None:
    # E1366: a maintenance window may install firmware.
    assert _required_apply_permission("system.maintenance") == "firmware:upgrade"
    # E1369: a planned restart of many devices is a restart of many devices.
    assert _required_apply_role("site.reboot_schedule") == "site_admin"
    # E1371: revoking a certificate is staged as "create", and nothing takes it back.
    assert change_requires_confirmation("mikrotik.security.certificate_revoke", "create", {})


@pytest.mark.parametrize(
    ("role", "scope", "feature", "code"),
    [
        ("site_admin", "", "system.maintenance", 403),
        ("org_admin", "", "system.maintenance", 201),
        ("operator", "/sites/{}", "site.reboot_schedule", 403),
        ("site_admin", "/sites/{}", "site.reboot_schedule", 201),
    ],
)
async def test_staging_asks_for_what_applying_asks_for(
    db_session: Any, monkeypatch: Any, role: str, scope: str, feature: str, code: int
) -> None:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    from app.models.core import Site

    site = Site(id=uuid4(), organization_id=org.id, name="Lab", slug=uuid4().hex)
    db_session.add(site)
    page = SimpleNamespace(db=db_session, site=site)
    row = await _stored(page, "omada", "10.77.0.5", 8043)
    async with signed_in(await account(db_session, org, role)) as client:
        answer = await client.post(
            f"/api/v1/gateway-system/{row.id}{scope.format(site.id)}/changes/{feature}"
            "?operation=update",
            json={"payload": {"enabled": True}, "target_id": "s1"},
        )
    assert answer.status_code == code, answer.text


async def test_a_change_does_not_follow_its_old_omada_site(page: Any) -> None:
    """E1367: the site mapping was edited while the change waited: it was sent to the Omada
    site of before, which is another FreeSDN site's by now."""
    row = await _stored(page, "omada", "10.77.0.5", 8043)
    service = GatewayServiceBase(page.db)
    change = SimpleNamespace(omada_site_id="om-x", site_id=page.site.id)

    row.site_mappings = {"om-x": str(page.site.id)}
    assert await service._omada_site_of_change(row, None, change) == "om-x"

    for mappings in ({"om-x": str(uuid4()), "om-y": str(page.site.id)}, {}):
        row.site_mappings = mappings
        with pytest.raises(HTTPException) as said:
            await service._omada_site_of_change(row, None, change)
        assert said.value.status_code == 409 and "Nothing was sent" in str(said.value.detail)
