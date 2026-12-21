# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense domain overrides are Unbound Query Forwarding entries, and a write
OPNsense answers with nothing did nothing.

OPNsense (23.x) folded Unbound's domain overrides into Query Forwarding (the ``dot``
model, ``type`` "forward"). The lab's 26.7 (2026-12-06) answers the old
``searchDomainOverride`` / ``addDomainOverride`` / ... actions with HTTP 200 and an
empty body. The client returned that as ``{}``: the list read empty and every
create, update and delete said done with nothing written. An empty answer to an
MVC write is now an error (no such action, nothing changed).
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import _MVC_WRITE_ACTION, OPNsenseAPIError, OPNsenseClient

UUID = "0b6f3c2e-5d1a-4e8b-9c7f-1a2b3c4d5e6f"
RECONFIGURE = "/api/unbound/service/reconfigure"


@pytest.fixture
def writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


def _adapter(answers: dict[str, httpx.Response], calls: list[tuple[str, Any]]) -> OPNsenseAdapter:
    def respond(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        calls.append((request.url.path, body))
        answer = answers.get(request.url.path)
        return answer if answer is not None else httpx.Response(200, json={"status": "ok"})

    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(respond)
    )
    adapter = OPNsenseAdapter(
        host="192.0.2.1",
        username="owned",
        password="synthetic",
        verify_ssl=True,
        direct_write_force=True,
    )
    adapter._api = client
    return adapter


NOTHING = httpx.Response(200, content=b"")


@pytest.mark.parametrize(
    "path",
    [
        "/api/unbound/settings/addForward",
        f"/api/unbound/settings/setForward/{UUID}",
        f"/api/unbound/settings/delHostOverride/{UUID}",
        f"/api/firewall/filter/toggleRule/{UUID}/0",
        "/api/unbound/settings/addDomainOverride",
    ],
)
def test_mvc_write_actions_are_recognised(path: str) -> None:
    assert _MVC_WRITE_ACTION.search(path)


@pytest.mark.parametrize(
    "path",
    [
        "/api/unbound/settings/set",
        "/api/unbound/service/reconfigure",
        "/api/ipsec/connections/toggle/1",
        "/api/firewall/filter/searchRule",
        "/api/firewall/filter/savepoint",
    ],
)
def test_other_posts_are_not_taken_for_mvc_writes(path: str) -> None:
    assert not _MVC_WRITE_ACTION.search(path)


async def test_a_write_answered_with_nothing_is_not_done(writable: None) -> None:
    calls: list[tuple[str, Any]] = []
    adapter = _adapter({"/api/unbound/settings/addForward": NOTHING}, calls)
    result = await adapter.create_dns_domain_override(
        {"enabled": "1", "domain": "corp.invalid", "server": "192.0.2.53", "port": ""}
    )
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert [p for p, _ in calls] == ["/api/unbound/settings/addForward"]  # nothing to load

    with pytest.raises(OPNsenseAPIError, match="no such action, so nothing was changed"):
        await adapter._api.add_dns_domain_override({"domain": "x.invalid"}, force=True)


async def test_a_read_answered_with_nothing_is_as_before_and_a_reload_is_not_done(
    writable: None,
) -> None:
    """A reload answered with nothing did not say it loaded:
    only an ok does."""
    adapter = _adapter({"/api/unbound/settings/searchForward": NOTHING, RECONFIGURE: NOTHING}, [])
    assert await adapter._api.get_dns_domain_overrides() == {}
    with pytest.raises(OPNsenseAPIError, match="did not confirm applying DNS"):
        await adapter._api.apply_dns_changes(force=True)


async def test_domain_overrides_are_query_forwarding_entries(writable: None) -> None:
    calls: list[tuple[str, Any]] = []
    rows = {
        "rows": [
            {
                "uuid": UUID,
                "enabled": "0",
                "type": "forward",
                "domain": "corp.invalid",
                "server": "192.0.2.53",
                "port": "5353",
                "description": "corp",
            },
            {"uuid": "u2", "enabled": "1", "domain": "lab.invalid", "server": "192.0.2.54"},
        ]
    }
    adapter = _adapter(
        {
            "/api/unbound/settings/searchForward": httpx.Response(200, json=rows),
            "/api/unbound/settings/addForward": httpx.Response(
                200, json={"result": "saved", "uuid": UUID}
            ),
            f"/api/unbound/settings/getForward/{UUID}": httpx.Response(
                200, json={"dot": {"domain": "corp.invalid", "type": "forward"}}
            ),
            f"/api/unbound/settings/setForward/{UUID}": httpx.Response(
                200, json={"result": "saved"}
            ),
            f"/api/unbound/settings/delForward/{UUID}": httpx.Response(
                200, json={"result": "deleted"}
            ),
        },
        calls,
    )
    listed = await adapter.get_dns_domain_overrides()
    assert listed.success, listed.error
    assert [(r["server"], r["enabled"]) for r in listed.data["domain_overrides"]] == [
        ("192.0.2.53@5353", False),
        ("192.0.2.54", True),
    ]

    body = {"enabled": "1", "domain": "corp.invalid", "server": "192.0.2.53", "port": "5353"}
    assert (await adapter.create_dns_domain_override(body)).success
    assert (await adapter.update_dns_domain_override(UUID, body)).success
    assert (await adapter.delete_dns_domain_override(UUID)).success
    sent = [(p, b) for p, b in calls if p != "/api/unbound/settings/searchForward"]
    assert sent == [
        ("/api/unbound/settings/addForward", {"dot": {**body, "type": "forward"}}),
        (RECONFIGURE, {}),
        # Read first: OPNsense's setForward creates an id it does not hold.
        (f"/api/unbound/settings/getForward/{UUID}", None),
        (f"/api/unbound/settings/setForward/{UUID}", {"dot": {**body, "type": "forward"}}),
        (RECONFIGURE, {}),
        (f"/api/unbound/settings/delForward/{UUID}", {}),
        (RECONFIGURE, {}),
    ]
