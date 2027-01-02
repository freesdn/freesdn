# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OPNsense port forward holds addresses of its own IP version only.

Measured on the lab's OPNsense 26.7 on 2027-01-01. A staged forward for both versions with one
IPv4 target was saved, and its load answered "OK". pf had refused the whole file ("no
translation address with matching address family found"): the rules of before stayed in force,
and a correct rule made after it was called applied and was not loaded. An address in a forward
for IPv4 or IPv6 alone is refused by OPNsense itself, and an alias of both versions loads.
"""

from __future__ import annotations

import inspect
import json
import re
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import NotInEffectError, OPNsenseClient
from app.modules.firewall.gateway_bodies import port_forward_edit
from app.services.adapter_opnsense_nat import GatewayOpnsenseNatService
from tests.adapters.test_pfsense_apply import _make_change

HELD = "0e9d8c7b-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
FOUR, SIX = "192.0.2.5", "2001:db8::5"
ADD, SET = "/api/firewall/d_nat/addRule", f"/api/firewall/d_nat/setRule/{HELD}"


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


def _rule(version: str, **fields: Any) -> dict[str, Any]:
    """A forward as FreeSDN sends it."""
    return {
        "interface": "wan",
        "ipprotocol": version,
        "protocol": "tcp",
        "source": {"network": "any", "port": ""},
        "destination": {"network": "wanip", "port": "8443"},
        "target": "web_servers",
        "local-port": "443",
        "descr": "web",
        "disabled": "0",
        **fields,
    }


def _answered(rule: dict[str, Any]) -> dict[str, Any]:
    """The same forward as OPNsense's getter answers it: the version is a list of options."""
    options = {
        key: {"value": key, "selected": int(key == rule["ipprotocol"])}
        for key in ("", "inet", "inet6", "inet46")
    }
    sides = {
        side: {"address": "", "not": "0", "%network": "x", **rule[side]}
        for side in ("source", "destination")
    }
    return {**rule, "ipprotocol": options, **sides}


class _Box:
    """Answers as OPNsense does: it saves, whatever pf says of it later."""

    def __init__(self, **held: Any) -> None:
        self.held = _answered(_rule("inet46", **held))
        self.written: list[tuple[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == f"/api/firewall/d_nat/getRule/{HELD}":
            return httpx.Response(200, json={"rule": self.held})
        assert path in (ADD, SET), path
        self.written.append((path, json.loads(request.content)["rule"]))
        return httpx.Response(200, json={"result": "saved", "uuid": HELD})

    def client(self) -> OPNsenseClient:
        client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
        client._client = httpx.AsyncClient(
            base_url="https://192.0.2.1", transport=httpx.MockTransport(self)
        )
        return client


@pytest.mark.parametrize(
    "rule",
    [
        _rule("inet46", target=FOUR),
        _rule("inet46", target=SIX),
        _rule("inet46", source={"network": "192.0.2.0/24", "port": ""}),
        _rule("inet46", source={"address": SIX}),
        _rule("inet46", destination={"network": FOUR, "port": "8443"}),
        _rule("", target=SIX, source={"network": "192.0.2.0/24", "port": ""}),
    ],
)
async def test_a_new_forward_pf_has_no_line_for_is_refused(rule: dict[str, Any]) -> None:
    box = _Box()

    with pytest.raises(NotInEffectError, match="load no change of its rules. Nothing was") as no:
        await box.client().add_port_forward_rule(rule, force=True)

    assert no.value.status_code == 409
    assert box.written == []


@pytest.mark.parametrize(
    "rule",
    [
        _rule("inet46"),
        _rule("inet46", target=FOUR, disabled="1"),
        _rule("inet", target=FOUR),
        _rule("inet6", target=SIX),
        _rule("", target=FOUR),
        {"target": FOUR},
    ],
)
async def test_a_forward_pf_takes_is_written_as_it_is(rule: dict[str, Any]) -> None:
    box = _Box()

    await box.client().add_port_forward_rule(rule, force=True)

    assert box.written == [(ADD, rule)]


async def test_the_refusal_names_the_address_and_what_to_do() -> None:
    with pytest.raises(NotInEffectError) as refused:
        await _Box().client().add_port_forward_rule(_rule("inet46", target=FOUR), force=True)

    assert str(refused.value).endswith(
        "192.0.2.5 is an IPv4 address and this port forward is for IPv4 and IPv6. OPNsense "
        "would save it and then load no change of its rules. Nothing was written: an address "
        "needs a port forward for its own IP version only"
    )


@pytest.mark.parametrize(
    ("held", "edit", "written"),
    [
        ({}, {"target": FOUR}, False),
        ({}, {"source": {"network": "192.0.2.0/24"}}, False),
        ({}, {"target": FOUR, "ipprotocol": "inet"}, True),
        ({}, {"descr": "renamed"}, True),
        ({}, {"source": {"port": "1024"}}, True),
        # One that OPNsense holds already: it can be put right and switched off, not on.
        ({"target": FOUR}, {"target": "web_servers"}, True),
        ({"target": FOUR}, {"ipprotocol": "inet"}, True),
        ({"target": FOUR}, {"disabled": "1"}, True),
        ({"target": FOUR, "disabled": "1"}, {"disabled": "0"}, False),
        ({"source": {"network": "192.0.2.0/24"}}, {"source": {"port": "1024"}}, False),
    ],
)
async def test_an_edit_is_judged_with_what_the_forward_holds(
    held: dict[str, Any], edit: dict[str, Any], written: bool
) -> None:
    box = _Box(**held)
    call = box.client().update_port_forward_rule(HELD, edit, force=True)

    if written:
        await call
    else:
        with pytest.raises(NotInEffectError):
            await call

    assert box.written == ([(SET, edit)] if written else [])


async def test_the_edit_page_is_told_and_nothing_is_written() -> None:
    """A forward for both versions to an alias, whose target the page changes to an address."""
    box = _Box()
    row = {"interface": "wan", "target_ip": "web_servers", "raw": {"ipprotocol": "inet46"}}
    adapter = OPNsenseAdapter("192.0.2.1", "owned", "synthetic")
    adapter._api = box.client()
    adapter._restore_point = AsyncMock(return_value=None)

    edit = port_forward_edit("opnsense", {"target_ip": FOUR}, row)
    result = await adapter.update_port_forward(HELD, edit)

    assert edit == {"target": FOUR}
    assert (result.success, result.error_code) == (False, "CONFLICT")
    assert "load no change of its rules" in result.error
    assert box.written == []


@pytest.mark.parametrize(
    ("operation", "payload"),
    [("create", _rule("inet46", target=FOUR)), ("update", {"target": FOUR})],
)
async def test_a_staged_change_is_refused_when_it_is_applied(
    operation: str, payload: dict[str, Any]
) -> None:
    box = _Box()
    svc = GatewayOpnsenseNatService(MagicMock())
    svc._resolve_controller_or_gateway = AsyncMock()
    svc._get_client = AsyncMock(return_value=box.client())
    svc._save = lambda _change, _client, write: write()
    target = HELD if operation == "update" else None
    change = _make_change("opnsense.nat.port_forward", operation, target_id=target, payload=payload)

    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)

    assert refused.value.status_code == 409
    assert "load no change of its rules" in refused.value.detail
    assert box.written == []


def test_no_other_method_writes_a_forward_without_the_check() -> None:
    writes = re.compile(r"\"/api/firewall/d_nat(/(add|set|toggle)\w*)?\"|d_nat/(add|set|toggle)")
    found = {
        name: "_refuse_mixed_versions(" in source
        for name, method in inspect.getmembers(OPNsenseClient, inspect.isfunction)
        if not name.startswith("__") and writes.search(source := inspect.getsource(method))
    }

    assert found == {"add_port_forward_rule": True, "update_port_forward_rule": True}
