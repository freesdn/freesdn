# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An alias of addresses does not become one of ports, or the other way round (E2012).

Measured on the lab's OPNsense 26.7 on 2027-01-01: an alias that a block rule used was changed
from addresses to ports. OPNsense saved it, answered "OK" to the load and wrote the rule as a
comment, so nothing was blocked any more, and FreeSDN said "Alias updated".
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from app.adapters.opnsense import client as opnsense_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import NotInEffectError, OPNsenseClient
from app.adapters.pfsense import client as pfsense_module
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.adapters.pfsense.client import PfSenseClient, PfSenseRefusedError

HELD = "0e9d8c7b-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
SET = f"/api/firewall/alias/setItem/{HELD}"
TYPES = ("host", "network", "port", "urltable", "networkgroup")


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    for module in (opnsense_module, pfsense_module):
        monkeypatch.setattr(module, "_is_adapter_read_only", lambda: False)


def _opnsense(held: Any, sent: list[str]) -> OPNsenseClient:
    """A box whose alias is of the type ``held``, as its getter answers it: a choice."""

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/searchItem"):  # a question: its words go in a POST
            return httpx.Response(200, json={"rows": []})
        if request.method == "POST":
            sent.append(request.url.path)
            return httpx.Response(200, json={"result": "saved"})
        options = {key: {"value": key, "selected": int(key == held)} for key in TYPES}
        return httpx.Response(200, json={"alias": {"name": "bad_hosts", "type": options}})

    client = OPNsenseClient(host="192.0.2.1", api_key="k", api_secret="s")
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(answer)
    )
    return client


@pytest.mark.parametrize(
    ("held", "wanted", "said"),
    [
        ("host", "port", "This alias holds addresses. If it held ports, OPNsense could not"),
        ("networkgroup", "port", "make a new alias for the ports"),
        ("port", "host", "This alias holds ports. If it held addresses, OPNsense could not"),
        ("port", "urltable", "make a new alias for the addresses"),
    ],
)
async def test_opnsense_is_not_sent_the_other_kind(held: str, wanted: str, said: str) -> None:
    sent: list[str] = []
    client = _opnsense(held, sent)

    with pytest.raises(NotInEffectError) as caught:
        await client.update_alias(HELD, {"name": "bad_hosts", "type": wanted}, force=True)

    assert said in str(caught.value) and "Nothing was changed" in str(caught.value)
    assert caught.value.status_code == 409
    assert sent == []


@pytest.mark.parametrize(
    "change",
    [
        {"type": "network", "content": "192.0.2.0/24"},
        {"type": "host", "content": "192.0.2.9"},
        {"content": "192.0.2.9"},
        {"type": "", "content": "192.0.2.9"},
    ],
    ids=["hosts to networks", "the same", "without a type", "an empty type"],
)
async def test_opnsense_takes_any_other_change(change: dict[str, str]) -> None:
    sent: list[str] = []

    await _opnsense("host", sent).update_alias(HELD, {"name": "bad_hosts", **change}, force=True)

    assert sent == [SET]


async def test_the_page_says_why_opnsense_was_not_sent_it() -> None:
    sent: list[str] = []
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    adapter._api = _opnsense("host", sent)
    adapter._restore_point = AsyncMock(return_value=None)  # type: ignore[method-assign]
    adapter._direct_write_force = True

    result = await adapter.update_alias(HELD, {"name": "bad_hosts", "type": "port"})

    assert not result.success and result.error_code == "CONFLICT", result
    assert "make a new alias for the ports" in (result.error or "")
    assert sent == []  # not saved, and nothing loaded


def _pfsense(held: str) -> tuple[PfSenseClient, AsyncMock]:
    client = PfSenseClient(host="192.0.2.1", username="k", password="s")
    client.get_alias = AsyncMock(  # type: ignore[method-assign]
        return_value={"id": 3, "name": "bad_hosts", "type": held}
    )
    patch = AsyncMock(return_value={"id": 3, "name": "bad_hosts"})
    client.patch = patch  # type: ignore[method-assign]
    return client, patch


@pytest.mark.parametrize(
    ("held", "wanted", "goes"),
    [
        ("host", "port", False),
        ("network", "url_ports", False),
        ("urltable", "urltable_ports", False),
        ("port", "network", False),
        ("url_ports", "url", False),
        ("host", "network", True),
        ("port", "url_ports", True),
        ("host", None, True),
    ],
)
async def test_pfsense_is_not_sent_the_other_kind(held: str, wanted: Any, goes: bool) -> None:
    client, patch = _pfsense(held)
    change = {"name": "bad_hosts", "descr": "x", **({"type": wanted} if wanted else {})}

    if goes:
        await client.update_alias("bad_hosts", change, force=True)
        patch.assert_awaited_once()
        return
    with pytest.raises(PfSenseRefusedError) as caught:
        await client.update_alias("bad_hosts", change, force=True)
    assert "pfSense could not load the rules that use it" in str(caught.value)
    assert caught.value.status_code == 409
    patch.assert_not_awaited()


async def test_the_page_says_why_pfsense_was_not_sent_it() -> None:
    client, patch = _pfsense("host")
    client.apply_firewall_changes = AsyncMock()  # type: ignore[method-assign]
    adapter = PfSenseAdapter(host="192.0.2.1", username="k", password="s")
    adapter._api = client
    adapter._direct_write_force = True

    result = await adapter.update_alias("bad_hosts", {"name": "bad_hosts", "type": "port"})

    assert not result.success and result.error_code == "CONFLICT", json.dumps(result.error)
    assert "make a new alias for the ports" in (result.error or "")
    patch.assert_not_awaited()
    client.apply_firewall_changes.assert_not_awaited()
