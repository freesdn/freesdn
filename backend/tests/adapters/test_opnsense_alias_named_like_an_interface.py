# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An alias with the name OPNsense gives an interface is refused.

Measured on the lab's OPNsense 26.7 on 2027-01-02: an alias ``lan`` is saved, its load answers
"OK", and pf refuses the whole file ("syntax error" at ``from $lan,fe80::/10``). ``LAN``,
``lanip`` and ``loopback`` load. The name of an interface group does the same once a rule for
IPv6 names the group. OPNsense lists a built-in alias ``__<group>_network`` for it.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.client import NotInEffectError, OPNsenseAPIError, OPNsenseClient

HELD = "0e9d8c7b-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
SEARCH = "/api/firewall/alias/searchItem"


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


def _client(
    held: str = "servers", groups: tuple[str, ...] = (), unreadable: bool = False
) -> tuple[OPNsenseClient, list[str]]:
    client = OPNsenseClient(host="192.0.2.1", api_key="k", api_secret="s")
    sent: list[str] = []

    async def request(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        if method == "GET":
            kind = {"host": {"value": "Host(s)", "selected": 1}}
            return {"alias": {"name": held, "type": kind, "content": {}}}
        if path == SEARCH:
            if unreadable:
                raise OPNsenseAPIError("Forbidden", status_code=403)
            # The box looks for the words anywhere in a row, so others can be in the answer.
            return {"rows": [{"name": f"__{name}_network"} for name in (*groups, "lan")]}
        sent.append(path)
        return {"result": "saved", "uuid": HELD}

    client._request = AsyncMock(side_effect=request)  # type: ignore[method-assign]
    return client, sent


def _alias(name: str) -> dict[str, Any]:
    return {"name": name, "type": "host", "content": "192.0.2.5"}


@pytest.mark.parametrize("name", ["lan", "wan", "opt1", "opt12"])
async def test_the_name_of_an_interface_is_refused(name: str) -> None:
    client, sent = _client()
    with pytest.raises(NotInEffectError, match=f"the name {name} for an interface") as refused:
        await client.add_alias(_alias(name), force=True)
    assert refused.value.status_code == 409
    with pytest.raises(NotInEffectError, match="Nothing was written"):
        await client.update_alias(HELD, _alias(name), force=True)
    assert sent == []


@pytest.mark.parametrize("name", ["LAN", "Wan", "lanip", "opt", "opt1_net", "my_lan", "loopback"])
async def test_another_name_is_taken(name: str) -> None:
    client, sent = _client()
    await client.add_alias(_alias(name), force=True)
    await client.update_alias(HELD, _alias(name), force=True)
    assert sent == ["/api/firewall/alias/addItem", f"/api/firewall/alias/setItem/{HELD}"]


async def test_one_that_is_there_already_can_be_edited_and_named_anew() -> None:
    client, sent = _client(held="lan")
    await client.update_alias(HELD, _alias("lan"), force=True)
    await client.update_alias(HELD, _alias("office"), force=True)
    await client.update_alias(HELD, {"content": "192.0.2.6"}, force=True)
    assert sent == [f"/api/firewall/alias/setItem/{HELD}"] * 3


async def test_the_name_of_an_interface_group_is_refused() -> None:
    client, sent = _client(groups=("guests",))
    with pytest.raises(NotInEffectError, match="the name guests for an interface group") as no:
        await client.add_alias(_alias("guests"), force=True)
    assert no.value.status_code == 409
    with pytest.raises(NotInEffectError, match="Nothing was written"):
        await client.update_alias(HELD, _alias("guests"), force=True)
    assert sent == []


@pytest.mark.parametrize("name", ["guest", "guests2", "Guests", "office"])
async def test_a_name_that_is_only_like_a_group_is_taken(name: str) -> None:
    client, sent = _client(groups=("guests",))
    await client.add_alias(_alias(name), force=True)
    assert sent == ["/api/firewall/alias/addItem"]


async def test_an_alias_named_like_a_group_already_can_be_edited_and_named_anew() -> None:
    client, sent = _client(held="guests", groups=("guests",))
    await client.update_alias(HELD, _alias("guests"), force=True)
    await client.update_alias(HELD, _alias("office"), force=True)
    assert sent == [f"/api/firewall/alias/setItem/{HELD}"] * 2


async def test_a_list_that_cannot_be_read_stops_no_alias() -> None:
    client, sent = _client(groups=("guests",), unreadable=True)
    await client.add_alias(_alias("guests"), force=True)
    assert sent == ["/api/firewall/alias/addItem"]
