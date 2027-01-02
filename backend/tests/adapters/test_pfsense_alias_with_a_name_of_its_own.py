# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An alias with a name that pfSense uses for something of its own is refused.

Measured on the lab pfSense 2.8.1 on 2027-01-02: it answers 200 to the alias, and its log then
says "There were error(s) loading the rules: /tmp/rules.debug:88: syntax error".
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.pfsense.client import PfSenseRefusedError
from tests.adapters.test_pfsense_v2_contract import (
    FakePfSense,
    make_client,
    writes_on,  # noqa: F401 - fixture
)

pytestmark = pytest.mark.usefixtures("writes_on")
ALIASES = "/firewall/aliases"


def _box() -> FakePfSense:
    return FakePfSense(
        reads={
            "/interfaces": [
                {"id": "wan", "descr": "WAN"},
                {"id": "opt1", "descr": "GUEST"},
                {"id": "opt2", "descr": "Staff"},
                {"id": "opt3", "descr": None},
            ],
            "/routing/gateways": [{"id": 0, "name": "WANGW"}, {"id": 1, "name": "Backup"}],
        }
    )


def _alias(name: str) -> dict[str, Any]:
    return {"name": name, "type": "host", "address": ["192.0.2.5"]}


@pytest.mark.parametrize(
    ("name", "whose"),
    [
        ("loopback", "itself"),
        ("GUEST", "its interface GUEST"),
        ("STAFF", "its interface Staff"),
        ("GWWANGW", "its gateway WANGW"),
        ("GWBackup", "its gateway Backup"),
    ],
)
async def test_a_name_that_pfsense_uses_itself_is_refused(name: str, whose: str) -> None:
    box = _box()
    with pytest.raises(PfSenseRefusedError, match=f"the name {name} .* for {whose}[.]") as refused:
        await make_client(box).add_alias(_alias(name), force=True)
    assert refused.value.status_code == 409
    assert box.writes() == []


@pytest.mark.parametrize("name", ["Guest", "Staff", "GWBACKUP", "WANGW", "Loopback", "servers"])
async def test_another_name_is_taken(name: str) -> None:
    box = _box()
    await make_client(box).add_alias(_alias(name), force=True)
    assert [each["name"] for each in box.indexed[ALIASES]] == [name]


@pytest.mark.parametrize("name", ["GUEST", "GWWANGW"])
async def test_an_alias_is_sent_where_the_names_cannot_be_read(name: str) -> None:
    box = _box()
    box.errors = {("GET", path): (403, "no right") for path in ("/interfaces", "/routing/gateways")}
    await make_client(box).add_alias(_alias(name), force=True)
    assert box.writes() == [("POST", "/firewall/alias")]


async def test_an_alias_that_is_there_already_can_be_edited_and_deleted() -> None:
    box = _box()
    box.indexed[ALIASES] = [_alias("GUEST")]
    client = make_client(box)
    await client.update_alias("GUEST", {"descr": "old"}, force=True)
    await client.delete_alias("GUEST", force=True)
    assert box.indexed[ALIASES] == []
