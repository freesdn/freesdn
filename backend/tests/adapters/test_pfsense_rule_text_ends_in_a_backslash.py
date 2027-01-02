# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A pfSense rule whose description ends in a backslash is refused.

Measured on the lab pfSense 2.8.1 on 2027-01-02: it answers 200, and its log then says "There
were error(s) loading the rules: /tmp/rules.debug:187: syntax error". A backslash inside the
text loads, and so do a quote, a new line and a text of 300 letters. The description of a port
forward is not in the rules.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.pfsense.client import PfSenseRefusedError
from tests.adapters.test_pfsense_v2_contract import (
    FakePfSense,
    _rule,
    make_client,
    writes_on,  # noqa: F401 - fixture
)

pytestmark = pytest.mark.usefixtures("writes_on")
ADDED, EDITED = ("POST", "/firewall/rule"), ("PATCH", "/firewall/rule")


@pytest.mark.parametrize("text", ["C:\\", "C:\\\\", "share \\ "])
async def test_a_new_rule_whose_text_ends_in_a_backslash_is_refused(text: str) -> None:
    box = FakePfSense()
    with pytest.raises(PfSenseRefusedError, match="ends in a backslash") as refused:
        await make_client(box).add_firewall_rule({"source": "any", "descr": text}, force=True)
    assert refused.value.status_code == 409
    assert box.writes() == []


@pytest.mark.parametrize("text", ["C:\\temp", 'a "quoted" word', "", None])
async def test_another_text_is_sent_as_it_is(text: str | None) -> None:
    box = FakePfSense()
    await make_client(box).add_firewall_rule({"source": "any", "descr": text}, force=True)
    assert box.writes() == [ADDED]


@pytest.mark.parametrize(
    ("edit", "written"),
    [
        ({"log": True}, False),
        ({"disabled": False}, False),
        ({"disabled": True}, True),
        ({"descr": "C:"}, True),
    ],
)
async def test_a_rule_that_pfsense_holds_already_can_be_put_right_or_switched_off(
    edit: dict[str, Any], written: bool
) -> None:
    box = FakePfSense(indexed={"/firewall/rules": [_rule(100, "C:\\")]})
    change = make_client(box).update_firewall_rule(100, edit, force=True)
    if written:
        await change
    else:
        with pytest.raises(PfSenseRefusedError, match="leave the last backslash out"):
            await change
    assert box.writes() == ([EDITED] if written else [])
