# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1148: a rule of the gateway page whose first read OPNsense did not answer.

Nothing was sent, and the change was recorded as one the firewall may have taken: it asked
for a check of the device, and the changes after it waited for one. The firewall is that of
``test_opnsense_waiting_loads``, behind the real client; real PostgreSQL.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.adapters.exceptions import AdapterError
from app.services.adapter_staging import outcome_is_unknown
from tests.services.gateway.test_opnsense_waiting_loads import (
    _page_rule,
    _rows,
    box,  # noqa: F401 - the fixture
)


@pytest.mark.parametrize("saved_first", [False, True])
async def test_a_page_rule_is_unknown_only_after_something_was_sent(
    box: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    saved_first: bool,
) -> None:
    answers = box.firewall.answer

    def answer(request: httpx.Request) -> httpx.Response:
        """Silent from the start, or from the moment that the rule is saved."""
        if request.method == "GET" and (box.firewall.saved or not saved_first):
            raise httpx.ReadTimeout("no answer", request=request)
        return answers(request)

    monkeypatch.setattr(box.firewall, "answer", answer)

    with pytest.raises(AdapterError) as failed:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert len(box.firewall.saved) == saved_first
    (written,) = await _rows(box, "direct.gateway.firewall_rule")
    assert written.status == ("reconciliation_required" if saved_first else "failed")
    assert outcome_is_unknown(failed.value) is saved_first
    # The class of the error was all that it said of the read.
    nothing_sent = written.failure_reason == "the device did not answer; nothing was sent"
    assert nothing_sent is not saved_first, written.failure_reason
