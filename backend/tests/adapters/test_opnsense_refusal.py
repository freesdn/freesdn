# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense refusing a request and saying why, or having nothing to delete.

OPNsense answers a refusal meant for its user (a ``UserException``) with HTTP 500
and a JSON body holding ``errorTitle`` and ``errorMessage``. The lab's 26.7, asked
to delete an alias a rule still uses, answered with ``IN_USE`` below. FreeSDN
reported "OPNsenseAPIError" (the gateway page, a 502) or "OPNsense API server
error 500", and counted the refusal as a failure of the box. It now shows
OPNsense's reason with a 409, keeps it on a staged change, and leaves the breaker
alone. A 500 without a title ("Unexpected error", a real fault) is as before.

Every MVC delete of an id the box does not have answers HTTP 200 and
``{"result": "not found"}`` (the lab's 26.7, five endpoints), which FreeSDN took
for a successful delete ("Alias deleted"). It is now a 404 that says nothing was
changed.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient

from app.adapters.exceptions import AdapterNotFoundError, AdapterRefusedError
from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import (
    OPNsenseAPIError,
    OPNsenseClient,
    OPNsenseNotFoundError,
    OPNsenseRefusedError,
    StaticMapNotFoundError,
)
from app.core.adapter_result import raise_for_adapter_result
from app.core.middleware import setup_exception_handlers

ALIAS = "6d4e2c1a-8f0b-4c3e-9a51-2b7d0e9f4a10"
DEL_ITEM = f"/api/firewall/alias/delItem/{ALIAS}"
RECONFIGURE = "/api/firewall/alias/reconfigure"
# The lab box's answer, byte for byte (26.7, 2026-12-05).
IN_USE = {
    "errorMessage": "Cannot delete alias fsdn_inuse_proof. Currently in use by \n"
    "[OPNsense.Firewall.Filter.rules.rule.4/source_net] ",
    "errorTitle": "Alias in use",
}
REASON = (
    "OPNsense refused: Alias in use. Cannot delete alias fsdn_inuse_proof. "
    "Currently in use by [OPNsense.Firewall.Filter.rules.rule.4/source_net]"
)
# What api.php sends for any other exception: no title.
FAULT = {"errorMessage": "Unexpected error, check log for details"}
NOT_FOUND = {"result": "not found"}
NOTHING = 'OPNsense answered "not found": it has nothing with that id, so nothing was changed.'


@pytest.fixture
def writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


def _client(answers: dict[str, httpx.Response], calls: list[str]) -> OPNsenseClient:
    def respond(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        answer = answers.get(request.url.path)
        return answer if answer is not None else httpx.Response(200, json={"status": "ok"})

    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(respond)
    )
    return client


def _adapter(client: OPNsenseClient) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(
        host="192.0.2.1",
        username="owned",
        password="synthetic",
        verify_ssl=True,
        direct_write_force=True,
    )
    adapter._api = client
    return adapter


async def test_the_refusal_is_opnsense_s_own_reason(writable: None) -> None:
    calls: list[str] = []
    client = _client({DEL_ITEM: httpx.Response(500, json=IN_USE)}, calls)
    with pytest.raises(OPNsenseRefusedError) as caught:
        await client.delete_alias(ALIAS, force=True)
    assert str(caught.value) == REASON
    assert caught.value.status_code == 409
    assert isinstance(caught.value, AdapterRefusedError)
    assert calls == [DEL_ITEM]  # sent once
    assert client._circuit._failure_count == 0  # the box answered: not a fault


async def test_a_500_without_a_title_is_still_a_server_error(writable: None) -> None:
    calls: list[str] = []
    client = _client({DEL_ITEM: httpx.Response(500, json=FAULT)}, calls)
    with pytest.raises(OPNsenseAPIError) as caught:
        await client.delete_alias(ALIAS, force=True)
    assert not isinstance(caught.value, OPNsenseRefusedError)
    assert caught.value.status_code == 500
    assert client._circuit._failure_count == 1


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(502, json=IN_USE),  # only api.php's 500 carries a refusal
        httpx.Response(500, text="<html>Internal Server Error</html>"),
        httpx.Response(500, json=["Alias in use"]),
        httpx.Response(500, json={"errorTitle": "  ", "errorMessage": "x"}),
    ],
)
async def test_other_server_errors_are_not_taken_for_a_refusal(
    writable: None, answer: httpx.Response
) -> None:
    with pytest.raises(OPNsenseAPIError) as caught:
        await _client({DEL_ITEM: answer}, []).delete_alias(ALIAS, force=True)
    assert not isinstance(caught.value, OPNsenseRefusedError)


def test_the_reason_is_plain_text() -> None:
    # OPNsense escapes the uses list for its own HTML page.
    refused = OPNsenseRefusedError("Alias in use", "used by [rule] R&amp;D &lt;lab&gt;\n ")
    assert str(refused) == "OPNsense refused: Alias in use. used by [rule] R&D <lab>"
    assert str(OPNsenseRefusedError("In use", "")) == "OPNsense refused: In use"
    assert len(str(OPNsenseRefusedError("t", "x" * 5000))) < 600


async def test_the_gateway_page_gets_a_409_with_the_reason(writable: None) -> None:
    calls: list[str] = []
    adapter = _adapter(_client({DEL_ITEM: httpx.Response(500, json=IN_USE)}, calls))
    result = await adapter.delete_alias(ALIAS)
    assert not result.success
    assert result.error_code == "CONFLICT" and result.error == REASON
    assert RECONFIGURE not in calls  # nothing changed, nothing to load
    with pytest.raises(HTTPException) as raised:
        raise_for_adapter_result(result)
    assert raised.value.status_code == 409 and raised.value.detail == REASON


async def test_an_alias_no_rule_uses_is_deleted_as_before(writable: None) -> None:
    calls: list[str] = []
    answers = {DEL_ITEM: httpx.Response(200, json={"result": "deleted"})}
    result = await _adapter(_client(answers, calls)).delete_alias(ALIAS)
    assert result.success, result.error
    # The configuration history first: this box lists none to go back to.
    assert calls == ["/api/core/backup/backups/this", DEL_ITEM, RECONFIGURE]


async def test_a_raised_refusal_is_a_409_and_a_missing_id_a_404() -> None:
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/refused")
    async def refused() -> Any:
        raise OPNsenseRefusedError(IN_USE["errorTitle"], IN_USE["errorMessage"])

    @app.get("/missing")
    async def missing() -> Any:
        raise OPNsenseNotFoundError()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://owned") as client:
        answer = await client.get("/refused")
        gone = await client.get("/missing")
    assert answer.status_code == 409
    assert answer.json()["error"]["message"] == REASON
    assert gone.status_code == 404
    assert gone.json()["error"]["message"] == NOTHING


async def test_deleting_an_id_the_box_does_not_have_is_not_a_success(writable: None) -> None:
    calls: list[str] = []
    client = _client({DEL_ITEM: httpx.Response(200, json=NOT_FOUND)}, calls)
    with pytest.raises(OPNsenseNotFoundError) as caught:
        await client.delete_alias(ALIAS, force=True)
    assert str(caught.value) == NOTHING
    assert isinstance(caught.value, AdapterNotFoundError)
    # Not a 404: that means "no such API" to the client's fallbacks.
    assert caught.value.status_code is None
    assert client._circuit._failure_count == 0

    result = await _adapter(client).delete_alias(ALIAS)
    assert not result.success
    assert result.error_code == "NOT_FOUND" and result.error == NOTHING
    assert RECONFIGURE not in calls  # nothing was deleted, nothing to load


async def test_a_read_answering_not_found_is_returned_as_before() -> None:
    get_item = f"/api/firewall/alias/getItem/{ALIAS}"
    answer = await _client({get_item: httpx.Response(200, json=NOT_FOUND)}, []).get_alias(ALIAS)
    assert answer == NOT_FOUND


DNSMASQ_GET = f"/api/dnsmasq/settings/getHost/{ALIAS}"
DNSMASQ_DEL = f"/api/dnsmasq/settings/delHost/{ALIAS}"
KEA_GET = f"/api/kea/dhcpv4/getReservation/{ALIAS}"


# OPNsense has no ISC DHCP static-map or settings API: ISC's MVC API is lease search
# and service control (OPNsense's source, 23.7 to 26.1, read 2026-12-10).
async def test_a_static_map_delete_goes_to_the_server_holding_it(writable: None) -> None:
    calls: list[str] = []
    answers = {
        DNSMASQ_GET: httpx.Response(200, json={"host": {"host": "nas"}}),
        DNSMASQ_DEL: httpx.Response(200, json={"result": "deleted"}),
    }
    answer = await _client(answers, calls).delete_dhcp_static_mapping(ALIAS, force=True)
    assert answer == {"result": "deleted"}
    assert calls == [DNSMASQ_GET, DNSMASQ_DEL]


@pytest.mark.parametrize("kea", [200, 404])
async def test_a_static_map_no_server_has_is_not_found(writable: None, kea: int) -> None:
    answers = {
        DNSMASQ_GET: httpx.Response(200, json=[]),
        KEA_GET: httpx.Response(kea, json=[] if kea == 200 else {"errorMessage": "x"}),
    }
    with pytest.raises(StaticMapNotFoundError):
        await _client(answers, []).delete_dhcp_static_mapping(ALIAS, force=True)


async def test_deleting_a_rule_the_box_does_not_have_is_a_404(writable: None) -> None:
    # Rule writes report a class name only; a missing id is named like any other.
    calls: list[str] = []
    del_rule = f"/api/firewall/filter/delRule/{ALIAS}"
    adapter = _adapter(_client({del_rule: httpx.Response(200, json=NOT_FOUND)}, calls))
    result = await adapter.delete_firewall_rule(ALIAS)
    assert result.error_code == "NOT_FOUND" and result.error == NOTHING
    assert calls[-1] == del_rule  # no rules load after it
