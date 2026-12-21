# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense 26.x reads whose endpoint names were wrong (R29, lab 26.7, 2026-12-07).

Probed on the lab OPNsense (GETs and searches, nothing changed) and read in its own
controllers:

* Active connections: FreeSDN read ``GET diagnostics/firewall/pf_states``, which
  answers only the state table's size (``{"current": "15", "limit": "404500"}``):
  the gateway page listed no connection. The table is ``POST
  diagnostics/firewall/query_states`` (``rows``, ``total``).
* Captive portal sessions: FreeSDN POSTed ``session/list``, which answers a bare
  list (zone 0's sessions), and read it as a search reply: always none.
  ``session/search`` lists every zone's.
* DNS lookup: ``reverse_lookup`` takes ``?address=``; the address as a path
  segment, as FreeSDN sent it, answers an empty body. A name needs a forward
  lookup, ``dns_diagnostics/set`` (an in-memory model; no configuration written).
* Firmware changelog: ``changelog/list`` does not exist (``{"status":
  "failure"}``); the list is ``changelog`` in ``core/firmware/info``.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError, OPNsenseClient, _is_read_only_post
from app.adapters.opnsense.diagnostic_reads import STATE_ROWS, connections, dns_answer
from app.modules.firewall.gateway_tables import table_count, table_rows

# One state row as the lab box answered it (addresses replaced by TEST-NET ones).
_STATE = {
    "age": "00:01:12",
    "bytes": [5010, 5897],
    "descr": "Default allow LAN to any rule",
    "direction": "in",
    "dst_addr": "198.51.100.7",
    "dst_port": "443",
    "expires": "00:00:18",
    "flags": [],
    "gateway": None,
    "id": "6a1b2c3d00000001",
    "iface": "all",
    "interface": "all",
    "ipproto": "ipv4",
    "label": "02f4bab031b57d1e30553ce08e0ec131",
    "nat_addr": None,
    "nat_port": None,
    "pkts": [20, 28],
    "proto": "tcp",
    "rule": "73",
    "src_addr": "192.0.2.10",
    "src_port": "50544",
    "state": "FIN_WAIT_2:FIN_WAIT_2",
}


def _response(body: Any) -> MagicMock:
    response = MagicMock(status_code=200, text="{}")
    response.json.return_value = body
    return response


def _client(answers: dict[str, Any]) -> OPNsenseClient:
    client = OPNsenseClient(
        host="192.0.2.1", api_key="k", api_secret="s", port=443, verify_ssl=False
    )

    async def request(method: str, url: str, **_: Any) -> MagicMock:
        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url
        return _response(answers[path])

    client._client = AsyncMock()
    client._client.is_closed = False
    client._client.request = AsyncMock(side_effect=request)
    return client


def _calls(client: OPNsenseClient) -> list[tuple[str, str, Any, Any]]:
    out = []
    for call in client._client.request.await_args_list:
        method = call.args[0] if call.args else call.kwargs["method"]
        url = call.args[1] if len(call.args) > 1 else call.kwargs["url"]
        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url
        out.append((method, path, call.kwargs.get("params"), call.kwargs.get("json")))
    return out


# ── the client asks the 26.x names ──────────────────────────────────────────


@patch("app.adapters.opnsense.client._is_adapter_read_only", lambda: True)
async def test_the_state_table_is_searched_in_read_only_mode() -> None:
    client = _client({"/api/diagnostics/firewall/query_states": {"rows": [_STATE], "total": 15}})
    reply = await client.get_connections(limit=STATE_ROWS)
    assert reply["total"] == 15
    method, path, _params, body = _calls(client)[0]
    assert (method, path) == ("POST", "/api/diagnostics/firewall/query_states")
    assert body == {"current": 1, "rowCount": STATE_ROWS}


@patch("app.adapters.opnsense.client._is_adapter_read_only", lambda: True)
async def test_an_address_is_looked_up_with_the_address_parameter() -> None:
    client = _client({"/api/diagnostics/dns/reverse_lookup": {"192.0.2.53": "ns.example"}})
    assert await client.dns_lookup("192.0.2.53") == {"192.0.2.53": "ns.example"}
    assert _calls(client) == [
        ("GET", "/api/diagnostics/dns/reverse_lookup", {"address": "192.0.2.53"}, None)
    ]


@patch("app.adapters.opnsense.client._is_adapter_read_only", lambda: True)
async def test_a_name_is_looked_up_forward_in_read_only_mode() -> None:
    answer = {"result": "ok", "response": {"A": {"answers": [], "query_time": "1 msec"}}}
    client = _client({"/api/diagnostics/dns_diagnostics/set": answer})
    assert await client.dns_lookup("example.org") == answer
    assert _calls(client) == [
        (
            "POST",
            "/api/diagnostics/dns_diagnostics/set",
            None,
            {"dns": {"settings": {"hostname": "example.org", "server": ""}}},
        )
    ]


def test_only_the_lookup_itself_is_a_read() -> None:
    assert _is_read_only_post("/api/diagnostics/dns_diagnostics/set")
    assert _is_read_only_post("/api/diagnostics/firewall/query_states")
    assert not _is_read_only_post("/api/diagnostics/firewall/flush_states")
    assert not _is_read_only_post("/api/diagnostics/firewall/kill_states")


async def test_the_changelog_list_comes_from_firmware_info() -> None:
    rows = [{"version": "26.7.1", "date": "2026-11-01"}]
    client = _client({"/api/core/firmware/info": {"product_version": "26.7", "changelog": rows}})
    assert await client.get_firmware_changelog() == {"changelog": rows}
    assert [c[1] for c in _calls(client)] == ["/api/core/firmware/info"]

    empty = _client({"/api/core/firmware/info": {"product_version": "26.7"}})
    assert await empty.get_firmware_changelog() == {"changelog": []}


# ── the adapter's answers ───────────────────────────────────────────────────


def test_a_state_row_reads_as_a_connection() -> None:
    data = connections({"rows": [_STATE], "total": 1, "rowCount": 1, "current": 1})
    assert data == {
        "connections": [
            {
                "protocol": "tcp",
                "source": "192.0.2.10:50544",
                "destination": "198.51.100.7:443",
                "nat": "",
                "state": "FIN_WAIT_2:FIN_WAIT_2",
                "direction": "in",
                "interface": "all",
                "rule": "Default allow LAN to any rule",
                "bytes": 10907,
                "packets": 48,
                "age": "00:01:12",
                "expires_in": "00:00:18",
            }
        ],
        "count": 1,
        "truncated": False,
    }
    rows = table_rows(data, "connections")
    assert [r["source"] for r in rows] == ["192.0.2.10:50544"]
    assert table_count(data, "connections") == 1


def test_ipv6_ends_and_a_nat_address_read_plainly() -> None:
    row = dict(
        _STATE,
        src_addr="2001:db8::10",
        src_port="5353",
        nat_addr="203.0.113.1",
        nat_port="61000",
        bytes=7,
        pkts=None,
    )
    out = connections({"rows": [row], "total": 1})["connections"][0]
    assert out["source"] == "[2001:db8::10]:5353"
    assert out["nat"] == "203.0.113.1:61000"
    assert (out["bytes"], out["packets"]) == (7, None)


def test_a_read_that_stopped_at_its_limit_says_so() -> None:
    data = connections({"rows": [_STATE, _STATE], "total": 404}, limit=2)
    assert (data["count"], data["truncated"]) == (404, True)
    assert connections({"current": "15", "limit": "404500"}) == {
        "connections": [],
        "count": 0,
        "truncated": False,
    }


class _Api:
    def __init__(self, **answers: Any) -> None:
        self.answers = answers
        self.calls: list[Any] = []

    async def get_connections(self, limit: int = 1000) -> Any:
        self.calls.append(("get_connections", limit))
        return self.answers["connections"]

    async def dns_lookup(self, hostname: str) -> Any:
        self.calls.append(("dns_lookup", hostname))
        return self.answers["dns"]

    async def post_first(self, payload: dict[str, Any], *paths: str) -> Any:
        self.calls.append(("post_first", paths))
        for path in paths:
            answer = self.answers.get(path)
            if isinstance(answer, Exception):
                continue
            return answer
        raise OPNsenseAPIError("not found", status_code=404)


def _adapter(api: _Api) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api = api  # type: ignore[assignment]
    return adapter


async def test_the_adapter_lists_the_state_table() -> None:
    api = _Api(connections={"rows": [_STATE], "total": 15})
    result = await _adapter(api).get_connections()
    assert result.success, result.error
    assert api.calls == [("get_connections", STATE_ROWS)]
    assert result.data["count"] == 15
    assert result.data["truncated"] is True
    assert result.data["connections"][0]["destination"] == "198.51.100.7:443"


_SESSION = {
    "zoneid": "0",
    "sessionId": "c2Vzc2lvbg==",
    "authenticated_via": "---ip---",
    "userName": "guest",
    "startTime": 1765100000.5,
    "ipAddress": "192.0.2.50",
    "macAddress": "00:00:5e:00:53:01",
    "packets_in": 10,
    "packets_out": 12,
    "bytes_in": 1000,
    "bytes_out": 1200,
    "last_accessed": 1765100100,
    "acc_session_timeout": None,
}


async def test_captive_portal_sessions_come_from_the_search() -> None:
    api = _Api(**{"/api/captiveportal/session/search": {"rows": [_SESSION], "total": 1}})
    result = await _adapter(api).get_captive_portal_sessions()
    assert result.success, result.error
    assert api.calls == [
        ("post_first", ("/api/captiveportal/session/search", "/api/captiveportal/session/list"))
    ]
    [session] = result.data["captive_portal_sessions"]
    assert (session["username"], session["ip_address"], session["zone"]) == (
        "guest",
        "192.0.2.50",
        "0",
    )


async def test_the_bare_list_of_an_older_firewall_is_read_too() -> None:
    api = _Api(
        **{
            "/api/captiveportal/session/search": OPNsenseAPIError("nf", status_code=404),
            "/api/captiveportal/session/list": [_SESSION],
        }
    )
    result = await _adapter(api).get_captive_portal_sessions()
    assert result.success, result.error
    assert [s["username"] for s in result.data["captive_portal_sessions"]] == ["guest"]
    assert result.data["count"] == 1


# ── DNS answers ─────────────────────────────────────────────────────────────


def test_a_forward_lookup_lists_its_answer_lines() -> None:
    raw = {
        "result": "ok",
        "response": {
            "A": {
                "answers": ["example.org.\t300\tIN\tA\t192.0.2.80"],
                "query_time": "12 msec",
                "server": "127.0.0.1",
            },
            "AAAA": {"answers": [], "query_time": "1 msec", "server": "127.0.0.1"},
            "MX": {"answers": ["example.org.\t300\tIN\tMX\t10 mail.example.org."]},
        },
    }
    data, reason = dns_answer("example.org", raw)
    assert reason is None
    assert data == {
        "hostname": "example.org",
        "results": [
            {"type": "A", "name": "example.org.", "ttl": "300", "value": "192.0.2.80"},
            {"type": "MX", "name": "example.org.", "ttl": "300", "value": "10 mail.example.org."},
        ],
        "server": "127.0.0.1",
        "query_time": "12 msec",
    }


def test_a_failed_lookup_says_why() -> None:
    assert dns_answer("x.invalid", {"result": "ok", "response": {"error_message": "NXDOMAIN"}}) == (
        None,
        "NXDOMAIN",
    )
    refused = {
        "result": "failed",
        "validations": {"dns.settings.hostname": "Provide a valid hostname"},
    }
    assert dns_answer("bad host", refused) == (None, "Provide a valid hostname")


def test_a_reverse_lookup_gives_the_name_or_none() -> None:
    assert dns_answer("192.0.2.53", {"192.0.2.53": "ns.example"})[0] == {
        "hostname": "192.0.2.53",
        "results": [{"type": "PTR", "name": "192.0.2.53", "ttl": "", "value": "ns.example"}],
    }
    # gethostbyaddr answers the address itself when it has no name.
    assert dns_answer("192.0.2.54", {"192.0.2.54": "192.0.2.54"})[0] == {
        "hostname": "192.0.2.54",
        "results": [],
    }


async def test_the_adapter_reports_a_failed_lookup_as_failed() -> None:
    api = _Api(dns={"result": "ok", "response": {"error_message": "NXDOMAIN"}})
    result = await _adapter(api).run_dns_lookup("x.invalid")
    assert not result.success
    assert "NXDOMAIN" in (result.error or "")
