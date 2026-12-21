# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Production-safety tests for the OpenWrt ubus client read-only gate.

OpenWrt was — alongside Omada — one of two adapters whose request layer
never refused live-device writes while ``ADAPTER_READ_ONLY`` was engaged
(external pre-public review, finding F1). Unlike the REST
adapters (which classify by HTTP verb), ubus tunnels BOTH reads and
writes over the same ``POST /ubus``, so the gate classifies by the ubus
*method verb*.

These tests assert the restored contract:

1. The verb classifier flags every mutating ubus call and no read.
2. ``client.call`` refuses a write while read-only is engaged and we are
   NOT inside an approved staged-apply window.
3. A read is never gated.
4. A staged apply (``apply_window``) is permitted even under read-only —
   that's the sanctioned write path.
5. With read-only cleared the gate is a no-op (live-write deployments).

The session + transport are mocked everywhere, so **no live OpenWrt box
is contacted** by this module.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.openwrt.client import (
    OpenWRTAPIError,
    OpenWRTClient,
    _is_adapter_read_only,
    _is_read_only_exec,
    _is_ubus_write,
)


def _make_client() -> OpenWRTClient:
    """Build a client pointed at a TEST-NET-1 (RFC 5737) host so the test
    can never accidentally talk to a real device on the LAN."""
    return OpenWRTClient(host="192.0.2.1", username="root", password="x", port=80)


def _stub_transport(client: OpenWRTClient) -> AsyncMock:
    """Replace the session + raw-call layer so a call that PASSES the gate
    resolves to a sentinel instead of opening a socket. Returns the
    ``_raw_call`` mock so a test can assert it was (not) awaited."""
    client._ensure_session = AsyncMock()  # type: ignore[assignment]
    raw = AsyncMock(return_value={"ok": 1})
    client._raw_call = raw  # type: ignore[assignment]
    return raw


# ─────────────────────────────────────────────────────────────────────────────
# Verb classifier
# ─────────────────────────────────────────────────────────────────────────────


class TestUbusWriteClassifier:
    """``_is_ubus_write`` is the heart of the gate — it must catch every
    mutating verb the client's write wrappers emit and never a read."""

    @pytest.mark.parametrize(
        "method",
        [
            "reboot",
            "halt",
            "poweroff",  # system power
            "restart",
            "reload",
            "start",
            "stop",  # service / network control
            "add",
            "set",
            "delete",
            "commit",
            "revert",
            "rename",
            "order",  # uci
            "apply",
            "rollback",  # uci apply / rollback
            "init",  # rc init (service start/stop/restart)
            "signal",  # service signal
            "up",
            "down",
            "renew",  # network.interface
            "exec",  # file exec (outside the read-only commands)
            # case-insensitive
            "SET",
            "Reboot",
            "COMMIT",
        ],
    )
    def test_writes_classified(self, method: str) -> None:
        assert _is_ubus_write(method) is True

    @pytest.mark.parametrize(
        "method",
        [
            "board",
            "info",
            "dump",
            "status",
            "get",
            "changes",
            "list",
            "read",
            "backup",
            "getDHCPLeases",
            "getMountPoints",
            "getProcessList",
            "packagelist",
        ],
    )
    def test_reads_not_classified(self, method: str) -> None:
        assert _is_ubus_write(method) is False


# ─────────────────────────────────────────────────────────────────────────────
# call() read-only gate
# ─────────────────────────────────────────────────────────────────────────────


class TestCallReadOnlyGate:
    @pytest.mark.asyncio
    @patch("app.adapters.openwrt.client._is_adapter_read_only", lambda: True)
    @pytest.mark.parametrize(
        "path,method,params",
        [
            ("uci", "set", {"config": "firewall", "section": "@rule[0]"}),
            ("uci", "add", {"config": "firewall", "type": "rule"}),
            ("uci", "delete", {"config": "firewall", "section": "x"}),
            ("uci", "commit", {"config": "firewall"}),
            ("system", "reboot", None),
            ("system", "halt", None),
            ("network", "restart", None),
            ("network", "reload", None),
            ("rc", "init", {"name": "firewall", "action": "restart"}),
            ("file", "exec", {"command": "/sbin/reboot"}),
            ("file", "exec", {"command": "/bin/sh", "params": ["-c", "id"]}),
            ("file", "exec", {"command": "/sbin/ip", "params": ["-4", "neigh", "flush", "all"]}),
            (
                "file",
                "exec",
                {"command": "/bin/ping", "params": ["-c", "3", "-W", "1", "192.0.2.9"], "env": {}},
            ),
        ],
    )
    async def test_write_refused_under_read_only(
        self, path: str, method: str, params: dict | None
    ) -> None:
        client = _make_client()
        raw = _stub_transport(client)
        with pytest.raises(OpenWRTAPIError) as exc:
            await client.call(path, method, params)
        assert "ADAPTER_READ_ONLY" in str(exc.value)
        # The write must never have reached the transport.
        raw.assert_not_awaited()

    @pytest.mark.asyncio
    @patch("app.adapters.openwrt.client._is_adapter_read_only", lambda: True)
    @pytest.mark.parametrize(
        "path,method",
        [
            ("system", "board"),
            ("system", "info"),
            ("network.interface", "dump"),
            ("uci", "get"),
            ("uci", "changes"),
            ("service", "list"),
            ("luci-rpc", "getDHCPLeases"),
            ("rpc-sys", "backup"),
            ("luci", "getMountPoints"),
            ("log", "read"),
        ],
    )
    async def test_read_never_gated(self, path: str, method: str) -> None:
        client = _make_client()
        raw = _stub_transport(client)
        result = await client.call(path, method)
        assert result == {"ok": 1}
        raw.assert_awaited_once()

    @pytest.mark.asyncio
    @patch("app.adapters.openwrt.client._is_adapter_read_only", lambda: True)
    @pytest.mark.parametrize(
        "read",
        [
            lambda c: c.get_arp_table(),
            lambda c: c.get_ndp_table(),
            lambda c: c.run_ping("192.0.2.9", 3),
            lambda c: c.run_traceroute("2001:db8::1"),
            lambda c: c.run_nslookup("example.org"),
            lambda c: c.exec_command("/usr/libexec/syslog-wrapper"),
        ],
        ids=["arp", "ndp", "ping", "traceroute", "nslookup", "syslog"],
    )
    async def test_fixed_read_only_commands_pass_the_gate(self, read) -> None:
        """The diagnostics and neighbour reads run through ``file exec``; only
        their exact argument lists are reads, so they work in read-only mode."""
        client = _make_client()
        raw = _stub_transport(client)
        await read(client)
        raw.assert_awaited_once()
        path, method, params = raw.await_args.args
        assert (path, method) == ("file", "exec")
        assert _is_read_only_exec(params)

    @pytest.mark.asyncio
    @patch("app.adapters.openwrt.client._is_adapter_read_only", lambda: True)
    async def test_write_permitted_inside_apply_window(self) -> None:
        """A sanctioned staged apply opens ``apply_window`` AFTER the
        staging service's own ADAPTER_READ_ONLY + force gate — the client
        must let the write through there even while read-only is on."""
        client = _make_client()
        raw = _stub_transport(client)
        with apply_window():
            result = await client.call("uci", "commit", {"config": "firewall"})
        assert result == {"ok": 1}
        raw.assert_awaited_once()

    @pytest.mark.asyncio
    @patch("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    async def test_write_permitted_when_read_only_off(self) -> None:
        """Operators who deliberately clear ADAPTER_READ_ONLY get direct
        live writes — the gate is a no-op for them."""
        client = _make_client()
        raw = _stub_transport(client)
        result = await client.call("system", "reboot")
        assert result == {"ok": 1}
        raw.assert_awaited_once()


# ─────────────────────────────────────────────────────────────────────────────
# Read-only flag default
# ─────────────────────────────────────────────────────────────────────────────


class TestReadOnlyFlagDefaults:
    def test_default_is_read_only(self) -> None:
        # Shipped default is True — no env override in this test process.
        assert _is_adapter_read_only() is True


# ─────────────────────────────────────────────────────────────────────────────
# The read-only ``file exec`` allowlist
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "params",
    [
        {"command": "/sbin/ip", "params": ["-6", "neigh", "show"]},
        {"command": "/usr/libexec/syslog-wrapper"},
        {"command": "/bin/ping", "params": ["-c", "10", "-W", "1", "fe80::1"]},
        {"command": "/bin/traceroute", "params": ["-n", "-m", "10", "-w", "1", "-q", "1", "a.b"]},
        {"command": "/usr/bin/nslookup", "params": ["openwrt.org"]},
        {"command": "/usr/sbin/nft", "params": ["--terse", "--json", "list", "ruleset"]},
    ],
)
def test_read_only_exec_accepts_the_fixed_commands(params: dict) -> None:
    assert _is_read_only_exec(params) is True


@pytest.mark.parametrize(
    "params",
    [
        None,
        {"command": "/sbin/ip", "params": ["-4", "neigh", "show"], "env": {"X": "1"}},
        {"command": "/sbin/ip", "params": ["-4", "neigh", "show", "dev", "br-lan"]},
        {"command": "/usr/libexec/syslog-wrapper", "params": ["-f"]},
        {"command": "/usr/sbin/nft", "params": ["flush", "ruleset"]},
        {"command": "/usr/sbin/nft", "params": ["--terse", "--json", "list", "ruleset", "-f"]},
        {"command": "/bin/ping", "params": ["-c", "11", "-W", "1", "192.0.2.9"]},
        {"command": "/bin/ping", "params": ["-c", "03", "-W", "1", "192.0.2.9"]},
        {"command": "/bin/ping", "params": ["-c", "3", "-W", "1", "-f"]},
        {"command": "/bin/ping", "params": ["-c", "3", "-W", "9", "192.0.2.9"]},
        {"command": "/usr/bin/nslookup", "params": ["-type=any"]},
        {"command": "/usr/bin/nslookup", "params": ["a.b\n"]},
        {"command": "/usr/bin/nslookup", "params": ["a.b", "192.0.2.53"]},
        {"command": "/bin/traceroute", "params": ["-n", "-m", "99", "-w", "1", "-q", "1", "a.b"]},
        {"command": "/bin/busybox", "params": ["ping", "a.b"]},
    ],
)
def test_read_only_exec_refuses_everything_else(params: dict | None) -> None:
    assert _is_read_only_exec(params) is False


@pytest.mark.parametrize(
    ("path", "method", "params", "named"),
    [
        ("uci", "get", {"config": "openvpn"}, "'openvpn' configuration"),
        ("uci", "set", {"config": "sqm", "section": "x"}, "'sqm' configuration"),
        ("file", "exec", {"command": "/bin/ping"}, None),
    ],
)
async def test_a_refused_uci_call_names_the_configuration(path, method, params, named) -> None:
    """rpcd refuses a UCI file the login's ACL does not list (a root login gets only
    the files an installed LuCI app grants): the lab OpenWrt with OpenVPN and no
    luci-app-openvpn answered every OpenVPN read "permission denied: uci.get", with
    nothing saying which file or what to change."""
    import httpx

    from app.adapters.exceptions import AdapterAuthenticationError

    client = _make_client()
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": [6]})
        ),
    )
    try:
        with pytest.raises(AdapterAuthenticationError) as refused:
            await client._raw_call(path, method, params)
    finally:
        await client._client.aclose()

    message = str(refused.value)
    assert message.startswith(f"OpenWRT permission denied: {path}.{method}")
    if named:
        assert named in message and "rpcd ACL" in message
    else:
        assert message == f"OpenWRT permission denied: {path}.{method}"


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(lambda: __import__("httpx").Response(504), id="gateway timeout"),
        pytest.param(lambda: __import__("httpx").Response(200, text="<html>"), id="not JSON"),
        pytest.param(
            lambda: __import__("httpx").Response(
                200, json={"jsonrpc": "2.0", "id": 1, "result": [7]}
            ),
            id="ubus TIMEOUT",
        ),
        pytest.param(lambda: __import__("httpx").Response(200, json=None), id="null"),
        pytest.param(lambda: __import__("httpx").Response(200, json=[]), id="a list"),
        pytest.param(lambda: __import__("httpx").Response(200, json={}), id="no result"),
        pytest.param(
            lambda: __import__("httpx").Response(200, json={"result": []}), id="no status"
        ),
        pytest.param(
            lambda: __import__("httpx").Response(200, json={"result": ["0"]}), id="status text"
        ),
        pytest.param(
            lambda: __import__("httpx").Response(200, json={"error": None}), id="null error"
        ),
        pytest.param(
            lambda: __import__("httpx").Response(200, json={"error": {}}), id="empty error"
        ),
        pytest.param(
            lambda: __import__("httpx").Response(
                200, headers={"content-length": str(10**9)}, content=b"{}"
            ),
            id="over the size cap",
        ),
    ],
)
async def test_a_write_without_a_readable_answer_may_have_landed(answer) -> None:
    import httpx

    from app.services.adapter_staging import outcome_is_unknown

    client = _make_client()
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1", transport=httpx.MockTransport(lambda _req: answer())
    )
    try:
        with pytest.raises(Exception) as wrote:
            await client._raw_call("uci", "set", {"config": "network"})
        try:
            await client._raw_call("uci", "get", {"config": "network"})
        except Exception as exc:
            assert not outcome_is_unknown(exc)
    finally:
        await client._client.aclose()

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"jsonrpc": "2.0", "id": 1, "error": None}, id="a null error alone"),
        pytest.param({"jsonrpc": "2.0", "id": 1}, id="neither result nor error"),
        pytest.param({"result": []}, id="an empty result"),
        pytest.param({"result": None}, id="a null result"),
        pytest.param({"result": {"values": {}}}, id="a result that is no list"),
        pytest.param({"result": [True]}, id="a status of true"),
        pytest.param({"result": ["0"]}, id="a status in text"),
        pytest.param({"result": [0.0]}, id="a status with a fraction"),
        pytest.param({"result": [0, "values"]}, id="data that is no object"),
        pytest.param({"result": [0, []]}, id="data in a list"),
        # what came after the data went unread.
        pytest.param({"result": [0, {}, 7]}, id="something after the data"),
        pytest.param({"result": [0, {"values": {}}, {}]}, id="two objects of data"),
    ],
)
async def test_a_read_without_a_ubus_status_reads_nothing(body) -> None:
    """``{"error": null}`` without a result, or an
    empty result list, was read as an empty configuration: a removal or a DHCP check
    then found nothing where the device holds something. ubus answers ``[status]`` or
    ``[status, {data}]``; anything else is no answer."""
    import httpx

    from app.adapters.exceptions import AdapterConnectionError

    client = _make_client()
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=body)),
    )
    try:
        with pytest.raises(AdapterConnectionError, match="without a ubus status"):
            await client._raw_call("uci", "get", {"config": "dhcp"})
    finally:
        await client._client.aclose()


@pytest.mark.parametrize(
    ("body", "read"),
    [
        pytest.param({"result": [0]}, {}, id="a status alone"),
        pytest.param({"result": [0, {"values": {}}]}, {"values": {}}, id="a status and data"),
        pytest.param({"error": None, "result": [0, {"a": 1}]}, {"a": 1}, id="JSON-RPC 1.0"),
    ],
)
async def test_a_read_with_its_ubus_status_reads_its_data(body, read) -> None:
    import httpx

    client = _make_client()
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=body)),
    )
    try:
        assert await client._raw_call("uci", "get", {"config": "dhcp"}) == read
    finally:
        await client._client.aclose()


@pytest.mark.parametrize(
    ("body", "counted"),
    [
        pytest.param({"error": None, "result": [0]}, "accepted", id="JSON-RPC 1.0 success"),
        pytest.param(
            {"error": {"code": -32002, "message": "Access denied"}}, "refused", id="rpc error"
        ),
        pytest.param({"error": {}}, "lost", id="error without its code"),
        pytest.param({"result": [7]}, "lost", id="ubus TIMEOUT"),
        pytest.param(
            {"error": {"code": -32601, "message": "Method not found"}}, "refused", id="rpc method"
        ),
        pytest.param(
            {"error": {"code": -32603, "message": "Internal error"}}, "lost", id="rpc internal"
        ),
        pytest.param(
            {"error": {"code": -32003, "message": "ubus request timed out"}},
            "lost",
            id="rpc ubus timeout",
        ),
        pytest.param(
            {"error": {"code": -32099, "message": "?"}}, "lost", id="rpc code it does not know"
        ),
        pytest.param({"result": [2]}, "refused", id="ubus INVALID_ARGUMENT"),
        pytest.param({"result": [4]}, "refused", id="ubus NOT_FOUND"),
        pytest.param({"result": [9]}, "lost", id="ubus UNKNOWN_ERROR"),
        pytest.param({"result": [13]}, "lost", id="ubus SYSTEM_ERROR"),
        pytest.param({"result": [42]}, "lost", id="ubus status it does not know"),
        # a reply that is two answers is neither.
        pytest.param(
            {"result": [0], "error": {"code": -32602, "message": "Invalid params"}},
            "lost",
            id="a success and a refusal",
        ),
        pytest.param(
            {"result": [2], "error": {"code": -32002, "message": "Access denied"}},
            "lost",
            id="two refusals",
        ),
        pytest.param({"result": [0, {}, 7]}, "lost", id="something after the data"),
    ],
)
async def test_a_write_is_counted_by_what_its_reply_says(monkeypatch, body, counted) -> None:
    import httpx

    from app.adapters.apply_context import counting_device_writes

    client = _make_client()
    client._ensure_session = AsyncMock()  # type: ignore[method-assign]
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=body)),
    )
    try:
        with apply_window(), counting_device_writes() as ledger:
            try:
                await client.call("uci", "set", {"config": "network"})
            except Exception:
                pass
    finally:
        await client._client.aclose()

    assert {
        "accepted": ledger.accepted,
        "refused": ledger.refused,
        "lost": ledger.lost,
    }[counted] == 1 and ledger.accepted + ledger.refused + ledger.lost == 1


@pytest.mark.parametrize(
    "body",
    [{"result": [0]}, {"result": [0, {}]}, {}],
    ids=["ubus status 0", "status 0 with data", "no ubus status"],
)
async def test_a_write_answered_202_is_unsettled(body) -> None:
    """a write answered HTTP 202 with ubus status 0 counted as
    done, in the device-write ledger too. Accepted is not done."""
    import httpx

    from app.adapters.apply_context import counting_device_writes
    from app.adapters.openwrt.client import OpenWRTUnsettledWriteError

    client = _make_client()
    client._ensure_session = AsyncMock()  # type: ignore[method-assign]
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _req: httpx.Response(202, json=body)),
    )
    try:
        with apply_window(), counting_device_writes() as ledger:
            with pytest.raises(OpenWRTUnsettledWriteError):
                await client.call("uci", "set", {"config": "network"})
    finally:
        await client._client.aclose()

    assert ledger.lost == 1 and ledger.accepted == 0


@pytest.mark.parametrize("status", [202, 206, 203], ids=["202", "206", "203"])
async def test_a_read_not_answered_200_is_not_an_answer(status: int) -> None:
    """ubus answers a call it ran with 200. A read accepted and not finished (202), or
    answered in part (206), is not every value there is (a
    read answered 202 was read as whole)."""
    import httpx

    from app.adapters.exceptions import AdapterConnectionError, AdapterUnreadableWriteError

    client = _make_client()
    client._ensure_session = AsyncMock()  # type: ignore[method-assign]
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(status, json={"result": [0, {"values": {}}]})
        ),
    )
    try:
        with pytest.raises(AdapterConnectionError, match=f"HTTP {status}") as read:
            await client.call("uci", "get", {"config": "network"})
    finally:
        await client._client.aclose()

    assert not isinstance(read.value, AdapterUnreadableWriteError)


@pytest.mark.parametrize("status", [206, 203, 204], ids=["206", "203", "204"])
@pytest.mark.parametrize(
    "body", [{"result": [0]}, {"result": [0, {}]}], ids=["ubus status 0", "with data"]
)
async def test_a_write_answered_otherwise_than_200_is_unsettled(status: int, body) -> None:
    """HTTP 206 with ``{"result":[0]}`` passed the
    status check and the ubus status, and the ledger counted the write made: a grouped
    VLAN change could finish on part of an answer."""
    import httpx

    from app.adapters.apply_context import counting_device_writes
    from app.adapters.openwrt.client import OpenWRTUnsettledWriteError

    client = _make_client()
    client._ensure_session = AsyncMock()  # type: ignore[method-assign]
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _req: httpx.Response(status, json=body)),
    )
    try:
        with apply_window(), counting_device_writes() as ledger:
            with pytest.raises(OpenWRTUnsettledWriteError, match="may have been made"):
                await client.call("uci", "set", {"config": "network"})
    finally:
        await client._client.aclose()

    assert ledger.lost == 1 and ledger.accepted == 0


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"result": [0, {"values": {}}], "error": {"code": -32602}}, id="a refusal"),
        pytest.param({"result": [0], "error": "x"}, id="an error in text"),
    ],
)
async def test_a_read_answered_with_a_result_and_an_error_reads_nothing(body) -> None:
    """a reply with both a result and an error says
    two things; a read so answered read nothing."""
    import httpx

    from app.adapters.exceptions import AdapterConnectionError

    client = _make_client()
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=body)),
    )
    try:
        with pytest.raises(AdapterConnectionError, match="both a result and an error"):
            await client._raw_call("uci", "get", {"config": "dhcp"})
    finally:
        await client._client.aclose()


# ── gate 10, ───────────────────────────────────────────────────────


def _answered(status: int, body: object, sent: list[int]) -> OpenWRTClient:
    """A client whose next call is numbered 12, answered with ``status`` and ``body``
    (a JSON body, or text); ``sent`` collects the ids the requests carried."""
    import json

    import httpx

    def _answer(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content)["id"])
        if isinstance(body, str):
            return httpx.Response(status, text=body)
        return httpx.Response(status, json=body)

    client = _make_client()
    client._ensure_session = AsyncMock()  # type: ignore[method-assign]
    client._rpc_id = 11
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1", transport=httpx.MockTransport(_answer)
    )
    return client


async def _write_counted(client: OpenWRTClient) -> tuple[int, int, int, BaseException | None]:
    from app.adapters.apply_context import counting_device_writes

    raised: BaseException | None = None
    try:
        with apply_window(), counting_device_writes() as ledger:
            try:
                await client.call("uci", "set", {"config": "network"})
            except Exception as exc:  # noqa: BLE001 - what it raised is checked below
                raised = exc
    finally:
        await client._client.aclose()
    return ledger.accepted, ledger.refused, ledger.lost, raised


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"jsonrpc": "2.0", "id": 11, "result": [0]}, id="another call's success"),
        pytest.param({"jsonrpc": "2.0", "id": 11, "result": [2]}, id="another call's refusal"),
        pytest.param(
            {"jsonrpc": "2.0", "id": 13, "error": {"code": -32002, "message": "Access denied"}},
            id="another call's rpc refusal",
        ),
        pytest.param({"jsonrpc": "2.0", "id": "12", "result": [0]}, id="the id in text"),
        pytest.param({"jsonrpc": "2.0", "id": 12.0, "result": [0]}, id="the id with a fraction"),
        pytest.param({"jsonrpc": "2.0", "id": None, "result": [0]}, id="a null id on a result"),
    ],
)
async def test_a_write_answered_with_another_call_s_reply_may_have_been_made(body) -> None:
    """the client numbered each request and never read
    the number back, so call 12 took ``{"id": 11, "result": [0]}`` for its own success
    (and another call's refusal for its own). A reply to another call says nothing of
    this one: the write may have been made."""
    from app.services.adapter_staging import outcome_is_unknown

    sent: list[int] = []
    accepted, refused, lost, raised = await _write_counted(_answered(200, body, sent))

    assert sent == [12]
    assert (accepted, refused, lost) == (0, 0, 1)
    assert raised is not None and outcome_is_unknown(raised)
    assert "reply to another call" in str(raised)


async def test_a_read_answered_with_another_call_s_reply_read_nothing() -> None:
    from app.adapters.exceptions import AdapterConnectionError

    sent: list[int] = []
    client = _answered(200, {"id": 11, "result": [0, {"values": {}}]}, sent)
    try:
        with pytest.raises(AdapterConnectionError, match="reply to another call"):
            await client.call("uci", "get", {"config": "dhcp"})
    finally:
        await client._client.aclose()


@pytest.mark.parametrize(
    ("body", "counted"),
    [
        pytest.param({"jsonrpc": "2.0", "id": 12, "result": [0]}, (1, 0, 0), id="its own id"),
        pytest.param({"jsonrpc": "2.0", "result": [0]}, (1, 0, 0), id="no id"),
        pytest.param({"jsonrpc": "2.0", "id": 12, "result": [2]}, (0, 1, 0), id="its refusal"),
        pytest.param(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            (0, 1, 0),
            id="a request it could not read",
        ),
    ],
)
async def test_a_reply_that_names_this_call_or_none_is_read(body, counted) -> None:
    sent: list[int] = []
    accepted, refused, lost, _raised = await _write_counted(_answered(200, body, sent))

    assert (accepted, refused, lost) == counted


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(403, {"result": [0]}, id="403 with a ubus success"),
        pytest.param(401, {"id": 12, "result": [0, {}]}, id="401 with a success and data"),
        pytest.param(400, {"result": [7]}, id="400 with a ubus timeout"),
        pytest.param(403, {"error": {"code": -32603, "message": "x"}}, id="403, an rpc fault"),
        pytest.param(
            400, {"result": [2], "error": {"code": -32002}}, id="400 with a result and an error"
        ),
        pytest.param(403, {"id": 11, "result": [6]}, id="403 with another call's refusal"),
        pytest.param(400, {"result": "done"}, id="400 with a result that is no status"),
        pytest.param(403, {"error": "denied"}, id="403 with an error that has no code"),
    ],
)
async def test_an_http_refusal_whose_reply_does_not_refuse_the_write_may_have_been_made(
    status, body
) -> None:
    """an HTTP 403 carrying ``{"result":[0]}`` was an
    authentication refusal before its reply was read, and a group undid its other
    members for it. Refused by its status in a reply that does not refuse it, the write
    may have been made."""
    from app.services.adapter_staging import outcome_is_unknown

    sent: list[int] = []
    accepted, refused, lost, raised = await _write_counted(_answered(status, body, sent))

    assert (accepted, refused, lost) == (0, 0, 1)
    assert raised is not None and outcome_is_unknown(raised)
    assert "does not refuse it" in str(raised)


@pytest.mark.parametrize(
    ("status", "body", "kind"),
    [
        pytest.param(403, {"result": [6]}, "auth", id="403 with permission denied"),
        pytest.param(
            403,
            {"error": {"code": -32002, "message": "Access denied"}},
            "auth",
            id="403 with an rpc refusal",
        ),
        pytest.param(401, {"result": [6]}, "auth", id="401 with permission denied"),
        pytest.param(403, {}, "auth", id="403 with an empty object"),
        pytest.param(403, "Forbidden", "auth", id="403 with text"),
        pytest.param(400, {"result": [2]}, "refused", id="400 with a ubus refusal"),
        pytest.param(404, "<html>no</html>", "refused", id="404 with a page"),
        pytest.param(400, {"error": None, "result": None}, "refused", id="400 saying nothing"),
    ],
)
async def test_an_http_refusal_whose_reply_agrees_is_a_refusal(status, body, kind) -> None:
    from app.adapters.exceptions import AdapterAuthenticationError, AdapterConnectionError
    from app.services.adapter_staging import outcome_is_unknown

    sent: list[int] = []
    accepted, refused, lost, raised = await _write_counted(_answered(status, body, sent))

    assert (accepted, refused, lost) == (0, 1, 0)
    assert raised is not None and not outcome_is_unknown(raised)
    expected = AdapterAuthenticationError if kind == "auth" else AdapterConnectionError
    assert isinstance(raised, expected)


async def test_a_read_refused_by_http_stays_refused_whatever_its_reply_says() -> None:
    from app.adapters.exceptions import AdapterAuthenticationError

    sent: list[int] = []
    client = _answered(403, {"result": [0, {"values": {}}]}, sent)
    try:
        with pytest.raises(AdapterAuthenticationError):
            await client.call("uci", "get", {"config": "dhcp"})
    finally:
        await client._client.aclose()


# ── gate 10, ──────────────────────────────────────


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(403, {"jsonrpc": "2.0", "id": 11, "result": None}, id="another call, null"),
        pytest.param(403, {"id": 11}, id="another call's id alone"),
        pytest.param(401, {"id": "12"}, id="the id in text, alone"),
        pytest.param(403, {"id": None}, id="a null id on nothing"),
        pytest.param(403, {"jsonrpc": "2.0", "id": 12, "result": [6, {}, 0]}, id="[6, {}, 0]"),
        pytest.param(403, {"jsonrpc": "2.0", "id": 12, "result": [6, {}]}, id="[6, {}]"),
        pytest.param(400, {"result": [2, {"values": {}}]}, id="a refusal with data"),
    ],
)
async def test_an_http_refusal_whose_reply_is_no_refusal_of_this_call_may_have_been_made(
    status, body
) -> None:
    """``{"id": 11, "result": null}`` for call 12 and a
    refusal of another shape than ubus gives (``[6, {}, 0]``) were read as refusing the
    write. A reply that names another call, or no refusal ubus gives, says the write may
    have been made."""
    from app.services.adapter_staging import outcome_is_unknown

    sent: list[int] = []
    accepted, refused, lost, raised = await _write_counted(_answered(status, body, sent))

    assert sent == [12]
    assert (accepted, refused, lost) == (0, 0, 1)
    assert raised is not None and outcome_is_unknown(raised)


async def test_an_http_refusal_too_large_to_read_may_have_been_made(monkeypatch) -> None:
    """A reply over the size the client reads may say anything: it was taken as agreeing
    with the HTTP status."""
    import app.adapters.openwrt.client as openwrt_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(openwrt_client, "_MAX_OPENWRT_RESPONSE_BYTES", 64)
    sent: list[int] = []
    body = {"jsonrpc": "2.0", "id": 12, "result": [6], "pad": "x" * 200}
    accepted, refused, lost, raised = await _write_counted(_answered(403, body, sent))

    assert (accepted, refused, lost) == (0, 0, 1)
    assert raised is not None and outcome_is_unknown(raised)


async def test_a_reload_refused_in_another_call_s_reply_restarts_nothing() -> None:
    """A 403 to ``network.reload`` whose reply named another call was an authentication
    refusal, and the fallback sent ``network.restart``, which takes every interface down
    and up. The reload may have been made: nothing more is sent."""
    sent: list[int] = []
    client = _answered(403, {"jsonrpc": "2.0", "id": 11, "result": None}, sent)
    try:
        with apply_window():
            answer = await client.reload_network()
    finally:
        await client._client.aclose()

    assert sent == [12]
    assert answer["reload_skipped"] is True
    assert "may have been made" in answer["reason"]


async def test_a_reload_refused_as_unauthenticated_falls_back_to_a_restart() -> None:
    """An account whose ACL grants ``restart`` only still gets its network applied."""
    import json

    import httpx

    calls: list[str] = []

    def _answer(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)
        calls.append(sent["params"][2])
        if sent["params"][2] == "reload":
            return httpx.Response(403, json={"jsonrpc": "2.0", "id": sent["id"], "result": [6]})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": sent["id"], "result": [0]})

    client = _make_client()
    client._ensure_session = AsyncMock()  # type: ignore[method-assign]
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1", transport=httpx.MockTransport(_answer)
    )
    try:
        with apply_window():
            await client.reload_network()
    finally:
        await client._client.aclose()

    assert calls == ["reload", "restart"]


# ── gate 10, ──────────────────────────────────────


@pytest.mark.parametrize(
    "result",
    [
        pytest.param([6, {}], id="[6, {}]"),
        pytest.param([4, {"values": {}}], id="[4, values]"),
        pytest.param([2, {"x": 1}], id="[2, data]"),
    ],
)
async def test_a_refusal_next_to_data_under_http_200_may_have_been_made(result) -> None:
    """read ``[6, {}]`` under HTTP 403 as no
    refusal ubus gives, and under HTTP 200 the same reply was an authentication
    refusal. ubus refuses with its status alone (every refusal the lab box answered is
    ``[4]``): a write answered with a status next to data may have been made."""
    from app.services.adapter_staging import outcome_is_unknown

    sent: list[int] = []
    body = {"jsonrpc": "2.0", "id": 12, "result": result}
    accepted, refused, lost, raised = await _write_counted(_answered(200, body, sent))

    assert sent == [12]
    assert (accepted, refused, lost) == (0, 0, 1)
    assert raised is not None and outcome_is_unknown(raised)


async def test_a_read_answered_a_refusal_next_to_data_read_nothing() -> None:
    from app.adapters.exceptions import AdapterConnectionError

    sent: list[int] = []
    client = _answered(200, {"jsonrpc": "2.0", "id": 12, "result": [4, {"values": {}}]}, sent)
    try:
        with pytest.raises(AdapterConnectionError) as read:
            await client.call("uci", "get", {"config": "network", "section": "vlan40"})
    finally:
        await client._client.aclose()

    assert not isinstance(read.value, OpenWRTAPIError)


async def test_a_reload_answered_permission_denied_with_data_restarts_nothing() -> None:
    """``[6, {}]`` under HTTP 200 sent the fallback ``network.restart``, which takes
    every interface down and up."""
    sent: list[int] = []
    client = _answered(200, {"jsonrpc": "2.0", "id": 12, "result": [6, {}]}, sent)
    try:
        with apply_window():
            answer = await client.reload_network()
    finally:
        await client._client.aclose()

    assert sent == [12]
    assert answer["reload_skipped"] is True
    assert "may have been made" in answer["reason"]


async def test_a_bare_not_found_to_a_delete_is_still_the_section_gone() -> None:
    """``[4]`` alone, as the lab box answers a delete of a section it does not have,
    stays ubus's NOT_FOUND (``_delete_sections`` takes it as already gone), while
    ``[4, {"values": ...}]`` to the same delete may have been made."""
    from app.services.adapter_staging import outcome_is_unknown

    for result, gone in (([4], True), ([4, {"values": {}}], False)):
        client = _answered(200, {"jsonrpc": "2.0", "id": 12, "result": result}, [])
        try:
            with apply_window(), pytest.raises(Exception) as deleted:
                await client.uci_delete("network", "vlan40")
        finally:
            await client._client.aclose()
        if gone:
            assert isinstance(deleted.value, OpenWRTAPIError) and deleted.value.code == 4
            assert not outcome_is_unknown(deleted.value)
        else:
            assert not isinstance(deleted.value, OpenWRTAPIError)
            assert outcome_is_unknown(deleted.value)


@pytest.mark.parametrize(
    ("answer", "read"),
    [
        pytest.param({}, False, id="a status alone"),
        pytest.param({"values": None}, False, id="values null"),
        pytest.param({"values": []}, False, id="values a list"),
        pytest.param({"values": {}}, True, id="an empty configuration"),
        pytest.param({"values": {"lan": {".type": "dhcp"}}}, True, id="a section"),
        pytest.param(
            {
                "values": {
                    "lan": {".type": "dhcp", "interface": "lan", "dhcp_option": ["6,1.1.1.1"]}
                }
            },
            True,
            id="a section with an option and a list",
        ),
        # a section that is not one OpenWrt wrote was
        # passed over, and the removal found its scope absent.
        pytest.param({"values": {"dhcp_vlan40": None}}, False, id="a section null"),
        pytest.param({"values": {"dhcp_vlan40": "dhcp"}}, False, id="a section as text"),
        pytest.param({"values": {"dhcp_vlan40": {}}}, False, id="a section without its type"),
        # a type that names none was passed over by a
        # reader of a type, and the removal found the scope absent.
        pytest.param(
            {"values": {"dhcp_vlan40": {".type": "", "interface": "vlan40"}}},
            False,
            id="an empty type",
        ),
        pytest.param(
            {"values": {"dhcp_vlan40": {".type": " ", "interface": "vlan40"}}},
            False,
            id="a blank type",
        ),
        pytest.param(
            {"values": {"dhcp_vlan40": {".type": "dhcp ", "interface": "vlan40"}}},
            False,
            id="a type with a space",
        ),
        pytest.param(
            {"values": {"": {".type": "dhcp", "interface": "vlan40"}}},
            False,
            id="a section without a name",
        ),
        pytest.param(
            {"values": {"dhcp vlan40": {".type": "dhcp", "interface": "vlan40"}}},
            False,
            id="a section named otherwise than UCI names one",
        ),
        pytest.param(
            {"values": {"cfg01e48a": {".type": "dhcp", ".anonymous": True, "interface": "lan"}}},
            True,
            id="an anonymous section",
        ),
        # a type is any printable ASCII without a
        # space (uci_validate_type); a network read with a bridge-vlan was refused whole.
        pytest.param(
            {"values": {"cfg0a1b2c": {".type": "bridge-vlan", "vlan": "20"}}},
            True,
            id="a type with a hyphen",
        ),
        pytest.param(
            {"values": {"radio0": {".type": "wifi-device", "channel": "36"}}},
            True,
            id="another type with a hyphen",
        ),
        pytest.param(
            {"values": {"dhcp-vlan40": {".type": "dhcp", "interface": "vlan40"}}},
            False,
            id="a section name with a hyphen",
        ),
        pytest.param(
            {"values": {"dhcp_vlan40": {".type": "dhcp", "interface": None}}},
            False,
            id="an option null",
        ),
        pytest.param(
            {"values": {"dhcp_vlan40": {".type": "dhcp", "dhcp_option": ["6,1.1.1.1", 7]}}},
            False,
            id="a list holding other than text",
        ),
    ],
)
async def test_a_configuration_read_holds_what_it_read(answer, read) -> None:
    """``uci.get`` answered ``[0]`` or ``[0, {"values":
    null}]`` read as an empty configuration, and a DHCP removal found no scope and
    reported it gone while it stayed. ubus answers a configuration read with its
    ``values``, an empty one with ``{}``."""
    from app.adapters.exceptions import AdapterConnectionError

    client = _make_client()
    raw = _stub_transport(client)
    raw.return_value = answer
    if read:
        assert await client.uci_get_all("dhcp") == answer
    else:
        with pytest.raises(AdapterConnectionError, match="without what it read"):
            await client.uci_get_all("dhcp")


@pytest.mark.parametrize(
    ("params", "answer", "read"),
    [
        pytest.param({"type": "dhcp"}, {"values": {"x": None}}, False, id="sections of a type"),
        pytest.param({"section": "lan"}, {"values": {"interface": "lan"}}, True, id="a section"),
        pytest.param(
            {"section": "lan", "option": "interface"}, {"value": "lan"}, True, id="an option"
        ),
        pytest.param(
            {"section": "lan", "option": "dhcp_option"}, {"value": ["6,1.1.1.1"]}, True, id="a list"
        ),
        pytest.param(
            {"section": "lan", "option": "interface"}, {"value": None}, False, id="an option null"
        ),
    ],
)
async def test_a_read_of_sections_holds_each_section_it_read(params, answer, read) -> None:
    """sections of a
    type are a configuration's, each read; a section's and an option's own reads as
    before."""
    from app.adapters.exceptions import AdapterConnectionError

    client = _make_client()
    raw = _stub_transport(client)
    raw.return_value = answer
    if read:
        assert await client.uci_get("dhcp", **params) == answer
    else:
        with pytest.raises(AdapterConnectionError, match="without what it read"):
            await client.uci_get("dhcp", **params)


async def test_a_dhcp_removal_reading_a_section_without_a_type_writes_nothing() -> None:
    """a DHCP section answered with an empty type was
    passed over, the removal deleted the scope's firewall rule and reported the scope
    already absent. The read is refused, and nothing is written."""
    from app.adapters.exceptions import AdapterConnectionError
    from app.adapters.openwrt.adapter import OpenWRTAdapter

    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    raw = _stub_transport(adapter._api)
    raw.return_value = {"values": {"dhcp_vlan40": {".type": "", "interface": "vlan40"}}}

    with apply_window(), pytest.raises(AdapterConnectionError, match="without what it read"):
        await adapter.delete_dhcp_scope("vlan40")

    assert [(c.args[0], c.args[1]) for c in raw.await_args_list] == [("uci", "get")]
