# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — OpenWRT ubus JSON-RPC Client
==========================================

HTTP client for OpenWRT's ubus RPC interface.  Unlike OPNsense/pfSense
REST APIs, OpenWRT exposes a JSON-RPC 2.0 endpoint backed by ``ubus``.

Key differences from REST adapters:
  - Authentication is session-based (login → token → expires 300 s).
  - Configuration uses UCI (``uci get/set/add/delete/commit``).
  - No UUIDs — config entries use positional or hash-based names.
  - Changes require explicit ``uci commit`` + service restart.

Endpoint layout::

    POST /ubus                  — all RPC calls go here
    POST /cgi-bin/luci/rpc/sys  — alternative (LuCI JSON-RPC)

We prefer the ``/ubus`` endpoint which is available via ``uhttpd``
and the ``rpcd`` daemon.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import io
import json
import logging
import re
import time
from fnmatch import fnmatchcase
from typing import Any, ClassVar

import httpx

from app.adapters.apply_context import (
    count_device_read,
    count_device_write,
    in_apply_window,
)
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterKnownOutcomeError,
    AdapterOutcomeUnknownError,
    AdapterPartlyDoneError,
    AdapterTimeoutError,
    AdapterUnreadableWriteError,
)
from app.adapters.http_utils import CircuitBreaker
from app.core.http_client import build_async_client
from app.core.url_host import url_host
from app.core.url_secrets import exception_text

logger = logging.getLogger(__name__)


#: A UCI section's name as OpenWrt writes it (``uci_validate_name``).
_UCI_NAME = re.compile(r"[A-Za-z0-9_]+")
#: A UCI section's type as OpenWrt writes it (``uci_validate_type``): printable ASCII
#: without a space; ``bridge-vlan`` and ``wifi-iface`` are types, and a network read
#: with one was refused whole.
_UCI_TYPE = re.compile(r"[!-~]+")


def _uci_section_read(name: Any, section: Any) -> bool:
    """Whether a section of a ``uci.get`` answer is one OpenWrt wrote: named as UCI
    names a section, an object naming its type the same way, each option text or a
    list of texts (the ``.``-named fields are UCI's). One with an empty type (or none
    to speak of) was passed over by a reader of a type, and a DHCP removal found its
    scope absent."""
    kind = section.get(".type") if isinstance(section, dict) else None
    return (
        isinstance(name, str)
        and _UCI_NAME.fullmatch(name) is not None
        and isinstance(kind, str)
        and _UCI_TYPE.fullmatch(kind) is not None
        and all(
            isinstance(value, str)
            or (isinstance(value, list) and all(isinstance(item, str) for item in value))
            for key, value in section.items()
            if not (isinstance(key, str) and key.startswith("."))
        )
    )


def _uci_read(
    answer: dict[str, Any], config: str, option: str | None, *, whole: bool = False
) -> dict[str, Any]:
    """A ``uci.get`` answer that holds what it read: ``{"values": {...}}`` for a
        configuration or a section (an empty one answers ``{"values": {}}``), ``{"value":
        ...}`` for an option. A status alone (``[0]``) or ``{"values": null}`` read nothing,
        and was taken for an empty configuration: a DHCP removal found no scope and reported
        it already gone while it stayed configured. A
        configuration's (``whole``) sections are each one OpenWrt wrote: one it did not
        (``{"dhcp_vlan40": null}``) was passed over, and the removal found its scope absent
    ."""
    if option is None:
        values = answer.get("values")
        held = isinstance(values, dict) and (
            not whole or all(_uci_section_read(name, section) for name, section in values.items())
        )
    else:
        held = isinstance(answer.get("value"), (str, list))
    if not held:
        raise AdapterConnectionError(f"OpenWRT answered uci.get of {config} without what it read")
    return answer


class OpenWRTAPIError(Exception):
    """Error returned by OpenWRT ubus RPC."""

    #: The client's own error for an answer it read (not an ``AdapterError``): the
    #: write ledger counts it as the device's refusal.
    client_error: ClassVar[bool] = True

    def __init__(self, message: str, code: int = 0):
        super().__init__(message)
        self.code = code

    @property
    def refusal_words(self) -> str | None:
        """Why a staged change failed, for the page: the message is ubus's own word for its
        status ("NOT_FOUND"), or a sentence of FreeSDN's. "OpenWRTAPIError" told nobody what
        to correct (E1805)."""
        words = " ".join(str(self).split())
        return f"the router's answer: {words}" if words in _UBUS_ERRORS.values() else words or None


class OpenWRTUnsettledWriteError(OpenWRTAPIError, AdapterOutcomeUnknownError):
    """A write ubus answered with its TIMEOUT status: it may have been made."""


class OpenWRTBatchRefusedError(OpenWRTAPIError):
    """The router takes no request with several calls in it: none of them ran."""


class OpenWRTInterfaceDownError(AdapterPartlyDoneError):
    """An interface was taken down and not set up again: it is down now (E1480)."""


# ── Read-only write gate (parity with omada/opnsense/pfsense/mikrotik/…) ──────
#
# OpenWrt was, alongside Omada, one of the adapters whose request layer never
# refused live-device writes while ADAPTER_READ_ONLY was engaged. Unlike the
# REST adapters (which classify by HTTP verb), ubus tunnels BOTH reads and
# writes over the same ``POST /ubus``, so the gate must classify by the ubus
# *method verb*. Every read on this client uses a distinct, non-mutating verb
# (board / info / dump / get / changes / list / read / getDHCPLeases /
# getMountPoints / getProcessList / packagelist …), so a mutating-verb denylist
# catches every write wrapper (system.reboot, network.restart,
# uci.add|set|delete|commit|revert, rc.init) and never a read. The list also
# holds the other mutating verbs OpenWrt 25.12's ubus objects offer (uci.apply|
# rollback, network.interface.up|down|renew, service.signal, ...), so a future
# wrapper around one of them is refused until someone decides otherwise. Any NEW
# mutating RPC verb MUST be added here. ``file.exec`` is a write except for the
# fixed read-only commands in ``_is_read_only_exec``.
_UBUS_WRITE_METHODS: frozenset[str] = frozenset(
    {
        "reboot",
        "halt",
        "poweroff",
        "shutdown",
        "sysupgrade",
        "restart",
        "reload",
        "reload_config",
        "start",
        "stop",
        "init",
        "signal",
        "up",
        "down",
        "renew",
        "add",
        "set",
        "delete",
        "commit",
        "revert",
        "apply",
        "confirm",
        "rollback",
        "rename",
        "order",
        "exec",
        "write",
        "upload",
        "remove",
        "create",
        "update",
    }
)

# A diagnostic target as it reaches ``ping`` / ``traceroute`` / ``nslookup``: a
# host name or an IPv4/IPv6 address. Never a leading "-", which those tools would
# read as an option (rpcd passes ``params`` as argv, so there is no shell).
_DIAG_TARGET_RE = re.compile(r"[A-Za-z0-9._:][A-Za-z0-9._:-]{0,252}")

# The commands FreeSDN runs through rpcd ``file exec`` for its reads, with the
# exact arguments (the binaries LuCI's own ACLs grant). They read state or send a
# probe; none changes the device, so they pass the read-only gate. Any other
# ``file exec`` is a write.
_ARP_COMMAND = ("/sbin/ip", ["-4", "neigh", "show"])
_NDP_COMMAND = ("/sbin/ip", ["-6", "neigh", "show"])
_SYSLOG_COMMAND = "/usr/libexec/syslog-wrapper"
_PING_COMMAND = "/bin/ping"
_TRACEROUTE_COMMAND = "/bin/traceroute"
_TRACEROUTE_ARGS = ["-n", "-m", "10", "-w", "1", "-q", "1"]
_NSLOOKUP_COMMAND = "/usr/bin/nslookup"
#: The running ruleset as LuCI's firewall status page reads it (terse: no set
#: elements); FreeSDN reads fw4's table handle from it after a firewall restart.
_FW4_RULESET_COMMAND = ("/usr/sbin/nft", ["--terse", "--json", "list", "ruleset"])
#: ``wg show all <what>``, all three without a secret. Never ``dump``: it prints the
#: interfaces' private keys and the preshared ones.
_WG_COMMAND = "/usr/bin/wg"
_WG_SHOWN = ("latest-handshakes", "transfer", "endpoints")
_MAX_PING_COUNT = 10


def is_diagnostic_target(value: str) -> bool:
    """True for a host name or address that is safe to hand to a diagnostic tool."""
    return isinstance(value, str) and _DIAG_TARGET_RE.fullmatch(value) is not None


def _ping_args(target: str, count: int) -> list[str]:
    return ["-c", str(count), "-W", "1", target]


def _is_read_only_exec(params: dict[str, Any] | None) -> bool:
    """True when a ``file exec`` call is one of the fixed read-only commands."""
    if not isinstance(params, dict) or set(params) - {"command", "params"}:
        return False  # no ``env``, nothing extra
    command = params.get("command")
    args = params.get("params") or []
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return False
    if (command, args) in (_ARP_COMMAND, _NDP_COMMAND, _FW4_RULESET_COMMAND):
        return True
    if command == _SYSLOG_COMMAND:
        return args == []
    if command == _WG_COMMAND:
        return len(args) == 3 and args[:2] == ["show", "all"] and args[2] in _WG_SHOWN
    if command == _NSLOOKUP_COMMAND:
        return len(args) == 1 and is_diagnostic_target(args[0])
    if command == _TRACEROUTE_COMMAND:
        return (
            len(args) == len(_TRACEROUTE_ARGS) + 1
            and args[:-1] == _TRACEROUTE_ARGS
            and is_diagnostic_target(args[-1])
        )
    if command == _PING_COMMAND and len(args) == 5 and is_diagnostic_target(args[-1]):
        count = args[1]
        return (
            count.isdigit()
            and 1 <= int(count) <= _MAX_PING_COUNT
            and args == _ping_args(args[-1], int(count))
        )
    return False


def _is_adapter_read_only() -> bool:
    """True (default-safe) unless ``ADAPTER_READ_ONLY=false`` in env.

    Mirrors ``AdapterStagingService.is_read_only()`` for the global flag.
    OpenWrt has no vendor-specific override, so only the global flag is
    consulted (operators opt IN to live writes via the env, never out).
    """
    from app.core.runtime_flags import is_adapter_read_only

    return is_adapter_read_only()


def _is_ubus_write(method: str) -> bool:
    """Classify a ubus call as state-mutating by its method verb."""
    return method.lower() in _UBUS_WRITE_METHODS


def _is_ubus_call_write(path: str, method: str, params: dict[str, Any] | None) -> bool:
    """``_is_ubus_write``, except the fixed read-only ``file exec`` commands."""
    if path == "file" and method == "exec" and _is_read_only_exec(params):
        return False
    return _is_ubus_write(method)


# ubus RPC error codes
_UBUS_ERRORS = {
    0: "OK",
    1: "INVALID_COMMAND",
    2: "INVALID_ARGUMENT",
    3: "METHOD_NOT_FOUND",
    4: "NOT_FOUND",
    5: "NO_DATA",
    6: "PERMISSION_DENIED",
    7: "TIMEOUT",
    8: "NOT_SUPPORTED",
    9: "UNKNOWN_ERROR",
    10: "CONNECTION_FAILED",
    11: "NO_MEMORY",
    12: "PARSE_ERROR",
    13: "SYSTEM_ERROR",
}

# The ubus statuses that say a call was not run. Any other (a timeout, an unknown
# or system error, no memory) may come after the call made its change.
_UBUS_REFUSALS = frozenset({1, 2, 3, 4, 5, 6, 8, 12})

# uhttpd's JSON-RPC errors for a call it did not run: parse error, invalid request,
# method not found, invalid parameters, object not found, session not found,
# access denied. An internal error (-32603) or a ubus timeout (-32003) may come
# after the call ran.
_RPC_REFUSALS = frozenset({-32700, -32600, -32601, -32602, -32000, -32001, -32002})


def _reply_is_to(reply: dict[str, Any], rpc_id: int | None) -> bool:
    """Whether a JSON-RPC reply answers the call numbered ``rpc_id``: its id is that
    number, or it names none, or it is a null id on an error alone (the JSON-RPC answer
    to a request whose id could not be read, which was not run). ``rpc_id`` None: a
    request with several calls, which one reply answers only so, as refused whole."""
    if "id" not in reply:
        return True
    said = reply["id"]
    if said is None:
        return reply.get("error") is not None and reply.get("result") is None
    return type(said) is int and said == rpc_id  # noqa: E721 - true or 12.0 is no id


def _reply_disagrees(response: httpx.Response, rpc_id: int | None) -> bool:
    """Whether a write's HTTP 4xx carries a JSON-RPC reply that does not refuse it:
    a ubus status that made or may have made the change, a JSON-RPC error that is not
    a refusal, both a result and an error, a refusal of another shape than ubus gives
    (``[6]``, an error object with its code), or the reply to another call. A body
    that is no JSON-RPC reply says nothing, and the HTTP status stands; one too large
    to read may say anything (it was taken as agreeing, as
    were ``{"id": 11, "result": null}`` for call 12 and ``{"result": [6, {}, 0]}``)."""
    if len(response.content) > _MAX_OPENWRT_RESPONSE_BYTES:
        return True
    try:
        reply = response.json()
    except ValueError:
        return False
    if isinstance(reply, list) and rpc_id is None:
        return bool(reply)  # an answer per call
    if not isinstance(reply, dict):
        return False
    if "id" in reply and not _reply_is_to(reply, rpc_id):
        return True
    result, error = reply.get("result"), reply.get("error")
    if result is None and error is None:
        return False
    if result is not None and error is not None:
        return True
    if error is not None:
        code = error.get("code") if isinstance(error, dict) else None
        return not (type(code) is int and code in _RPC_REFUSALS)  # noqa: E721
    # ubus refuses with its status alone: a status next to data is no refusal.
    if not (isinstance(result, list) and len(result) == 1 and type(result[0]) is int):  # noqa: E721
        return True
    return result[0] not in _UBUS_REFUSALS


# Maximum size of any single ubus response. Bounded so a runaway
# ``uci_get_all`` on a complex deployment (50+ VLANs × DHCP rules +
# wireless config) doesn't pin the worker on JSON parse. Most
# legitimate reads are well under 1MB.
_MAX_OPENWRT_RESPONSE_BYTES = 20 * 1024 * 1024  # 20 MB

# Match the configuration delivery API's compressed-byte ceiling. Validation
# discards inflated chunks instead of extracting files or retaining plaintext.
_MAX_OPENWRT_BACKUP_BYTES = 16 * 1024 * 1024
_MAX_OPENWRT_BACKUP_INFLATED_BYTES = 64 * 1024 * 1024
_BACKUP_DOWNLOAD_ERROR = "OpenWRT configuration download failed"


def _validate_backup_gzip(data: bytes) -> None:
    """Check bounded gzip integrity, not device restore compatibility."""
    if not data.startswith(b"\x1f\x8b\x08"):
        raise ValueError(_BACKUP_DOWNLOAD_ERROR)
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as archive:
        while chunk := archive.read(64 * 1024):
            total += len(chunk)
            if total > _MAX_OPENWRT_BACKUP_INFLATED_BYTES:
                raise ValueError(_BACKUP_DOWNLOAD_ERROR)
    if not total:
        raise ValueError(_BACKUP_DOWNLOAD_ERROR)


def _permission_denied(path: str, method: str, params: dict[str, Any] | None) -> str:
    """rpcd's refusal names no reason. For a UCI call it is nearly always the
    configuration file: rpcd checks the ACL's ``uci`` list apart from the call, and a
    ``root`` login gets only the files an installed LuCI app grants, so with OpenVPN
    installed and no luci-app-openvpn every OpenVPN read was refused as
    "permission denied: uci.get" (the lab OpenWrt, 2026-12-09)."""
    config = (params or {}).get("config") if path == "uci" else None
    if not isinstance(config, str) or not config:
        return f"OpenWRT permission denied: {path}.{method}"
    return (
        f"OpenWRT permission denied: {path}.{method} on the '{config}' configuration: "
        "the login's rpcd ACL does not list it (add it to the uci lists of FreeSDN's "
        "rpcd ACL file, as in FreeSDN's OpenWrt adapter docs)"
    )


def _may_log_out(login: dict[str, Any]) -> bool:
    """Whether the ACL in the answer to a login lets it end its session: rpcd checks that
    call like any other, and LuCI's own groups do not have it."""
    acls = login.get("acls")
    objects = acls.get("ubus") if isinstance(acls, dict) else None
    return isinstance(objects, dict) and any(
        fnmatchcase("session", name) and fnmatchcase("destroy", str(method))
        for name, methods in objects.items()
        for method in (methods if isinstance(methods, list) else ())
    )


class OpenWRTClient:
    """
    Async HTTP client for OpenWRT ubus JSON-RPC.

    All RPC calls are sent as POST to ``/ubus`` with a JSON-RPC 2.0
    envelope.  The session token is obtained via ``session.login``
    and refreshed automatically before expiry.

    Parameters
    ----------
    host : str
        OpenWRT hostname or IP.
    username : str
        Login username (typically ``root``).
    password : str
        Login password.
    port : int
        HTTPS port (default 443). One that ends in 443 is asked over TLS, any other one
        over plain HTTP unless the certificate is to be checked.
    verify_ssl : bool
        Whether to verify the TLS certificate.
    timeout : int
        HTTP request timeout in seconds.
    """

    SESSION_TTL = 280  # refresh before 300 s expiry
    UCI_COMMIT_WINDOW = 60  # how long an uncommitted UCI change keeps its session
    LOG_OUT_TIMEOUT = 2.0  # the session ends by itself 300 s after its last call
    RESTART_LOOKS = 4  # reads of an interface whose restart went without an answer
    RESTART_LOOK_WAIT = 2.0  # seconds between two of them

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 443,
        verify_ssl: bool = False,
        timeout: int = 30,
    ):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.verify_ssl = verify_ssl
        self.timeout = timeout

        # 8443 and its like too: only 443 was asked over TLS, so the login went to every
        # other port in clear (E1246).
        scheme = "https" if verify_ssl or str(port).endswith("443") else "http"
        self.base_url = f"{scheme}://{url_host(host)}:{port}"

        self._session_id: str = "00000000000000000000000000000000"
        #: On the machine's running time, which starts near 0 at a boot: "never" is
        #: -inf, as 0 counted as a login of just now for the first minutes after one.
        self._session_time: float = float("-inf")
        self._may_log_out = False
        #: UCI packages with a change this session has not committed yet, and when the
        #: change was sent: see :meth:`_ensure_session`.
        self._uci_staged: dict[str, float] = {}
        self._rpc_id: int = 0
        self._client: httpx.AsyncClient | None = None
        self._breaker = CircuitBreaker(failure_threshold=5, reset_timeout=60.0)
        #: The comments of fw4's rules as the last :meth:`get_fw4_table_handle` read
        #: them (``!fw4: <name>``), None when that read failed.
        self.last_fw4_rule_comments: frozenset[str] | None = None

    # ── Connection lifecycle ─────────────────────────────────────────────

    async def connect(self) -> None:
        """Create HTTP client and authenticate.

        An open client is kept: a connection test logs in again on a connected adapter,
        and a second client took the place of the first, which was never closed (E717)."""
        if self._client is None or self._client.is_closed:
            self._client = build_async_client(
                base_url=self.base_url,
                verify=self.verify_ssl,
                timeout=httpx.Timeout(self.timeout, connect=10.0),
                # F2: ubus is a fixed JSON-RPC POST endpoint that carries the
                # authenticated session id in the request BODY. On a 307/308 redirect
                # httpx re-sends the body (incl. the session token) to the redirect
                # target; Authorization and Cookie it strips cross-origin.
                # An OpenWrt host has no legitimate need to follow a 3xx, so don't.
                follow_redirects=False,
            )
        try:
            await self._login()
        except Exception:
            if self._client:
                await self._client.aclose()
                self._client = None
            raise

    async def disconnect(self) -> None:
        """End the session, where the login may, and close the HTTP client."""
        client, self._client = self._client, None
        session, self._session_id = self._session_id, "00000000000000000000000000000000"
        if client:
            try:
                if self._may_log_out and session:
                    await self._log_out(client, session)
            finally:
                self._may_log_out = False
                with contextlib.suppress(Exception):
                    await client.aclose()

    async def __aenter__(self) -> OpenWRTClient:
        await self.connect()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.disconnect()

    # ── Authentication ───────────────────────────────────────────────────

    async def _log_out(self, client: httpx.AsyncClient, session: str) -> None:
        """End the session on the router. Whatever comes of it says nothing of the calls
        before it, so it is not reported and does not count for the circuit breaker."""
        if not self._breaker.allow_request():
            return
        self._rpc_id += 1
        call = [session, "session", "destroy", {}]
        body = {"jsonrpc": "2.0", "id": self._rpc_id, "method": "call", "params": call}
        with contextlib.suppress(Exception):
            async with asyncio.timeout(self.LOG_OUT_TIMEOUT):
                await client.post("/ubus", json=body)

    async def _login(self) -> None:
        """Obtain a ubus session token.

        A login changes nothing on the router: one that fails inside a staged apply
        that has sent no write is marked as such (``count_device_read``). Its timeout
        left the change unknown though every write goes through ``call`` and none had
        left (SORT row 106)."""
        try:
            result = await count_device_read(
                self._raw_call(
                    "session",
                    "login",
                    {"username": self.username, "password": self.password},
                    session="00000000000000000000000000000000",
                )
            )
            sid = result.get("ubus_rpc_session", "")
            if not sid or sid == "00000000000000000000000000000000":
                raise AdapterAuthenticationError("OpenWRT login failed — invalid credentials")
            self._session_id = sid
            self._session_time = time.monotonic()
            self._may_log_out = _may_log_out(result)
            logger.debug("OpenWRT session established: %s…", sid[:8])
        except AdapterAuthenticationError:
            raise
        except Exception as exc:
            raise AdapterConnectionError(
                f"Failed to connect to OpenWRT at {self.host}: {exc}"
            ) from exc

    async def _ensure_session(self) -> None:
        """Refresh the session if it's about to expire.

        If ``_login`` fails (auth rejection, timeout, transient network
        glitch), clear the stale session state so the NEXT call
        re-authenticates fresh instead of looping on a dead session.
        Without this reset the client would keep trying to use the
        old expired session_id, cycling failed logins on every call
        until the breaker opens.

        Not between a UCI change and its commit: rpcd keeps uncommitted changes per
        session, so a commit in a new one saved nothing and the write was reported
        done (E275). The router counts its 300 s from the last call, so the session
        that has just made the change is still good for its commit.
        """
        now = time.monotonic()
        if any(now - staged < self.UCI_COMMIT_WINDOW for staged in self._uci_staged.values()):
            return
        if now - self._session_time > self.SESSION_TTL:
            logger.debug("Refreshing OpenWRT session")
            try:
                await self._login()
            except Exception:
                # Force a fresh re-auth on the next call; don't retain
                # whatever stale id/timestamp we had.
                self._session_id = None
                self._session_time = float("-inf")
                raise

    # ── Core RPC ─────────────────────────────────────────────────────────

    async def _raw_call(
        self,
        path: str,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session: str | None = None,
    ) -> dict[str, Any]:
        """Send a single ubus JSON-RPC call and return the result dict."""
        payload = self._request(path, method, params, session)
        write = _is_ubus_call_write(path, method, params)
        data = await self._post(payload, f"{path}.{method}", write)
        return self._read_reply(data, payload["id"], path, method, params)

    async def _raw_batch(
        self, calls: list[tuple[str, str, dict[str, Any]]]
    ) -> list[dict[str, Any] | Exception]:
        """Send several ubus calls in ONE request, a JSON-RPC array (how LuCI's own pages
        send theirs): uhttpd runs them one after the other on the router, each whatever
        became of the one before, and then answers all. Returns each call's answer, or the
        error it was answered with, found by the call's id. Raises
        ``OpenWRTBatchRefusedError`` when the router takes no array: nothing ran."""
        payload = [self._request(*call) for call in calls]
        what = " and ".join(f"{path}.{method}" for path, method, _ in calls)
        write = any(_is_ubus_call_write(*call) for call in calls)
        try:
            data = await self._post(payload, what, write)
        except AdapterConnectionError as exc:
            if isinstance(exc.__cause__, httpx.HTTPStatusError) and not isinstance(
                exc, AdapterOutcomeUnknownError
            ):  # a 4xx that nothing in the reply contradicts
                raise OpenWRTBatchRefusedError(exception_text(exc)) from exc
            raise
        if isinstance(data, dict) and _reply_is_to(data, None) and data.get("result") is None:
            code = data["error"].get("code") if isinstance(data.get("error"), dict) else None
            if type(code) is int and code in _RPC_REFUSALS:  # noqa: E721
                raise OpenWRTBatchRefusedError(f"OpenWRT refused {what} in one request", code=code)
        rows = [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []
        by_id = {row["id"]: row for row in rows if type(row.get("id")) is int}
        if len(rows) != len(calls) or by_id.keys() != {sent["id"] for sent in payload}:
            self._breaker.record_failure()
            raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                f"OpenWRT answered {what}, sent in one request, without an answer to each"
                + ("; the change may have been made, check the device" if write else "")
            )
        answers: list[dict[str, Any] | Exception] = []
        for sent, call in zip(payload, calls, strict=True):
            try:
                answers.append(self._read_reply(by_id[sent["id"]], sent["id"], *call))
            except (AdapterError, OpenWRTAPIError) as exc:
                answers.append(exc)
        return answers

    def _request(
        self, path: str, method: str, params: dict[str, Any] | None, session: str | None = None
    ) -> dict[str, Any]:
        self._rpc_id += 1
        return {
            "jsonrpc": "2.0",
            "id": self._rpc_id,
            "method": "call",
            "params": [
                session or self._session_id,
                path,
                method,
                params or {},
            ],
        }

    async def _post(
        self, payload: dict[str, Any] | list[dict[str, Any]], what: str, write: bool
    ) -> Any:
        """Send a request (one call, or an array of them) and return the JSON answered.
        ``what`` names it in an error. ``write``: a write answered with a server error, a
        body that is not JSON-RPC, or ubus's TIMEOUT status may have been made: those are
        not refusals."""
        if not self._client:
            raise AdapterConnectionError("Not connected")

        if not self._breaker.allow_request():
            raise AdapterConnectionError("Circuit breaker OPEN: too many recent failures")

        rpc_id = payload["id"] if isinstance(payload, dict) else None
        try:
            resp = await self._client.post("/ubus", json=payload)
            resp.raise_for_status()
            if resp.status_code != 200:
                # ubus answers a call it ran with 200. A 202 is accepted, not done, and
                # a 206 part of an answer (``{"result":[0]}`` so answered counted as a
                # write made): whatever the body says, a write
                # may still be made, or not, and a read is not a whole answer.
                self._breaker.record_success()
                did = {
                    202: f"accepted {what} (HTTP 202) without saying it was done",
                    206: f"answered {what} with part of its answer (HTTP 206)",
                }.get(resp.status_code, f"answered {what} with HTTP {resp.status_code}")
                if write:
                    raise OpenWRTUnsettledWriteError(
                        f"OpenWRT {did}; the change may have been made, check the device",
                        code=0,
                    )
                raise AdapterConnectionError(f"OpenWRT {did}")
            # Response-size guard: UCI
            # exports on multi-SSID / multi-VLAN boxes can hit 50MB+;
            # holding that in memory + parsing JSON blocks the event
            # loop. Cap at 20MB by checking Content-Length when
            # advertised, then re-checking the parsed body size. The
            # cap is intentionally generous (most legitimate UCI
            # reads are <1MB) so this triggers only on pathological
            # responses or a misbehaving controller.
            content_length = resp.headers.get("content-length")
            if content_length and int(content_length) > _MAX_OPENWRT_RESPONSE_BYTES:
                self._breaker.record_failure()
                raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                    f"OpenWRT response too large "
                    f"({content_length} bytes > "
                    f"{_MAX_OPENWRT_RESPONSE_BYTES}): {what}"
                    + ("; the change may have been made, check the device" if write else "")
                )
            body_bytes = resp.content
            if len(body_bytes) > _MAX_OPENWRT_RESPONSE_BYTES:
                self._breaker.record_failure()
                raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                    f"OpenWRT response too large "
                    f"({len(body_bytes)} bytes > "
                    f"{_MAX_OPENWRT_RESPONSE_BYTES}): {what}"
                    + ("; the change may have been made, check the device" if write else "")
                )
            return resp.json()
        except httpx.TimeoutException as exc:
            self._breaker.record_failure()
            raise AdapterTimeoutError(f"OpenWRT request timed out: {what}") from exc
        except httpx.HTTPStatusError as exc:
            self._breaker.record_failure()
            refused_as = exc.response.status_code
            if write and 400 <= refused_as < 500 and _reply_disagrees(exc.response, rpc_id):
                # Refused by its HTTP status in a reply that does not refuse it (a 403
                # with ``{"result":[0]}`` was an authentication refusal before the
                # reply was read): the write may have been
                # made.
                raise AdapterUnreadableWriteError(
                    f"OpenWRT refused {what} with HTTP {refused_as} in a reply "
                    "that does not refuse it; the change may have been made, check the "
                    "device"
                ) from exc
            if refused_as in (401, 403):
                raise AdapterAuthenticationError("OpenWRT authentication failed") from exc
            unsettled = write and not 400 <= exc.response.status_code < 500
            raise (AdapterUnreadableWriteError if unsettled else AdapterConnectionError)(
                f"OpenWRT HTTP {exc.response.status_code}: {what}"
                + ("; the change may have been made, check the device" if unsettled else "")
            ) from exc
        except ValueError as exc:
            self._breaker.record_failure()
            raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                f"OpenWRT request failed: {exc}"
                + ("; the change may have been made, check the device" if write else "")
            ) from exc
        except AdapterError:
            raise
        except Exception as exc:
            # Anything else (a transport failure, a reply that broke the decoder)
            # came after a write was sent, unless the request never left.
            self._breaker.record_failure()
            from app.services.adapter_staging import never_sent

            sent = write and not never_sent(exc)
            raise (AdapterUnreadableWriteError if sent else AdapterConnectionError)(
                f"OpenWRT request failed: {exc}"
                + ("; the change may have been made, check the device" if sent else "")
            ) from exc

    def _read_reply(
        self, data: Any, rpc_id: int, path: str, method: str, params: dict[str, Any] | None
    ) -> dict[str, Any]:
        """What a JSON-RPC reply answers the call numbered ``rpc_id``, or the error it is."""
        write = _is_ubus_call_write(path, method, params)
        if not isinstance(data, dict):
            self._breaker.record_failure()
            raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                f"OpenWRT answered {path}.{method} without a JSON-RPC reply"
                + ("; the change may have been made, check the device" if write else "")
            )
        if not _reply_is_to(data, rpc_id):
            # The reply names another call (request 12 answered as 11):
            # what it says, done or refused, is not this call's answer.
            self._breaker.record_failure()
            raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                f"OpenWRT answered {path}.{method} with the reply to another call "
                f"(id {str(data.get('id'))[:20]!r}, not {rpc_id})"
                + ("; the change may have been made, check the device" if write else "")
            )
        if data.get("error") is not None and data.get("result") is not None:
            # A reply that carries both a result and an error says two things: a
            # write so answered may have been made, and a read read nothing (one was
            # counted a refusal, and a group undid its other members).
            self._breaker.record_failure()
            raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                f"OpenWRT answered {path}.{method} with both a result and an error"
                + ("; the change may have been made, check the device" if write else "")
            )
        if data.get("error") is not None:
            err = data["error"]
            if write and not (isinstance(err, dict) and type(err.get("code")) is int):  # noqa: E721
                # A JSON-RPC error with its code was not run; one without may have.
                self._breaker.record_failure()
                raise AdapterUnreadableWriteError(
                    f"OpenWRT answered {path}.{method} with an unreadable error; "
                    "the change may have been made, check the device"
                )
            err = err if isinstance(err, dict) else {"message": err}
            self._breaker.record_failure()
            unsettled = write and err.get("code") not in _RPC_REFUSALS
            raise (OpenWRTUnsettledWriteError if unsettled else OpenWRTAPIError)(
                f"ubus error: {err.get('message') or err.get('code')}"
                + ("; the change may have been made, check the device" if unsettled else ""),
                code=err.get("code", 0),
            )

        result = data.get("result")
        if not (
            isinstance(result, list)
            and result
            and type(result[0]) is int  # noqa: E721
            and (len(result) == 1 or (len(result) == 2 and isinstance(result[1], dict)))
        ):
            # ubus answers ``[status]`` or ``[status, {data}]``. A write is made or
            # refused by its status; without one, either. A read without one, or
            # with data that is no object, read nothing: ``{"error": null}`` alone or
            # an empty list was taken as an empty configuration,
            # and so was ``[0, {}, 7]``, what came after its data unread
            # .
            self._breaker.record_failure()
            raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                f"OpenWRT answered {path}.{method} without a ubus status"
                + ("; the change may have been made, check the device" if write else "")
            )
        code = result[0]
        if code != 0 and len(result) == 2:
            # ubus refuses with its status alone (``[4]``: every refusal the lab box
            # answered), as the HTTP refusals are read (``_reply_disagrees``). One next
            # to data is none ubus gives: under HTTP 200, ``[6, {}]`` sent the reload's
            # fallback restart, and ``[4, {"values": ...}]`` to a delete was taken as
            # the section already gone. A write so answered
            # may have been made; a read read nothing.
            self._breaker.record_failure()
            raise (AdapterUnreadableWriteError if write else AdapterConnectionError)(
                f"OpenWRT answered {path}.{method} with a refusal next to data"
                + ("; the change may have been made, check the device" if write else "")
            )
        if code != 0:
            err_msg = _UBUS_ERRORS.get(code, f"ubus error code {code}")
            if code == 6:
                raise AdapterAuthenticationError(_permission_denied(path, method, params))
            self._breaker.record_failure()
            unsettled = write and code not in _UBUS_REFUSALS
            raise (OpenWRTUnsettledWriteError if unsettled else OpenWRTAPIError)(
                err_msg
                + ("; the change may have been made, check the device" if unsettled else ""),
                code=code,
            )
        self._breaker.record_success()
        answer: dict[str, Any] = result[1] if len(result) > 1 else {}
        return answer

    async def call(
        self,
        path: str,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """``_call_uncounted``, each write counted for the staged apply that sends
        it (``count_device_write``). Only the write itself is counted: the read-only
        check and the session renewal come first, as a login that timed out never
        sent the write (it was counted as a write that may
        have been made)."""
        if not _is_ubus_call_write(path, method, params):
            return await self._call_uncounted(path, method, params)
        self._refuse_read_only_write(path, method, params)
        await self._ensure_session()
        return await count_device_write(self._raw_call(path, method, params))

    async def _call_uncounted(
        self,
        path: str,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Authenticated ubus RPC call with automatic session refresh."""
        self._refuse_read_only_write(path, method, params)
        await self._ensure_session()
        return await self._raw_call(path, method, params)

    def _refuse_read_only_write(
        self, path: str, method: str, params: dict[str, Any] | None
    ) -> None:
        """Refuse a state-mutating ubus call while read-only mode is engaged.

        UNLESS we are inside an approved staged-apply window opened by
        ``AdapterStagingService.apply_change`` (which already enforced
        ``ADAPTER_READ_ONLY`` + ``force``). No-op when read-only is off, so
        live-write deployments are unaffected. Authentication (``_login`` →
        ``_raw_call``) bypasses this — it is not a device-state write.
        """
        if (
            _is_ubus_call_write(path, method, params)
            and _is_adapter_read_only()
            and not in_apply_window()
        ):
            raise OpenWRTAPIError(
                f"ADAPTER_READ_ONLY is set — OpenWrt write ({path}.{method}) "
                "refused outside an approved staged apply. Route the change "
                "through AdapterStagingService (stage → apply), or set "
                "ADAPTER_READ_ONLY=false to permit direct live writes."
            )

    # ═══════════════════════════════════════════════════════════════════════
    # System
    # ═══════════════════════════════════════════════════════════════════════

    async def get_board_info(self) -> dict[str, Any]:
        """System board info (model, hostname, kernel, etc.)."""
        return await self.call("system", "board")

    async def get_system_info(self) -> dict[str, Any]:
        """System uptime, load, memory."""
        return await self.call("system", "info")

    async def reboot(self) -> dict[str, Any]:
        """Reboot the device."""
        return await self.call("system", "reboot")

    # ═══════════════════════════════════════════════════════════════════════
    # Network / Interfaces
    # ═══════════════════════════════════════════════════════════════════════

    async def get_network_interfaces(self) -> dict[str, Any]:
        """Dump all network interface status."""
        return await self.call("network.interface", "dump")

    async def get_network_devices(self) -> dict[str, Any]:
        """Every network device's status by device name: MAC, MTU and counters,
        which ``network.interface dump`` does not carry."""
        return await self.call("network.device", "status")

    async def get_interface_status(self, iface: str) -> dict[str, Any]:
        """Status of a single logical interface, from the full dump.

        The per-interface ``network.interface.<name> status`` object is not in
        LuCI's ACLs, so a non-root rpcd user is refused it; the dump is granted.
        """
        dump = await self.get_network_interfaces()
        for entry in dump.get("interface", []):
            if isinstance(entry, dict) and entry.get("interface") == iface:
                return entry
        raise OpenWRTAPIError(f"Interface {iface!r} not found", code=4)

    async def restart_interface(self, name: str) -> None:
        """Take a logical interface down and up again, as ``ifup`` does, through
        netifd's shared ``network.interface`` object (``{"interface": name}``); the
        per-interface objects are in no ACL of LuCI's.

        Both calls go in one request. ``up`` was a request of its own: when FreeSDN
        reaches the router through this interface (a WireGuard tunnel), ``down`` ended
        the connection, ``up`` never arrived, and the interface stayed down until
        someone went to the router (E1480).

        Raises ``OpenWRTInterfaceDownError`` when it is down now,
        ``OpenWRTBatchRefusedError`` when it was not touched because the router takes no
        two calls in one request, and an ``AdapterOutcomeUnknownError`` or a timeout when
        that cannot be told. Any other error: ``down`` was refused, it runs as before."""
        self._refuse_read_only_write("network.interface", "down", {"interface": name})
        await self._ensure_session()
        await count_device_write(self._down_and_up(name))

    async def _down_and_up(self, name: str) -> None:
        which = {"interface": name}
        sent = time.monotonic()
        try:
            down, up = await self._raw_batch(
                [("network.interface", "down", which), ("network.interface", "up", which)]
            )
        except OpenWRTBatchRefusedError as exc:
            await self._down_then_up(name, exc)
            return
        except (AdapterTimeoutError, AdapterOutcomeUnknownError) as exc:
            await self._look_after_restart(name, sent, exc)
            return
        for answer in (down, up):
            if isinstance(answer, AdapterOutcomeUnknownError):
                await self._look_after_restart(name, sent, answer)
                return
        if isinstance(down, Exception):
            raise down
        if isinstance(up, Exception):
            raise OpenWRTInterfaceDownError(exception_text(up)) from up

    async def _down_then_up(self, name: str, refused: OpenWRTBatchRefusedError) -> None:
        """The two calls one by one, for a router that takes no two in one request: only
        while the interface is down. FreeSDN is certainly not connected through it then;
        through one that is up it may be, and nothing the router answers says so."""
        try:
            now = await self.get_interface_status(name)
        except Exception:  # noqa: BLE001 - cannot tell
            raise refused from None
        if now.get("up") is not False or now.get("pending"):
            raise refused
        await self.call("network.interface", "down", {"interface": name})
        try:
            await self.call("network.interface", "up", {"interface": name})
        except Exception as exc:
            raise OpenWRTInterfaceDownError(exception_text(exc)) from exc

    async def _look_after_restart(self, name: str, sent: float, lost: Exception) -> None:
        """Read what became of a restart whose answer did not arrive: usual when the
        connection runs through the interface itself, whose sessions the restart ends.
        netifd counts how long an interface has been up. Raises ``lost`` when the router
        does not answer, so nobody knows."""
        for look in range(self.RESTART_LOOKS):
            if look:
                await asyncio.sleep(self.RESTART_LOOK_WAIT)
            try:
                now = await self.get_interface_status(name)
            except Exception:  # noqa: BLE001 - a tunnel takes some seconds to come back
                continue
            up_for = now.get("uptime")
            if now.get("up") is True:
                if type(up_for) is not int:  # noqa: E721
                    break
                if up_for <= time.monotonic() - sent + 1:
                    return
                raise AdapterKnownOutcomeError(
                    f"the restart of {name} did not reach the router"
                ) from lost
            if not now.get("pending") and look:
                raise OpenWRTInterfaceDownError(f"{name} did not come up again") from lost
        raise lost

    async def reload_network(self) -> dict[str, Any]:
        """Reload the network configuration, as LuCI's apply does.

        ``network reload`` (what ``/etc/init.d/network reload`` calls) applies
        the changed sections only. This used ``network restart``, which takes
        every interface down and up again: on the lab OpenWrt 25.12 a static
        route added this way left lan, wan and wan6 all at uptime 0, and the
        route was not installed yet when read back. An account whose rpcd ACL
        grants ``restart`` only (the file the docs gave before 27.01) falls back
        to it.

        Best-effort: the UCI writes preceding this call have already
        been committed to ``/etc/config/*``, so a failed reload still
        leaves the box in a self-consistent state — the next manual
        ``/etc/init.d/network reload`` or reboot will pick the change
        up. Common ubus failures (``Access denied`` on 24.10+ without
        ACL grants; ``INVALID_ARGUMENT`` when procd is mid-restart;
        timeouts when the iface comes back slow) are swallowed and
        returned as a sentinel ``{reload_skipped, reason}`` dict so
        the calling write reports success rather than a misleading
        503 that suggests the data didn't land.
        """
        try:
            try:
                return await self.call("network", "reload")
            except AdapterAuthenticationError:
                return await self.call("network", "restart")
        except Exception as exc:
            return {"reload_skipped": True, "reason": exception_text(exc)}

    # ═══════════════════════════════════════════════════════════════════════
    # UCI — Unified Configuration Interface
    # ═══════════════════════════════════════════════════════════════════════

    async def uci_get(
        self,
        config: str,
        *,
        section: str | None = None,
        option: str | None = None,
        type: str | None = None,
    ) -> dict[str, Any]:
        """Read UCI config values."""
        params: dict[str, Any] = {"config": config}
        if section:
            params["section"] = section
        if option:
            params["option"] = option
        if type:
            params["type"] = type
        return _uci_read(
            await self.call("uci", "get", params),
            config,
            option,
            whole=not section and not option,
        )

    async def uci_get_all(self, config: str) -> dict[str, Any]:
        """Read entire UCI config file."""
        return _uci_read(
            await self.call("uci", "get", {"config": config}), config, None, whole=True
        )

    async def _uci_change(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """A UCI change: it waits in this session until :meth:`uci_commit`."""
        result = await self.call("uci", method, params)
        self._uci_staged[str(params["config"])] = time.monotonic()
        return result

    async def uci_add(
        self,
        config: str,
        type: str,
        name: str | None = None,
        values: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Add a new UCI config section."""
        params: dict[str, Any] = {"config": config, "type": type}
        if name:
            params["name"] = name
        if values:
            params["values"] = values
        return await self._uci_change("add", params)

    async def uci_set(
        self,
        config: str,
        section: str,
        values: dict[str, Any],
    ) -> dict[str, Any]:
        """Set values on an existing UCI config section.

        An empty list means "no entries": rpcd refuses it in ``uci set``
        (INVALID_ARGUMENT on the lab OpenWrt 25.12), so deleting the last DNS
        domain override failed and left it in place. Such an option is deleted
        instead (an empty string already deletes an option in rpcd).
        """
        empty = [k for k, v in values.items() if isinstance(v, list) and not v]
        rest = {k: v for k, v in values.items() if k not in empty}
        result: dict[str, Any] = {}
        if rest or not empty:
            result = await self._uci_change(
                "set",
                {
                    "config": config,
                    "section": section,
                    "values": rest,
                },
            )
        for option in empty:
            try:
                await self.uci_delete(config, section, option)
            except OpenWRTAPIError as exc:
                if exc.code != 4:  # NOT_FOUND: the option is already absent
                    raise
        return result

    async def uci_delete(
        self,
        config: str,
        section: str,
        option: str | None = None,
    ) -> dict[str, Any]:
        """Delete a UCI config section or option."""
        params: dict[str, Any] = {"config": config, "section": section}
        if option:
            params["option"] = option
        return await self._uci_change("delete", params)

    async def uci_commit(self, config: str) -> dict[str, Any]:
        """Commit pending UCI changes for a config file."""
        result = await self.call("uci", "commit", {"config": config})
        self._uci_staged.pop(config, None)
        return result

    async def uci_revert(self, config: str) -> dict[str, Any]:
        """Revert uncommitted UCI changes."""
        result = await self.call("uci", "revert", {"config": config})
        self._uci_staged.pop(config, None)
        return result

    async def uci_changes(self, config: str) -> dict[str, Any]:
        """List uncommitted UCI changes."""
        return await self.call("uci", "changes", {"config": config})

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP / DNS (dnsmasq)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_leases(self) -> dict[str, Any]:
        """Active DHCP leases.

        ``dhcp.ipv4leases`` / ``dhcp.ipv6leases`` return ``Access denied``
        on OpenWrt 24.10+ even for root via ubus RPC — those endpoints
        are restricted to local dnsmasq IPC. The LuCI RPC package
        (``luci-rpc``) wraps the lease file read with proper ACLs and
        returns both v4 and v6 leases in one call as
        ``{dhcp_leases: [...], dhcp6_leases: [...]}``. Always present
        on LuCI-equipped builds; only fails on minimal/headless builds.
        """
        return await self.call("luci-rpc", "getDHCPLeases")

    async def get_dhcp_leases_v6(self) -> dict[str, Any]:
        """Active DHCPv6 leases — included in getDHCPLeases under the
        ``dhcp6_leases`` key. Kept as a separate method so callers
        that only want v6 don't have to know about the merged shape.
        """
        full = await self.call("luci-rpc", "getDHCPLeases")
        return {"leases": full.get("dhcp6_leases", [])}

    # ═══════════════════════════════════════════════════════════════════════
    # Services
    # ═══════════════════════════════════════════════════════════════════════

    async def get_services(self) -> dict[str, Any]:
        """List all registered services and their instances."""
        return await self.call("service", "list")

    async def get_init_scripts(self) -> dict[str, Any]:
        """The router's init scripts (``/etc/init.d``), a stopped service's too; one that
        is a service says whether it is ``running``."""
        return await self.call("rc", "list")

    async def get_service(self, name: str) -> dict[str, Any]:
        """Status of a single service."""
        return await self.call("service", "list", {"name": name})

    async def restart_service(self, name: str) -> dict[str, Any]:
        """Restart a service by init script name.

        Best-effort — see ``reload_network`` for the rationale. The
        UCI commit upstream has already taken effect; the live reload
        is what's missed when ubus refuses (``Access denied`` without
        ACL grants, ``INVALID_ARGUMENT`` from procd during contention,
        timeouts when the service is slow to come back). Returns a
        sentinel dict on any failure so the calling write reports
        success rather than a misleading 503.
        """
        try:
            return await self.service_action(name, "restart")
        except Exception as exc:
            return {"reload_skipped": True, "service": name, "reason": exception_text(exc)}

    async def service_action(self, name: str, action: str) -> dict[str, Any]:
        """Run ``/etc/init.d/<name> <action>`` through rpcd's ``rc init``.

        rpcd has no ``rc exec``: ``rc`` offers ``list`` and ``init {name,
        action}``, and LuCI's System > Startup page grants ``rc init``.
        """
        if action not in ("start", "stop", "restart", "reload", "enable", "disable"):
            raise ValueError(f"Unsupported service action {action!r}")
        return await self.call("rc", "init", {"name": name, "action": action})

    # ═══════════════════════════════════════════════════════════════════════
    # System utilities
    # ═══════════════════════════════════════════════════════════════════════

    async def get_package_list(self) -> dict[str, Any]:
        """List installed packages (requires rpcd-mod-rpcsys).

        A refusal goes to the caller: it was answered as an empty list, so a router
        that could not say what it has installed read as one with nothing (E259).
        Without ``all`` rpcd names only what was asked for by name, 152 of the lab
        router's 205: the rest came as another package's dependency, as WireGuard's tools
        do with LuCI's WireGuard page, and read as not installed (E1604)."""
        return await self.call("rpc-sys", "packagelist", {"all": True})

    async def create_backup(self) -> bytes:
        """Export a LuCI/sysupgrade archive; this does not save backup history.

        Keep the historical client method name for adapter compatibility. Stock
        rpcd has no rpc-sys.backup method. LuCI's cgi-io handler accepts the ubus
        session in a form body and checks the cgi-io/backup/read ACL.
        """
        try:
            if self._client is None:
                raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR)
            # HTTPX per-read timeouts alone do not bound a slow streamed body.
            async with asyncio.timeout(self.timeout):
                await self._ensure_session()
                if (
                    not isinstance(self._session_id, str)
                    or re.fullmatch(r"[0-9a-fA-F]{32}", self._session_id) is None
                    or self._session_id == "0" * 32
                ):
                    raise AdapterAuthenticationError(
                        "OpenWRT configuration export authentication failed"
                    )
                if not self._breaker.allow_request():
                    raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR)
                async with self._client.stream(
                    "POST",
                    "/cgi-bin/cgi-backup",
                    data={"sessionid": self._session_id},
                    headers={"Accept-Encoding": "identity"},
                    follow_redirects=False,
                ) as response:
                    if response.status_code in (401, 403):
                        raise AdapterAuthenticationError(
                            "OpenWRT configuration export authentication failed"
                        )
                    if response.status_code != 200:
                        raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR)
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR)
                    content_type = (
                        response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    )
                    if content_type not in {
                        "application/x-targz",
                        "application/gzip",
                        "application/x-gzip",
                        "application/octet-stream",
                    }:
                        raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR)
                    length = response.headers.get("content-length")
                    if length is not None and (
                        re.fullmatch(r"[0-9]{1,10}", length) is None
                        or not 0 < int(length) <= _MAX_OPENWRT_BACKUP_BYTES
                    ):
                        raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR)
                    data = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(data) + len(chunk) > _MAX_OPENWRT_BACKUP_BYTES:
                            raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR)
                        data.extend(chunk)
                    if length is not None and len(data) != int(length):
                        raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR)
                result = bytes(data)
                # Bounded CPU work stays off the event loop. A cancelled worker
                # can finish this bounded read but never opens/extracts any file.
                await asyncio.to_thread(_validate_backup_gzip, result)
            self._breaker.record_success()
            return result
        except AdapterAuthenticationError:
            self._breaker.record_failure()
            raise AdapterAuthenticationError(
                "OpenWRT configuration export authentication failed"
            ) from None
        except (TimeoutError, httpx.TimeoutException):
            self._breaker.record_failure()
            raise AdapterTimeoutError("OpenWRT configuration export timed out") from None
        except Exception:
            self._breaker.record_failure()
            raise AdapterConnectionError(_BACKUP_DOWNLOAD_ERROR) from None

    # The reads below use the ubus calls LuCI itself makes on OpenWrt 24.10/25.12
    # (``luci`` object, ``file read|exec``, ``log read``), which LuCI's ACLs grant.
    # The ``luci2.*`` objects older code called do not exist on current releases.

    async def get_filesystem_usage(self) -> dict[str, Any]:
        """Mounted filesystems: ``{"filesystems": [{mount, device, total, used,
        available, used_percent}]}``, sizes in bytes (``luci getMountPoints``)."""
        raw = await self.call("luci", "getMountPoints")
        filesystems = []
        for row in raw.get("result", []):
            if not isinstance(row, dict):
                continue
            total = _as_int(row.get("size"))
            free = _as_int(row.get("free"))
            used = max(total - free, 0)
            filesystems.append(
                {
                    "mount": str(row.get("mount", "")),
                    "device": str(row.get("device", "")),
                    "total": total,
                    "used": used,
                    "available": _as_int(row.get("avail")),
                    "used_percent": round(used * 100 / total, 1) if total else 0.0,
                }
            )
        return {"filesystems": filesystems}

    async def get_process_list(self) -> dict[str, Any]:
        """Running processes as ``luci getProcessList`` lists them."""
        raw = await self.call("luci", "getProcessList")
        rows = raw.get("result", [])
        return {"processes": [r for r in rows if isinstance(r, dict)]}

    # ═══════════════════════════════════════════════════════════════════════
    # Extended system / network
    # ═══════════════════════════════════════════════════════════════════════

    async def exec_command(self, command: str, args: list[str] | None = None) -> dict[str, Any]:
        """rpcd ``file exec``: ``{"code": int, "stdout": str, "stderr": str}``.

        A write unless it is one of the fixed read-only commands
        (``_is_read_only_exec``); rpcd passes ``args`` as argv, without a shell.
        """
        params: dict[str, Any] = {"command": command}
        if args:
            params["params"] = list(args)
        return await self.call("file", "exec", params)

    async def get_system_log(self, lines: int = 100) -> dict[str, Any]:
        """The last ``lines`` log entries: ``{"log": [{msg, time (ms), priority,
        ...}]}`` from logd, or ``{"log": "<text>"}`` from the syslog wrapper.

        ``stream`` must be false: logd otherwise answers over a file descriptor,
        which a JSON-RPC caller never receives.
        """
        try:
            return await self.call("log", "read", {"lines": lines, "stream": False})
        except OpenWRTAPIError:
            out = await self.exec_command(_SYSLOG_COMMAND)
            return {"log": str(out.get("stdout", ""))}

    async def get_fw4_table_handle(self) -> int | None:
        """The handle of fw4's nftables table (``inet fw4``), or None when fw4 has no
        table. Raises when the ruleset cannot be read (an account without the
        ``nft`` grant, or an answer that is not nft's JSON)."""
        self.last_fw4_rule_comments = None
        out = await self.exec_command(*_FW4_RULESET_COMMAND)
        items = json.loads(str(out.get("stdout") or "")).get("nftables")
        if not isinstance(items, list):
            raise ValueError("not an nft ruleset")
        self.last_fw4_rule_comments = frozenset(
            rule["comment"]
            for item in items
            if isinstance(item, dict)
            and isinstance(rule := item.get("rule"), dict)
            and rule.get("family") == "inet"
            and rule.get("table") == "fw4"
            and isinstance(rule.get("comment"), str)
        )
        for item in items:
            table = item.get("table") if isinstance(item, dict) else None
            if (
                isinstance(table, dict)
                and table.get("family") == "inet"
                and table.get("name") == "fw4"
            ):
                handle = table.get("handle")
                return handle if isinstance(handle, int) else None
        return None

    async def fw4_rule_loaded(self, name: str) -> bool:
        """Whether fw4's running ruleset holds the rule named ``name``: fw4 writes a
        named rule with the comment ``!fw4: <name>`` (the lab OpenWrt 25.12's ruleset).
        Raises when the ruleset cannot be read, as :meth:`get_fw4_table_handle`."""
        out = await self.exec_command(*_FW4_RULESET_COMMAND)
        items = json.loads(str(out.get("stdout") or "")).get("nftables")
        if not isinstance(items, list):
            raise ValueError("not an nft ruleset")
        comment = f"!fw4: {name}"
        for item in items:
            rule = item.get("rule") if isinstance(item, dict) else None
            if (
                isinstance(rule, dict)
                and rule.get("family") == "inet"
                and rule.get("table") == "fw4"
                and rule.get("comment") == comment
            ):
                return True
        return False

    async def get_arp_table(self) -> dict[str, Any]:
        """IPv4 neighbours (``ip -4 neigh show``, as LuCI reads them)."""
        out = await self.exec_command(*_ARP_COMMAND)
        return {"entries": parse_ip_neigh(str(out.get("stdout", "")))}

    async def get_ndp_table(self) -> dict[str, Any]:
        """IPv6 neighbours (``ip -6 neigh show``)."""
        out = await self.exec_command(*_NDP_COMMAND)
        return {"entries": parse_ip_neigh(str(out.get("stdout", "")))}

    async def get_conntrack_count(self) -> dict[str, Any]:
        """Tracked connections and the table limit, from ``/proc`` (``file read``)."""
        values = {}
        for key, name in (("count", "nf_conntrack_count"), ("limit", "nf_conntrack_max")):
            raw = await self.call("file", "read", {"path": f"/proc/sys/net/netfilter/{name}"})
            values[key] = _as_int(str(raw.get("data", "")).strip())
        return values

    async def get_conntrack_list(self) -> list[Any]:
        """The tracked connections, as LuCI's Status page reads them."""
        rows = (await self.call("luci", "getConntrackList")).get("result")
        if not isinstance(rows, list):
            raise AdapterConnectionError("OpenWRT answered luci.getConntrackList without a list")
        return rows

    async def get_wireguard_shown(self) -> dict[str, str]:
        """``wg show all`` for the running WireGuard interfaces: the peers' last handshake,
        traffic and endpoint, by the public key."""
        shown = {}
        for what in _WG_SHOWN:
            out = await self.exec_command(_WG_COMMAND, ["show", "all", what])
            if out.get("code", 0) != 0:
                raise OpenWRTAPIError(f"wg show all {what} ended with code {out.get('code')}")
            shown[what] = str(out.get("stdout", ""))
        return shown

    async def run_ping(self, target: str, count: int = 3) -> dict[str, Any]:
        """``ping -c <count> -W 1 <target>`` on the device (count 1..10)."""
        if not is_diagnostic_target(target):
            raise ValueError("Invalid diagnostic target")
        count = max(1, min(int(count), _MAX_PING_COUNT))
        return await self.exec_command(_PING_COMMAND, _ping_args(target, count))

    async def run_traceroute(self, target: str) -> dict[str, Any]:
        """``traceroute -n -m 10 -w 1 -q 1 <target>`` on the device."""
        if not is_diagnostic_target(target):
            raise ValueError("Invalid diagnostic target")
        return await self.exec_command(_TRACEROUTE_COMMAND, [*_TRACEROUTE_ARGS, target])

    async def run_nslookup(self, name: str) -> dict[str, Any]:
        """``nslookup <name>`` on the device (its own resolver)."""
        if not is_diagnostic_target(name):
            raise ValueError("Invalid diagnostic target")
        return await self.exec_command(_NSLOOKUP_COMMAND, [name])

    async def start_service(self, name: str) -> dict[str, Any]:
        """Start a service by init script name."""
        return await self.service_action(name, "start")

    async def stop_service(self, name: str) -> dict[str, Any]:
        """Stop a service by init script name."""
        return await self.service_action(name, "stop")


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def parse_ip_neigh(text: str) -> list[dict[str, Any]]:
    """Parse ``ip neigh show`` lines into ``{ipaddr, macaddr, device, state}``.

    ``10.0.0.1 dev br-lan lladdr aa:bb:cc:dd:ee:ff ref 1 used 0/0/0 probes 1
    REACHABLE``. Entries without a link-layer address (FAILED, INCOMPLETE) are
    left out: they are lookups in progress, not neighbours.
    """
    entries = []
    for line in text.splitlines():
        words = line.split()
        if len(words) < 2 or "lladdr" not in words:
            continue
        lladdr = words.index("lladdr")
        if lladdr + 1 >= len(words):
            continue
        device = words[words.index("dev") + 1] if "dev" in words[:-1] else ""
        state = words[-1] if words[-1].isupper() else ""
        entries.append(
            {
                "ipaddr": words[0],
                "macaddr": words[lladdr + 1].lower(),
                "device": device,
                "state": state,
            }
        )
    return entries
