"""Outbound HTTP clients are built by ``app/core/http_client.py``.

``build_async_client`` / ``build_aiohttp_session`` are drop-in replacements
for ``httpx.AsyncClient`` / ``aiohttp.ClientSession`` that cap the connect
phase (an unreachable device fails in ~8s instead of hanging a page) and, in
userspace VPN mode, route through the overlay SOCKS5 proxy so tailnet devices
are reachable at all. An inline client skips both. Every client that talks to
a device, a controller or a host the operator configured (backup target,
webhook, plugin registry, AI endpoint) uses a builder; this test fails when a
new inline client appears outside the reasoned allow-list below.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"

#: ``relpath::function`` -> why this client must stay inline.
ALLOWED: dict[str, str] = {
    "core/http_client.py::build_async_client": "the builder itself",
    "core/http_client.py::build_aiohttp_session": "the builder itself",
    "modules/cameras/restream.py::register": (
        "go2rtc is FreeSDN's own sidecar on the compose network (GO2RTC_URL), not a "
        "device; the overlay proxy cannot reach it. Bounded by a 10s timeout."
    ),
    "modules/cameras/restream.py::remove": (
        "the same go2rtc sidecar, dropping a stream it holds; bounded by a 5s timeout."
    ),
    "modules/cameras/restream.py::read_once": (
        "the same go2rtc sidecar, switching a recorded window's source once it has "
        "connected; 5s per request, the polling ends at its `wait` deadline."
    ),
    "modules/cameras/api.py::_proxy": (
        "live_stream_mp4's relay from the same go2rtc sidecar; 15s connect, 30s "
        "mid-stream read timeout."
    ),
}

_CLIENTS = {("httpx", "AsyncClient"), ("aiohttp", "ClientSession")}


def _imported_names(tree: ast.AST) -> set[str]:
    """Bare names bound by ``from httpx import AsyncClient`` and the like."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in {m for m, _ in _CLIENTS}:
            for alias in node.names:
                if (node.module, alias.name) in _CLIENTS:
                    names.add(alias.asname or alias.name)
    return names


def _inline_clients(source: str, rel: str) -> list[str]:
    tree = ast.parse(source)
    bare = _imported_names(tree)
    found: list[str] = []

    def visit(node: ast.AST, function: str) -> None:
        for child in ast.iter_child_nodes(node):
            scope = function
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = child.name
            if isinstance(child, ast.Call):
                func = child.func
                inline = (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and (func.value.id, func.attr) in _CLIENTS
                ) or (isinstance(func, ast.Name) and func.id in bare)
                if inline:
                    found.append(f"{rel}::{scope}")
            visit(child, scope)

    visit(tree, "<module>")
    return found


def _scan() -> list[str]:
    hits: list[str] = []
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        hits.extend(_inline_clients(path.read_text(encoding="utf-8"), rel))
    return hits


def test_no_inline_http_client_outside_the_allow_list() -> None:
    unexpected = sorted({hit for hit in _scan() if hit not in ALLOWED})
    assert not unexpected, (
        "Inline httpx.AsyncClient / aiohttp.ClientSession found. Use "
        "app.core.http_client.build_async_client / build_aiohttp_session (they "
        "cap the connect phase and reach overlay devices), or add the call site "
        "to ALLOWED with the reason it must stay inline:\n  " + "\n  ".join(unexpected)
    )


def test_every_allow_list_entry_is_still_needed() -> None:
    stale = sorted(set(ALLOWED) - set(_scan()))
    assert not stale, f"Allow-list entries with no inline client left: {stale}"


def test_the_scan_sees_every_spelling() -> None:
    source = (
        "import httpx, aiohttp\n"
        "from httpx import AsyncClient as AC\n"
        "async def a():\n    httpx.AsyncClient()\n"
        "async def b():\n    aiohttp.ClientSession()\n"
        "async def c():\n    AC()\n"
        "async def d():\n    build_async_client()\n"
    )
    assert _inline_clients(source, "x.py") == ["x.py::a", "x.py::b", "x.py::c"]


#: Network libraries that connect by themselves, and where the adapters use one.
_OWN_CONNECTIONS = {
    "asyncssh", "ftplib", "http.client", "onvif", "paramiko", "requests", "smtplib",
    "socket", "telnetlib", "urllib.request", "urllib3", "websocket", "websockets", "zeep",
}  # fmt: skip
_OPENERS = {"create_connection", "create_datagram_endpoint", "open_connection", "sock_connect"}
#: httpx without the builder; ``AsyncClient`` is the first test's.
_HTTPX_OWN = {"Client", "delete", "get", "head", "patch", "post", "put", "request", "stream"}
CHECKED_BY_THEMSELVES: dict[str, str] = {
    "onvif/adapter.py": "its session looks the camera's name up before each SOAP call",
    "onvif/discovery.py": "asks the local network by multicast; it connects to no host",
    "truenas/ws_client.py": "looks the name up with checked_addresses and connects to that address",
}


def _checked_session(call: ast.Call, connectors: set[str]) -> bool:
    given = next((k.value for k in call.keywords if k.arg == "connector"), None)
    if isinstance(given, ast.Name):
        return given.id in connectors
    return isinstance(given, ast.Call) and getattr(given.func, "id", "") == "checked_connector"


def _own_connections(source: str) -> bool:
    """Whether ``source`` opens connections past the builders, or an aiohttp session whose
    connector does not check the addresses it goes to."""
    tree = ast.parse(source)
    connectors = {
        target.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and getattr(node.value.func, "id", "") == "checked_connector"
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or ""]
            if any(alias.name in _OPENERS or alias.name in _HTTPX_OWN for alias in node.names):
                return True
        else:
            modules = []
        if any(m in _OWN_CONNECTIONS or m.split(".")[0] in _OWN_CONNECTIONS for m in modules):
            return True
        if isinstance(node, ast.Attribute) and (
            node.attr in _OPENERS
            or (getattr(node.value, "id", "") == "httpx" and node.attr in _HTTPX_OWN)
        ):
            return True
        if (
            isinstance(node, ast.Call)
            and getattr(node.func, "id", "") == "build_aiohttp_session"
            and not _checked_session(node, connectors)
        ):
            return True
    return False


def test_an_adapter_connects_through_the_clients_that_check_the_address() -> None:
    """E871: an adapter's constructor no longer looks its host name up, so what connects is
    the one place where a name that leads to FreeSDN's own host is refused."""
    root = APP / "adapters"
    found = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*.py")
        if _own_connections(path.read_text(encoding="utf-8"))
    }
    assert found == set(CHECKED_BY_THEMSELVES), (
        "Use build_async_client, build_aiohttp_session with checked_connector or "
        "open_checked_connection; or check the address yourself and name the file here "
        "with the reason."
    )


def test_the_adapter_scan_sees_every_spelling() -> None:
    for source in (
        "import requests",
        "def f():\n    from websockets.asyncio.client import connect",
        "async def f():\n    await asyncio.open_connection('h', 1)",
        "s = build_aiohttp_session(timeout=3)",
        "from asyncio import open_connection",
        "httpx.get('http://h')",
        "with httpx.Client() as c: pass",
        "c = checked_connector()\ns = build_aiohttp_session(connector=other)",
    ):
        assert _own_connections(source), source
    assert not _own_connections("c = checked_connector()\ns = build_aiohttp_session(connector=c)")
