# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Redirects are followed on the request's origin only (S13).

MikroTik, OPNsense, Omada and Proxmox reads were built to follow redirects, and a
device (or whatever answers at its address) could send one to another host on the
controller's network: the address check keeps out loopback, link-local and metadata
addresses only, and the answer was read as the device's.
``build_async_client`` now keeps every client on the request's origin, by
the rule aiohttp sessions already had (``same_host_redirects``).
"""

from __future__ import annotations

import logging
from typing import Any

import httpx
import pytest

from app.adapters.exceptions import AdapterError
from app.core import http_client
from app.services.adapter_staging import outcome_is_unknown
from tests.services.test_change_groups import mode, world  # noqa: F401

DEVICE = "http://device.test"


class _AnsweredFrom(httpx.AsyncBaseTransport):
    """A route that knows the address that answered, as the builder's own transports
    do. The tests below check the origin rule; a caller's transport that knows no
    address does not follow a redirect by name at all (S13-6)."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self._inner.handle_async_request(request)
        response.extensions[http_client._ANSWERED_FROM] = "192.0.2.10"
        return response


def _client(where: dict[str, str], seen: list[str], **kwargs: Any) -> httpx.AsyncClient:
    """A client whose device answers ``where[path]`` as a 302 location, else 200."""

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        location = where.get(request.url.path) if request.url.host == "device.test" else None
        if location is not None:
            return httpx.Response(302, headers={"location": location})
        return httpx.Response(200, text=f"{request.url.host}{request.url.path}")

    return http_client.build_async_client(
        base_url=DEVICE, transport=_AnsweredFrom(httpx.MockTransport(answer)), **kwargs
    )


@pytest.mark.parametrize(
    "location",
    [
        pytest.param("http://other.test/x", id="another host"),
        pytest.param("//other.test/x", id="another host, scheme-relative"),
        pytest.param("http://device.test:8080/x", id="another port"),
        # the upgrade to HTTPS on another port reached
        # another service on the device's host.
        pytest.param("https://device.test:8443/x", id="to https on another port"),
        pytest.param("http://user:pw-in-location@other.test/x", id="credentials in it"),
        pytest.param("http://192.0.2.50/x", id="an address"),
    ],
)
async def test_a_redirect_off_the_origin_is_not_followed(location, caplog) -> None:
    seen: list[str] = []
    caplog.set_level(logging.WARNING, logger="app.core.http_client")
    async with _client({"/a": location}, seen, follow_redirects=True) as client:
        with pytest.raises(http_client.RedirectNotFollowed) as raised:
            await client.get("/a")

    assert raised.value.response.status_code == 302
    assert seen == [f"{DEVICE}/a"]
    assert "device.test" in caplog.text
    assert "other.test" not in caplog.text and "pw-in-location" not in caplog.text
    assert "pw-in-location" not in str(raised.value) and "other.test" not in str(raised.value)
    # Where a caller asks for an error on any answer but success, it is one.
    assert isinstance(raised.value, httpx.HTTPStatusError)


async def test_https_dropped_to_http_is_not_followed() -> None:
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.scheme == "https":
            return httpx.Response(302, headers={"location": "http://device.test/x"})
        return httpx.Response(200)

    async with http_client.build_async_client(
        transport=httpx.MockTransport(answer), follow_redirects=True
    ) as client:
        with pytest.raises(http_client.RedirectNotFollowed):
            await client.get("https://device.test/a")

    assert seen == ["https://device.test/a"]


@pytest.mark.parametrize(
    ("location", "lands"),
    [
        pytest.param("/login", "http://device.test/login", id="a path"),
        pytest.param("http://DEVICE.test/login", "http://device.test/login", id="same origin"),
        pytest.param("https://device.test/login", "https://device.test/login", id="to https"),
        pytest.param("https://device.test:443/login", "https://device.test/login", id="to 443"),
        pytest.param("http://device.test:80/login", "http://device.test/login", id="default port"),
    ],
)
async def test_a_redirect_on_the_origin_is_followed(location, lands) -> None:
    seen: list[str] = []
    async with _client({"/a": location}, seen, follow_redirects=True) as client:
        response = await client.get("/a")

    assert response.status_code == 200
    assert seen == [f"{DEVICE}/a", lands]


async def test_a_request_that_does_not_follow_gets_the_same_answer() -> None:
    """A client built without following: a request asking to follow keeps the origin
    too, one that does not follow raises the same, and a redirect on the origin (a
    session expiry's login page) reaches the caller as it is."""
    seen: list[str] = []
    where = {"/a": "http://other.test/x", "/b": "/login"}
    async with _client(where, seen) as client:
        with pytest.raises(http_client.RedirectNotFollowed):
            await client.get("/a", follow_redirects=True)
        with pytest.raises(http_client.RedirectNotFollowed):
            await client.get("/a")
        own = await client.get("/b")

    assert own.status_code == 302 and own.headers["location"] == "/login"
    assert all("other.test" not in url for url in seen)


async def test_a_caller_s_own_response_hook_still_runs_after_the_check() -> None:
    heard: list[Any] = []

    async def hook(response: httpx.Response) -> None:
        heard.append(response.headers.get("location"))

    seen: list[str] = []
    async with _client(
        {"/a": "http://other.test/x", "/b": "/c"},
        seen,
        follow_redirects=True,
        event_hooks={"response": [hook]},
    ) as client:
        with pytest.raises(http_client.RedirectNotFollowed):
            await client.get("/a")
        await client.get("/b")

    # Refused before the caller's hook; one on the origin reaches it.
    assert heard == ["/c", None]


def test_every_built_client_carries_the_check(monkeypatch) -> None:
    """Both ways a client is built (a transport of the caller's, or the checked one)."""
    for env in (None, "true"):
        if env:
            monkeypatch.setenv("FREESDN_VPN_AUTOSTART", env)
        built = http_client.build_async_client(base_url=DEVICE)
        assert built.event_hooks["response"][0] is http_client._redirects_stay_on_their_origin
    mocked = http_client.build_async_client(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200))
    )
    assert mocked.event_hooks["response"][0] is http_client._redirects_stay_on_their_origin


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(
            lambda: __import__("app.adapters.mikrotik.client", fromlist=["x"]).MikroTikClient(
                host="192.0.2.1", username="u", password="p", port=80, use_ssl=False
            ),
            id="mikrotik",
        ),
        pytest.param(
            lambda: __import__("app.adapters.opnsense.client", fromlist=["x"]).OPNsenseClient(
                host="192.0.2.1", api_key="k", api_secret="s"
            ),
            id="opnsense",
        ),
    ],
)
async def test_the_device_clients_that_follow_redirects_keep_the_origin(build) -> None:
    client = build()
    await client.connect()  # builds the httpx client; sends nothing
    try:
        http = client._client
        assert http.follow_redirects is True
        assert http.event_hooks["response"][0] is http_client._redirects_stay_on_their_origin
    finally:
        await client.close()


# ── ─────────────────────────────────────────────


async def test_a_hop_off_the_origin_after_one_on_it_is_not_followed() -> None:
    seen: list[str] = []
    where = {"/a": "/b", "/b": "http://other.test/x"}
    async with _client(where, seen, follow_redirects=True) as client:
        with pytest.raises(http_client.RedirectNotFollowed):
            await client.get("/a")

    assert seen == [f"{DEVICE}/a", f"{DEVICE}/b"]


@pytest.mark.parametrize(
    ("location", "follows"),
    [
        pytest.param("http://[2001:db8::1]/b", True, id="the same address"),
        pytest.param("http://[2001:DB8::1]/b", True, id="the same address, upper case"),
        pytest.param("http://[2001:db8::2]/b", False, id="another address"),
        pytest.param("http://[2001:db8::1", False, id="no address it can read"),
    ],
)
async def test_an_ipv6_device_keeps_its_address(location, follows) -> None:
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/a":
            return httpx.Response(302, headers={"location": location})
        return httpx.Response(200)

    async with http_client.build_async_client(
        base_url="http://[2001:db8::1]",
        transport=httpx.MockTransport(answer),
        follow_redirects=True,
    ) as client:
        if follows:
            assert (await client.get("/a")).status_code == 200
        else:
            with pytest.raises(http_client.RedirectNotFollowed):
                await client.get("/a")

    assert len(seen) == (2 if follows else 1)


# Refused by the hook, or by a client that turns it into its own error: never an
# answer the client reads.
_REFUSED = (http_client.RedirectNotFollowed, AdapterError)


def _devices_answer(seen: list[str]):
    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.host}{request.url.path}")
        if request.url.host == "192.0.2.1":
            return httpx.Response(302, headers={"location": "http://other.test/done"}, json={})
        return httpx.Response(200, json={"status": "ok"})

    return answer


def _with_transport(monkeypatch, module, answer) -> None:
    real = http_client.build_async_client

    def build(**kwargs: Any) -> httpx.AsyncClient:
        kwargs.pop("transport", None)
        return real(transport=httpx.MockTransport(answer), **kwargs)

    monkeypatch.setattr(module, "build_async_client", build)
    monkeypatch.setattr(module, "_is_adapter_read_only", lambda: False)


async def test_a_routeros_write_answered_by_a_redirect_elsewhere_is_not_done(monkeypatch) -> None:
    """the redirect came back without its location, an
    answer under 400, and a rule deletion was reported as done."""
    from app.adapters.mikrotik import client as module

    seen: list[str] = []
    _with_transport(monkeypatch, module, _devices_answer(seen))
    client = module.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False
    )
    try:
        with pytest.raises(_REFUSED) as raised:
            await client.delete_firewall_filter_rule("*1", force=True)
        with pytest.raises(_REFUSED):
            await client.get("/ip/firewall/filter")
    finally:
        await client.close()

    assert "deleted" not in str(raised.value).lower()
    # A write the device answered may have been made.
    assert outcome_is_unknown(raised.value)
    assert [entry for entry in seen if "other.test" in entry] == []
    assert sum(1 for entry in seen if entry.startswith(("DELETE", "POST"))) == 1  # not again


async def test_an_opnsense_write_answered_by_a_redirect_elsewhere_is_not_done(monkeypatch) -> None:
    """``cancelRollback`` answered by a redirect read as
    done, while the firewall's rollback was still pending."""
    from app.adapters.opnsense import client as module

    seen: list[str] = []
    _with_transport(monkeypatch, module, _devices_answer(seen))
    client = module.OPNsenseClient(host="192.0.2.1", api_key="k", api_secret="s")
    try:
        with pytest.raises(_REFUSED) as raised:
            await client.post("/api/firewall/filter/cancelRollback/1", force=True)
        assert outcome_is_unknown(raised.value)
        with pytest.raises(_REFUSED):
            await client.get("/api/core/firmware/status")
    finally:
        await client.close()

    assert [entry for entry in seen if "other.test" in entry] == []
    assert sum(1 for entry in seen if entry.startswith("POST")) == 1  # not sent again


# ── S13 ──────────────────────────────────────────────────────────────


async def test_a_proxmox_write_answered_by_a_redirect_elsewhere_stays_unknown(monkeypatch) -> None:
    """the refusal raised before the Proxmox client read the
    answer as an acknowledgement, and staging recorded the write as refused by the
    controller, inviting it again."""
    from app.adapters.apply_context import apply_window
    from app.adapters.proxmox.adapter import ProxmoxAdapter
    from app.adapters.proxmox.client import ProxmoxClient, ProxmoxClientConfig

    seen: list[str] = []
    client = ProxmoxClient(ProxmoxClientConfig(host="192.0.2.1"))
    client._http = http_client.build_async_client(
        transport=httpx.MockTransport(_devices_answer(seen)), base_url="https://192.0.2.1"
    )
    client._authenticated = True
    adapter = ProxmoxAdapter(host="192.0.2.1", username="root", password="fixture")
    adapter._client = client
    adapter._connected = True
    try:
        with apply_window(), pytest.raises(_REFUSED) as raised:
            await adapter.start_vm("pve1", 101, force=True)
    finally:
        await client._http.aclose()

    assert outcome_is_unknown(raised.value)
    assert [entry for entry in seen if "other.test" in entry] == []
    assert sum(1 for entry in seen if entry.startswith("POST")) == 1


async def test_a_refused_redirect_on_a_staged_write_is_recorded_unknown(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
) -> None:
    """the row is ``reconciliation_required``, not a write
    the controller refused."""
    from sqlalchemy import select

    from app.models.staging import AdapterPendingChange
    from app.services.adapter_staging import AdapterStagingService, GroupMember

    seen: list[str] = []

    async def _perform():
        async with http_client.build_async_client(
            transport=httpx.MockTransport(_devices_answer(seen)), base_url="http://192.0.2.1"
        ) as client:
            await client.post("/rest/ip/firewall/filter/remove", json={".id": "*1"})
        raise AssertionError("the redirect was taken as an answer")

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [
            GroupMember(
                key="dev0",
                organization_id=world.org.id,
                controller_id=world.ctrls[0].id,
                site_id=world.sites[0].id,
                feature="test.group",
                operation="delete",
                target_id="t-redirect",
                payload={},
                perform=_perform,
            )
        ],
        force=True,
        actor_id=None,
    )

    assert [m.status for m in outcome.members] == ["reconciliation_required"]
    row = (
        await db_session.execute(
            select(AdapterPendingChange).where(AdapterPendingChange.target_id == "t-redirect")
        )
    ).scalar_one()
    assert row.status == "reconciliation_required"
    assert seen == ["POST 192.0.2.1/rest/ip/firewall/filter/remove"]


class _Unread(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b"moved"


async def test_a_truenas_upload_answered_by_a_redirect_elsewhere_tells_why(monkeypatch) -> None:
    """the upload read the body of a redirect refused
    before it was read, and ``ResponseNotRead`` hid the error."""
    from app.adapters.truenas import ws_client as module
    from app.adapters.truenas.client import TrueNASAPIError

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://other.test/x"}, stream=_Unread())

    real = http_client.build_async_client

    def build(**kwargs: Any) -> httpx.AsyncClient:
        kwargs.pop("transport", None)
        return real(transport=httpx.MockTransport(answer), **kwargs)

    monkeypatch.setattr(module, "build_async_client", build)
    client = module.TrueNASWSClient("nas.test", api_key="1-k")
    with pytest.raises(TrueNASAPIError) as raised:
        await client.upload_blob(dest_path="/mnt/t/f", blob=b"x")

    assert "302" in str(raised.value) and "other.test" not in str(raised.value)
    assert outcome_is_unknown(raised.value)


# a redirect on the origin was followed to wherever
# the name resolved by then. A device answering on 127.0.0.1 redirects on its own
# origin and closes; its name then resolves to 127.0.0.2, another service on the same
# port. The next hop, its login included, must go back to 127.0.0.1.


def _direct(monkeypatch) -> None:
    """The direct route, whatever proxies the machine running the tests has."""
    monkeypatch.setattr(http_client, "overlay_socks_proxy", lambda: None)
    monkeypatch.setattr(http_client, "_environment_proxies", lambda: {})


async def _serve(host: str, port: int, answer, heard: list[str]):
    import asyncio

    async def handle(reader, writer) -> None:
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        heard.append(head)
        writer.write(answer(head.split(" ", 2)[1]))
        await writer.drain()
        writer.close()

    return await asyncio.start_server(handle, host, port)


def _http(status: str, extra: str = "", body: str = "") -> bytes:
    return (
        f"HTTP/1.1 {status}\r\n{extra}Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n{body}"
    ).encode()


async def test_a_redirect_on_the_origin_goes_back_to_the_address_that_answered(
    monkeypatch,
) -> None:
    device_heard: list[str] = []
    other_heard: list[str] = []

    def device(path: str) -> bytes:
        if path == "/a":
            return _http("302 Found", "Location: /b\r\n")
        return _http("200 OK", body="device")

    first = await _serve("127.0.0.1", 0, device, device_heard)
    port = first.sockets[0].getsockname()[1]
    try:
        second = await _serve(
            "127.0.0.2", port, lambda _: _http("200 OK", body="other"), other_heard
        )
    except OSError:
        first.close()
        pytest.skip("127.0.0.2 is not on this host's loopback")
    looked_up: list[str] = []

    async def resolve(
        host: str, port: int, *, allow_loopback: bool = False, public_only: bool = False
    ) -> list[str]:
        looked_up.append(host)
        if host == "rebind.test":
            return ["127.0.0.1"] if looked_up.count("rebind.test") == 1 else ["127.0.0.2"]
        return [host]

    monkeypatch.setattr(http_client, "checked_addresses", resolve)
    _direct(monkeypatch)
    try:
        async with http_client.build_async_client(
            allow_loopback=True, follow_redirects=True, headers={"Authorization": "Bearer t"}
        ) as client:
            response = await client.get(f"http://rebind.test:{port}/a")
            again = await client.get(f"http://rebind.test:{port}/c")
    finally:
        first.close()
        second.close()

    assert response.text == "device" and response.url.path == "/b"
    assert [h.split(" ", 2)[1] for h in device_heard] == ["/a", "/b"]
    assert all(f"host: rebind.test:{port}" in h.lower() for h in device_heard)
    # A new request is looked up afresh, as before; only the followed hop is held.
    assert again.text == "other" and len(other_heard) == 1
    assert "/b" not in other_heard[0].split("\r\n", 1)[0]


async def test_the_overlay_proxy_follows_a_redirect_to_the_address_it_pinned(
    monkeypatch,
) -> None:
    sent: list[tuple[str, str, Any]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(
            (request.url.host, request.headers["host"], request.extensions.get("sni_hostname"))
        )
        if request.url.path == "/a":
            return httpx.Response(302, headers={"location": "/b"})
        return httpx.Response(200)

    looked_up: list[str] = []

    async def resolve(
        host: str, port: int, *, allow_loopback: bool = False, public_only: bool = False
    ) -> list[str]:
        looked_up.append(host)
        if host == "dev.test":
            return ["192.0.2.10"] if looked_up.count("dev.test") == 1 else ["192.0.2.20"]
        return [host]

    monkeypatch.setattr(http_client, "checked_addresses", resolve)
    transport = http_client._CheckedProxyTransport(
        proxy="socks5://127.0.0.1:1", pin=True, allow_loopback=False
    )
    inner = httpx.MockTransport(answer)
    monkeypatch.setattr(transport, "_inner", lambda _host: inner)
    async with http_client.build_async_client(transport=transport, follow_redirects=True) as client:
        response = await client.get("https://dev.test/a")

    assert response.status_code == 200
    assert sent == [("192.0.2.10", "dev.test", "dev.test")] * 2


# ── S13 ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("pin", "host", "resolves"),
    [
        pytest.param(False, "dev.test", True, id="an environment proxy"),
        pytest.param(True, "box.tail0.ts.net", False, id="a name only the overlay resolves"),
    ],
)
async def test_a_route_that_cannot_pin_the_address_does_not_follow(
    monkeypatch, pin, host, resolves
) -> None:
    """a proxy that resolves the name itself could
    take the next hop of a redirect on the origin to wherever the name resolves by
    then. A redirect from such a route is not followed; one not followed reaches the
    caller as before."""
    sent: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        if request.url.path == "/a":
            return httpx.Response(302, headers={"location": "/b"})
        return httpx.Response(200)

    async def resolve(
        name: str, port: int, *, allow_loopback: bool = False, public_only: bool = False
    ) -> list[str]:
        if not resolves and name == host:
            raise OSError(f"{name} is not known here")
        return ["192.0.2.10"]

    monkeypatch.setattr(http_client, "checked_addresses", resolve)
    transport = http_client._CheckedProxyTransport(
        proxy="socks5://127.0.0.1:1", pin=pin, allow_loopback=False
    )
    inner = httpx.MockTransport(answer)
    monkeypatch.setattr(transport, "_inner", lambda _host: inner)
    async with http_client.build_async_client(transport=transport) as client:
        with pytest.raises(http_client.RedirectNotFollowed) as raised:
            await client.get(f"https://{host}/a", follow_redirects=True)
        kept = await client.get(f"https://{host}/a")

    assert sent == ["/a", "/a"]  # the next hop never went
    assert raised.value.response.status_code == 302
    assert outcome_is_unknown(raised.value)
    assert kept.status_code == 302


async def test_a_write_whose_next_hop_cannot_be_reached_stays_unknown(monkeypatch) -> None:
    """a POST the device answered with a redirect on its
    origin, then a next hop that could not connect, read as a request never sent."""
    device_heard: list[str] = []

    def device(path: str) -> bytes:
        return _http("303 See Other", "Location: /done\r\n")

    first = await _serve("127.0.0.1", 0, device, device_heard)
    port = first.sockets[0].getsockname()[1]

    async def resolve(
        host: str, port: int, *, allow_loopback: bool = False, public_only: bool = False
    ) -> list[str]:
        return ["127.0.0.1"] if host in ("box.test", "127.0.0.1") else [host]

    monkeypatch.setattr(http_client, "checked_addresses", resolve)
    _direct(monkeypatch)
    real_serve = first

    async def _stop_device(response: httpx.Response) -> None:
        if response.status_code == 303:
            real_serve.close()  # the next hop finds nothing listening
            await real_serve.wait_closed()

    try:
        async with http_client.build_async_client(
            allow_loopback=True, follow_redirects=True, event_hooks={"response": [_stop_device]}
        ) as client:
            with pytest.raises(http_client.FollowedHopNotReached) as raised:
                await client.post(f"http://box.test:{port}/apply", json={"x": 1})
    finally:
        first.close()

    assert [h.split(" ", 2)[:2] for h in device_heard] == [["POST", "/apply"]]
    assert outcome_is_unknown(raised.value)


async def test_the_followed_hop_pools_close_with_the_client(monkeypatch) -> None:
    """httpx's own exit closed its pool only, and a
    followed hop's kept-alive connection stayed open."""
    import asyncio

    kept: list[Any] = []

    async def handle(reader, writer) -> None:
        while True:
            try:
                head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
            except (asyncio.IncompleteReadError, ConnectionError):
                return
            path = head.split(" ", 2)[1]
            if path == "/a":
                writer.write(_http("302 Found", "Location: /b\r\n"))
            else:
                body = b"b"
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n" + body)
                kept.append(writer)
            await writer.drain()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def resolve(
        host: str, port: int, *, allow_loopback: bool = False, public_only: bool = False
    ) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(http_client, "checked_addresses", resolve)
    _direct(monkeypatch)
    try:
        async with http_client.build_async_client(
            allow_loopback=True, follow_redirects=True
        ) as client:
            response = await client.get(f"http://box.test:{port}/a")
            transport = client._transport
            assert response.text == "b"
            (followed,) = transport._followed.values()
            assert len(followed._pool.connections) == 1
        assert followed._pool.connections == []
    finally:
        for writer in kept:
            writer.close()
        server.close()


# ── S13 ──────────────────────────────────────────────────────────────


async def test_a_client_that_observes_redirects_hands_them_back_and_never_follows(
    monkeypatch,
) -> None:
    """Discovery reads a redirect as what a device answers, wherever it points (the
    wide run, S13 its probe raised instead). Asked to follow anyway, the next
    hop is refused before it is sent."""
    heard: list[str] = []

    def device(path: str) -> bytes:
        if path == "/elsewhere":
            return _http("302 Found", "Location: http://169.254.169.254/\r\n")
        return _http("302 Found", "Location: /b\r\n")

    server = await _serve("127.0.0.1", 0, device, heard)
    port = server.sockets[0].getsockname()[1]

    async def resolve(
        host: str, port: int, *, allow_loopback: bool = False, public_only: bool = False
    ) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(http_client, "checked_addresses", resolve)
    _direct(monkeypatch)
    try:
        for host in ("box.test", "127.0.0.1"):
            async with http_client.build_async_client(
                allow_loopback=True, observe_redirects=True
            ) as client:
                away = await client.get(f"http://{host}:{port}/elsewhere")
                assert away.status_code == 302
                with pytest.raises(http_client.RedirectNotFollowed):
                    await client.get(f"http://{host}:{port}/a", follow_redirects=True)
    finally:
        server.close()

    assert [h.split(" ", 2)[1] for h in heard] == ["/elsewhere", "/a"] * 2
    with pytest.raises(ValueError):
        http_client.build_async_client(observe_redirects=True, follow_redirects=True)


def _proxied(monkeypatch, answer, *, pin: bool) -> Any:
    """A proxy transport whose proxy answers with ``answer``; names resolve to a
    documentation address."""

    async def resolve(
        name: str, port: int, *, allow_loopback: bool = False, public_only: bool = False
    ) -> list[str]:
        return ["192.0.2.10"]

    monkeypatch.setattr(http_client, "checked_addresses", resolve)
    transport = http_client._CheckedProxyTransport(
        proxy="socks5://127.0.0.1:1", pin=pin, allow_loopback=False
    )
    inner = httpx.MockTransport(answer)
    monkeypatch.setattr(transport, "_inner", lambda _host: inner)
    return transport


@pytest.mark.parametrize(
    "error",
    [httpx.ProxyError, httpx.PoolTimeout, httpx.ConnectError, httpx.UnsupportedProtocol],
    ids=["a proxy refusal", "no connection from the pool", "no connection", "no protocol"],
)
async def test_a_followed_hop_never_sent_is_not_reached(monkeypatch, error) -> None:
    """a write the device answered with a redirect
    on its origin, then a next hop the proxy refused or the pool had no connection for,
    read as a request never sent. A first request so refused is that, as before."""
    sent: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.method} {request.url.path}")
        if request.url.path == "/apply":
            return httpx.Response(303, headers={"location": "/done"})
        raise error("refused", request=request)

    transport = _proxied(monkeypatch, answer, pin=True)
    async with http_client.build_async_client(transport=transport) as client:
        with pytest.raises(http_client.FollowedHopNotReached) as raised:
            await client.post("https://dev.test/apply", json={"x": 1}, follow_redirects=True)
        with pytest.raises(error) as first:
            await client.get("https://dev.test/other")

    assert sent == ["POST /apply", "GET /done", "GET /other"]
    assert outcome_is_unknown(raised.value)
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    assert not outcome_is_unknown(first.value)


async def test_a_refused_hop_carries_the_redirect_the_device_sent(monkeypatch) -> None:
    """an HTTP answer from a route that pins, upgraded to an
    HTTPS route that cannot, was refused with a 302 made up for it."""

    class _Direct(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            response = httpx.Response(
                301, headers={"location": "https://dev.test/a"}, request=request
            )
            response.extensions[http_client._ANSWERED_FROM] = "192.0.2.10"
            return response

    unpinned = _proxied(monkeypatch, lambda _request: httpx.Response(200), pin=False)
    async with http_client.build_async_client(
        mounts={"http://": _Direct(), "https://": unpinned}
    ) as client:
        with pytest.raises(http_client.RedirectNotFollowed) as raised:
            await client.get("http://dev.test/a", follow_redirects=True)

    assert raised.value.response.status_code == 301


async def test_omada_logs_in_again_through_a_route_that_cannot_follow(monkeypatch) -> None:
    """through an environment proxy, Omada's login redirect (how it
    says a session expired) was refused before Omada saw it, and the expired session
    read as a failed connection, never logged in again. The redirect is read, not
    followed."""
    from app.adapters.omada import client as omada_client
    from app.adapters.omada.client import OmadaApiClient, OmadaClientConfig
    from tests.adapters.omada.test_real_controller_semantics import (
        SITE,
        FakeOmadaController,
    )

    controller = FakeOmadaController()
    transport = _proxied(monkeypatch, controller.handler, pin=False)

    def _build(*, base_url: str, follow_redirects: bool, **_: Any) -> httpx.AsyncClient:
        return http_client.build_async_client(
            base_url=base_url, transport=transport, follow_redirects=follow_redirects
        )

    monkeypatch.setattr(omada_client, "build_async_client", _build)
    omada_client._UNSUPPORTED_ENDPOINTS.clear()
    client = OmadaApiClient(
        OmadaClientConfig(
            host="omada.invalid",
            username="replay",
            password="replay",
            max_retries=3,
            retry_backoff=0.0,
            rate_limit_rpm=6000,
        )
    )
    try:
        await client.login()
        controller.end_all_sessions()
        rows = await client.get_devices(SITE)
    finally:
        omada_client._UNSUPPORTED_ENDPOINTS.clear()

    assert rows and rows[0]["type"] == "switch"
    assert controller.logins == 2
    assert not [
        r
        for r in controller.requests
        if r.url.path.rstrip("/").endswith("/login") and r.method == "GET"
    ]


def _omada_client(monkeypatch, transport: Any) -> Any:
    """An Omada client of the fake controller's, built on ``transport``."""
    from app.adapters.omada import client as omada_client
    from app.adapters.omada.client import OmadaApiClient, OmadaClientConfig

    def _build(*, base_url: str, follow_redirects: bool, **_: Any) -> httpx.AsyncClient:
        return http_client.build_async_client(
            base_url=base_url, transport=transport, follow_redirects=follow_redirects
        )

    monkeypatch.setattr(omada_client, "build_async_client", _build)
    omada_client._UNSUPPORTED_ENDPOINTS.clear()
    return OmadaApiClient(
        OmadaClientConfig(
            host="omada.invalid",
            username="replay",
            password="replay",
            max_retries=3,
            retry_backoff=0.0,
            rate_limit_rpm=6000,
        )
    )


@pytest.mark.parametrize(
    ("location", "pin", "sent", "logins", "unknown", "error"),
    [
        pytest.param(
            "own",
            False,
            ["POST", "POST"],
            2,
            False,
            "OmadaSessionExpiredError",
            id="its own login page, on a route that cannot follow",
        ),
        pytest.param(
            "https://elsewhere.invalid/{cid}/login",
            True,
            ["POST"],
            1,
            True,
            "OmadaUnsettledConnectionError",
            id="a login page elsewhere",
        ),
    ],
)
async def test_omada_sends_a_write_again_only_after_its_own_session_check(
    monkeypatch, location, pin, sent, logins, unknown, error
) -> None:
    """a write answered with a refused redirect to
    a login page was read as an expired session, and sent again after a new login; the
    first may have been made. A login page elsewhere stays a write of unknown outcome,
    sent once. The controller's own session check (302 to ``/{omadacId}/login``) is
    answered before the write is handled: on the lab 6.3.0.111 a write sent with a
    session ended by logout, or by a wrong CSRF token, got that 302 and changed nothing,
    while the same write on a live session took effect (G10-22, 2026-12-14). It is sent
    again once after a new login; a second refusal is a session error, with nothing
    made."""
    from app.adapters.omada import client as omada_client
    from app.adapters.omada import exceptions as omada_exceptions
    from app.services.adapter_staging import outcome_is_unknown
    from tests.adapters.omada.test_real_controller_semantics import (
        API,
        CID,
        SITE,
        FakeOmadaController,
    )

    controller = FakeOmadaController()
    write = f"{API}/sites/{SITE}/probe-write"
    there = f"/{CID}/login" if location == "own" else location.format(cid=CID)
    writes: list[str] = []

    async def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == write:
            writes.append(request.method)
            return httpx.Response(302, headers={"location": there})
        return await controller.handler(request)

    monkeypatch.setattr(omada_client, "_is_adapter_read_only", lambda: False)
    client = _omada_client(monkeypatch, _proxied(monkeypatch, answer, pin=pin))
    try:
        await client.login()
        with pytest.raises(Exception) as raised:
            await client._request("POST", f"/sites/{SITE}/probe-write", json_data={"a": 1})
    finally:
        omada_client._UNSUPPORTED_ENDPOINTS.clear()

    # The refusal itself, not some other failure after it.
    assert raised.type is getattr(omada_exceptions, error)
    assert writes == sent
    assert controller.logins == logins
    assert outcome_is_unknown(raised.value) is unknown


async def test_omada_reads_no_login_redirect_off_its_origin(monkeypatch) -> None:
    """a read answered with a redirect to a login page on
    another host was taken for Omada's own and its unread answer handed on. It stays
    refused, and no new login is made for it."""
    from app.adapters.omada import client as omada_client
    from tests.adapters.omada.test_real_controller_semantics import (
        API,
        CID,
        SITE,
        FakeOmadaController,
    )

    controller = FakeOmadaController()
    read = f"{API}/sites/{SITE}/probe-read"

    async def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == read:
            return httpx.Response(
                302, headers={"location": f"https://elsewhere.invalid/{CID}/login"}
            )
        return await controller.handler(request)

    client = _omada_client(monkeypatch, _proxied(monkeypatch, answer, pin=True))
    try:
        await client.login()
        with pytest.raises(Exception) as raised:
            await client._request("GET", f"/sites/{SITE}/probe-read")
    finally:
        omada_client._UNSUPPORTED_ENDPOINTS.clear()

    chain, seen = raised.value, []
    while chain is not None:
        seen.append(type(chain).__name__)
        chain = chain.__cause__ or chain.__context__
    assert "RedirectNotFollowed" in seen
    assert "ResponseNotRead" not in seen
    assert controller.logins == 1


@pytest.mark.parametrize(
    ("method", "location", "read", "expected"),
    [
        pytest.param("GET", "/cid-1/login", True, True, id="a read sent to its login page"),
        pytest.param("HEAD", "/cid-1/login/", True, True, id="a HEAD, a trailing slash"),
        pytest.param("POST", "/cid-1/login", True, False, id="a write"),
        pytest.param(
            "GET", "https://elsewhere.invalid/cid-1/login", True, False, id="another host"
        ),
        pytest.param("GET", "http://omada.invalid/cid-1/login", True, False, id="another scheme"),
        pytest.param(
            "GET", "https://omada.invalid:8043/cid-1/login", True, False, id="another port"
        ),
        pytest.param("GET", "/cid-2/login", True, False, id="another controller's login"),
        pytest.param("GET", "/cid-1/login", False, False, id="an answer never read"),
        pytest.param("GET", None, True, False, id="no location"),
    ],
)
def test_omada_keeps_only_its_own_login_redirect(method, location, read, expected) -> None:
    """what a refused redirect must be for Omada to
    read it as its session's expiry."""
    from app.adapters.omada.client import _own_login_redirect

    request = httpx.Request(method, "https://omada.invalid/cid-1/api/v2/sites")
    headers = {"location": location} if location else {}
    if read:
        response = httpx.Response(302, headers=headers, request=request)
    else:
        response = httpx.Response(
            302, headers=headers, stream=httpx.ByteStream(b""), request=request
        )
    refused = http_client.RedirectNotFollowed("refused", request=request, response=response)

    assert _own_login_redirect(refused, "cid-1") is expected


@pytest.mark.parametrize(
    "location",
    ["https://vendor.example/login", "https://elsewhere.example/x", "/login"],
    ids=["its own name", "another host", "a path"],
)
async def test_a_pinned_request_hands_a_redirect_back(monkeypatch, location):
    """S13 (local CI): ``safe_http_request`` asks the address a name resolved
    to and never follows; a redirect, even one naming that host, raised
    :class:`RedirectNotFollowed` there, and a discovery credential probe answered so
    failed. The redirect is its answer, as before."""
    import socket

    from app.core.security_utils import safe_http_request

    _direct(monkeypatch)  # no proxy of the machine's handles it instead of the mock
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))],
    )
    real_client = httpx.AsyncClient
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kwargs: real_client(**{**kwargs, "transport": httpx.MockTransport(handler)}),
    )

    response = await safe_http_request("GET", "https://vendor.example/")

    assert response.status_code == 302
    assert asked == ["https://8.8.8.8/"]  # asked once, not followed


# ── S13-6 ────────────────────────────────────────────────────────────────────


def _redirecting(sent: list[str]) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.url.host}{request.url.path}")
        if request.url.path == "/a":
            return httpx.Response(302, headers={"location": "/b"})
        return httpx.Response(200)

    return httpx.MockTransport(answer)


async def test_a_callers_own_transport_does_not_follow_a_redirect_by_name() -> None:
    """a transport the builder did not make (the
    agent's tunnel) records no answering address, so a redirect on the origin was
    followed to wherever the name resolved by then, its login included. The next hop
    is refused before it is sent; one not followed reaches the caller as before."""
    sent: list[str] = []
    async with http_client.build_async_client(transport=_redirecting(sent)) as client:
        with pytest.raises(http_client.RedirectNotFollowed) as raised:
            await client.get("http://cam.lan/a", follow_redirects=True)
        kept = await client.get("http://cam.lan/a")

    assert sent == ["cam.lan/a", "cam.lan/a"]  # the next hop never went
    assert raised.value.response.status_code == 302
    assert outcome_is_unknown(raised.value)
    assert kept.status_code == 302


async def test_a_callers_own_transport_follows_a_redirect_to_an_address_literal() -> None:
    sent: list[str] = []
    async with http_client.build_async_client(
        transport=_redirecting(sent), follow_redirects=True
    ) as client:
        response = await client.get("http://192.0.2.30/a")

    assert response.status_code == 200
    assert sent == ["192.0.2.30/a", "192.0.2.30/b"]


async def test_a_callers_mounted_transport_is_guarded_too() -> None:
    sent: list[str] = []
    mounts = {"http://": _redirecting(sent)}
    async with http_client.build_async_client(mounts=mounts, follow_redirects=True) as client:
        with pytest.raises(http_client.RedirectNotFollowed):
            await client.get("http://cam.lan/a")

    assert sent == ["cam.lan/a"]


# ── S13-5 ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("vendor", ["mikrotik", "opnsense"])
async def test_an_adapter_write_answered_by_a_redirect_is_recorded_unknown(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    monkeypatch,
    vendor,
) -> None:
    """the MikroTik and OPNsense adapters catch a
    write's error and answer a failed result, which read as a refusal. The apply's
    ledger says the answer was lost, so the row is ``reconciliation_required``."""
    from uuid import uuid4

    from sqlalchemy import select

    from app.models.staging import AdapterPendingChange
    from app.services.adapter_staging import AdapterStagingService, GroupMember

    seen: list[str] = []
    if vendor == "mikrotik":
        from app.adapters.mikrotik import client as module
        from app.adapters.mikrotik.adapter import MikroTikAdapter

        _with_transport(monkeypatch, module, _devices_answer(seen))
        mikrotik = MikroTikAdapter(
            host="192.0.2.1", username="admin", password="x", direct_write_force=True
        )

        async def _perform():
            return await mikrotik.delete_firewall_rule("*1")

    else:
        from app.adapters.opnsense import client as module
        from app.adapters.opnsense.adapter import OPNsenseAdapter

        _with_transport(monkeypatch, module, _devices_answer(seen))
        opnsense = OPNsenseAdapter(
            host="192.0.2.1", username="key", password="secret", direct_write_force=True
        )
        route = str(uuid4())

        async def _perform():
            return await opnsense.delete_static_route(route)

    outcome = await AdapterStagingService(db_session).apply_group_now(
        [
            GroupMember(
                key="dev0",
                organization_id=world.org.id,
                controller_id=world.ctrls[0].id,
                site_id=world.sites[0].id,
                feature="test.group",
                operation="delete",
                target_id=f"t-{vendor}",
                payload={},
                perform=_perform,
            )
        ],
        force=True,
        actor_id=None,
    )

    assert [m.status for m in outcome.members] == ["reconciliation_required"]
    row = (
        await db_session.execute(
            select(AdapterPendingChange).where(AdapterPendingChange.target_id == f"t-{vendor}")
        )
    ).scalar_one()
    assert row.status == "reconciliation_required"
    writes = [entry for entry in seen if not entry.startswith("GET")]
    assert len(writes) == 1 and "192.0.2.1" in writes[0]
    assert [entry for entry in seen if "other.test" in entry] == []
