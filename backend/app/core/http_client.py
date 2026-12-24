# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - central async HTTP client factory (overlay-aware)
===========================================================

A single chokepoint for constructing ``httpx.AsyncClient`` instances across the
adapters. Today most adapters call ``httpx.AsyncClient(...)`` inline, so the
controller can only reach a device if the *current network namespace* has a route
to it. That works in the privileged sidecar topology (the api shares the tunnel
netns) but NOT in the capless **userspace** overlay mode, where tailscaled/netbird
run in netstack and expose only a SOCKS5 proxy.

This factory injects that overlay SOCKS5 proxy transparently when, and only when,
the controller is in userspace-overlay mode (``VPN_MODE=userspace``). In every
other mode (the default ``off`` and the privileged ``sidecar``) it is a pure
pass-through to ``httpx.AsyncClient`` — so migrating an adapter onto it is a no-op
for existing deployments and unlocks overlay reach later. See
docs.freesdn.org (egress reach, P3).

NOTE: userspace SOCKS routing needs httpx's ``socks`` extra (socksio). Adapters
using ``aiohttp`` need ``aiohttp-socks`` separately — out of scope for this factory.
"""

from __future__ import annotations

import importlib.util
import logging
import os
from typing import Any

import httpcore
import httpx

from app.core.config import settings
from app.core.url_secrets import exception_text

logger = logging.getLogger(__name__)

# kwargs that already define how the client connects — if an adapter set any of
# these we never override its routing.
_ROUTING_KWARGS = ("proxy", "proxies", "mounts", "transport")

#: SOCKS support packages already reported missing (logged once per process).
_MISSING_SOCKS_REPORTED: set[str] = set()


def _socks_support(package: str, client: str) -> bool:
    """Whether ``package`` (the SOCKS transport for ``client``) is installed.

    Neither httpx's ``socks`` extra (socksio) nor aiohttp-socks ships in the
    image, so with VPN_MODE=userspace every client this module built raised at
    construction (httpx: ImportError) or at the first request: every device
    became unreachable, LAN devices included, not only tailnet ones. Without
    the package the client now connects directly, as with VPN_MODE=off, and
    the gap is reported once at ERROR instead of failing every device.
    """
    if importlib.util.find_spec(package) is not None:
        return True
    if package not in _MISSING_SOCKS_REPORTED:
        _MISSING_SOCKS_REPORTED.add(package)
        logger.error(
            "VPN_MODE=userspace, but %s is not installed, so %s clients cannot use "
            "the overlay SOCKS5 proxy: they connect directly and tailnet addresses "
            "are unreachable",
            package,
            client,
        )
    return False


def overlay_socks_proxy() -> str | None:
    """Return the overlay SOCKS5 proxy URL when (and only when) the controller is
    in userspace-overlay mode; otherwise ``None``.

    Default endpoint matches the ``tailscaled --socks5-server=127.0.0.1:1055``
    the userspace addon publishes; override with ``FREESDN_OVERLAY_SOCKS5``.
    """
    if settings.resolved_vpn_mode != "userspace":
        return None
    return os.environ.get("FREESDN_OVERLAY_SOCKS5", "socks5://127.0.0.1:1055")


# An unreachable device must fail FAST on the connect phase rather than hang up
# to the (often long) read timeout. Several adapters pass a single ``timeout``
# value (e.g. ``timeout=30.0``) which httpx applies to the connect phase too, so
# an offline box left a page hanging 20-35s+ before erroring. We cap ONLY the
# connect sub-timeout — healthy devices establish TCP in well under a second on a
# LAN/overlay, so this never affects a reachable device, only how fast an
# unreachable one surfaces as a clean 502/504. An explicitly-set connect is
# respected (e.g. a long-export client that deliberately wants connect=10).
_CONNECT_TIMEOUT = 8.0


def _cap_connect_timeout(timeout: Any) -> Any:
    """Return ``timeout`` with its connect phase bounded to ``_CONNECT_TIMEOUT``.

    - bare ``float``/``int`` -> Timeout whose read/write keep the value but connect
      is capped;
    - ``httpx.Timeout`` with no (or an over-long) connect -> connect capped, other
      phases preserved; an explicit connect <= cap is left untouched;
    - ``None`` (httpx "wait forever") -> infinite read/write but a bounded connect.
    """
    if timeout is None:
        return httpx.Timeout(None, connect=_CONNECT_TIMEOUT)
    if isinstance(timeout, (int, float)):
        return httpx.Timeout(float(timeout), connect=min(float(timeout), _CONNECT_TIMEOUT))
    if isinstance(timeout, httpx.Timeout):
        if timeout.connect is None or timeout.connect > _CONNECT_TIMEOUT:
            return httpx.Timeout(
                connect=_CONNECT_TIMEOUT,
                read=timeout.read,
                write=timeout.write,
                pool=timeout.pool,
            )
    return timeout


def _refuse_target(ip: str) -> bool:
    """True for an address FreeSDN never connects a device client to.

    Loopback, link-local (cloud metadata included), multicast, reserved and the
    explicit metadata addresses; RFC 1918 stays allowed (on-prem gear). A test
    that serves a device on loopback patches this.
    """
    from app.core.security_utils import is_ssrf_blocked_ip

    return is_ssrf_blocked_ip(ip)


def _refused(ip: str, *, allow_loopback: bool = False, public_only: bool = False) -> bool:
    """``_refuse_target``, except that ``allow_loopback`` lets loopback through.

    Only loopback: a model server on this host is a real setup, but nothing
    FreeSDN talks to lives at a link-local or cloud-metadata address.
    ``public_only`` refuses private, loopback and reserved addresses as well (a
    service whose private addresses are allowed only by an explicit setting); it
    wins over ``allow_loopback``.
    """
    import ipaddress

    if public_only:
        from app.core.security_utils import is_private_ip

        if is_private_ip(ip.strip("[]").split("%", 1)[0]):
            return True
    elif allow_loopback:
        try:
            address = ipaddress.ip_address(ip.strip("[]").split("%", 1)[0])
        except ValueError:
            address = None
        if address is not None:
            mapped = getattr(address, "ipv4_mapped", None)
            if (mapped or address).is_loopback:
                return False
    return _refuse_target(ip)


def _is_ip_literal(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    return True


async def checked_addresses(
    host: str, port: int, *, allow_loopback: bool = False, public_only: bool = False
) -> list[str]:
    """Resolve ``host`` now and return its addresses, all of them checked.

    Raises ``OSError`` when the host does not resolve, or when it is, or any
    address it resolves to is, one FreeSDN does not connect to (loopback,
    link-local, cloud metadata). Connect to one of the returned addresses, not
    to the name, so a second lookup cannot answer differently (DNS rebinding).
    """
    import asyncio
    import socket

    bare = host.strip("[]")
    if _is_ip_literal(bare):
        if _refused(bare, allow_loopback=allow_loopback, public_only=public_only):
            raise OSError(f"connection to {bare} refused")
        return [bare]
    infos = await asyncio.get_running_loop().getaddrinfo(bare, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if not addresses or any(
        _refused(ip, allow_loopback=allow_loopback, public_only=public_only) for ip in addresses
    ):
        raise OSError(f"{bare} resolves to an address FreeSDN does not connect to")
    return addresses


async def checked_address(host: str, port: int, *, allow_loopback: bool = False) -> str:
    """The first address of :func:`checked_addresses` (for one raw connection)."""
    return (await checked_addresses(host, port, allow_loopback=allow_loopback))[0]


async def open_checked_connection(host: str, port: int, **kwargs: Any) -> Any:
    """``asyncio.open_connection`` to each checked address of ``host`` in turn.

    Like a normal client it moves on to the next address when one does not
    answer (a dual-stack host whose first address is unreachable), but only
    ever to an address that passed the check.
    """
    import asyncio

    failure: OSError | None = None
    for address in await checked_addresses(host, port):
        try:
            return await asyncio.open_connection(address, port, **kwargs)
        except OSError as exc:
            failure = exc
    assert failure is not None
    raise failure


#: The address that answered a request (the transports' record, on the response), and
#: the address a redirect the origin hook lets through is followed to (on the request,
#: which httpx copies into the redirected one). A name looked up again for the next hop
#: could answer elsewhere: a device answering a redirect on its own origin, then
#: changing what its name resolves to, sent the next hop, its login included, to
#: another address on the controller's network.
_ANSWERED_FROM = "freesdn_answered_from"
_FOLLOWED_FROM = "freesdn_followed_from"
#: The address a route answered from when it cannot pin one (an environment proxy
#: resolves names itself; a name only the overlay resolves goes to it by name), and the
#: mark a client that only observes redirects puts on one: a redirect so marked is not
#: followed.
_UNPINNED = ""
#: The redirect a hop that cannot be pinned follows, for the refusal.
_FOLLOWED_HOP = "freesdn_followed_hop"
#: Why a client that reaches public addresses only sends no name through an
#: environment proxy (E35).
_PROXY_WOULD_RESOLVE = (
    "{host}: not sent through the environment proxy (HTTP_PROXY / HTTPS_PROXY): the "
    "proxy would resolve the name on its own network, where this client cannot check "
    "that it reaches a public address. Use the server's address, add the host to "
    "NO_PROXY, or allow private hosts for this service."
)


class FollowedHopNotReached(httpx.TransportError):
    """The next hop of a redirect the device sent could not be reached. The request
    before it reached the device, so a write it carried may have been made: an unknown
    outcome, never a request that was not sent."""


def _refuse_unpinned(request: httpx.Request) -> None:
    """A redirect whose next hop cannot go to the address that answered it."""
    hop = request.extensions.get(_FOLLOWED_HOP)
    raise RedirectNotFollowed(
        f"{request.url.host} answered with a redirect this client does not follow; it "
        "was not followed",
        request=hop.request if isinstance(hop, httpx.Response) else request,
        response=hop if isinstance(hop, httpx.Response) else httpx.Response(302),
    )


#: What a followed hop raises when it was never sent: a connection, a proxy or the
#: pool that did not give one. The request before it reached the device, so each is
#: FollowedHopNotReached there (a proxy's refusal
#: and a pool timeout were still read as a request never sent).
_HOP_NOT_SENT = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.ProxyError,
    httpx.UnsupportedProtocol,
)


def _not_reached(request: httpx.Request, reason: str) -> FollowedHopNotReached:
    return FollowedHopNotReached(
        f"{request.url.host}: the next hop of a redirect could not be reached ({reason})",
        request=request,
    )


def _answering_address(response: httpx.Response) -> str | None:
    """The address whose connection carried ``response``, when the stream tells it."""
    stream = response.extensions.get("network_stream")
    try:
        peer = stream.get_extra_info("server_addr") if stream is not None else None
    except Exception:  # a stream that cannot tell is no address
        peer = None
    return str(peer[0]) if isinstance(peer, tuple) and peer else None


def _to_address(request: httpx.Request, host: str, address: str) -> httpx.Request:
    """``request`` sent to ``address``: the name stays in the Host header and in TLS
    (SNI and the certificate check), as the overlay proxy's pinned requests do."""
    extensions = {
        k: v for k, v in request.extensions.items() if k not in (_FOLLOWED_FROM, _FOLLOWED_HOP)
    }
    return httpx.Request(
        request.method,
        request.url.copy_with(host=address),
        headers=request.headers,
        stream=request.stream,
        extensions={**extensions, "sni_hostname": host},
    )


class _CheckedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Opens every TCP connection to a checked address of the requested host.

    httpcore asks its network backend for each new connection, redirects
    included, with the host from the URL; the URL itself is left alone, so
    cookies, the connection pool, TLS (SNI and certificate) and the Host header
    all keep the name.
    """

    def __init__(
        self, inner: httpcore.AsyncNetworkBackend, *, allow_loopback: bool, public_only: bool
    ) -> None:
        self._inner = inner
        self._allow_loopback = allow_loopback
        self._public_only = public_only

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        import asyncio

        try:
            addresses = await asyncio.wait_for(
                checked_addresses(
                    host,
                    port,
                    allow_loopback=self._allow_loopback,
                    public_only=self._public_only,
                ),
                timeout,
            )
        except TimeoutError as exc:
            raise httpcore.ConnectTimeout(f"{host} did not resolve in time") from exc
        except OSError as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        failure: Exception | None = None
        for address in addresses:
            try:
                return await self._inner.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                failure = exc
        assert failure is not None
        raise failure

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix sockets are not used for outbound requests")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _CheckedHostTransport(httpx.AsyncHTTPTransport):
    """A direct transport whose every connection goes to a checked address.

    A name checked when an adapter was set up could resolve elsewhere by the
    time it connects (DNS rebinding); the network backend checks the address
    each connection really uses (found in review of 26.11.3).

    A redirect the origin hook lets through is followed to the address that
    answered it, not to a fresh look-up of the name, through a pool of its own
    for each name (a connection made for one name is never reused for another on
    the same address); the address is checked again on connect.
    """

    def __init__(
        self, *, allow_loopback: bool = False, public_only: bool = False, **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        pool = self._pool
        if not hasattr(pool, "_network_backend"):  # pragma: no cover - httpcore changed
            raise RuntimeError("httpcore no longer exposes the connection pool's network backend")
        pool._network_backend = _CheckedNetworkBackend(
            pool._network_backend, allow_loopback=allow_loopback, public_only=public_only
        )
        self._allow_loopback = allow_loopback
        self._public_only = public_only
        self._kwargs = kwargs
        self._followed: dict[str, _CheckedHostTransport] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        address = request.extensions.get(_FOLLOWED_FROM)
        host = request.url.host
        if address is not None and not address:
            _refuse_unpinned(request)
        try:
            if address and not _is_ip_literal(host):
                transport = self._followed.get(host)
                if transport is None:
                    transport = _CheckedHostTransport(
                        allow_loopback=self._allow_loopback,
                        public_only=self._public_only,
                        **self._kwargs,
                    )
                    self._followed[host] = transport
                response = await transport.handle_async_request(_to_address(request, host, address))
            else:
                response = await super().handle_async_request(request)
        except _HOP_NOT_SENT as exc:
            if address is None:
                raise
            reason = exception_text(exc)
        else:
            response.extensions[_ANSWERED_FROM] = _answering_address(response) or (
                host if _is_ip_literal(host) else _UNPINNED
            )
            return response
        # Raised apart from the connect error: it is no request that was never sent.
        # Nothing links the two, so the reason itself names a certificate failure.
        raise _not_reached(request, reason)

    async def aclose(self) -> None:
        for transport in self._followed.values():
            await transport.aclose()
        await super().aclose()

    async def __aexit__(self, *args: Any) -> None:
        # httpx's own exit closes its pool only.
        for transport in self._followed.values():
            await transport.aclose()
        await super().__aexit__(*args)


def _overlay_name(host: str) -> bool:
    """A MagicDNS name: only the overlay resolves it, to an overlay address."""
    return host.lower().rstrip(".").endswith(".ts.net")


def overlay_resolves(host: str) -> bool:
    """Whether a name without an address here still reaches a device: the overlay's proxy
    looks a MagicDNS name up itself (:class:`_CheckedProxyTransport`)."""
    return overlay_socks_proxy() is not None and _overlay_name(host)


class _CheckedProxyTransport(httpx.AsyncBaseTransport):
    """Sends requests through a proxy after checking where they are going.

    ``pin=True`` (the overlay SOCKS proxy): the name is resolved and checked
    here and the proxy is asked for that address, so it cannot resolve the
    name to somewhere else; the name stays in the Host header and TLS. Each
    host name gets its own connection pool, so a connection verified for one
    name is never reused for another name on the same address. A name only
    the overlay can resolve (MagicDNS) goes to the proxy by name.

    ``pin=False`` (an HTTP(S) proxy from the environment): the operator's proxy
    resolves names on its own network; a host that is, or resolves here to, a
    refused address is still refused. A client that reaches public addresses
    only (``public_only``) sends no name through it, since nothing checked here
    holds for the address the proxy then reaches (E35): such a request is refused
    before the proxy is asked. An address still goes, checked; the proxy cannot
    resolve it elsewhere. (httpcore's CONNECT tunnel checks TLS against the host
    it asks the proxy for, so a name cannot be pinned through it.)
    """

    def __init__(
        self,
        *,
        proxy: str,
        pin: bool,
        allow_loopback: bool,
        public_only: bool = False,
        **kwargs: Any,
    ) -> None:
        self._proxy = proxy
        self._pin = pin
        self._allow_loopback = allow_loopback
        self._public_only = public_only
        self._kwargs = kwargs
        self._by_host: dict[str, httpx.AsyncHTTPTransport] = {}

    def _inner(self, host: str) -> httpx.AsyncHTTPTransport:
        key = host if self._pin else ""
        transport = self._by_host.get(key)
        if transport is None:
            transport = httpx.AsyncHTTPTransport(proxy=self._proxy, **self._kwargs)
            self._by_host[key] = transport
        return transport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        # A redirect followed goes to the address the hop before was pinned to; one
        # from a route that could not pin it is not followed.
        followed = request.extensions.get(_FOLLOWED_FROM)
        if followed is not None and (not followed or (not self._pin and not _is_ip_literal(host))):
            _refuse_unpinned(request)
        if self._public_only and not self._pin and not _is_ip_literal(host):
            # Never sent: the proxy would resolve the name itself (E35).
            raise httpx.ConnectError(_PROXY_WOULD_RESOLVE.format(host=host), request=request)
        try:
            addresses = await checked_addresses(
                followed or host,
                port,
                allow_loopback=self._allow_loopback,
                public_only=self._public_only,
            )
        except OSError as exc:
            local_name_unknown = (
                not followed and not _is_ip_literal(host) and "resolves to" not in str(exc)
            )
            if not local_name_unknown or (self._pin and not _overlay_name(host)):
                raise httpx.ConnectError(str(exc), request=request) from exc
            addresses = []
        pinned = self._pin and addresses and not _is_ip_literal(host)
        try:
            if pinned:
                response = await self._inner(host).handle_async_request(
                    _to_address(request, host, addresses[0])
                )
            else:
                response = await self._inner(host).handle_async_request(request)
        except _HOP_NOT_SENT as exc:
            if followed is None:
                raise
            reason = exception_text(exc)
        else:
            response.extensions[_ANSWERED_FROM] = (
                addresses[0] if pinned else host if _is_ip_literal(host) else _UNPINNED
            )
            return response
        raise _not_reached(request, reason)

    async def aclose(self) -> None:
        for transport in self._by_host.values():
            await transport.aclose()


def _environment_proxies() -> dict[str, str | None]:
    """httpx's own reading of HTTP(S)_PROXY / ALL_PROXY / NO_PROXY."""
    from httpx import _utils

    return dict(_utils.get_environment_proxies())


class RedirectNotFollowed(httpx.HTTPStatusError):
    """A redirect to another host, scheme or port, not followed (S13): the request has
    no answer of its own. A write so answered may or may not have been made."""


async def _redirects_stay_on_their_origin(response: httpx.Response) -> None:
    """A redirect off the request's origin is not followed: the request raises
    :class:`RedirectNotFollowed`.

    A device, or whatever answers at its address, could otherwise send a read to
    another host on the controller's network (the address check keeps out loopback,
    link-local and metadata addresses only; httpx drops the login on a hop to another
    host, and the request still goes), and its answer was read as the device's (S13).
    The rule is :func:`_same_host_redirects_only`'s for aiohttp: the same scheme, host
    and port, or the upgrade from HTTP to HTTPS on the same host. httpx calls response
    hooks for each hop before it follows one and closes the response when a hook
    raises. The redirect is not handed back either: a client takes any answer under
    400 as possibly done, so a write answered by a redirect it did not follow came
    back as made (a RouterOS rule deletion, an OPNsense rollback cancelled).
    A request sent without following raises the same; a redirect on the
    origin (Omada's session expiry, a login page) reaches the caller as before, and
    is followed to the address that answered it (the checked transports), not to
    wherever the name resolves by then. The host the
    redirect names is not logged or told: a location can carry credentials.
    ``build_async_client(observe_redirects=True)`` hands a redirect back instead,
    for a client that never follows one (:func:`_redirects_observed`).
    """
    if not response.has_redirect_location:
        return
    here = response.request.url
    try:
        there = here.join(response.headers["location"])
    except Exception:  # a location httpx cannot read is no place to go
        there = None
    if there is not None and (there.host or "").lower() == (here.host or "").lower():
        # The upgrade to HTTPS keeps the port: httpx keeps a port of None for the
        # default one, so http://h to https://h passes and http://h to https://h:8443
        # does not (another service on the host).
        if (there.scheme, there.port) == (here.scheme, here.port) or (
            here.scheme == "http" and there.scheme == "https" and there.port == here.port
        ):
            answered = response.extensions.get(_ANSWERED_FROM)
            if answered is None:
                # A transport the builder did not make (a caller's own, the agent's)
                # records no answering address: its next hop goes only to an address
                # literal, never to a name looked up again (S13-6; the guard
                # :class:`_CallerTransportGuard` refuses the other).
                host = here.host or ""
                answered = host if _is_ip_literal(host) else _UNPINNED
            # httpx builds the next hop with this request's extensions; a route that
            # could not pin the address refuses that hop, with this answer
            # (a route changed between the hops made one up).
            response.request.extensions[_FOLLOWED_FROM] = answered
            response.request.extensions[_FOLLOWED_HOP] = response
            return
    logger.warning("A redirect from %s to another host, scheme or port was not followed", here.host)
    raise RedirectNotFollowed(
        f"{here.host} answered with a redirect to another host, scheme or port; it was "
        "not followed",
        request=response.request,
        response=response,
    )


async def _redirects_observed(response: httpx.Response) -> None:
    """For a client that reads a redirect as its answer and never follows one
    (discovery's fingerprinting): the redirect is handed back wherever it points, and
    the next hop is marked so the checked transports refuse it, should a request ask
    to follow anyway."""
    if response.has_redirect_location:
        response.request.extensions[_FOLLOWED_FROM] = _UNPINNED
        response.request.extensions[_FOLLOWED_HOP] = response


class _CallerTransportGuard(httpx.AsyncBaseTransport):
    """A transport the caller made (the agent's tunnel, a test's), around which the
    builder cannot check addresses: it records no answering address, so the next hop
    of a redirect it would follow by name could go to wherever the name resolves by
    then, its login included. That hop is refused before it is
    sent; a hop to an address literal goes on. A client that does not follow never
    sends the hop, so a redirect still reaches it as its answer."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.extensions.get(_FOLLOWED_FROM) == _UNPINNED:
            _refuse_unpinned(request)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _guarded(transport: Any) -> Any:
    """A caller's transport behind :class:`_CallerTransportGuard`; the builder's own
    (which pin and refuse the hop themselves) and None as they are."""
    if transport is None or isinstance(
        transport, (_CheckedHostTransport, _CheckedProxyTransport, _CallerTransportGuard)
    ):
        return transport
    return _CallerTransportGuard(transport)


def build_async_client(
    *,
    allow_loopback: bool = False,
    public_only: bool = False,
    observe_redirects: bool = False,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Drop-in replacement for ``httpx.AsyncClient(**kwargs)`` whose connections
    go only to checked addresses, through the overlay SOCKS5 proxy in userspace
    mode and through an environment HTTP(S) proxy where one is configured.

    An explicit ``proxy``/``proxies``/``mounts``/``transport`` from the caller is
    always respected (never overridden). The connect phase of any caller-supplied
    ``timeout`` is bounded (see :func:`_cap_connect_timeout`) so an offline device
    fails fast instead of hanging; when no timeout is given httpx's own 5s default
    already bounds connect. ``allow_loopback`` is for a service on this host (a
    local model server), never for a device; link-local and cloud-metadata
    addresses stay refused even then. ``public_only`` refuses private, loopback and
    reserved addresses too, on every connection (a service whose private addresses
    only a setting allows: checked when saved, a name can resolve elsewhere at use);
    such a client sends no name through an environment proxy, which would resolve
    it itself, only an address (``httpx.ConnectError`` otherwise).
    Redirects are followed on the request's origin
    only; one elsewhere raises :class:`RedirectNotFollowed`
    (:func:`_redirects_stay_on_their_origin`). ``observe_redirects``: a client that
    reads a redirect as its answer, wherever it points, and never follows one
    (discovery); it cannot be built to follow.
    """
    if observe_redirects and kwargs.get("follow_redirects"):
        raise ValueError("A client that observes redirects never follows one")
    if "timeout" in kwargs:
        kwargs["timeout"] = _cap_connect_timeout(kwargs["timeout"])
    # On every client, not only one built to follow: a request may ask to follow.
    hooks = dict(kwargs.get("event_hooks") or {})
    first = _redirects_observed if observe_redirects else _redirects_stay_on_their_origin
    hooks["response"] = [first, *hooks.get("response", [])]
    kwargs["event_hooks"] = hooks
    if any(k in kwargs for k in _ROUTING_KWARGS):
        if "transport" in kwargs:
            kwargs["transport"] = _guarded(kwargs["transport"])
        if kwargs.get("mounts"):
            kwargs["mounts"] = {k: _guarded(v) for k, v in kwargs["mounts"].items()}
        return httpx.AsyncClient(**kwargs)
    transport_kwargs: dict[str, Any] = {
        "verify": kwargs.get("verify", True),
        "cert": kwargs.get("cert"),
        "trust_env": kwargs.get("trust_env", True),
        "http2": kwargs.get("http2", False),
    }
    if "limits" in kwargs:
        transport_kwargs["limits"] = kwargs["limits"]
    overlay = overlay_socks_proxy()
    if overlay and _socks_support("socksio", "httpx"):
        kwargs["transport"] = _CheckedProxyTransport(
            proxy=overlay,
            pin=True,
            allow_loopback=allow_loopback,
            public_only=public_only,
            **transport_kwargs,
        )
        return httpx.AsyncClient(**kwargs)
    kwargs["transport"] = _CheckedHostTransport(
        allow_loopback=allow_loopback, public_only=public_only, **transport_kwargs
    )
    if transport_kwargs["trust_env"]:
        # A transport of our own turns off httpx's environment proxies; mount
        # them again, each behind the same address check.
        mounts: dict[str, httpx.AsyncBaseTransport] = {}
        for pattern, proxy_url in _environment_proxies().items():
            mounts[pattern] = (
                _CheckedProxyTransport(
                    proxy=proxy_url,
                    pin=False,
                    allow_loopback=allow_loopback,
                    public_only=public_only,
                    **transport_kwargs,
                )
                if proxy_url
                else _CheckedHostTransport(
                    allow_loopback=allow_loopback, public_only=public_only, **transport_kwargs
                )
            )
        if mounts:
            kwargs["mounts"] = mounts
    return httpx.AsyncClient(**kwargs)


def _request_pins(traces: Any) -> dict[str, list[Any]] | None:
    """The checked look-ups of one aiohttp request, its redirects included, kept in the
    context of its :func:`_pinning_trace`; None for a session without one."""
    for trace in traces or ():
        pins = getattr(getattr(trace, "_trace_config_ctx", None), "fsdn_pins", None)
        if isinstance(pins, dict):
            return pins
    return None


def _pinning_trace() -> Any:
    """An aiohttp trace config whose context, made once per request (before aiohttp's
    redirect loop), holds that request's checked look-ups: a :func:`checked_connector`
    answers a later connection of the same request to the same host (the next hop of a
    redirect on the origin, its upgrade to HTTPS on another port, a retried keep-alive)
    with the addresses the first one was checked at, never a fresh look-up that could
    name another box by then (S13-4; the httpx builder pins the answering address the
    same way). Kept by host alone: keyed by port too, the upgrade to HTTPS looked the
    name up again."""
    from types import SimpleNamespace

    import aiohttp

    class _Pins(SimpleNamespace):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            self.fsdn_pins: dict[str, list[Any]] = {}

    return aiohttp.TraceConfig(trace_config_ctx_factory=_Pins)


def checked_connector(*, allow_loopback: bool = False, **kwargs: Any) -> Any:
    """An ``aiohttp.TCPConnector`` that connects only to checked addresses.

    Every connection, redirects included, goes through ``_resolve_host``,
    which returns the address for an IP literal as well as for a name; any
    loopback, link-local or metadata result is refused (as the httpx transport
    does). For clients that talk to devices. In a session from
    :func:`build_aiohttp_session`, a later connection of the same request to the
    same host, on any port, goes to the addresses its first look-up was checked at.
    """
    import aiohttp

    class _CheckedConnector(aiohttp.TCPConnector):
        async def _resolve_host(self, host: str, port: int, traces: Any = None) -> Any:
            pins = _request_pins(traces)
            key = host.lower()
            if pins is not None and key in pins:
                # On the port this connection asks for: an upgrade to HTTPS is the same
                # box on another port.
                return [{**info, "port": port} for info in pins[key]]
            infos = await super()._resolve_host(host, port, traces=traces)
            if not infos or any(
                _refused(str(info["host"]), allow_loopback=allow_loopback) for info in infos
            ):
                raise OSError(f"{host} resolves to an address FreeSDN does not connect to")
            if pins is not None:
                pins[key] = list(infos)
            return infos

    return _CheckedConnector(**kwargs)


def _same_host_redirects_only() -> Any:
    """An aiohttp trace config that refuses a redirect off the same origin.

    A device answering a probe could otherwise point FreeSDN at any address
    the probe's own address check excluded (an internal service, a cloud
    metadata endpoint), or move a login to plain HTTP or another port on the
    same host. A redirect on the same scheme, host and port keeps working, and
    so does the common upgrade from HTTP to HTTPS on the same host.
    """
    import aiohttp
    from yarl import URL

    async def _on_redirect(_session: Any, _ctx: Any, params: Any) -> None:
        location = params.response.headers.get("Location", "")
        target = params.url.join(URL(location)) if location else params.url
        same_host = (target.host or "").lower() == (params.url.host or "").lower()
        # The upgrade keeps the port, or goes from the default HTTP port to the default
        # HTTPS one (yarl fills in 80 and 443): not to another service on the host.
        upgrade = (
            params.url.scheme == "http"
            and target.scheme == "https"
            and (target.port == params.url.port or (params.url.port == 80 and target.port == 443))
        )
        same_origin = (target.scheme, target.port) == (params.url.scheme, params.url.port)
        if not same_host or not (same_origin or upgrade):
            raise aiohttp.ClientError("redirect to another host, scheme or port refused")

    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(_on_redirect)
    return trace


def build_aiohttp_session(*, same_host_redirects: bool = False, **kwargs: Any):
    """``aiohttp`` equivalent of :func:`build_async_client`.

    In userspace-overlay mode, routes through the overlay SOCKS5 proxy via
    ``aiohttp-socks`` (a ``ProxyConnector``); a pure pass-through to
    ``aiohttp.ClientSession`` otherwise. A caller-provided ``connector`` is always
    respected. ``aiohttp`` (and ``aiohttp-socks`` for userspace mode) are imported
    lazily so this module carries no hard aiohttp dependency.

    ``same_host_redirects`` refuses any redirect that leaves the host it came
    from (use it wherever the far end is a device, not a trusted service). Every
    session carries :func:`_pinning_trace`, so a :func:`checked_connector` keeps a
    request's later connections on the addresses its first look-up was checked at.
    """
    import aiohttp

    proxy = overlay_socks_proxy()
    if proxy and "connector" not in kwargs and _socks_support("aiohttp_socks", "aiohttp"):
        from aiohttp_socks import ProxyConnector

        kwargs["connector"] = ProxyConnector.from_url(proxy)
    traces = [*kwargs.get("trace_configs", []), _pinning_trace()]
    if same_host_redirects:
        traces.append(_same_host_redirects_only())
    kwargs["trace_configs"] = traces
    return aiohttp.ClientSession(**kwargs)
