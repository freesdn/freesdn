# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VPN Integration Service
======================================

VPN service integration for accessing remote sites.

Features:
- Tailscale integration (zero-config mesh VPN)
- WireGuard tunnel management
- Generic VPN status monitoring
- Site connectivity verification
- Magic DNS for device names

Ported from FreeSDN v1 with async/await improvements.
"""

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import re
import signal
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

from app.adapters.mesh_status import parse_netbird_status
from app.core.url_secrets import exception_text, reply_text
from app.schemas.vpn import (
    _TAILSCALE_HOSTNAME,
    _assert_openvpn_config_safe,
    _assert_wireguard_config_safe,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.models.vpn import (
        SiteVPNConfiguration,
        VPNConnectionRecord,
    )

logger = logging.getLogger(__name__)


# Interactive ``tailscale up`` is a FOREGROUND process: it prints the login URL,
# then BLOCKS until the admin authorizes in the browser. If we let it be
# garbage-collected after grabbing the URL, asyncio's subprocess transport kills
# the child on __del__, which ABORTS the login — the daemon stays NeedsLogin with
# a now-stale URL and the browser auth can never complete. Hold the keep-alive
# tasks at module scope so neither the task nor the proc is GC'd until the login
# completes (daemon → Running) or times out.
_pending_login_tasks: set[asyncio.Task] = set()


async def _await_tailscale_login(
    proc: asyncio.subprocess.Process,
    timeout: float = 300.0,
    on_login: Callable[[], Awaitable[None]] | None = None,
) -> None:
    """Keep an interactive ``tailscale up`` alive until login completes or times
    out, draining its output so the pipe can't fill, then reap it.

    ``tailscale up`` ends with 0 once the node is up; ``on_login`` runs then."""

    async def _drain_and_wait() -> None:
        if proc.stderr is not None:
            try:
                while await proc.stderr.readline():
                    pass
            except Exception:  # noqa: BLE001 - best-effort drain
                pass
        await proc.wait()

    try:
        await asyncio.wait_for(_drain_and_wait(), timeout=timeout)
        logger.info("Tailscale interactive login process exited (rc=%s)", proc.returncode)
        if proc.returncode == 0 and on_login is not None:
            await on_login()
    except TimeoutError:
        logger.warning("Tailscale interactive login not completed in %ss; terminating", timeout)
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    except Exception:
        logger.exception("Tailscale interactive login keep-alive failed")


# =============================================================================
# Where tailscaled runs
# =============================================================================

#: tailscaled's LocalAPI socket, which is also the `tailscale` CLI's default on
#: Linux. Every topology serves it here: the `tailscale` runtime container in
#: the shipped compose (shared with the api and the workers through the
#: tailscale_run volume), the privileged vpn sidecar, and the in-container
#: supervisor of a single-container deployment.
TAILSCALE_SOCKET = "/var/run/tailscale/tailscaled.sock"

#: How start_daemon() asks the runtime container to start tailscaled: the api
#: cannot see the state volume, and nothing else crosses the container
#: boundary. backend/tailscale-runtime/entrypoint.sh consumes the file.
TAILSCALE_START_REQUEST = "/var/run/tailscale/freesdn-start-requested"

#: How long start_daemon() waits for the runtime container to answer. It polls
#: for a request every second and tailscaled opens its socket within about one
#: more, so this is plenty and still well inside a request's patience.
TAILSCALE_START_WAIT_SECONDS = 8.0

#: ``TailscaleStatus.backend_state`` when no tailscaled answers. Not a state
#: tailscaled reports itself, so it cannot be mistaken for its "Stopped".
TAILSCALE_NOT_RUNNING = "NotRunning"


def _tailscale_runtime_is_container() -> bool:
    """The `tailscale` runtime container owns tailscaled (the shipped compose)."""
    return os.environ.get("TAILSCALE_RUNTIME", "").strip().lower() == "container"


def _sidecar_mode() -> bool:
    """The privileged vpn sidecar owns tailscaled (docker-compose.vpn.yml).

    The same test as app/tailscaled_supervisor.py and the runtime container's
    entrypoint; read straight off the environment like the OpenVPN/WireGuard
    services, which the overlay configures the same way.
    """
    truthy = ("1", "true", "yes", "on")
    return (
        os.environ.get("VPN_MODE", "off").strip().lower() == "sidecar"
        or os.environ.get("FREESDN_OPENVPN_SIDECAR", "").strip().lower() in truthy
        or os.environ.get("FREESDN_WIREGUARD_SIDECAR", "").strip().lower() in truthy
    )


async def _tailscaled_answers() -> bool:
    """Whether a tailscaled accepts connections on its LocalAPI socket.

    The ``tailscale`` CLI takes about two seconds to give up on a socket nobody
    listens on (measured on 1.104.5, for a missing socket file and a refused
    connect alike), and its message for the refused case ("no tailscaled
    process found ... connection refused") is not the "doesn't appear to be
    running" this module recognised, so it was logged at ERROR. With the
    runtime container stopped or absent that was every status read, in the api
    and in each worker. A connect answers the same question in milliseconds.
    The socket file outlives a daemon that was killed, hence the connect rather
    than an existence check alone.
    """
    path = TAILSCALE_SOCKET
    if not os.path.exists(path):
        return False
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(path), timeout=1)
    except (OSError, TimeoutError):
        return False
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()
    return True


async def _communicate_or_kill(
    proc: asyncio.subprocess.Process, timeout: float
) -> tuple[bytes, bytes]:
    """``proc.communicate()`` within ``timeout``; on timeout kill and reap it.

    ``asyncio.wait_for`` cancels the await, not the child, so every timed-out
    call used to leave a ``tailscale`` process behind.
    """
    try:
        return await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        with contextlib.suppress(Exception):
            await proc.wait()
        raise


# =============================================================================
# Argument-injection guards for subprocess calls
# =============================================================================

# Allow IPv4/IPv6/hostname-ish tokens. Rejects anything starting with '-' (so
# an attacker can't smuggle an extra ``--help`` / ``--cmd`` option) as well
# as shell metacharacters.
_HOST_TOKEN_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._:-]{0,253})$")


async def icmp_ping(target: str, timeout: float = 5.0) -> float | None:
    """One ICMP echo to ``target`` from FreeSDN's own network namespace, which the VPN
    sidecar's tunnels share (its routes are FreeSDN's): the round trip in ms, or None.
    For what no daemon of its own pings: an OpenVPN or WireGuard far side, a NetBird
    peer, a host a tunnel routes."""
    if not _is_safe_host_token(target):
        logger.warning("VPN ping: rejecting unsafe target %r", target)
        return None
    try:
        result = await asyncio.create_subprocess_exec(
            "ping",
            "-c",
            "1",
            "-W",
            str(int(timeout)),
            "--",
            target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(result.communicate(), timeout=timeout + 1)
        if result.returncode == 0:
            output = stdout.decode()
            if "time=" in output:
                return float(output.split("time=")[-1].split(" ")[0])
        return None
    except Exception as e:
        logger.debug("VPN ping failed: %s", e)
        return None


def _is_safe_host_token(value: str) -> bool:
    """Return True if ``value`` is safe to pass as a positional host arg.

    Rejects tokens that begin with ``-`` (option injection) and any value
    containing characters outside of the hostname/IP character set. IPv4
    and IPv6 literals are explicitly accepted.
    """
    if not value or not isinstance(value, str):
        return False
    # Explicitly allow IP literals (ipaddress accepts IPv6 with ':').
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    return bool(_HOST_TOKEN_RE.match(value))


# Interface names: Linux caps at IFNAMSIZ=16 and allows alnum plus a few
# punctuation characters. We conservatively allow [A-Za-z0-9._-] up to 15
# characters and reject anything starting with '-'.
_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,14}$")


def _is_safe_iface_name(value: str) -> bool:
    """Return True if ``value`` is safe to pass as a positional interface arg."""
    if not value or not isinstance(value, str):
        return False
    return bool(_IFACE_NAME_RE.match(value))


# Safe connection-name token: alnum plus a limited punctuation set; reject any
# leading '-' and anything outside the charset. Used as an OpenVPN client
# connection name that becomes a config filename / pid+log filename / process
# tag, so it must never carry path separators or shell/arg-injection chars.
_UNIT_INSTANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _is_safe_unit_instance(value: str) -> bool:
    """Return True if ``value`` is a safe OpenVPN connection name (no path
    traversal / injection — it is embedded in file and process names)."""
    if not value or not isinstance(value, str):
        return False
    return bool(_UNIT_INSTANCE_RE.match(value))


# Why an OpenVPN tunnel is not up: the last line of openvpn's log that is one of
# these messages (other log text never passes), without its timestamp. The VPN
# sidecar applies the same pattern (OVPN_REASON_RE in vpn-sidecar-entrypoint.sh,
# compared by a test) and publishes the line, since only it can read the log.
OPENVPN_REASON_RE = (
    "RESOLVE: Cannot resolve|TLS Error|TLS key negotiation failed|VERIFY ERROR|AUTH_FAILED"
    "|Options error|Exiting due to fatal error|Cannot open TUN|Connection refused"
    "|Network is unreachable|No route to host"
)
_OPENVPN_REASON = re.compile(OPENVPN_REASON_RE)
_OPENVPN_LOG_TIME = re.compile(r"^\d{4}-\d{2}-\d{2} [0-9:]{8} ")
OPENVPN_REASON_MAX = 240

# Given to every openvpn FreeSDN starts, before ``--config`` (the sidecar passes the
# same, compared by a test): on a UDP tunnel the server learns of a disconnect at once.
OPENVPN_EXIT_NOTIFY_ARGS = ("--explicit-exit-notify", "1")


def openvpn_reason(log_tail: str) -> str | None:
    """The last line of an openvpn log tail that says why the tunnel is not up."""
    lines = [ln for ln in log_tail.replace("\r", "").split("\n") if _OPENVPN_REASON.search(ln)]
    if not lines:
        return None
    return _OPENVPN_LOG_TIME.sub("", lines[-1])[:OPENVPN_REASON_MAX] or None


# Why `wg-quick up` failed, as one fixed sentence. wg quotes what it could not read
# ("Key is not the correct length or format: `<text>'", "Line unrecognized: `<line>'")
# and that text can be key material, so wg's own words stay in the host's log. The VPN
# sidecar has the same table (_wg_up_reason in vpn-sidecar-entrypoint.sh; a test runs
# both over the same outputs). The first match wins: wg ends every parse failure with
# "Configuration parsing error", so the specific causes come first.
WIREGUARD_UP_REASONS: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("Key is not the correct length or format",),
        "A key in the configuration is not a valid WireGuard key",
    ),
    (
        ("Name does not resolve", "Name or service not known", "Temporary failure in name"),
        "The peer's endpoint host name does not resolve",
    ),
    (("Unable to find port of endpoint",), "The peer's endpoint has no port"),
    (
        ("Line unrecognized", "Unable to parse", "Configuration parsing error"),
        "The configuration could not be parsed",
    ),
    (
        ("Address in use", "Address already in use"),
        "The listen port is already in use on this host",
    ),
    # wg-quick wants it for AllowedIPs = 0.0.0.0/0. Only sysctl's own error: wg-quick also
    # prints the command, before it runs it.
    (
        (
            "key 'net.ipv4.conf.all.src_valid_mark'",
            'key "net.ipv4.conf.all.src_valid_mark"',
        ),
        "This file sends all traffic through the tunnel, and the VPN container may not set "
        "src_valid_mark. Update docker-compose.yml",
    ),
    (("File exists",), "An address or route of this tunnel already exists on this host"),
    (("resolvconf: ",), "The DNS setting could not be applied on this host"),
    (
        ("Operation not supported", "Protocol not supported", "Operation not permitted"),
        "This host could not create the WireGuard interface",
    ),
)
WIREGUARD_UP_FAILED = "wg-quick could not bring the tunnel up"
# Published by the sidecar when it will not run a config (defense in depth: the api
# refuses the same before a config reaches the disk, and names the line).
WIREGUARD_REFUSED = (
    "The configuration runs commands (PreUp, PostUp, PreDown or PostDown), which FreeSDN refuses"
)
WIREGUARD_NOT_ALLOWED = (
    "The configuration has a line that FreeSDN does not allow. Press Connect to see which line"
)
WIREGUARD_NOT_COPIED = (
    "The VPN container could not copy the configuration: its directory /run/freesdn-vpn is "
    "full or cannot be written"
)
WIREGUARD_BAD_TABLE = (
    "Table in the configuration must be off, auto, main, default or a number other than 255"
)
WIREGUARD_REASONS = frozenset(
    [message for _, message in WIREGUARD_UP_REASONS]
    + [WIREGUARD_UP_FAILED, WIREGUARD_REFUSED, WIREGUARD_NOT_ALLOWED, WIREGUARD_NOT_COPIED]
    + [WIREGUARD_BAD_TABLE]
)


def wireguard_up_reason(output: str) -> str:
    """The fixed sentence for what `wg-quick up` printed when it failed."""
    text = output.replace("\r", "")
    for needles, message in WIREGUARD_UP_REASONS:
        if any(needle in text for needle in needles):
            return message
    return WIREGUARD_UP_FAILED


# =============================================================================
# Enums
# =============================================================================


class VPNType(StrEnum):
    """Supported VPN types."""

    TAILSCALE = "tailscale"
    WIREGUARD = "wireguard"
    OPENVPN = "openvpn"
    NETBIRD = "netbird"
    IPSEC = "ipsec"
    GENERIC = "generic"


class VPNStatus(StrEnum):
    """VPN connection status."""

    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    ERROR = "error"
    NOT_CONFIGURED = "not_configured"


class TailscaleNodeStatus(StrEnum):
    """Tailscale node connection status."""

    ONLINE = "online"
    OFFLINE = "offline"
    IDLE = "idle"


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class VPNConnection:
    """VPN connection configuration and status."""

    id: str
    name: str
    vpn_type: VPNType

    # Connection details
    endpoint: str | None = None
    port: int = 0

    # Routing
    allowed_ips: list[str] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)

    # Status
    status: VPNStatus = VPNStatus.NOT_CONFIGURED
    connected_at: datetime | None = None
    last_handshake: datetime | None = None

    # Metrics
    rx_bytes: int = 0
    tx_bytes: int = 0
    latency_ms: float | None = None

    # Metadata
    extra_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "vpn_type": self.vpn_type.value,
            "endpoint": self.endpoint,
            "port": self.port,
            "allowed_ips": self.allowed_ips,
            "dns_servers": self.dns_servers,
            "status": self.status.value,
            "connected_at": self.connected_at.isoformat() if self.connected_at else None,
            "last_handshake": self.last_handshake.isoformat() if self.last_handshake else None,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "latency_ms": self.latency_ms,
        }


@dataclass
class TailscaleNode:
    """Tailscale node information."""

    id: str
    name: str
    hostname: str
    dns_name: str  # Magic DNS name

    # Network
    tailscale_ips: list[str] = field(default_factory=list)
    advertised_routes: list[str] = field(default_factory=list)

    # Status
    status: TailscaleNodeStatus = TailscaleNodeStatus.OFFLINE
    online: bool = False
    active: bool = False
    is_exit_node: bool = False

    # Peer info
    relay: str = ""  # DERP relay being used
    direct: bool = False  # Direct connection vs relayed

    # Last activity
    last_seen: datetime | None = None
    last_write: datetime | None = None

    # Device info
    os: str = ""
    user: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def primary_ip(self) -> str | None:
        """Get primary Tailscale IP."""
        return self.tailscale_ips[0] if self.tailscale_ips else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "hostname": self.hostname,
            "dns_name": self.dns_name,
            "tailscale_ips": self.tailscale_ips,
            "primary_ip": self.primary_ip,
            "advertised_routes": self.advertised_routes,
            "status": self.status.value,
            "online": self.online,
            "active": self.active,
            "is_exit_node": self.is_exit_node,
            "relay": self.relay,
            "direct": self.direct,
            "os": self.os,
            "user": self.user,
            "tags": self.tags,
        }


@dataclass
class TailscaleStatus:
    """Tailscale daemon status."""

    # tailscaled's own BackendState (Running, Stopped, NeedsLogin, ...), or one of
    # ours when it could not be asked: NotRunning (nothing answers on the socket),
    # NotInstalled, Error. "Stopped" therefore always means the daemon answered
    # and the node is down (``tailscale down``), which a bare ``tailscale up``
    # reconnects; it used to mean "no daemon" as well.
    backend_state: str
    self_node: TailscaleNode | None = None
    peers: list[TailscaleNode] = field(default_factory=list)
    tailnet_name: str = ""
    magic_dns_suffix: str = ""

    # Feature status
    magic_dns_enabled: bool = False
    has_exit_node: bool = False

    @property
    def is_connected(self) -> bool:
        return self.backend_state == "Running"

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend_state": self.backend_state,
            "is_connected": self.is_connected,
            "self_node": self.self_node.to_dict() if self.self_node else None,
            "peers": [p.to_dict() for p in self.peers],
            "tailnet_name": self.tailnet_name,
            "magic_dns_suffix": self.magic_dns_suffix,
            "magic_dns_enabled": self.magic_dns_enabled,
            "has_exit_node": self.has_exit_node,
            "peer_count": len(self.peers),
        }


# =============================================================================
# Exceptions
# =============================================================================


class VPNError(Exception):
    """Base VPN error."""

    pass


class TailscaleNotFoundError(VPNError):
    """Tailscale CLI not found."""

    pass


class WireGuardError(VPNError):
    """WireGuard error."""

    pass


# =============================================================================
# Tailscale Service
# =============================================================================


class TailscaleService:
    """
    Service for integrating with Tailscale VPN.

    Tailscale provides:
    - Zero-config mesh VPN
    - NAT traversal
    - Magic DNS for device names
    - ACL-based access control

    This service enables:
    - Discovering devices on the tailnet
    - Connecting to remote sites via Tailscale
    - Managing Tailscale nodes
    """

    def __init__(self, api_key: str | None = None):
        """
        Initialize Tailscale service.

        Args:
            api_key: Optional Tailscale API key for control plane operations
        """
        self.api_key = api_key or os.environ.get("TAILSCALE_API_KEY")
        self._status_cache: TailscaleStatus | None = None
        self._cache_time: datetime | None = None
        self._cache_ttl_seconds = 30
        # A daemon that is not there is the common case (Tailscale unused, or its
        # runtime container stopped) and costs nothing to re-check, so that
        # answer is never cached. A daemon that does not ANSWER costs the whole
        # CLI budget each time; that outcome is kept briefly, even against
        # refresh=True, so the dashboard poll and the per-provider loops in the
        # workers do not pay it over and over.
        self._negative_cache_ttl_seconds = 10
        self._cache_is_failure = False

    def _remember(self, status: TailscaleStatus, *, failure: bool = False) -> TailscaleStatus:
        self._status_cache = status
        self._cache_time = datetime.now(UTC)
        self._cache_is_failure = failure
        return status

    def _cached_status(self, refresh: bool) -> TailscaleStatus | None:
        if not self._status_cache or not self._cache_time:
            return None
        elapsed = (datetime.now(UTC) - self._cache_time).total_seconds()
        if self._cache_is_failure:
            return self._status_cache if elapsed < self._negative_cache_ttl_seconds else None
        if refresh or elapsed >= self._cache_ttl_seconds:
            return None
        return self._status_cache

    async def get_status(self, refresh: bool = False) -> TailscaleStatus:
        """
        Get Tailscale daemon status.

        Asks tailscaled with the local ``tailscale`` CLI, over its LocalAPI
        socket. When nothing answers on the socket (Tailscale not in use, or the
        ``tailscale`` runtime container stopped or absent) this returns
        ``backend_state="NotRunning"`` at once, logged at DEBUG, without running
        the CLI.
        """
        cached = self._cached_status(refresh)
        if cached is not None:
            return cached

        if not await _tailscaled_answers():
            logger.debug("Tailscale is not running (nothing answers on %s)", TAILSCALE_SOCKET)
            self._status_cache = None  # never serve an older "Running" after this
            return TailscaleStatus(backend_state=TAILSCALE_NOT_RUNNING)

        try:
            result = await asyncio.create_subprocess_exec(
                "tailscale",
                "status",
                "--json",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            # The LocalAPI is local: a healthy daemon answers in milliseconds.
            stdout, stderr = await _communicate_or_kill(result, timeout=5)

            if result.returncode != 0:
                msg = stderr.decode(errors="replace").strip()
                if "doesn't appear to be running" in msg or "connection refused" in msg:
                    # It went away between the probe and the CLI.
                    logger.debug("Tailscale is not running: %s", msg)
                    state = TAILSCALE_NOT_RUNNING
                else:
                    logger.error(
                        "Tailscale status failed (exit %s): %s",
                        result.returncode,
                        msg or "no output",
                    )
                    state = "Error"
                return self._remember(TailscaleStatus(backend_state=state), failure=True)

            data = json.loads(stdout.decode())
            return self._remember(self._parse_status(data))

        except FileNotFoundError:
            logger.debug("Tailscale CLI not found")
            return self._remember(TailscaleStatus(backend_state="NotInstalled"), failure=True)
        except TimeoutError:
            logger.warning(
                "tailscaled accepted a connection on %s but did not answer a status "
                "request within 5s",
                TAILSCALE_SOCKET,
            )
            return self._remember(TailscaleStatus(backend_state="Error"), failure=True)
        except Exception as e:
            logger.error("Failed to get Tailscale status: %s: %s", type(e).__name__, e)
            return self._remember(TailscaleStatus(backend_state="Error"), failure=True)

    def _parse_status(self, data: dict[str, Any]) -> TailscaleStatus:
        """Parse Tailscale status JSON."""
        # NOTE: `or {}` (not a default arg): when tailscaled is up-but-NeedsLogin
        # (the fresh-install state, before an auth key is added), `tailscale
        # status --json` emits these keys with an explicit JSON null, so
        # `.get(k, {})` returns None and `None.get(...)` would crash — making a
        # perfectly-wired daemon report backend_state="Error".
        tailnet = data.get("CurrentTailnet") or {}
        status = TailscaleStatus(
            backend_state=data.get("BackendState", "Unknown"),
            tailnet_name=tailnet.get("Name", ""),
            magic_dns_suffix=tailnet.get("MagicDNSSuffix", ""),
            magic_dns_enabled=tailnet.get("MagicDNSEnabled", False),
        )

        # Parse self node
        if data.get("Self"):
            self_data = data["Self"]
            status.self_node = self._parse_node(self_data)

        # Parse peers
        peers_data = data.get("Peer") or {}
        for peer_id, peer_data in peers_data.items():
            node = self._parse_node(peer_data)
            node.id = peer_id
            status.peers.append(node)

            if node.is_exit_node and node.online:
                status.has_exit_node = True

        return status

    def _parse_node(self, data: dict[str, Any]) -> TailscaleNode:
        """Parse Tailscale node from status data."""
        return TailscaleNode(
            id=str(data.get("ID", "")),
            name=data.get("HostName", ""),
            hostname=data.get("HostName", ""),
            dns_name=data.get("DNSName", ""),
            # `tailscale status --json` emits these list fields as JSON `null`
            # (not absent) when the node is logged out / has no routes/tags, so
            # `.get(key, [])` returns None and breaks the `list[str]` response
            # schema (500). Coerce null -> [] with `or []`.
            tailscale_ips=data.get("TailscaleIPs") or [],
            advertised_routes=data.get("AllowedIPs") or [],
            status=TailscaleNodeStatus.ONLINE
            if data.get("Online")
            else TailscaleNodeStatus.OFFLINE,
            online=data.get("Online", False),
            active=data.get("Active", False),
            is_exit_node=data.get("ExitNode", False) or data.get("ExitNodeOption", False),
            relay=data.get("Relay", ""),
            direct=data.get("CurAddr", "") != "",
            os=data.get("OS", ""),
            user=str(data.get("UserID", "")) if data.get("UserID") is not None else "",
            tags=data.get("Tags") or [],
        )

    async def list_devices(self) -> list[TailscaleNode]:
        """List all devices on the tailnet."""
        status = await self.get_status(refresh=True)

        devices = []
        if status.self_node:
            devices.append(status.self_node)
        devices.extend(status.peers)

        return devices

    async def get_device(self, name_or_ip: str) -> TailscaleNode | None:
        """Get device by name or Tailscale IP."""
        status = await self.get_status()

        all_nodes = [status.self_node] + status.peers if status.self_node else status.peers

        for device in all_nodes:
            if device is None:
                continue
            if device.name == name_or_ip or device.hostname == name_or_ip:
                return device
            if device.dns_name and name_or_ip in device.dns_name:
                return device
            if name_or_ip in device.tailscale_ips:
                return device

        return None

    async def ping(self, target: str, timeout: float = 5.0) -> float | None:
        """
        Ping a Tailscale device.

        Returns:
            Latency in milliseconds, or None if unreachable
        """
        # Validate target to prevent argument injection (e.g. user passing
        # ``--help`` or ``-foo``). Accept IPv4, IPv6, and plain tailnet
        # hostnames only.
        if not _is_safe_host_token(target):
            logger.warning("Tailscale ping: rejecting unsafe target %r", target)
            return None
        if not await _tailscaled_answers():
            logger.debug("Tailscale ping %s skipped: Tailscale is not running", target)
            return None
        try:
            result = await asyncio.create_subprocess_exec(
                "tailscale",
                "ping",
                "--c",
                "1",
                "--timeout",
                str(timeout),
                "--",
                target,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await _communicate_or_kill(result, timeout=timeout + 1)

            if result.returncode == 0:
                # Parse latency from output
                output = stdout.decode()
                # Output format: "pong from device (100.x.x.x) via DERP(sfo) in 45ms"
                if "in " in output and "ms" in output:
                    latency_str = output.split("in ")[-1].split("ms")[0]
                    return float(latency_str)

            return None

        except Exception as e:
            logger.debug("Tailscale ping failed: %s", e)
            return None

    async def check_connectivity(self, target: str) -> dict[str, Any]:
        """
        Check connectivity to a Tailscale target.

        Returns detailed connectivity information.
        """
        device = await self.get_device(target)

        result: dict[str, Any] = {
            "target": target,
            "reachable": False,
            "device": None,
            "latency_ms": None,
            "connection_type": None,  # direct or relayed
        }

        if device:
            result["device"] = {
                "name": device.name,
                "ip": device.primary_ip,
                "online": device.online,
                "direct": device.direct,
            }
            result["connection_type"] = "direct" if device.direct else "relayed"

        # Try ping
        latency = await self.ping(target)
        if latency is not None:
            result["reachable"] = True
            result["latency_ms"] = latency

        return result

    async def discover_site_devices(
        self,
        site_subnet: str,
    ) -> list[dict[str, Any]]:
        """
        Discover devices on a remote site accessible via Tailscale.

        This uses Tailscale's subnet routing feature to discover devices
        on advertised subnets.

        Args:
            site_subnet: CIDR notation subnet (e.g., "192.168.1.0/24")
        """
        status = await self.get_status()

        # Find devices advertising this subnet
        subnet_network = ipaddress.ip_network(site_subnet, strict=False)
        devices_on_subnet = []

        for peer in status.peers:
            for route in peer.advertised_routes:
                try:
                    route_network = ipaddress.ip_network(route, strict=False)
                    if route_network.overlaps(subnet_network):
                        devices_on_subnet.append(
                            {
                                "node": peer.name,
                                "node_ip": peer.primary_ip,
                                "advertised_subnet": route,
                                "online": peer.online,
                            }
                        )
                except ValueError:
                    continue

        return devices_on_subnet


# =============================================================================
# Tailscale Setup / Enrollment Service
# =============================================================================


def _launch_tailscaled_supervisor() -> bool:
    """Start ``app.tailscaled_supervisor`` fully detached from this process.

    Plain ``subprocess`` rather than asyncio: an asyncio subprocess transport
    kills a still-running child when it is closed, which is exactly the tie to
    the request worker this replaces. The supervisor double-forks, so the
    process started here exits at once (reaped below) and the supervisor is
    reparented to the container's init. Its stdio is /dev/null and this
    process's own stderr (the container log), never a pipe to this worker.
    """
    import subprocess
    import sys

    backend_root = Path(__file__).resolve().parents[2]
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "app.tailscaled_supervisor", "--detach"],
            cwd=str(backend_root),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        return proc.wait(timeout=15) == 0
    except (OSError, subprocess.TimeoutExpired):
        logger.exception("Could not launch the tailscaled supervisor")
        return False


def _login_server_args(login_server: str | None) -> list[str]:
    """``tailscale up`` flags for a self-hosted control server (Headscale), none for
    Tailscale's own. A node logged in to one server refuses another without
    ``--force-reauth`` ("can't change --login-server without --force-reauth"); the
    caller asked to log in to this server, so the node logs in again."""
    if not login_server:
        return []
    return [f"--login-server={login_server}", "--force-reauth"]


#: Tailscale's own control server, by both its names.
_TAILSCALE_CONTROL = ("https://controlplane.tailscale.com", "https://login.tailscale.com")


def _same_control_server(node: Any, login_server: str | None) -> bool:
    """Whether a login goes to the control server that the node knows (``ControlURL`` in its
    settings; "" on one that never logged in, and that is no known server)."""
    known, asked = (
        str(url or "").rstrip("/").lower() for url in (node, login_server or _TAILSCALE_CONTROL[0])
    )
    return known == asked or (known in _TAILSCALE_CONTROL and asked in _TAILSCALE_CONTROL)


#: The two routes an exit node advertises.
_EXIT_ROUTES = ("0.0.0.0/0", "::/0")


class TailscaleSetupService:
    """
    Enterprise-grade Tailscale agent setup and lifecycle management.

    Handles the full enrollment flow:
    1. Check if tailscaled daemon is running
    2. Start the daemon if needed
    3. Authenticate via auth key or interactive browser login
    4. Configure hostname, routes, DNS, exit node preferences
    5. Monitor connection health
    6. Logout / reset
    """

    TAILSCALE_SOCKET = "/var/run/tailscale/tailscaled.sock"

    # ── daemon lifecycle ─────────────────────────────────────────────────

    async def _run_cmd(
        self, *args: str, timeout: float = 30.0, env: dict[str, str] | None = None
    ) -> tuple[int, str, str]:
        """Run a tailscale CLI command and return (returncode, stdout, stderr)."""
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await _communicate_or_kill(proc, timeout=timeout)
            return proc.returncode or 0, stdout.decode(), stderr.decode()
        except FileNotFoundError:
            return -1, "", "tailscale binary not found"
        except TimeoutError:
            return -2, "", "command timed out"
        except Exception as e:
            return -3, "", str(e)

    async def get_setup_status(self) -> dict[str, Any]:
        """
        Return comprehensive setup status.

        Possible states:
          - not_installed: tailscale binary missing
          - daemon_stopped: tailscaled not running
          - starting: daemon running and still connecting
          - needs_login: daemon running, not authenticated
          - needs_approval: logged in, and an admin of the tailnet has yet to approve
            this node; another login does not help (E1525)
          - disconnected: daemon running and logged in, node down
            (``tailscale down``); a bare ``tailscale up`` reconnects it
          - connected: fully operational
          - error: unexpected state
        """
        # 1. Check binary exists
        rc, stdout, stderr = await self._run_cmd("tailscale", "version")
        if rc == -1:
            return {
                "state": "not_installed",
                "installed": False,
                "daemon_running": False,
                "authenticated": False,
                "connected": False,
                "version": None,
                "hostname": None,
                "tailscale_ip": None,
                "tailnet": None,
                "login_url": None,
                "message": "Tailscale is not installed in this container.",
            }
        version = stdout.strip().split("\n")[0] if stdout else None

        stopped = {
            "state": "daemon_stopped",
            "installed": True,
            "daemon_running": False,
            "authenticated": False,
            "connected": False,
            "version": version,
            "hostname": None,
            "tailscale_ip": None,
            "tailnet": None,
            "login_url": None,
        }

        # 2. Is anything there? A connect to the socket answers in milliseconds;
        # the CLI spends ~2 s concluding the same, on every UI poll.
        if not await _tailscaled_answers():
            return {**stopped, "message": self._not_running_message()}

        # 3. Daemon / auth state via status
        rc, stdout, stderr = await self._run_cmd("tailscale", "status", "--json", timeout=5.0)
        if rc != 0:
            # it went away after the probe, or does not answer
            return {
                **stopped,
                "message": f"Tailscale daemon is not answering. {stderr.strip()}".strip(),
            }

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return {
                "state": "error",
                "installed": True,
                "daemon_running": True,
                "authenticated": False,
                "connected": False,
                "version": version,
                "hostname": None,
                "tailscale_ip": None,
                "tailnet": None,
                "login_url": None,
                "message": "Failed to parse tailscale status.",
            }

        backend_state = data.get("BackendState", "Unknown")
        # Both are null until the node is on a tailnet.
        self_node = data.get("Self") or {}
        tailnet = data.get("CurrentTailnet") or {}

        if backend_state == "Running":
            return {
                "state": "connected",
                "installed": True,
                "daemon_running": True,
                "authenticated": True,
                "connected": True,
                "version": version,
                "hostname": self_node.get("HostName"),
                "tailscale_ip": (self_node.get("TailscaleIPs") or [None])[0],
                "tailscale_ips": self_node.get("TailscaleIPs") or [],
                "tailnet": tailnet.get("Name"),
                "magic_dns_suffix": tailnet.get("MagicDNSSuffix"),
                "magic_dns_enabled": tailnet.get("MagicDNSEnabled", False),
                "online": self_node.get("Online", False),
                "os": self_node.get("OS", ""),
                "login_url": None,
                "peer_count": len(data.get("Peer", {})),
                "message": "Tailscale is connected and operational.",
            }

        if backend_state == "NeedsMachineAuth":
            return {
                "state": "needs_approval",
                "installed": True,
                "daemon_running": True,
                "authenticated": True,
                "connected": False,
                "version": version,
                "hostname": self_node.get("HostName") or None,
                "tailscale_ip": None,
                "tailnet": tailnet.get("Name") or None,
                "login_url": None,
                "message": (
                    "This node is logged in and waits for approval. An admin of the tailnet "
                    "must approve it on the Machines page of the Tailscale admin console."
                ),
            }

        if backend_state in ("Starting", "NoState"):
            return {
                "state": "starting",
                "installed": True,
                "daemon_running": True,
                # "NoState" is a daemon that has not read its own state yet.
                "authenticated": backend_state == "Starting",
                "connected": False,
                "version": version,
                "hostname": self_node.get("HostName") or None,
                "tailscale_ip": None,
                "tailnet": tailnet.get("Name") or None,
                "login_url": None,
                "message": "Tailscale is starting and not connected yet.",
            }

        if backend_state == "NeedsLogin":
            return {
                "state": "needs_login",
                "installed": True,
                "daemon_running": True,
                "authenticated": False,
                "connected": False,
                "version": version,
                "hostname": None,
                "tailscale_ip": None,
                "tailnet": None,
                "login_url": None,
                "message": "Tailscale daemon running but not authenticated. Provide an auth key or use browser login.",
            }

        if backend_state == "Stopped":
            # The daemon answered, so it is running: the node was taken down
            # (Disconnect). This used to report daemon_stopped with
            # daemon_running False, so the wizard offered "Start daemon", which
            # waited for a daemon that was already there and failed after 8 s.
            node = self_node or {}
            return {
                "state": "disconnected",
                "installed": True,
                "daemon_running": True,
                "authenticated": True,
                "connected": False,
                "version": version,
                "hostname": node.get("HostName") or None,
                "tailscale_ip": None,
                "tailnet": (tailnet or {}).get("Name") or None,
                "login_url": None,
                "message": (
                    "Tailscale is disconnected. Reconnect to rejoin the tailnet "
                    "with this node's saved settings."
                ),
            }

        return {
            "state": "error",
            "installed": True,
            "daemon_running": True,
            "authenticated": False,
            "connected": False,
            "version": version,
            "hostname": None,
            "tailscale_ip": None,
            "tailnet": None,
            "login_url": None,
            "message": f"Tailscale backend state: {backend_state}",
        }

    # ── daemon start ─────────────────────────────────────────────────────

    @staticmethod
    def _not_running_message() -> str:
        """What "not running" means in this deployment, for the setup page."""
        if _sidecar_mode():
            return (
                "Tailscale is not running. In VPN sidecar mode the vpn container "
                "runs it: check `docker compose ps vpn`."
            )
        if _tailscale_runtime_is_container():
            if os.path.exists(TAILSCALE_START_REQUEST):
                return (
                    "Tailscale was asked to start, but its runtime container has not "
                    "started it. Check `docker compose ps tailscale`; it starts "
                    "Tailscale as soon as it runs."
                )
            return "Tailscale is not running. Start it to connect this controller to a tailnet."
        return "Tailscale daemon is not running."

    async def _wait_until_running(self, seconds: float) -> dict[str, Any]:
        """Poll the setup status until tailscaled answers or ``seconds`` pass."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + seconds
        status = await self.get_setup_status()
        while not status["daemon_running"] and loop.time() < deadline:
            await asyncio.sleep(0.5)
            status = await self.get_setup_status()
        return status

    async def _request_runtime_start(self) -> dict[str, Any]:
        """Ask the ``tailscale`` runtime container to start tailscaled.

        The api cannot start a process in another container, and has no access
        to the node state; what it shares with the runtime container is the
        socket volume. So it leaves a request file there, which the runtime's
        entrypoint turns into "Tailscale is in use here" (a marker on the state
        volume, so it also comes back after every restart) and then starts
        tailscaled. The request persists: if the runtime container is down
        right now, it starts Tailscale when it comes up.
        """
        try:
            await asyncio.to_thread(Path(TAILSCALE_START_REQUEST).touch)
        except OSError as exc:
            logger.warning("Could not ask the Tailscale runtime container to start: %s", exc)
            return {
                "success": False,
                "message": (
                    "Could not ask the Tailscale runtime container to start "
                    f"({reply_text(exc.strerror or exception_text(exc))}). The api needs the "
                    "tailscale_run volume at /var/run/tailscale, as docker-compose.yml "
                    "mounts it."
                ),
                "state": "daemon_stopped",
            }
        status = await self._wait_until_running(TAILSCALE_START_WAIT_SECONDS)
        if status["daemon_running"]:
            logger.info("Tailscale started by its runtime container (%s)", status["state"])
            return {"success": True, "message": "Tailscale started.", "state": status["state"]}
        logger.info("Tailscale start requested; the runtime container has not answered yet")
        return {
            "success": False,
            "message": self._not_running_message(),
            "state": status["state"],
        }

    async def start_daemon(self) -> dict[str, Any]:
        """
        Ensure the tailscaled daemon is running.

        Shipped compose (``TAILSCALE_RUNTIME=container``): tailscaled lives in
        the ``tailscale`` runtime container, and this asks that container to
        start it (see :meth:`_request_runtime_start`). Docker restarts it when
        it exits, and it starts on its own once a node is enrolled.

        Single-container deployment: tailscaled is owned by
        ``app/tailscaled_supervisor.py``, started here detached from this
        request worker, and by the api entrypoint on every container start once
        Tailscale has been started here before (the state volume persists). The
        supervisor restarts the daemon when it exits.

        It used to be spawned right here with ``stdout=PIPE, stderr=PIPE`` and
        the pipes never read, so tailscaled lived and died with whichever
        gunicorn worker served the click: a worker recycle (max_requests) broke
        its stdout/stderr, and nothing ever started it again after an api
        restart (2026-11 soak). The sidecar mode is unchanged: the vpn
        container runs tailscaled and this returns "already running".
        """
        # Check if already running
        status = await self.get_setup_status()
        if status["daemon_running"]:
            return {
                "success": True,
                "message": "Tailscale daemon is already running.",
                "state": status["state"],
            }

        if _sidecar_mode():
            # The vpn container owns tailscaled; a second daemon here or in the
            # runtime container would fight it for the node state.
            return {
                "success": False,
                "message": self._not_running_message(),
                "state": status["state"],
            }

        if _tailscale_runtime_is_container():
            return await self._request_runtime_start()

        # The DEFAULT deployment is capless: tailscaled lives in the privileged
        # `vpn` sidecar, and the api container only gets its control socket when
        # docker-compose.vpn.yml is layered on (see the note by the api volumes).
        # Without that overlay /var/run/tailscale and /var/lib/tailscale sit on
        # the read-only rootfs, so spawning tailscaled here CANNOT work -- it
        # dies in safesocket.Listen and the operator was handed the raw Go
        # stacktrace (TPM + filch noise included) instead of the one fact that
        # matters. vpn.py already computes `sidecar_reachable`; this is the same
        # signal, applied before we spawn rather than after it fails.
        unwritable = [
            d for d in ("/var/run/tailscale", "/var/lib/tailscale") if not os.access(d, os.W_OK)
        ]
        if unwritable:
            return {
                "success": False,
                "message": (
                    "The Tailscale VPN sidecar is not enabled in this "
                    "deployment, so the daemon cannot start here ("
                    f"{', '.join(unwritable)} "
                    f"{'are' if len(unwritable) > 1 else 'is'} read-only). "
                    "tailscaled runs in the privileged `vpn` sidecar, which is "
                    "opt-in. Enabling it takes BOTH parts of this command -- "
                    "the -f flag alone leaves the sidecar behind its profile "
                    "and nothing starts: COMPOSE_PROFILES=vpn docker compose "
                    "--env-file .env.<tier> -f docker-compose.yml "
                    "-f docker-compose.vpn.yml up -d"
                ),
                "state": "sidecar_unavailable",
            }

        try:
            launched = await asyncio.to_thread(_launch_tailscaled_supervisor)
            if not launched:
                return {
                    "success": False,
                    "message": "Could not start the Tailscale supervisor.",
                    "state": "error",
                }
            # The daemon needs a moment to open its socket.
            new_status = await self.get_setup_status()
            for _ in range(12):
                if new_status["daemon_running"]:
                    break
                await asyncio.sleep(0.5)
                new_status = await self.get_setup_status()
            return {
                "success": new_status["daemon_running"],
                "message": "Tailscale daemon started."
                if new_status["daemon_running"]
                else "Daemon start may still be in progress.",
                "state": new_status["state"],
            }
        except Exception as e:
            logger.error("Failed to start tailscaled: %s", e)
            return {"success": False, "message": reply_text(e), "state": "error"}

    # ── authentication ───────────────────────────────────────────────────

    async def _preferences(self) -> dict[str, Any] | None:
        """The node's own settings (``ipn.Prefs``); None when they cannot be read."""
        rc, stdout, _ = await self._run_cmd("tailscale", "debug", "prefs", timeout=5.0)
        if rc != 0:
            return None
        try:
            prefs = json.loads(stdout)
        except ValueError:
            return None
        return prefs if isinstance(prefs, dict) else None

    async def _login_command(
        self,
        *,
        hostname: str | None,
        accept_routes: bool,
        netfilter_mode: str | None,
        login_server: str | None,
        advertise_routes: list[str] | None = None,
        advertise_exit_node: bool = False,
        shields_up: bool = False,
    ) -> tuple[list[str], str]:
        """The ``tailscale up`` of a login, and what its reply adds about the node's
        settings.

        ``--reset`` puts every setting that the command does not name back to its default
        (without it the CLI refuses to run until each changed one is repeated), so a login
        took a running exit node away without a word. What the node has now is repeated
        here where the request names nothing else. An off switch names nothing: the page's
        form sends its switches at off whether its user touched them or not.

        What was set up outside FreeSDN and belongs to one tailnet (tags, the exit node this
        node uses) or needs more rights (SSH) could make the login fail; the reply says that
        it is gone. The netfilter mode is FreeSDN's own choice at every login.

        On another control server nothing is repeated: a network that was offered to one
        tailnet is not for the people of the next.
        """
        prefs = await self._preferences()
        have = prefs or {}
        advertised = have.get("AdvertiseRoutes") or []
        routes = ",".join(str(r) for r in advertised if r not in _EXIT_ROUTES)
        name = str(have.get("Hostname") or "")
        name_fits = _TAILSCALE_HOSTNAME.fullmatch(name) is not None
        # What the node has and the request does not name: its flag, and what it is.
        own = [
            (flag, what)
            for flag, what, is_set in (
                (f"--hostname={name}", f"the name {name}", not hostname and name_fits),
                (
                    f"--advertise-routes={routes}",
                    f"the advertised routes {routes.replace(',', ', ')}",
                    advertise_routes is None and routes,
                ),
                (
                    "--advertise-exit-node",
                    "being an exit node",
                    not advertise_exit_node and any(r in _EXIT_ROUTES for r in advertised),
                ),
                (
                    "--shields-up",
                    "blocking incoming connections",
                    not shields_up and have.get("ShieldsUp"),
                ),
                (
                    "--accept-dns=false",
                    "not using the tailnet's DNS",
                    have.get("CorpDNS") is False,
                ),
                (
                    "--snat-subnet-routes=false",
                    "no address translation for its routes",
                    have.get("NoSNAT"),
                ),
            )
            if is_set
        ]
        gone = [
            what
            for what, was_set in (
                (
                    f"the name {name[:64]!r}, which is not a valid host name",
                    not hostname and name and not name_fits,
                ),
                ("its tags", have.get("AdvertiseTags")),
                ("the exit node it used", have.get("ExitNodeID") or have.get("ExitNodeIP")),
                ("Tailscale SSH", have.get("RunSSH")),
            )
            if was_set
        ]

        cmd = ["tailscale", "up", "--reset", *_login_server_args(login_server)]
        if hostname:
            cmd.append(f"--hostname={hostname}")
        if accept_routes:
            cmd.append("--accept-routes")
        if advertise_routes:
            cmd.append(f"--advertise-routes={','.join(advertise_routes)}")
        if advertise_exit_node:
            cmd.append("--advertise-exit-node")
        if shields_up:
            cmd.append("--shields-up")
        same_server = _same_control_server(have.get("ControlURL"), login_server)
        if same_server:
            cmd += [flag for flag, _ in own]
        if netfilter_mode in ("off", "nodivert", "on"):
            cmd.append(f"--netfilter-mode={netfilter_mode}")

        if prefs is None:
            return cmd, (
                " This node's earlier settings could not be read. If it was an exit node, "
                "advertised routes or blocked incoming connections, set that again."
            )
        kept = [what for _, what in own]
        if not same_server:
            why = (
                "This node was on another control server before"
                if have.get("ControlURL")
                else "The control server this node was on before is not known"
            )
            lost = "; ".join(kept + gone)
            return cmd, f" {why}. Not carried over from there: {lost}." if lost else ""
        note = f" Kept from before: {'; '.join(kept)}." if kept else ""
        if gone:
            note += f" Not kept, set it again if this node needs it: {'; '.join(gone)}."
        return cmd, note

    async def login_with_authkey(
        self,
        auth_key: str,
        hostname: str | None = None,
        accept_routes: bool = True,
        advertise_routes: list[str] | None = None,
        advertise_exit_node: bool = False,
        shields_up: bool = False,
        netfilter_mode: str | None = None,
        login_server: str | None = None,
    ) -> dict[str, Any]:
        """
        Authenticate and connect using a pre-authenticated key.

        This is the enterprise-recommended approach.
        Generate keys at: https://login.tailscale.com/admin/settings/keys

        ``netfilter_mode`` ("off"/"nodivert"/"on") sets `tailscale up
        --netfilter-mode`; "off" lets Tailscale COEXIST with NetBird, which
        otherwise fight over the shared 100.64.0.0/10 range (Tailscale's daemon
        aggressively grabs the packets). The endpoint passes "off" automatically
        when a NetBird connection is also configured.

        ``login_server`` is a self-hosted control server (Headscale); see
        ``_login_server_args``.
        """
        if not auth_key:
            return {"success": False, "message": "Auth key is required.", "state": "needs_login"}

        cmd, note = await self._login_command(
            hostname=hostname,
            accept_routes=accept_routes,
            advertise_routes=advertise_routes,
            advertise_exit_node=advertise_exit_node,
            shields_up=shields_up,
            netfilter_mode=netfilter_mode,
            login_server=login_server,
        )

        # The CLI takes the key only from --auth-key (tailscale 1.104: TS_AUTHKEY is read
        # by containerboot, never by `tailscale up`, so the key this method used to put in
        # the environment was ignored and the node kept its old login or waited for a
        # browser). ``file:<path>`` keeps the key out of the process list; /tmp is each
        # backend container's private tmpfs, and the file is gone when the call returns.
        fd, key_path = tempfile.mkstemp(prefix="ts-authkey-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(auth_key)
            cmd.append(f"--auth-key=file:{key_path}")
            rc, stdout, stderr = await self._run_cmd(*cmd, timeout=60.0)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(key_path)

        if rc == 0:
            # Wait for connection to stabilize
            await asyncio.sleep(2)
            new_status = await self.get_setup_status()
            return {
                "success": True,
                "message": f"Tailscale connected successfully.{note}",
                "state": new_status["state"],
                "hostname": new_status.get("hostname"),
                "tailscale_ip": new_status.get("tailscale_ip"),
                "tailnet": new_status.get("tailnet"),
            }

        return {
            "success": False,
            "message": f"Login failed: {stderr.strip() or stdout.strip()}",
            "state": "needs_login",
        }

    async def login_interactive(
        self,
        hostname: str | None = None,
        accept_routes: bool = True,
        netfilter_mode: str | None = None,
        login_server: str | None = None,
        on_login: Callable[[], Awaitable[None]] | None = None,
    ) -> dict[str, Any]:
        """
        Start interactive (browser-based) login.

        Returns a URL the admin opens in their browser to authorize this node.
        ``on_login`` runs when that login is done, after this call returned the URL.
        ``netfilter_mode="off"`` lets Tailscale coexist with NetBird on the shared
        100.64.0.0/10 range (see login_with_authkey). A ``login_server`` (Headscale)
        may answer with an http:// URL.
        """
        cmd, note = await self._login_command(
            hostname=hostname,
            accept_routes=accept_routes,
            netfilter_mode=netfilter_mode,
            login_server=login_server,
        )

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,  # detach from the request's process group
            )
            # tailscale up prints the login URL to stderr, then blocks
            # We read stderr line by line for up to 15 seconds
            login_url = None
            try:
                deadline = asyncio.get_running_loop().time() + 15
                while asyncio.get_running_loop().time() < deadline:
                    try:
                        line = await asyncio.wait_for(
                            proc.stderr.readline(),
                            timeout=2.0,  # type: ignore[union-attr]
                        )
                        text = line.decode().strip()
                        if "https://" in text or "http://" in text:
                            # Extract URL
                            for word in text.split():
                                if word.startswith(("https://", "http://")):
                                    login_url = word
                                    break
                            if login_url:
                                break
                    except TimeoutError:
                        continue
            except Exception:
                logger.exception("Tailscale interactive login failed")

            if login_url:
                # Keep `tailscale up` ALIVE in the background so the login can
                # finalize once the admin authorizes in the browser. Without
                # this the proc is GC-killed on return and the login aborts
                # (daemon stuck at NeedsLogin). The status poll then flips the
                # UI to connected automatically when the daemon reaches Running.
                task = asyncio.create_task(_await_tailscale_login(proc, on_login=on_login))
                _pending_login_tasks.add(task)
                task.add_done_callback(_pending_login_tasks.discard)
                return {
                    "success": True,
                    "message": f"Open this URL in your browser to authorize this device.{note}",
                    "login_url": login_url,
                    "state": "awaiting_auth",
                }
            else:
                # Maybe it connected immediately (existing auth)
                await asyncio.sleep(2)
                new_status = await self.get_setup_status()
                if new_status["connected"]:
                    return {
                        "success": True,
                        "message": f"Tailscale connected (existing auth reused).{note}",
                        "login_url": None,
                        "state": "connected",
                    }

                return {
                    "success": False,
                    "message": "Could not obtain login URL. Check tailscaled logs.",
                    "login_url": None,
                    "state": "error",
                }

        except Exception as e:
            logger.error("Interactive login failed: %s", e)
            return {
                "success": False,
                "message": reply_text(e),
                "login_url": None,
                "state": "error",
            }

    # ── configuration ────────────────────────────────────────────────────

    async def advertises_exit_node(self) -> bool | None:
        """Whether this node offers itself as an exit node, approved or not; None when
        its settings cannot be read. ``tailscale status`` shows only an approved one."""
        prefs = await self._preferences()
        if prefs is None:
            return None
        return any(route in _EXIT_ROUTES for route in prefs.get("AdvertiseRoutes") or [])

    async def configure(
        self,
        hostname: str | None = None,
        accept_routes: bool | None = None,
        advertise_routes: list[str] | None = None,
        accept_dns: bool | None = None,
        advertise_exit_node: bool | None = None,
        shields_up: bool | None = None,
        confirm_exit_node_off: bool = False,
    ) -> dict[str, Any]:
        """
        Reconfigure the running Tailscale agent.

        Only applies to a connected agent; use login_* first.

        ``advertise_exit_node=False`` switches a node that is an exit node off only with
        ``confirm_exit_node_off``: the page's form starts that switch at off and sends it
        with every change, so a new hostname took away the exit node others were using.
        """
        kept = ""
        if advertise_exit_node is False and not confirm_exit_node_off:
            is_exit_node = await self.advertises_exit_node()
            if is_exit_node is not False:
                advertise_exit_node = None
                kept = (
                    " This node is still an exit node: other devices may be using it, so "
                    "switching that off has to be confirmed."
                    if is_exit_node
                    else " FreeSDN could not read whether this node is an exit node, so it "
                    "left that setting as it is."
                )

        cmd = ["tailscale", "set"]
        if hostname is not None:
            cmd.append(f"--hostname={hostname}")
        if accept_routes is not None:
            cmd.append(f"--accept-routes={'true' if accept_routes else 'false'}")
        if advertise_routes is not None:
            cmd.append(f"--advertise-routes={','.join(advertise_routes)}")
        if accept_dns is not None:
            cmd.append(f"--accept-dns={'true' if accept_dns else 'false'}")
        if advertise_exit_node is not None:
            cmd.append(f"--advertise-exit-node={'true' if advertise_exit_node else 'false'}")
        if shields_up is not None:
            cmd.append(f"--shields-up={'true' if shields_up else 'false'}")

        if len(cmd) == 2:
            return {"success": True, "message": f"No configuration changes specified.{kept}"}

        rc, stdout, stderr = await self._run_cmd(*cmd)
        if rc == 0:
            return {"success": True, "message": f"Configuration applied.{kept}"}
        return {
            "success": False,
            "message": f"Configuration failed: {stderr.strip() or stdout.strip()}",
        }

    # ── disconnect / logout ──────────────────────────────────────────────

    async def logout(self) -> dict[str, Any]:
        """Disconnect and deauthorize this node from the tailnet."""
        rc, stdout, stderr = await self._run_cmd("tailscale", "logout")
        if rc == 0:
            return {
                "success": True,
                "message": "Logged out from Tailscale. Node removed from tailnet.",
            }
        return {"success": False, "message": f"Logout failed: {stderr.strip() or stdout.strip()}"}

    async def disconnect(self) -> dict[str, Any]:
        """Temporarily disconnect (keeps auth, can reconnect without re-auth)."""
        rc, stdout, stderr = await self._run_cmd("tailscale", "down")
        if rc == 0:
            return {"success": True, "message": "Tailscale disconnected."}
        return {
            "success": False,
            "message": f"Disconnect failed: {stderr.strip() or stdout.strip()}",
        }

    async def reconnect(self, netfilter_mode: str | None = None) -> dict[str, Any]:
        """Reconnect a previously disconnected (but still authed) agent.

        Every preference the node has stays as it is: its name, accepted and
        advertised routes, exit node, shields-up, DNS and netfilter settings.
        A bare ``tailscale up`` is the CLI's own reconnect: for a node that has
        logged in and is not NeedsLogin it only sets WantRunning (1.104.5
        ``cmd/tailscale/cli/up.go``, the "bare tailscale up" special case). Any
        flag turns that off, ``--timeout`` included.

        This used to run ``tailscale up --accept-routes --reset``. ``--reset``
        puts every preference not on the command line back to its default, so a
        Disconnect then Connect cleared the node's hostname (it fell back to the
        container's, renaming the node on the tailnet), its advertised routes and
        exit node, shields-up and accept-dns, and turned accept-routes back on.
        Measured with the pinned 1.104.5 binaries on a logged-in, disconnected
        node: the bare ``up`` kept all of them, the old command cleared them.

        ``netfilter_mode`` (NetBird coexistence, resolved by the endpoint) is
        applied first with ``tailscale set``, which changes only that setting.
        A logged-out node is refused rather than sent into a fresh login.
        """
        if not await _tailscaled_answers():
            return {
                "success": False,
                "message": self._not_running_message(),
                "state": "daemon_stopped",
            }
        rc, stdout, stderr = await self._run_cmd("tailscale", "status", "--json", timeout=5.0)
        backend_state = None
        if rc == 0:
            with contextlib.suppress(ValueError, AttributeError):
                backend_state = json.loads(stdout).get("BackendState")
        if backend_state == "NeedsLogin":
            # A bare `up` here is a new login with default settings, and it
            # blocks on a browser login nobody opens.
            return {
                "success": False,
                "message": (
                    "Tailscale is logged out, so there is nothing to reconnect. "
                    "Log in again with an auth key or in the browser."
                ),
                "state": "needs_login",
            }
        if netfilter_mode in ("off", "nodivert", "on"):
            rc, stdout, stderr = await self._run_cmd(
                "tailscale", "set", f"--netfilter-mode={netfilter_mode}"
            )
            if rc != 0:
                return {
                    "success": False,
                    "message": f"Reconnect failed: {stderr.strip() or stdout.strip()}",
                }
        rc, stdout, stderr = await self._run_cmd("tailscale", "up")
        if rc == 0:
            await asyncio.sleep(2)
            new_status = await self.get_setup_status()
            return {
                "success": True,
                "message": "Tailscale reconnected.",
                "state": new_status["state"],
            }
        return {
            "success": False,
            "message": f"Reconnect failed: {stderr.strip() or stdout.strip()}",
        }


# Singleton
_tailscale_setup_service: TailscaleSetupService | None = None


def get_tailscale_setup() -> TailscaleSetupService:
    global _tailscale_setup_service
    if _tailscale_setup_service is None:
        _tailscale_setup_service = TailscaleSetupService()
    return _tailscale_setup_service


# =============================================================================
# WireGuard Service
# =============================================================================


def _apply_peer_stats(conn: VPNConnection, rows: list[list[str]]) -> None:
    """``conn``'s endpoint, allowed IPs, latest handshake and bytes from its peers'
    rows (endpoint, allowed IPs, handshake in unix seconds with 0 for never, rx, tx).

    The bytes add up over the peers and the handshake is the latest: each peer's
    used to overwrite the one before, so a second peer hid the first one's traffic.
    A row that does not read as one is skipped."""
    endpoint: str | None = None
    allowed: list[str] = []
    latest = 0
    rx = tx = 0
    seen = False
    for row in rows:
        if len(row) != 5 or not all(p.isdigit() for p in row[2:5]):
            continue
        seen = True
        if endpoint is None and row[0] not in ("", "(none)"):
            endpoint = row[0]
        if row[1] not in ("", "(none)"):
            allowed += [a for a in row[1].split(",") if a and a not in allowed]
        latest = max(latest, int(row[2]))
        rx += int(row[3])
        tx += int(row[4])
    if not seen:
        return
    conn.extra_data["peer_count"] = sum(
        1 for row in rows if len(row) == 5 and all(p.isdigit() for p in row[2:5])
    )
    conn.endpoint = endpoint
    conn.allowed_ips = allowed
    conn.last_handshake = datetime.fromtimestamp(latest, tz=UTC) if latest else None
    conn.rx_bytes = rx
    conn.tx_bytes = tx


class WireGuardService:
    """
    Service for managing WireGuard VPN connections.

    WireGuard is a simple, fast VPN that can be used for:
    - Site-to-site connections
    - Point-to-point device access
    - Secure tunnel for agent communication
    """

    def __init__(self, config_dir: str = "/etc/wireguard"):
        self.config_dir = config_dir
        # Sidecar topology (mirrors OpenVPNService): `wg-quick up` needs NET_ADMIN,
        # which only the privileged vpn sidecar holds. In sidecar mode the api
        # materializes the config + touches a desired-state marker; the sidecar
        # reconciler runs wg-quick and publishes a status file the api reads.
        self.run_dir = os.environ.get("WIREGUARD_RUN_DIR", "/run/wireguard")
        self.desired_dir = os.path.join(self.run_dir, "desired")
        self.sidecar = os.environ.get("FREESDN_WIREGUARD_SIDECAR", "").lower() in (
            "1",
            "true",
            "yes",
            "on",
        )

    def _conf_path(self, interface: str) -> str:
        return os.path.join(self.config_dir, f"{interface}.conf")

    def _materialize_config(self, interface: str, content: str) -> str:
        """Write the wg-quick INI to /etc/wireguard/<iface>.conf (0600, atomic).

        Mirrors OpenVPNService._materialize_config — the config carries the
        interface PrivateKey + PSK, so 0600 on the shared wireguard_config volume
        (which the sidecar chowns to the app uid so this unprivileged process can
        write). Without this `wg-quick up` has no config and a connect always fails.
        """
        # Re-validate at the disk chokepoint (PostUp/PostDown/PreUp/PreDown run as
        # root via wg-quick), regardless of how the row was populated.
        _assert_wireguard_config_safe(content)
        cfg = self._conf_path(interface)
        os.makedirs(os.path.dirname(cfg), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(cfg), prefix=f".{interface}.", suffix=".tmp")
        try:
            os.write(fd, content.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, cfg)  # atomic
        return cfg

    async def connect(self, interface: str, config_content: str | None = None) -> dict[str, Any]:
        """Bring up a WireGuard interface (materializing its config first).

        In sidecar mode the api writes the config + a desired-state marker and the
        sidecar runs `wg-quick up`; otherwise (single-container) it runs wg-quick
        directly. ``config_content`` is the stored wg-quick INI.
        """
        if not _is_safe_iface_name(interface):
            return {"success": False, "message": "Invalid interface name"}
        cfg = self._conf_path(interface)
        if config_content:
            try:
                self._materialize_config(interface, config_content)
            except ValueError as e:
                return {"success": False, "message": f"Rejected WireGuard config: {reply_text(e)}"}
            except OSError as e:
                return {
                    "success": False,
                    "message": f"Could not write WireGuard config: {reply_text(e)}",
                }
        if not os.path.exists(cfg):
            return {"success": False, "message": f"No WireGuard config found at {cfg}"}
        if self.sidecar:
            try:
                os.makedirs(self.desired_dir, exist_ok=True)
                with open(os.path.join(self.desired_dir, interface), "w"):
                    pass
            except OSError as e:
                return {
                    "success": False,
                    "message": f"Could not request connection: {reply_text(e)}",
                }
            return {
                "success": True,
                "message": f"WireGuard {interface} requested (the VPN sidecar will bring it up)",
            }
        return await self._wg_quick(interface, "up")

    async def disconnect(self, interface: str) -> dict[str, Any]:
        """Tear down a WireGuard interface (sidecar marker removal or wg-quick down)."""
        if not _is_safe_iface_name(interface):
            return {"success": False, "message": "Invalid interface name"}
        if self.sidecar:
            try:
                os.remove(os.path.join(self.desired_dir, interface))
            except FileNotFoundError:
                pass
            except OSError as e:
                return {
                    "success": False,
                    "message": f"Could not request disconnect: {reply_text(e)}",
                }
            return {
                "success": True,
                "message": f"WireGuard {interface} stop requested (sidecar will take it down)",
            }
        return await self._wg_quick(interface, "down")

    async def cleanup(self, interface: str) -> None:
        """Disconnect AND remove the materialized config (used on connection delete)
        so no interface stays up and no wg key material lingers on disk. The states in
        the run directory are the VPN sidecar's own: it deletes them once the config is
        gone (this process may not)."""
        if not _is_safe_iface_name(interface):
            return
        try:
            await self.disconnect(interface)
        except Exception:
            logger.debug("WireGuard cleanup disconnect failed", exc_info=True)
        for p in (
            self._conf_path(interface),
            *(
                os.path.join(self.run_dir, f"{interface}.{ext}")
                for ext in ("status", "reason", "uperr", "upat", "peers", "loaded")
            ),
        ):
            try:
                os.remove(p)
            except OSError:
                pass

    async def get_reason(self, interface: str) -> str | None:
        """Why the tunnel is not up: the fixed sentence the VPN sidecar published after
        `wg-quick up` failed (never wg's own words, which can quote a key). Anything
        else in the file is ignored. Without the sidecar, connect returns the sentence."""
        if not self.sidecar or not _is_safe_iface_name(interface):
            return None
        path = os.path.join(self.run_dir, f"{interface}.reason")
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read(512).strip()
        except OSError:
            return None
        return text if text in WIREGUARD_REASONS else None

    async def _wg_quick(self, interface: str, cmd: str) -> dict[str, Any]:
        """Run `wg-quick up|down <iface>` (single-container path; needs NET_ADMIN)."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "wg-quick",
                cmd,
                interface,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
            if proc.returncode == 0:
                return {"success": True, "message": f"WireGuard interface {cmd}"}
            if cmd == "up":
                # wg quotes the text it could not read, which can be a key
                return {
                    "success": False,
                    "message": wireguard_up_reason(stderr.decode(errors="replace")),
                }
            # wg-quick quotes the config line it could not use, which can hold a key.
            return {"success": False, "message": reply_text(stderr.decode(errors="replace"))}
        except TimeoutError:
            return {"success": False, "message": "WireGuard command timed out"}
        except FileNotFoundError:
            return {"success": False, "message": "wg-quick binary not found"}

    async def _get_connection_status(self, interface: str) -> VPNStatus:
        """Resolve a WireGuard interface's status.

        Sidecar mode: read the status file the sidecar publishes. Single-container:
        the interface exists in `wg show interfaces` ⇒ connected.
        """
        if not _is_safe_iface_name(interface):
            return VPNStatus.NOT_CONFIGURED
        if self.sidecar:
            try:
                with open(os.path.join(self.run_dir, f"{interface}.status")) as f:
                    state = f.read().strip()
            except (FileNotFoundError, OSError):
                state = ""
            if state == "connected":
                return VPNStatus.CONNECTED
            if state == "connecting":
                return VPNStatus.CONNECTING
            return (
                VPNStatus.DISCONNECTED
                if os.path.exists(self._conf_path(interface))
                else VPNStatus.NOT_CONFIGURED
            )
        return (
            VPNStatus.CONNECTED
            if interface in await self.get_interfaces()
            else VPNStatus.DISCONNECTED
        )

    async def get_status(self, interface: str) -> dict[str, Any]:
        """Status dict for a single interface (used by the connect endpoint)."""
        status = await self._get_connection_status(interface)
        return {
            "name": interface,
            "status": status.value,
            "connected": status == VPNStatus.CONNECTED,
        }

    async def get_interfaces(self) -> list[str]:
        """List WireGuard interfaces."""
        if self.sidecar:
            # `wg show` needs NET_ADMIN, which the unprivileged api lacks. List the
            # interfaces the sidecar is currently reporting up (status file present
            # + not "down") instead of shelling out to wg.
            ifaces: list[str] = []
            try:
                import glob

                for sf in glob.glob(os.path.join(self.run_dir, "*.status")):
                    name = os.path.basename(sf)[: -len(".status")]
                    try:
                        with open(sf) as f:
                            state = f.read().strip()
                    except OSError:
                        continue
                    if state in ("connected", "connecting"):
                        ifaces.append(name)
            except Exception as e:
                logger.debug("Failed to list WireGuard interfaces (sidecar): %s", e)
            return ifaces
        try:
            result = await asyncio.create_subprocess_exec(
                "wg",
                "show",
                "interfaces",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(result.communicate(), timeout=10)

            interfaces = stdout.decode().strip().split()
            return interfaces

        except Exception as e:
            logger.debug("Failed to list WireGuard interfaces: %s", e)
            return []

    async def get_interface_status(self, interface: str) -> VPNConnection | None:
        """Get status of WireGuard interface."""
        if not _is_safe_iface_name(interface):
            logger.warning("WireGuard: rejecting unsafe interface name %r", interface)
            return None
        if self.sidecar:
            # `wg show <iface> dump` needs NET_ADMIN, which only the sidecar has: it
            # publishes the status and each peer's stats (no keys). These were
            # left at defaults, so every connection showed no handshake and 0 bytes.
            st = await self._get_connection_status(interface)
            if st == VPNStatus.NOT_CONFIGURED:
                return None
            conn = VPNConnection(
                id=interface, name=interface, vpn_type=VPNType.WIREGUARD, status=st
            )
            try:
                with open(os.path.join(self.run_dir, f"{interface}.peers")) as f:
                    rows = [line.split("\t") for line in f.read().splitlines()]
            except OSError:
                rows = []
            _apply_peer_stats(conn, rows)
            return conn
        try:
            result = await asyncio.create_subprocess_exec(
                "wg",
                "show",
                interface,
                "dump",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(result.communicate(), timeout=10)

            if result.returncode != 0:
                logger.error("WireGuard show failed: %s", stderr.decode())
                return None

            lines = stdout.decode().strip().split("\n")
            if not lines:
                return None

            conn = VPNConnection(
                id=interface,
                name=interface,
                vpn_type=VPNType.WIREGUARD,
                status=VPNStatus.CONNECTED,
            )

            # Peer lines (skip the interface line): public_key, psk, endpoint,
            # allowed_ips, latest_handshake, rx, tx, keepalive.
            rows = [line.split("\t") for line in lines[1:]]
            _apply_peer_stats(conn, [r[2:7] for r in rows if len(r) >= 7])
            return conn

        except Exception as e:
            logger.error("Failed to get WireGuard status: %s", e)
            return None

    async def check_tunnel_health(self, interface: str) -> dict[str, Any]:
        """Check health of WireGuard tunnel."""
        status = await self.get_interface_status(interface)

        result: dict[str, Any] = {
            "interface": interface,
            "healthy": False,
            "status": "unknown",
            "last_handshake": None,
            "rx_bytes": 0,
            "tx_bytes": 0,
        }

        if not status:
            result["status"] = "not_found"
            return result

        result["status"] = status.status.value
        result["rx_bytes"] = status.rx_bytes
        result["tx_bytes"] = status.tx_bytes

        if status.last_handshake:
            result["last_handshake"] = status.last_handshake.isoformat()

            # Consider healthy if handshake within last 3 minutes
            elapsed = (datetime.now(UTC) - status.last_handshake).total_seconds()
            result["healthy"] = elapsed < 180
            result["handshake_age_seconds"] = elapsed

        return result

    async def get_all_tunnels(self) -> list[VPNConnection]:
        """Get status of all WireGuard tunnels (parallel interface queries)."""
        interfaces = await self.get_interfaces()
        if not interfaces:
            return []

        results = await asyncio.gather(
            *[self.get_interface_status(iface) for iface in interfaces],
            return_exceptions=True,
        )
        return [r for r in results if isinstance(r, VPNConnection)]

    # ── Key generation & config provisioning ──────────────────

    # Regex for values safe to embed in WireGuard INI configs.
    # Prevents newline injection (PostUp/PostDown RCE) and other config directive injection.
    _WG_SAFE_VALUE = re.compile(r"^[A-Za-z0-9+/=.:,\- ]+$")
    _WG_BASE64_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")
    _WG_ENDPOINT = re.compile(r"^[a-zA-Z0-9.\-]+:\d{1,5}$")

    @staticmethod
    def _sanitize_wg_value(name: str, value: str) -> str:
        """Validate a value is safe for WireGuard INI interpolation (no newlines, no injection)."""
        if "\n" in value or "\r" in value:
            raise WireGuardError(f"Invalid {name}: must not contain newlines")
        if not WireGuardService._WG_SAFE_VALUE.match(value):
            raise WireGuardError(f"Invalid {name}: contains disallowed characters")
        return value

    @staticmethod
    def validate_wg_key(value: str, name: str = "key") -> str:
        """Validate a WireGuard base64 key (44 chars, proper base64 with trailing =)."""
        if not WireGuardService._WG_BASE64_KEY.match(value):
            raise WireGuardError(f"Invalid {name}: must be a 44-char base64 WireGuard key")
        return value

    @staticmethod
    def validate_endpoint(value: str) -> str:
        """Validate a WireGuard endpoint (host:port format)."""
        if not WireGuardService._WG_ENDPOINT.match(value):
            raise WireGuardError(f"Invalid endpoint: must be host:port (got {value!r})")
        # Validate port range
        port = int(value.rsplit(":", 1)[1])
        if port < 1 or port > 65535:
            raise WireGuardError(f"Invalid endpoint port: {port}")
        return value

    @staticmethod
    def validate_allowed_ips(ips: list[str]) -> list[str]:
        """Validate each entry in AllowedIPs is a legitimate CIDR."""
        import ipaddress as _ipaddress

        validated: list[str] = []
        for ip in ips:
            try:
                net = _ipaddress.ip_network(ip, strict=False)
                validated.append(str(net))
            except ValueError:
                raise WireGuardError(f"Invalid CIDR in AllowedIPs: {ip!r}")
        return validated

    @staticmethod
    def generate_keypair() -> tuple[str, str]:
        """
        Generate a WireGuard Curve25519 keypair using Python-native crypto.
        Returns (private_key_base64, public_key_base64).
        """
        import base64

        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
        )

        private_key = X25519PrivateKey.generate()
        private_raw = bytearray(
            private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        )
        public_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        try:
            return (
                base64.b64encode(bytes(private_raw)).decode(),
                base64.b64encode(public_raw).decode(),
            )
        finally:
            # Best-effort zeroing of private key material in memory
            for i in range(len(private_raw)):
                private_raw[i] = 0

    @staticmethod
    def generate_agent_config(
        *,
        agent_private_key: str,
        agent_address: str,
        server_public_key: str,
        server_endpoint: str,
        allowed_ips: list[str] | None = None,
        dns: str | None = None,
        persistent_keepalive: int = 25,
    ) -> str:
        """
        Generate a WireGuard config file for an agent.

        All values are sanitized to prevent INI config injection (newlines, PostUp RCE, etc.).
        Returns the INI-style WireGuard config as a string.
        """
        import ipaddress as _ipaddress

        _s = WireGuardService._sanitize_wg_value

        # Validate all interpolated values before building config
        WireGuardService.validate_wg_key(agent_private_key, "agent_private_key")
        # Validate agent_address as a proper IP/CIDR
        try:
            _ipaddress.ip_interface(agent_address)
        except ValueError:
            raise WireGuardError(
                f"Invalid agent_address: must be IP/prefix (got {agent_address!r})"
            )
        WireGuardService.validate_wg_key(server_public_key, "server_public_key")
        WireGuardService.validate_endpoint(server_endpoint)
        safe_allowed = WireGuardService.validate_allowed_ips(allowed_ips or ["0.0.0.0/0"])

        lines = [
            "[Interface]",
            f"PrivateKey = {agent_private_key}",
            f"Address = {agent_address}",
        ]
        if dns:
            _s("dns", dns)
            lines.append(f"DNS = {dns}")
        lines.append("")
        lines.append("[Peer]")
        lines.append(f"PublicKey = {server_public_key}")
        lines.append(f"Endpoint = {server_endpoint}")
        lines.append(f"AllowedIPs = {', '.join(safe_allowed)}")
        if persistent_keepalive > 0:
            lines.append(f"PersistentKeepalive = {persistent_keepalive}")
        return "\n".join(lines) + "\n"

    @staticmethod
    def generate_server_peer_block(
        *,
        agent_public_key: str,
        agent_allowed_ips: list[str],
    ) -> str:
        """
        Generate the server-side [Peer] block to add to the server's WireGuard config.
        """
        WireGuardService.validate_wg_key(agent_public_key, "agent_public_key")
        safe_allowed = WireGuardService.validate_allowed_ips(agent_allowed_ips)
        lines = [
            "[Peer]",
            f"PublicKey = {agent_public_key}",
            f"AllowedIPs = {', '.join(safe_allowed)}",
        ]
        return "\n".join(lines) + "\n"


# =============================================================================
# OpenVPN Service
# =============================================================================


class OpenVPNService:
    """
    Service for managing OpenVPN connections.

    Supports:
    - Connection status via management interface or CLI
    - Starting/stopping tunnels
    - Importing .ovpn config files
    """

    def __init__(self, config_dir: str = "/etc/openvpn"):
        self.config_dir = config_dir
        # Container-friendly: we manage the openvpn process directly (NOT via
        # systemd, which does not run in a container) and track it by pidfile.
        self.run_dir = os.environ.get("OPENVPN_RUN_DIR", "/run/openvpn-client")
        self.log_dir = os.environ.get("OPENVPN_LOG_DIR", "/var/log/openvpn")
        # SIDECAR mode: the hardened (read-only, no-NET_ADMIN) api/worker can't
        # spawn openvpn, so they hand desired-state to the privileged `vpn`
        # sidecar over a shared volume — touch a marker to bring a connection up,
        # remove it to take it down, and read a status file the sidecar publishes.
        self.sidecar = os.environ.get("FREESDN_OPENVPN_SIDECAR", "").lower() in (
            "1",
            "true",
            "yes",
        )
        self.desired_dir = os.path.join(self.run_dir, "desired")

    def _paths(self, connection_name: str) -> tuple[str, str, str]:
        """(config, pidfile, logfile) for a named client connection."""
        return (
            os.path.join(self.config_dir, "client", f"{connection_name}.conf"),
            os.path.join(self.run_dir, f"{connection_name}.pid"),
            os.path.join(self.log_dir, f"{connection_name}.log"),
        )

    @staticmethod
    def _read_pid(pidfile: str) -> int | None:
        try:
            with open(pidfile) as f:
                return int(f.read().strip())
        except (FileNotFoundError, ValueError, OSError):
            return None

    @staticmethod
    def _pid_alive(pid: int | None) -> bool:
        if pid is None:
            return False
        try:
            os.kill(pid, 0)  # signal 0 = existence check, no signal delivered
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True  # exists but owned by another uid

    @staticmethod
    def _remove_pidfile(pidfile: str) -> None:
        try:
            os.remove(pidfile)
        except FileNotFoundError:
            pass
        except OSError:
            logger.debug("Could not remove stale openvpn pidfile %s", pidfile, exc_info=True)

    async def get_connections(self) -> list[VPNConnection]:
        """List configured OpenVPN connections."""
        connections: list[VPNConnection] = []
        try:
            import glob

            configs = glob.glob(f"{self.config_dir}/client/*.conf") + glob.glob(
                f"{self.config_dir}/*.conf"
            )
            for cfg in configs:
                name = os.path.splitext(os.path.basename(cfg))[0]
                status = await self._get_connection_status(name)
                connections.append(
                    VPNConnection(
                        id=f"openvpn-{name}",
                        name=f"OpenVPN ({name})",
                        vpn_type=VPNType.OPENVPN,
                        status=status,
                        extra_data={"config_path": cfg},
                    )
                )
        except Exception as e:
            logger.warning("Failed to list OpenVPN connections: %s", e)
        return connections

    async def _get_connection_status(self, connection_name: str) -> VPNStatus:
        """Check whether the managed OpenVPN process for ``connection_name`` is
        running, and whether its tunnel has finished initialising.

        Container-friendly replacement for ``systemctl is-active``: the process
        is tracked by a pidfile we wrote at connect-time; the log tells us
        whether the tunnel actually came up ("Initialization Sequence Completed")
        versus still negotiating.
        """
        if not _is_safe_unit_instance(connection_name):
            logger.warning("OpenVPN: rejecting unsafe connection name %r", connection_name)
            return VPNStatus.NOT_CONFIGURED
        cfg, pidfile, logfile = self._paths(connection_name)
        if self.sidecar:
            # the privileged sidecar owns the process; read the status it publishes
            try:
                with open(os.path.join(self.run_dir, f"{connection_name}.status")) as f:
                    state = f.read().strip()
            except (FileNotFoundError, OSError):
                state = ""
            if state == "connected":
                return VPNStatus.CONNECTED
            if state == "connecting":
                return VPNStatus.CONNECTING
            return VPNStatus.DISCONNECTED if os.path.exists(cfg) else VPNStatus.NOT_CONFIGURED
        if not self._pid_alive(self._read_pid(pidfile)):
            # not running — configured (DISCONNECTED) iff a config exists, else NOT_CONFIGURED
            return VPNStatus.DISCONNECTED if os.path.exists(cfg) else VPNStatus.NOT_CONFIGURED
        try:
            with open(logfile, encoding="utf-8", errors="ignore") as f:
                tail = f.read()[-4000:]
            if "Initialization Sequence Completed" in tail:
                return VPNStatus.CONNECTED
        except OSError:
            pass
        return VPNStatus.CONNECTING

    async def get_reason(self, connection_name: str) -> str | None:
        """Why the tunnel is not up, from openvpn's own log ("RESOLVE: Cannot resolve
        host address: ...", "TLS Error: ..."); None when its log says nothing. In
        sidecar mode the sidecar publishes the line (only it can read the log)."""
        if not _is_safe_unit_instance(connection_name):
            return None
        if self.sidecar:
            path = os.path.join(self.run_dir, f"{connection_name}.reason")
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read(OPENVPN_REASON_MAX + 2).strip()
            except OSError:
                return None
            return text[:OPENVPN_REASON_MAX] or None
        try:
            with open(self._paths(connection_name)[2], encoding="utf-8", errors="ignore") as f:
                return openvpn_reason(f.read()[-8000:])
        except OSError:
            return None

    async def get_status(self, connection_name: str) -> dict[str, Any]:
        """Get detailed status of OpenVPN connection."""
        status = await self._get_connection_status(connection_name)
        result: dict[str, Any] = {
            "name": connection_name,
            "status": status.value,
            "connected": status == VPNStatus.CONNECTED,
            "local_ip": None,
            "remote_ip": None,
            "bytes_received": 0,
            "bytes_sent": 0,
        }

        if status == VPNStatus.CONNECTED:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "ip",
                    "addr",
                    "show",
                    "tun0",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
                output = stdout.decode()
                # Parse tun0 IP
                for line in output.split("\n"):
                    line = line.strip()
                    if line.startswith("inet "):
                        parts = line.split()
                        result["local_ip"] = parts[1].split("/")[0]
                        if "peer" in parts:
                            idx = parts.index("peer")
                            result["remote_ip"] = parts[idx + 1].split("/")[0]
            except Exception:
                logger.debug("Failed to parse OpenVPN tun0 IP address", exc_info=True)

        return result

    def _materialize_config(self, connection_name: str, content: str) -> str:
        """Write the .ovpn ``content`` to the daemon's config path (0600, atomic).

        The daemon (here, or the privileged sidecar supervisor) consumes
        ``/etc/openvpn/client/<name>.conf``; the app stores the config text in the
        DB, so SOMETHING must put it on disk before connect — that missing step is
        why an app-configured OpenVPN connection never came up. Written 0600 (it
        can carry inline private keys) on the shared openvpn_config volume, which
        the sidecar chowns to the app uid so this unprivileged process can write.
        """
        # Re-validate at the disk chokepoint: this runs regardless of how the row
        # was populated (legacy rows written before the schema validator existed),
        # so a dangerous directive can never reach the root daemon via this path.
        _assert_openvpn_config_safe(content)
        cfg = self._paths(connection_name)[0]
        os.makedirs(os.path.dirname(cfg), exist_ok=True)
        fd, tmp = tempfile.mkstemp(
            dir=os.path.dirname(cfg), prefix=f".{connection_name}.", suffix=".tmp"
        )
        try:
            os.write(fd, content.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, cfg)  # atomic
        return cfg

    async def connect(
        self, connection_name: str, config_content: str | None = None
    ) -> dict[str, Any]:
        """Start an OpenVPN client connection as a managed daemon process.

        Replaces ``systemctl start openvpn-client@`` (no systemd in a container).
        Runs ``openvpn --daemon`` so it backgrounds itself, recording its pid via
        ``--writepid`` and output via ``--log`` so status/disconnect can find it.
        Needs CAP_NET_ADMIN + /dev/net/tun (granted in compose).

        ``config_content`` (the stored .ovpn text) is materialized to the on-disk
        config path first; without it connect() requires a pre-existing file.
        """
        if not _is_safe_unit_instance(connection_name):
            return {"success": False, "message": "Invalid connection name"}
        cfg, pidfile, logfile = self._paths(connection_name)
        if config_content:
            try:
                self._materialize_config(connection_name, config_content)
            except ValueError as e:
                return {"success": False, "message": f"Rejected OpenVPN config: {reply_text(e)}"}
            except OSError as e:
                return {
                    "success": False,
                    "message": f"Could not write OpenVPN config: {reply_text(e)}",
                }
        if not os.path.exists(cfg):
            return {"success": False, "message": f"No OpenVPN config found at {cfg}"}
        if self.sidecar:
            # hand desired-state to the sidecar (touch a marker); it brings it up
            try:
                os.makedirs(self.desired_dir, exist_ok=True)
                with open(os.path.join(self.desired_dir, connection_name), "w"):
                    pass
            except OSError as e:
                return {
                    "success": False,
                    "message": f"Could not request connection: {reply_text(e)}",
                }
            return {
                "success": True,
                "message": f"OpenVPN {connection_name} requested (the VPN sidecar will bring it up)",
            }
        if self._pid_alive(self._read_pid(pidfile)):
            return {"success": True, "message": f"OpenVPN {connection_name} is already running"}
        try:
            os.makedirs(self.run_dir, exist_ok=True)
            os.makedirs(self.log_dir, exist_ok=True)
            result = await asyncio.create_subprocess_exec(
                "openvpn",
                # On a UDP tunnel, tell the server when we disconnect, so it ends the
                # session at once instead of waiting out its keepalive (OPNsense listed
                # it 30 s later). Before --config: a config's own value wins. OpenVPN
                # ignores it for TCP (a NOTICE in the log, not an error).
                *OPENVPN_EXIT_NOTIFY_ARGS,
                "--config",
                cfg,
                "--cd",
                os.path.join(self.config_dir, "client"),  # resolve relative cert paths
                "--daemon",
                f"ovpn-{connection_name}",
                "--writepid",
                pidfile,
                "--log",
                logfile,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(result.communicate(), timeout=20)
            # --daemon: the launching process double-forks and exits 0; rc!=0 means
            # openvpn rejected the args/config before backgrounding.
            if result.returncode not in (0, None):
                return {
                    "success": False,
                    # OpenVPN quotes the config line it refused, which can hold a login.
                    "message": reply_text(stderr.decode(errors="replace").strip())
                    or "openvpn failed to start",
                }
            await asyncio.sleep(1.0)  # let the daemon write its pidfile + begin negotiating
            status = await self._get_connection_status(connection_name)
            if status in (VPNStatus.CONNECTED, VPNStatus.CONNECTING):
                return {
                    "success": True,
                    "message": f"OpenVPN {connection_name} started ({status.value})",
                }
            return {
                "success": False,
                "message": f"OpenVPN {connection_name} did not stay up; check {logfile}",
            }
        except FileNotFoundError:
            return {"success": False, "message": "openvpn is not installed in this container"}
        except Exception as e:
            return {"success": False, "message": reply_text(e)}

    async def disconnect(self, connection_name: str) -> dict[str, Any]:
        """Stop the managed OpenVPN process (SIGTERM, then SIGKILL if it lingers).

        Replaces ``systemctl stop openvpn-client@``.
        """
        if not _is_safe_unit_instance(connection_name):
            return {"success": False, "message": "Invalid connection name"}
        if self.sidecar:
            try:
                os.remove(os.path.join(self.desired_dir, connection_name))
            except FileNotFoundError:
                pass
            except OSError as e:
                return {
                    "success": False,
                    "message": f"Could not request disconnect: {reply_text(e)}",
                }
            return {
                "success": True,
                "message": f"OpenVPN {connection_name} stop requested (sidecar will take it down)",
            }
        _, pidfile, _ = self._paths(connection_name)
        pid = self._read_pid(pidfile)
        if not self._pid_alive(pid):
            self._remove_pidfile(pidfile)
            return {"success": True, "message": f"OpenVPN {connection_name} is not running"}
        try:
            os.kill(pid, signal.SIGTERM)  # type: ignore[arg-type]
            for _ in range(20):  # up to ~5s for a graceful exit
                await asyncio.sleep(0.25)
                if not self._pid_alive(pid):
                    break
            else:
                try:
                    os.kill(pid, signal.SIGKILL)  # type: ignore[arg-type]
                except ProcessLookupError:
                    pass
            self._remove_pidfile(pidfile)
            return {"success": True, "message": f"OpenVPN {connection_name} stopped"}
        except ProcessLookupError:
            self._remove_pidfile(pidfile)
            return {"success": True, "message": f"OpenVPN {connection_name} already stopped"}
        except Exception as e:
            return {"success": False, "message": reply_text(e)}

    async def cleanup(self, connection_name: str) -> None:
        """Disconnect AND remove the materialized config (used on connection delete)
        so no tunnel is left running and no .ovpn key material lingers on disk. The
        states in the run directory are the VPN sidecar's own: it deletes them once the
        config is gone (this process may not)."""
        if not _is_safe_unit_instance(connection_name):
            return
        try:
            await self.disconnect(connection_name)
        except Exception:
            logger.debug("OpenVPN cleanup disconnect failed", exc_info=True)
        for p in (
            self._paths(connection_name)[0],
            os.path.join(self.run_dir, f"{connection_name}.status"),
            os.path.join(self.run_dir, f"{connection_name}.reason"),
            os.path.join(self.run_dir, f"{connection_name}.loaded"),
        ):
            try:
                os.remove(p)
            except OSError:
                pass

    async def check_health(self, connection_name: str) -> dict[str, Any]:
        """Check health of OpenVPN tunnel."""
        status_data = await self.get_status(connection_name)
        healthy = status_data["connected"]
        latency = None

        remote_ip = status_data.get("remote_ip")
        if healthy and remote_ip and _is_safe_host_token(remote_ip):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "ping",
                    "-c",
                    "1",
                    "-W",
                    "3",
                    "--",
                    remote_ip,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
                if proc.returncode == 0:
                    output = stdout.decode()
                    if "time=" in output:
                        latency = float(output.split("time=")[-1].split(" ")[0])
            except Exception:
                logger.debug("VPN latency ping failed for %s", connection_name, exc_info=True)

        return {
            "connection": connection_name,
            "healthy": healthy,
            "latency_ms": latency,
            **status_data,
        }


# =============================================================================
# Netbird Service
# =============================================================================


class NetbirdService:
    """
    Service for managing Netbird VPN connections.

    Netbird is a WireGuard-based mesh VPN (similar to Tailscale) that provides:
    - Zero-config mesh networking
    - ACL-based access control
    - Self-hosted management server support
    - Peer-to-peer connectivity
    """

    def __init__(self, management_url: str | None = None):
        self.management_url = management_url or os.environ.get(
            "NETBIRD_MANAGEMENT_URL", "https://api.netbird.io"
        )
        # In the sidecar topology the NetBird daemon runs in the privileged `vpn`
        # container while THIS process (api/worker) only runs the `netbird` CLI.
        # They share a network namespace but NOT a filesystem, so the default
        # unix socket (/var/run/netbird.sock) created by the daemon is not visible
        # here. Point both ends at a tcp daemon address (carried by the shared
        # netns) via NETBIRD_DAEMON_ADDR — the sidecar daemon LISTENS on it, this
        # CLI CONNECTS to it. Unset (single-container deploys) ⇒ default socket.
        self.daemon_addr = os.environ.get("NETBIRD_DAEMON_ADDR") or None
        self._status_cache: dict[str, Any] | None = None
        self._cache_time: datetime | None = None
        self._cache_ttl_seconds = 30
        # A DOWN daemon is the expensive case -- the CLI burns its whole budget
        # retrying gRPC at nothing -- and it was the one case never cached. It
        # gets a much shorter TTL than a good status so that a daemon coming up
        # is still noticed promptly.
        self._negative_cache_ttl_seconds = 10

    def _nb_cmd(self, subcommand: str, *args: str) -> tuple[str, ...]:
        """Build a ``netbird`` argv, injecting ``--daemon-addr`` when configured.

        ``--daemon-addr`` is a per-subcommand flag, so it goes right after the
        subcommand (``netbird status --daemon-addr tcp://… --json``).
        """
        addr_flag = ("--daemon-addr", self.daemon_addr) if self.daemon_addr else ()
        return ("netbird", subcommand, *addr_flag, *args)

    def _remember(self, status: dict[str, Any]) -> dict[str, Any]:
        """Cache an outcome -- success OR failure -- and return it.

        Only successes were cached before, which left the single expensive
        case (no daemon listening, the CLI retrying until the timeout) paying
        full price on every request.
        """
        self._status_cache = status
        self._cache_time = datetime.now(UTC)
        return status

    def _cached_status(self, refresh: bool) -> dict[str, Any] | None:
        """Return the still-valid cached status, or None to go ask the daemon."""
        if not self._status_cache or not self._cache_time:
            return None
        elapsed = (datetime.now(UTC) - self._cache_time).total_seconds()

        if self._status_cache.get("connected"):
            # A good status is live data, and re-reading it is cheap, so this is
            # what refresh=True is for.
            if refresh or elapsed >= self._cache_ttl_seconds:
                return None
            return self._status_cache

        # A NEGATIVE result is honoured even when refresh=True. Re-running a
        # multi-second CLI timeout that failed moments ago cannot tell the
        # caller anything it does not already know, and /netbird/status asks
        # with refresh=True on every dashboard poll. The window is short on
        # purpose: at worst a daemon that just came up is reported absent for a
        # few more seconds.
        if elapsed < self._negative_cache_ttl_seconds:
            return self._status_cache
        return None

    async def _daemon_listening(self) -> bool | None:
        """Whether the configured daemon address accepts a connection.

        The shipped compose file sets ``NETBIRD_DAEMON_ADDR`` for every install,
        but only the optional VPN sidecar listens on it. Without the sidecar,
        ``netbird status`` spent its whole budget retrying gRPC at a closed port
        on every check, and the TimeoutError it ended in has an empty message,
        so the worker logged "Failed to get Netbird status: " at ERROR about
        150 times a day for a component that was never set up. A refused
        connect answers the same question in milliseconds.

        Returns None when there is no explicit address to check (the default
        unix socket), so the CLI decides as before.
        """
        addr = self.daemon_addr or ""
        if addr.startswith("unix://"):
            return os.path.exists(addr[len("unix://") :])
        if not addr.startswith("tcp://"):
            return None
        host, _, port = addr[len("tcp://") :].rpartition(":")
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host or "127.0.0.1", int(port)), timeout=1
            )
        except (OSError, TimeoutError, ValueError):
            return False
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return True

    async def get_status(self, refresh: bool = False) -> dict[str, Any]:
        """Get Netbird daemon status."""
        cached = self._cached_status(refresh)
        if cached is not None:
            return cached

        if await self._daemon_listening() is False:
            logger.debug("Netbird daemon is not listening at %s", self.daemon_addr)
            return self._remember(
                {"connected": False, "management_state": "NotRunning", "peers": []}
            )

        try:
            result = await asyncio.create_subprocess_exec(
                *self._nb_cmd("status", "--json"),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                # `netbird status` talks to the LOCAL daemon over IPC, so a
                # healthy one answers in milliseconds; the old 15s budget was
                # spent entirely on the CLI retrying gRPC at a daemon that is
                # not listening. That is how three VPN endpoints came to exceed
                # a 12s client timeout on a deployment with no Netbird.
                stdout, stderr = await asyncio.wait_for(result.communicate(), timeout=5)
            except TimeoutError:
                # wait_for cancels the await, NOT the child, so without this
                # every timed-out request left a `netbird` process behind.
                with contextlib.suppress(ProcessLookupError):
                    result.kill()
                with contextlib.suppress(Exception):
                    await result.wait()
                raise

            if result.returncode != 0:
                logger.error("Netbird status error: %s", stderr.decode())
                return self._remember(
                    {"connected": False, "management_state": "Error", "peers": []}
                )

            data = json.loads(stdout.decode())
            status = self._parse_status(data)

            return self._remember(status)

        except FileNotFoundError:
            logger.debug("Netbird CLI not found")
            return self._remember(
                {"connected": False, "management_state": "NotInstalled", "peers": []}
            )
        except TimeoutError:
            logger.warning("Netbird daemon did not answer a status request within 5s")
            return self._remember({"connected": False, "management_state": "Error", "peers": []})
        except Exception as e:
            logger.error("Failed to get Netbird status: %s: %s", type(e).__name__, e)
            return self._remember({"connected": False, "management_state": "Error", "peers": []})

    def _parse_status(self, data: dict[str, Any]) -> dict[str, Any]:
        """Parse ``netbird status --json`` (``app/adapters/mesh_status.py``)."""
        return parse_netbird_status(data)

    async def list_peers(self) -> list[dict[str, Any]]:
        """List all Netbird peers (including self)."""
        status = await self.get_status(refresh=True)
        result: list[dict[str, Any]] = status.get("peers", [])
        return result

    async def get_peer(self, name_or_ip: str) -> dict[str, Any] | None:
        """Get a peer by name or IP."""
        status = await self.get_status()
        peers: list[dict[str, Any]] = status.get("peers", [])
        for peer in peers:
            if peer["name"] == name_or_ip or peer["ip"] == name_or_ip:
                return peer
            if name_or_ip in peer.get("hostname", ""):
                return peer
        return None

    async def ping(self, target: str, timeout: float = 5.0) -> float | None:
        """Ping a Netbird peer (a plain ping: NetBird routes it). None while NetBird is not
        connected: an answer then came by another way, and read as a peer reached (E1711)."""
        if not (await self.get_status()).get("connected"):
            return None
        return await icmp_ping(target, timeout)

    async def connect(
        self, setup_key: str | None = None, management_url: str | None = None
    ) -> dict[str, Any]:
        """Connect Netbird (register the peer + bring up the daemon).

        A fresh daemon is in NeedsLogin until it is registered with a management
        server via a setup key — bare ``netbird up`` would sit unauthenticated
        forever. The setup key is passed via ``--setup-key-file`` (a 0600 temp
        file we delete immediately) rather than ``--setup-key`` so the secret
        never lands on the process arg list (/proc/<pid>/cmdline). ``--management-url``
        targets a self-hosted management server when the connection specifies one.
        """
        key_file: str | None = None
        try:
            extra: list[str] = []
            if management_url:
                extra += ["--management-url", management_url]
            if setup_key:
                fd, key_file = tempfile.mkstemp(prefix="nb-setup-", suffix=".key")
                try:
                    os.write(fd, setup_key.encode("utf-8"))
                finally:
                    os.close(fd)
                os.chmod(key_file, 0o600)
                extra += ["--setup-key-file", key_file]
            # Clear any stale daemon state first. A daemon left pointing at a
            # different management server (e.g. the boot-time default) does NOT
            # reliably switch management on a plain `up` — it sits in a dial
            # backoff. `down` first makes (re)connecting to the requested
            # management deterministic; it is best-effort + idempotent (a no-op if
            # already down). Only when we have something to (re)register with.
            if setup_key or management_url:
                try:
                    down = await asyncio.create_subprocess_exec(
                        *self._nb_cmd("down"),
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    await asyncio.wait_for(down.communicate(), timeout=20)
                except Exception:
                    pass
            result = await asyncio.create_subprocess_exec(
                *self._nb_cmd("up", *extra),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(result.communicate(), timeout=60)
            except TimeoutError:
                result.kill()  # don't leak the backing-off CLI process
                await result.communicate()
                return {
                    "success": False,
                    "message": "netbird up timed out — could not reach the management server "
                    "(check the management URL / setup key)",
                }
            if result.returncode == 0:
                return {"success": True, "message": "Netbird connected"}
            # The netbird CLI prints registration errors ("Error: daemon up
            # failed: …") to stdout, not stderr — fall back to stdout so the
            # failure is never reported with an empty message.
            msg = stderr.decode(errors="replace").strip() or stdout.decode(errors="replace").strip()
            # The CLI can quote the management URL it could not reach, with a login.
            return {"success": False, "message": reply_text(msg) or "netbird up failed"}
        except Exception as e:
            return {"success": False, "message": reply_text(exception_text(e) or repr(e))}
        finally:
            if key_file:
                try:
                    os.remove(key_file)
                except OSError:
                    pass

    async def disconnect(self) -> dict[str, Any]:
        """Disconnect Netbird."""
        try:
            result = await asyncio.create_subprocess_exec(
                *self._nb_cmd("down"),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(result.communicate(), timeout=30)
            if result.returncode == 0:
                return {"success": True, "message": "Netbird disconnected"}
            return {
                "success": False,
                "message": reply_text(stderr.decode(errors="replace").strip())
                or "netbird down failed",
            }
        except Exception as e:
            return {"success": False, "message": reply_text(e)}

    async def discover_site_devices(self, subnet: str) -> list[dict[str, Any]]:
        """Discover devices accessible via Netbird routes."""
        status = await self.get_status()
        subnet_network = ipaddress.ip_network(subnet, strict=False)
        devices = []
        for peer in status.get("peers", []):
            for route in peer.get("routes", []):
                try:
                    route_network = ipaddress.ip_network(route, strict=False)
                    if route_network.overlaps(subnet_network):
                        devices.append(
                            {
                                "node": peer["name"],
                                "node_ip": peer["ip"],
                                "advertised_subnet": route,
                                "online": peer["status"] == "connected",
                            }
                        )
                except ValueError:
                    continue
        return devices


# =============================================================================
# VPN Manager Service
# =============================================================================


class VPNManagerService:
    """
    High-level VPN management service.

    Aggregates Tailscale, WireGuard, OpenVPN, and Netbird services for unified management.
    """

    def __init__(
        self,
        tailscale_api_key: str | None = None,
        wireguard_config_dir: str = "/etc/wireguard",
        openvpn_config_dir: str = "/etc/openvpn",
        netbird_management_url: str | None = None,
    ):
        self.tailscale = TailscaleService(api_key=tailscale_api_key)
        self.wireguard = WireGuardService(config_dir=wireguard_config_dir)
        self.openvpn = OpenVPNService(config_dir=openvpn_config_dir)
        self.netbird = NetbirdService(management_url=netbird_management_url)

    async def get_all_connections(self) -> list[VPNConnection]:
        """Get all VPN connections from all providers."""
        connections: list[VPNConnection] = []

        # Get Tailscale status
        try:
            ts_status = await self.tailscale.get_status()
            if ts_status.is_connected and ts_status.self_node:
                connections.append(
                    VPNConnection(
                        id="tailscale-self",
                        name=f"Tailscale ({ts_status.tailnet_name})",
                        vpn_type=VPNType.TAILSCALE,
                        status=VPNStatus.CONNECTED,
                        extra_data={
                            "self_ip": ts_status.self_node.primary_ip,
                            "peer_count": len(ts_status.peers),
                            "magic_dns": ts_status.magic_dns_enabled,
                        },
                    )
                )
        except Exception as e:
            logger.warning("Failed to get Tailscale status: %s", e)

        # Get WireGuard tunnels
        try:
            wg_tunnels = await self.wireguard.get_all_tunnels()
            connections.extend(wg_tunnels)
        except Exception as e:
            logger.warning("Failed to get WireGuard status: %s", e)

        # Get OpenVPN connections
        try:
            ovpn_conns = await self.openvpn.get_connections()
            connections.extend(ovpn_conns)
        except Exception as e:
            logger.warning("Failed to get OpenVPN status: %s", e)

        # Get Netbird status
        try:
            nb_status = await self.netbird.get_status()
            if nb_status.get("connected"):
                connections.append(
                    VPNConnection(
                        id="netbird-self",
                        name=f"Netbird ({nb_status.get('fqdn', 'mesh')})",
                        vpn_type=VPNType.NETBIRD,
                        status=VPNStatus.CONNECTED,
                        extra_data={
                            "self_ip": nb_status.get("self_ip"),
                            "peer_count": nb_status.get("peer_count", 0),
                            "connected_peers": nb_status.get("connected_peers", 0),
                            "management_url": nb_status.get("management_url"),
                        },
                    )
                )
        except Exception as e:
            logger.warning("Failed to get Netbird status: %s", e)

        return connections

    async def check_site_connectivity(
        self,
        site_subnet: str,
    ) -> dict[str, Any]:
        """Check connectivity to a remote site subnet via any VPN provider."""
        result: dict[str, Any] = {
            "subnet": site_subnet,
            "reachable": False,
            "vpn_type": None,
            "via_node": None,
        }

        # Check Tailscale routes
        try:
            ts_routes = await self.tailscale.discover_site_devices(site_subnet)
            if ts_routes:
                for route in ts_routes:
                    if route["online"]:
                        result["reachable"] = True
                        result["vpn_type"] = VPNType.TAILSCALE.value
                        result["via_node"] = route["node"]
                        return result
        except Exception:
            logger.warning(
                "Tailscale route discovery failed for subnet %s", site_subnet, exc_info=True
            )

        # Check Netbird routes
        try:
            nb_devices = await self.netbird.discover_site_devices(site_subnet)
            if nb_devices:
                for dev in nb_devices:
                    if dev["online"]:
                        result["reachable"] = True
                        result["vpn_type"] = VPNType.NETBIRD.value
                        result["via_node"] = dev["node"]
                        return result
        except Exception:
            logger.warning(
                "Netbird device discovery failed for subnet %s", site_subnet, exc_info=True
            )

        return result

    async def discover_vpn_accessible_subnets(self) -> list[dict[str, Any]]:
        """
        Discover all subnets accessible through any VPN provider.
        Returns a list of subnet info dicts with via, node, interface info.
        """
        subnets: list[dict[str, Any]] = []

        # Tailscale advertised routes
        try:
            ts_status = await self.tailscale.get_status()
            for peer in ts_status.peers:
                for route in peer.advertised_routes:
                    subnets.append(
                        {
                            "subnet": route,
                            "via": "tailscale",
                            "node": peer.name,
                            "interface": None,
                            "direct": peer.direct,
                        }
                    )
        except Exception:
            logger.warning("Failed to discover Tailscale subnets", exc_info=True)

        # Netbird routes
        try:
            nb_status = await self.netbird.get_status()
            for peer in nb_status.get("peers", []):
                for route in peer.get("routes", []):
                    subnets.append(
                        {
                            "subnet": route,
                            "via": "netbird",
                            "node": peer["name"],
                            "interface": nb_status.get("interface"),
                            "direct": peer.get("direct", False),
                        }
                    )
        except Exception:
            logger.warning("Failed to discover Netbird subnets", exc_info=True)

        # WireGuard allowed IPs
        try:
            wg_tunnels = await self.wireguard.get_all_tunnels()
            for tunnel in wg_tunnels:
                for ip in tunnel.allowed_ips:
                    subnets.append(
                        {
                            "subnet": ip,
                            "via": "wireguard",
                            "node": tunnel.name,
                            "interface": tunnel.name,
                            "direct": True,
                        }
                    )
        except Exception:
            logger.warning("Failed to discover WireGuard subnets", exc_info=True)

        return subnets

    async def get_status_summary(self) -> dict[str, Any]:
        """Get summary of all VPN statuses."""
        connections = await self.get_all_connections()

        connected = sum(1 for c in connections if c.status == VPNStatus.CONNECTED)
        disconnected = sum(1 for c in connections if c.status == VPNStatus.DISCONNECTED)
        error = sum(1 for c in connections if c.status == VPNStatus.ERROR)

        return {
            "total_connections": len(connections),
            "connected": connected,
            "disconnected": disconnected,
            "error": error,
            "connections": [c.to_dict() for c in connections],
        }


# =============================================================================
# Singleton Instance
# =============================================================================

_vpn_manager: VPNManagerService | None = None


def get_vpn_manager() -> VPNManagerService:
    """Get or create the global VPN manager."""
    global _vpn_manager
    if _vpn_manager is None:
        _vpn_manager = VPNManagerService()
    return _vpn_manager


# =============================================================================
# Persistent VPN Service (DB-backed)
# =============================================================================


def openvpn_connection_name(record_id: UUID) -> str:
    """The name of a saved OpenVPN connection's config file and daemon process."""
    return f"ovpn-{record_id.hex}"


def wireguard_interface_name(record_id: UUID) -> str:
    """A saved WireGuard connection's interface: `wg` + 12 hex of the id, 14 characters
    (Linux caps interface names at 15)."""
    return f"wg{record_id.hex[:12]}"


# Only the tunnel daemon can say whether one of these is up: the endpoint answering a
# ping says nothing about the tunnel. sync_live_connections sets their status.
DAEMON_STATUS_VPN_TYPES = frozenset({"openvpn", "wireguard", "tailscale", "netbird"})


async def daemon_status(
    manager: VPNManagerService,
    vpn_type: str,
    record_id: UUID,
    shared: dict[str, str | None] | None = None,
) -> str | None:
    """A saved connection's state as its daemon reports it: "connected", "connecting",
    "disconnected" or "not_configured"; None when the daemon could not be asked.

    Tailscale and NetBird each run one daemon for every connection of their type;
    ``shared`` keeps their answer for the rest of a sweep."""
    try:
        if vpn_type == "openvpn":
            name = openvpn_connection_name(record_id)
            return str((await manager.openvpn.get_status(name))["status"])
        if vpn_type == "wireguard":
            iface = wireguard_interface_name(record_id)
            return str((await manager.wireguard.get_status(iface))["status"])
        if shared is not None and vpn_type in shared:
            return shared[vpn_type]
        state: str | None = None
        if vpn_type == "tailscale":
            backend = (await manager.tailscale.get_status(refresh=True)).backend_state
            if backend == "Running":
                state = "connected"
            elif backend == "Starting":
                state = "connecting"
            elif backend not in ("Error", "NotInstalled"):
                state = "disconnected"
        elif vpn_type == "netbird":
            nb = await manager.netbird.get_status(refresh=True)
            if nb.get("connected"):
                state = "connected"
            elif nb.get("management_state") != "Error":
                state = "disconnected"
        else:
            return None
    except Exception:
        logger.debug("Could not ask the %s daemon", vpn_type, exc_info=True)
        return None
    if shared is not None:
        shared[vpn_type] = state
    return state


#: What an edit of a site's VPN clears when it sends null for it. Not here: the .ovpn text
#: (a secret, which no reply shows), and what every config has (its type, switches,
#: priority and source).
_CLEARABLE_SITE_FIELDS = frozenset(
    {
        "controller_id", "tailscale_node", "tailscale_hostname", "wireguard_interface",
        "wireguard_endpoint", "wireguard_peer_public_key", "vpn_endpoint", "vpn_port",
        "health_check_ip", "remote_subnets", "local_subnets", "openvpn_config_path",
        "openvpn_protocol", "openvpn_mode", "zerotier_network_id", "zerotier_node_id",
        "netbird_peer_id", "netbird_group",
    }
)  # fmt: skip


class PersistentVPNService:
    """
    DB-backed VPN service that persists connection state, site configs,
    and health check results. Bridges the in-memory VPN managers with
    the database for UI consumption.
    """

    # ------- Connection Records -------

    @staticmethod
    async def list_connections(
        session: "AsyncSession",
        organization_id: "UUID | None" = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list["VPNConnectionRecord"]:
        from sqlalchemy import select

        from app.models.vpn import VPNConnectionRecord

        stmt = select(VPNConnectionRecord)
        if organization_id:
            stmt = stmt.where(VPNConnectionRecord.organization_id == organization_id)
        stmt = stmt.order_by(VPNConnectionRecord.name)
        if limit is not None:
            stmt = stmt.limit(limit).offset(offset)
        result = await session.execute(stmt)
        return list(result.scalars().all())

    @staticmethod
    async def sync_live_connections(session: "AsyncSession") -> int:
        """Copy each saved tunnel's state, as its daemon reports it, onto its record.

        Called every two minutes by the ``vpn.sync_vpn_connections`` task. Each
        OpenVPN, WireGuard, Tailscale and NetBird connection the user wants up is
        asked about by the name FreeSDN gave its daemon (``daemon_status``). This
        used to write the daemons' list into the table BY DISPLAY NAME: those names
        ("OpenVPN (ovpn-<id>)", the wg interface, "Tailscale (<tailnet>)") never
        equal the name the user chose, so each live tunnel got a record with no
        organization, which nobody sees, and the user's record kept what its
        connect action wrote: "connecting", with the tunnel up (lab, 2026-12-06).

        A disconnected record is the user's choice and is left alone, and so is one that
        was never connected, but for a Tailscale or NetBird node that is up: its Disconnect
        takes the node down, so somebody logged in since. A browser login ends minutes after
        its request, and nothing wrote it down when the API process that waited for it was
        replaced. A tunnel
        that stops while the user wants it up becomes "error" (or "connecting"
        while its daemon retries) and fires the down alert; its return fires the
        restored alert. The health check's ping cannot do this for these types.
        Returns how many records got an answer from their daemon.
        """
        from sqlalchemy import and_, or_, select

        from app.models.vpn import VPNConnectionRecord
        from app.services.vpn_alerts import VPNAlertService

        idle = ("disconnected", "not_configured")
        records = (
            (
                await session.execute(
                    select(VPNConnectionRecord).where(
                        VPNConnectionRecord.organization_id.isnot(None),
                        VPNConnectionRecord.vpn_type.in_(DAEMON_STATUS_VPN_TYPES),
                        or_(
                            VPNConnectionRecord.status.in_(("connected", "connecting", "error")),
                            and_(
                                VPNConnectionRecord.vpn_type.in_(("tailscale", "netbird")),
                                VPNConnectionRecord.status.in_(idle),
                            ),
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        manager = get_vpn_manager()
        alerts = VPNAlertService(session)
        shared: dict[str, str | None] = {}
        now = datetime.now(UTC)
        synced = 0
        for record in records:
            live = await daemon_status(manager, record.vpn_type, record.id, shared)
            if live is None or (record.status in idle and live != "connected"):
                continue
            synced += 1
            status = live if live in ("connected", "connecting") else "error"
            reason = None
            if status != "connected" and record.vpn_type == "openvpn":
                reason = await manager.openvpn.get_reason(openvpn_connection_name(record.id))
            elif status != "connected" and record.vpn_type == "wireguard":
                reason = await manager.wireguard.get_reason(wireguard_interface_name(record.id))
            if record.vpn_type == "wireguard" and live in ("connected", "connecting"):
                # The handshake and bytes the page shows: nothing wrote them, so every
                # connection read no handshake and 0 bytes with traffic flowing.
                wg = await manager.wireguard.get_interface_status(
                    wireguard_interface_name(record.id)
                )
                if wg is not None:
                    record.last_handshake = wg.last_handshake
                    record.rx_bytes = wg.rx_bytes
                    record.tx_bytes = wg.tx_bytes
            extra = dict(record.extra_data or {})
            if reason:
                extra["tunnel_reason"] = reason
            else:
                extra.pop("tunnel_reason", None)
            if status == record.status:
                if extra != (record.extra_data or {}):
                    record.extra_data = extra
                continue
            if record.status == "connected":
                await alerts.on_connection_down(
                    record, f"The {record.vpn_type} tunnel is {live}", source="tunnel_status"
                )
                extra["down_alert_at"] = now.isoformat()
            elif status == "connected" and extra.pop("down_alert_at", None):
                await alerts.on_connection_restored(record, source="tunnel_status")
            record.extra_data = extra
            since = None if record.status in idle else record.connected_at
            record.status = status
            record.connected_at = (since or now) if status == "connected" else None
        await session.flush()
        return synced

    # ------- Site VPN Config -------

    @staticmethod
    async def get_site_config(
        session: "AsyncSession",
        site_id: "UUID",
    ) -> "SiteVPNConfiguration | None":
        from sqlalchemy import select

        from app.models.vpn import SiteVPNConfiguration

        # A site can legitimately hold more than one VPN configuration -- the
        # UI offers "Add VPN configuration" and the model carries `is_primary`
        # precisely to distinguish them. scalar_one_or_none() raises
        # MultipleResultsFound on the second row, so the multi-VPN feature broke
        # the very panel that displays it: the site's VPN tab 500'd.
        #
        # Pick deterministically instead of arbitrarily: the primary first, then
        # the oldest, so repeated reads agree with each other.
        result = await session.execute(
            select(SiteVPNConfiguration)
            .where(SiteVPNConfiguration.site_id == site_id)
            .order_by(
                SiteVPNConfiguration.is_primary.desc(),
                SiteVPNConfiguration.created_at.asc(),
            )
            .limit(1)
        )
        return result.scalars().first()

    @staticmethod
    async def upsert_site_config(
        session: "AsyncSession",
        site_id: "UUID",
        data: dict[str, Any],
        created_by: "UUID | None" = None,
    ) -> "SiteVPNConfiguration":
        """Save ``data``, the fields the request sent, on the site's config. A null (or an
        empty text) clears a field of ``_CLEARABLE_SITE_FIELDS`` and leaves any other."""
        from sqlalchemy import select

        from app.core.crypto import encrypt_credential
        from app.models.vpn import SiteVPNConfiguration
        from app.services.vpn_preflight import forget_old_test

        data = {
            k: None if v == "" else v
            for k, v in data.items()
            if v not in (None, "") or k in _CLEARABLE_SITE_FIELDS
        }
        for k in {"remote_subnets", "local_subnets"} & data.keys():
            data[k] = data[k] or []  # as the forms clear them
        if data.get("openvpn_config_content") is not None:
            content = _assert_openvpn_config_safe(data["openvpn_config_content"])
            data["openvpn_config_content"] = encrypt_credential(content) if content else content

        # Same multi-row hazard as get_site_config above.
        result = await session.execute(
            select(SiteVPNConfiguration)
            .where(SiteVPNConfiguration.site_id == site_id)
            .order_by(
                SiteVPNConfiguration.is_primary.desc(),
                SiteVPNConfiguration.created_at.asc(),
            )
            .limit(1)
        )
        config = result.scalars().first()
        if config:
            for k, v in data.items():
                if hasattr(config, k):
                    setattr(config, k, v)
            forget_old_test(config)
        else:
            # organization_id was never set here, and EVERY read filters on it
            # (endpoints/vpn.py and vpn_cert_lifecycle.py both do), so a config
            # created through this path was invisible to the org-scoped queries
            # that are supposed to find it -- including certificate renewal.
            # Derive it from the site rather than making callers remember.
            if "organization_id" not in data:
                from app.models.core import Site

                # Alive-only: a soft-deleted site must not lend its org to a new
                # VPN config (and the soft-delete guard rightly rejects a bare
                # session.get here).
                site_row = await session.execute(
                    select(Site.organization_id).where(
                        Site.id == site_id,
                        Site.deleted_at.is_(None),
                    )
                )
                site_org = site_row.scalar_one_or_none()
                if site_org is not None:
                    data = {**data, "organization_id": site_org}
            config = SiteVPNConfiguration(site_id=site_id, **data)
            if created_by:
                config.created_by = created_by
            session.add(config)
        await session.flush()
        # The database sets updated_at on an update: read back, or the reply that shows it
        # failed and the change was rolled back (E1700).
        await session.refresh(config)
        return config

    # ------- Health Checks -------

    @staticmethod
    async def record_health_check(
        session: "AsyncSession",
        connection_id: "UUID",
        site_id: "UUID | None",
        is_healthy: bool,
        latency_ms: float | None,
        status: str,
        error_message: str | None = None,
        rx_bytes: int = 0,
        tx_bytes: int = 0,
        peer_count: int = 0,
    ) -> None:
        from app.models.vpn import VPNHealthCheck

        check = VPNHealthCheck(
            time=datetime.now(UTC),
            connection_id=connection_id,
            site_id=site_id,
            is_healthy=is_healthy,
            latency_ms=latency_ms,
            status=status,
            error_message=error_message,
            rx_bytes=rx_bytes,
            tx_bytes=tx_bytes,
            peer_count=peer_count,
        )
        session.add(check)
        await session.flush()

    @staticmethod
    async def get_health_history(
        session: "AsyncSession",
        connection_id: "UUID",
        hours: int = 24,
        limit: int = 100,
    ) -> list[Any]:
        """The checks of the last ``hours``, newest first, or ``limit`` of them spread evenly
        over that time when there are more: the newest ``limit`` alone (a check is made every
        five minutes) were 17 hours of the seven days the page asked for. Every row is a
        check as it was made, and each is as likely to be left out, so the share of healthy
        ones stays true."""
        from sqlalchemy import text

        cutoff = datetime.now(UTC) - timedelta(hours=hours)
        result = await session.execute(
            text("""
                SELECT time, is_healthy, latency_ms, status, error_message, rx_bytes, tx_bytes, peer_count
                FROM (
                    SELECT *,
                        row_number() OVER (ORDER BY time DESC) - 1 AS n,
                        count(*) OVER () AS total
                    FROM vpn.vpn_health_checks
                    WHERE connection_id = :conn_id AND time >= :cutoff
                ) AS checks
                WHERE total <= CAST(:limit AS bigint)
                    OR n = 0
                    OR n * CAST(:limit AS bigint) / total
                        > (n - 1) * CAST(:limit AS bigint) / total
                ORDER BY time DESC
            """),
            {"conn_id": connection_id, "cutoff": cutoff, "limit": limit},
        )
        return [dict(row._mapping) for row in result.fetchall()]

    # ------- Status Summary -------

    @staticmethod
    async def get_status_summary(
        session: "AsyncSession",
    ) -> dict[str, Any]:
        from sqlalchemy import func, select

        from app.models.vpn import VPNConnectionRecord

        q = select(
            func.count().label("total"),
            func.count().filter(VPNConnectionRecord.status == "connected").label("connected"),
            func.count().filter(VPNConnectionRecord.status == "disconnected").label("disconnected"),
            func.count().filter(VPNConnectionRecord.status == "error").label("errors"),
            func.sum(VPNConnectionRecord.rx_bytes).label("total_rx"),
            func.sum(VPNConnectionRecord.tx_bytes).label("total_tx"),
        ).select_from(VPNConnectionRecord)

        row = (await session.execute(q)).one()
        return {
            "total_connections": row.total,
            "connected": row.connected,
            "disconnected": row.disconnected,
            "error": row.errors,
            "tailscale_connected": False,
            "wireguard_tunnels": 0,
            "total_peers": 0,
            "total_rx_bytes": row.total_rx or 0,
            "total_tx_bytes": row.total_tx or 0,
        }

    # ------- Cleanup -------

    @staticmethod
    async def purge_old_health_checks(
        session: "AsyncSession",
        retention_days: int = 30,
    ) -> int:
        from sqlalchemy import text

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        result = await session.execute(
            text("DELETE FROM vpn.vpn_health_checks WHERE time < :cutoff"),
            {"cutoff": cutoff},
        )
        return int(result.rowcount or 0)  # type: ignore[attr-defined]
