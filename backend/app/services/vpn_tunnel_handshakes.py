# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A site-to-site WireGuard tunnel's health, from its gateways' own handshake reads.

``vpn.check_tunnel_health`` pinged a config's ``health_check_ip`` or ``endpoint``. Generate
keys stores the far side as ``peer_endpoint`` (host:port), so a keyed WireGuard tunnel was
never checked: the lab tunnel between OPNsense and the CHR (2026-12-09) got no health row in
its ten minutes up. A ping of the far endpoint would only prove the underlay anyway.

Each gateway reports when it last completed a handshake with each WireGuard peer. A side's
peer is the far side's public key (``config_<side>.peer_public_key``); a handshake younger
than a WireGuard session (180 s) means the tunnel is up. One read per box a cycle, through
the box's slot and breaker, with no database transaction open while a box is contacted.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, replace
from typing import Any, Final, Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import selectinload

logger = logging.getLogger(__name__)

#: A WireGuard session (REJECT_AFTER_TIME): a peer that handshook within it is up.
WG_SESSION_SECONDS = 180
_READ_TIMEOUT = 20.0
_PARALLEL_READS = 4
_SLOT_WAIT = 15.0
_HOLDER = "tunnel health"


@dataclass(frozen=True)
class HandshakeVerdict:
    """A keyed WireGuard tunnel's health, read on its gateways."""

    healthy: bool
    message: str | None
    rx_bytes: int = 0
    tx_bytes: int = 0
    #: The tunnel's status and push time when its gateways were planned for reading:
    #: the health check writes the verdict only on a tunnel still in that state.
    observed: tuple[str, Any] | None = None


@dataclass(frozen=True)
class _Side:
    tunnel_id: UUID
    box: str
    peer_public_key: str
    gateway: str
    observed: tuple[str, Any] | None = None


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


#: How the tunnel health task judges a tunnel, shown in its reply (SORT row 102).
HEALTH_BY_HANDSHAKE: Final = "handshake"
HEALTH_BY_PING: Final = "ping"
HEALTH_NOT_CHECKED: Final = "not_checked"
HealthCheckWay = Literal["handshake", "ping", "not_checked"]
#: The tunnel statuses the health task checks.
CHECKED_STATUSES = ("active", "error")


def _keyed_sides(tunnel: Any) -> list[tuple[Any, str]]:
    """Each side's gateway and the WireGuard peer key it holds, for the sides that
    have both: a handshake read judges the tunnel."""
    keyed: list[tuple[Any, str]] = []
    for gw_id, config in (
        (tunnel.gateway_a_device_id, tunnel.config_a),
        (tunnel.gateway_b_device_id, tunnel.config_b),
    ):
        key = str((config or {}).get("peer_public_key") or "").strip()
        if gw_id and key:
            keyed.append((gw_id, key))
    return keyed


def tunnel_ping_target(tunnel: Any) -> tuple[str | None, str | None]:
    """The address the health task pings for a tunnel no handshake judges, or None
    with why it is not pinged. Its peer endpoint is not one: the far gateway's public
    address answering says nothing of the tunnel. An address no far side has (loopback,
    link-local and cloud metadata, multicast, reserved, unspecified) is not pinged: its
    answer made the check a probe of the server's own network."""
    import ipaddress

    from app.core.security_utils import is_ssrf_blocked_ip

    config_a = tunnel.config_a or {}
    config_b = tunnel.config_b or {}
    address = (
        config_a.get("health_check_ip")
        or config_b.get("health_check_ip")
        or config_a.get("endpoint")
        or config_b.get("endpoint")
    )
    if not address:
        why = "it has no health check address to ping, and no WireGuard key to read a handshake"
        return None, why
    text = str(address).strip()
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return None, "its health check address is a name, not an IP address"
    if is_ssrf_blocked_ip(text):
        return None, (
            "its health check address is loopback, link-local, multicast, reserved or "
            "unspecified, which no far side has"
        )
    return text, None


def tunnel_health_check(tunnel: Any) -> tuple[HealthCheckWay, str | None]:
    """How the health task judges ``tunnel``: by its gateways' WireGuard handshake, by
    a ping of its health check address, or not at all, with why. A tunnel with only a
    peer endpoint showed no result and no reason (SORT row 102)."""
    if tunnel.status not in CHECKED_STATUSES:
        return HEALTH_NOT_CHECKED, f"Not checked while the tunnel is {tunnel.status}."
    if _keyed_sides(tunnel):
        return HEALTH_BY_HANDSHAKE, None
    target, why = tunnel_ping_target(tunnel)
    if target is None:
        return HEALTH_NOT_CHECKED, f"Not checked: {why}."
    return HEALTH_BY_PING, None


async def _plan(session: Any) -> tuple[dict[str, tuple[str, Any]], list[_Side]]:
    """The keyed WireGuard sides to look up, and one adapter per box (no device I/O)."""
    from app.core.device_slot import controller_slot_key
    from app.models.devices import Device
    from app.models.vpn import SiteToSiteTunnel
    from app.modules.poll_gate import orgs_with_module_disabled
    from app.services.vpn_orchestration import VPNOrchestrationService

    tunnels = (
        (
            await session.execute(
                select(SiteToSiteTunnel).where(
                    SiteToSiteTunnel.status.in_(["active", "error"]),
                    SiteToSiteTunnel.organization_id.isnot(None),
                )
            )
        )
        .scalars()
        .all()
    )
    keyed: list[tuple[Any, UUID, str]] = [
        (tunnel, gw_id, key) for tunnel in tunnels for gw_id, key in _keyed_sides(tunnel)
    ]
    if not keyed:
        return {}, []

    devices = {
        dev.id: dev
        for dev in (
            await session.execute(
                select(Device)
                .options(selectinload(Device.controller))
                .where(
                    Device.id.in_({gw_id for _, gw_id, _ in keyed}),
                    Device.deleted_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    }
    # A gateway's own device is the Firewall module's: disabling it stops its polling.
    firewall_off = await orgs_with_module_disabled(
        session, "firewall", {tunnel.organization_id for tunnel, _, _ in keyed}
    )
    svc = VPNOrchestrationService(session)
    boxes: dict[str, tuple[str, Any]] = {}
    sides: list[_Side] = []
    for tunnel, gw_id, key in keyed:
        device = devices.get(gw_id)
        if device is None:
            continue
        if device.controller is None and tunnel.organization_id in firewall_off:
            continue
        ctrl = await svc.side_controller(device, tunnel.organization_id)
        if ctrl is None:
            continue
        box = str(ctrl.id)
        if box not in boxes:
            try:
                boxes[box] = (controller_slot_key(ctrl), svc._gateway_adapter(device, ctrl))
            except Exception as exc:  # noqa: BLE001 - one bad row must not stop the rest
                logger.warning("Tunnel health: no adapter for %s: %s", device.name, exc)
                continue
        sides.append(
            _Side(
                tunnel.id,
                box,
                key,
                str(device.name or "the gateway"),
                (tunnel.status, tunnel.provisioned_at),
            )
        )
    return boxes, sides


async def _read_box(box: str, slot_key: str, adapter: Any) -> list[dict[str, Any]] | None:
    """The box's WireGuard handshake rows; None when it was not read (busy, cooling
    down, unreachable, or the read is not supported)."""
    if getattr(adapter, "shows_wireguard_handshakes", True) is False:
        return None
    from app.adapters.base import AdapterResult
    from app.core.device_breaker import controller_breaker, controller_key
    from app.core.device_poll import device_poll

    async def _read() -> Any:
        async with adapter:
            return await adapter.get_wireguard_handshakes()

    async with device_poll(
        slot_key=slot_key,
        breaker=controller_breaker,
        breaker_key=controller_key(box),
        holder=_HOLDER,
        # Every 5 minutes at :00, the tick the firewall health poll (every minute) takes
        # the same box: without a wait the 06:35 run on the lab found it busy and
        # skipped (2026-12-10). That poll holds a box for seconds.
        wait=_SLOT_WAIT,
    ) as turn:
        if turn.skipped:
            return None
        try:
            result = await asyncio.wait_for(_read(), timeout=_READ_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 - an unreachable box is a failed read
            turn.failed(exc)
            return None
        if isinstance(result, AdapterResult):
            if not result.success:
                if result.error_code in {"NOT_SUPPORTED", "NOT_IMPLEMENTED"}:
                    turn.no_verdict()
                else:
                    turn.failed(result.error or "read failed")
                return None
            result = result.data
    rows = result.get("handshakes") if isinstance(result, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def _side_verdict(side: _Side, rows: list[dict[str, Any]], now: float) -> HandshakeVerdict:
    row = next((r for r in rows if str(r.get("public_key") or "") == side.peer_public_key), None)
    if row is None:
        return HandshakeVerdict(False, f"{side.gateway} has no WireGuard peer for this tunnel")
    handshake = _int(row.get("latest_handshake"))
    rx, tx = _int(row.get("transfer_rx")), _int(row.get("transfer_tx"))
    if handshake > 0 and now - handshake < WG_SESSION_SECONDS:
        return HandshakeVerdict(True, None, rx, tx)
    if handshake > 0:
        minutes = max(1, int(now - handshake) // 60)
        return HandshakeVerdict(
            False,
            f"No WireGuard handshake for {minutes} min (read on {side.gateway})",
            rx,
            tx,
        )
    return HandshakeVerdict(False, f"No WireGuard handshake yet (read on {side.gateway})", rx, tx)


def verdicts(
    sides: list[_Side],
    reads: dict[str, list[dict[str, Any]] | None],
    now: float,
    read_at: dict[str, float] | None = None,
) -> dict[UUID, HandshakeVerdict]:
    """One verdict per tunnel with at least one side read: up when either gateway saw a
    live handshake. A box that was not read (None) gives none, so its tunnel keeps its
    status; one without any peer has none for this tunnel either (E1387). ``read_at`` is
    when each box answered, ``now`` for the rest."""
    by_tunnel: dict[UUID, list[HandshakeVerdict]] = {}
    observed: dict[UUID, tuple[str, Any] | None] = {}
    for side in sides:
        rows = reads.get(side.box)
        if rows is not None:
            at = (read_at or {}).get(side.box, now)
            by_tunnel.setdefault(side.tunnel_id, []).append(_side_verdict(side, rows, at))
            observed.setdefault(side.tunnel_id, side.observed)
    out: dict[UUID, HandshakeVerdict] = {}
    for tunnel_id, found in by_tunnel.items():
        live = [v for v in found if v.healthy]
        out[tunnel_id] = replace(live[0] if live else found[0], observed=observed[tunnel_id])
    return out


async def tunnel_handshake_verdicts(session_factory: Any) -> dict[UUID, HandshakeVerdict]:
    """Read every keyed WireGuard tunnel's gateways once; see the module docstring."""
    async with session_factory() as session:
        boxes, sides = await _plan(session)
    # The session is closed: no transaction is open while a box is contacted.
    if not sides:
        return {}
    sem = asyncio.Semaphore(_PARALLEL_READS)
    # The age of a handshake counts from its own read: a live one was minutes old by the
    # time the last of several slow boxes had answered (E1387).
    read_at: dict[str, float] = {}

    async def _one(box: str, slot_key: str, adapter: Any) -> tuple[str, Any]:
        async with sem:
            rows = await _read_box(box, slot_key, adapter)
            read_at[box] = time.time()
            return box, rows

    reads = dict(
        await asyncio.gather(*(_one(box, key, adapter) for box, (key, adapter) in boxes.items()))
    )
    return verdicts(sides, reads, time.time(), read_at)
