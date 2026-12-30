# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - SNMP Trap Receiver
====================================

asyncio UDP server for SNMPv1/v2c traps.
Pure Python BER decoding — no net-snmp dependency.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import secrets
import socket
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

#: Ceiling on datagrams being processed concurrently. Each one is an asyncio
#: Task holding a parsed record and, briefly, a database session. Unbounded, a
#: burst turns straight into memory: 20,000 packets measured as 20,000 pending
#: tasks. UDP is lossy by contract, so shedding under overload is correct --
#: what is not correct is shedding silently, which is why it is counted.
_MAX_INFLIGHT = 2048


def _task_error_handler(task: asyncio.Task) -> None:  # type: ignore[type-arg]
    if task.cancelled():
        return
    exc = task.exception()
    if exc:
        logger.error("Background task failed: %s", exc, exc_info=exc)


# SNMP ASN.1 / BER type tags
_TAG_INTEGER = 0x02
_TAG_OCTET_STRING = 0x04
_TAG_NULL = 0x05
_TAG_OID = 0x06
_TAG_SEQUENCE = 0x30
_TAG_PDU_V1_TRAP = 0xA4
_TAG_PDU_INFORM = 0xA6  # a v2c trap that asks for an answer: the same fields
_TAG_PDU_V2_TRAP = 0xA7
_TAG_PDU_RESPONSE = 0xA2
# SNMP application types (RFC 2578). Before 27.01 they fell through to hex, so a
# real trap's sysUpTime read "009730" and its agent address "0afa000e" (lab CHR,
# 2026-12-10).
_TAG_IP_ADDRESS = 0x40
_TAG_UNSIGNED = frozenset({0x41, 0x42, 0x43, 0x46})  # Counter32, Gauge32, TimeTicks, Counter64

#: snmpTrapOID.0: a v2c trap's identity. snmpTrapEnterprise.0: its optional enterprise.
_SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
_SNMP_TRAP_ENTERPRISE = "1.3.6.1.6.3.1.1.4.3.0"
#: The generic traps by v1 number; v2c names them 1.3.6.1.6.3.1.1.5.<number + 1>.
_GENERIC_TRAPS = (
    "coldStart",
    "warmStart",
    "linkDown",
    "linkUp",
    "authenticationFailure",
    "egpNeighborLoss",
)
_GENERIC_TRAP_OID_PREFIX = "1.3.6.1.6.3.1.1.5."


def _decode_length(data: bytes, offset: int) -> tuple[int, int]:
    """Decode BER length field. Returns (length, new_offset)."""
    b = data[offset]
    offset += 1
    if b & 0x80:
        n = b & 0x7F
        length = int.from_bytes(data[offset : offset + n], "big")
        offset += n
    else:
        length = b
    return length, offset


def _skip_ber_field(data: bytes, offset: int) -> int:
    """
    Walk one BER TLV (tag + length + value) and return the offset AFTER
    the value. Used by the v1 trap parser to skip fields whose contents
    we don't care about (agent-addr, generic-trap, specific-trap,
    timestamp) without making assumptions about their encoded length.

    NOTE(C4): The previous implementation skipped a hardcoded 32 bytes
    which silently corrupted any v1 trap whose fields didn't sum to
    exactly that length — most real-world traps.
    """
    if offset >= len(data):
        return offset
    # tag byte
    offset += 1
    if offset >= len(data):
        return len(data)
    length, offset = _decode_length(data, offset)
    return offset + length


def _decode_oid(data: bytes, offset: int, length: int) -> str:
    """Decode BER OID."""
    end = offset + length
    first = data[offset]
    parts = [first // 40, first % 40]
    offset += 1
    value = 0
    while offset < end:
        b = data[offset]
        offset += 1
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _decode_value(data: bytes, offset: int) -> tuple[Any, int]:
    """Decode a single BER TLV value. Returns (value, new_offset)."""
    tag = data[offset]
    offset += 1
    length, offset = _decode_length(data, offset)
    raw = data[offset : offset + length]
    offset += length

    if tag == _TAG_INTEGER:
        value: Any = int.from_bytes(raw, "big", signed=True)
    elif tag in _TAG_UNSIGNED:
        value = int.from_bytes(raw, "big", signed=False)
    elif tag == _TAG_IP_ADDRESS and len(raw) == 4:
        value = str(ipaddress.IPv4Address(raw))
    elif tag == _TAG_OCTET_STRING:
        try:
            value = raw.decode("utf-8", errors="replace")
        except Exception:
            value = raw.hex()
    elif tag == _TAG_OID:
        value = _decode_oid(raw, 0, len(raw))
    elif tag == _TAG_NULL:
        value = None
    else:
        value = raw.hex()

    return value, offset


def _extract_community(data: bytes) -> bytes | None:
    """Return the raw community OCTET STRING of an SNMP v1/v2c message.

    Bytes, not str: the caller compares them with ``secrets.compare_digest``
    and throws them away. Nothing here decodes the value into anything a log
    line, an exception message or a persisted row could pick up --
    is about the community never reaching ``CollectorLog.message``, not about
    it never being read, and the note left at the skip in ``_parse_snmp_trap``
    said a configured-community check "can decode+compare here".

    ``None`` means the header did not parse as SNMP v1/v2c, which
    ``_parse_snmp_trap`` will reject anyway.
    """
    try:
        offset = 0
        if data[offset] != _TAG_SEQUENCE:
            return None
        offset += 1
        _, offset = _decode_length(data, offset)

        # Version (INTEGER)
        offset += 1  # tag
        length, offset = _decode_length(data, offset)
        offset += length

        # Community (OCTET STRING)
        if data[offset] != _TAG_OCTET_STRING:
            return None
        offset += 1
        length, offset = _decode_length(data, offset)
        community = data[offset : offset + length]
        if len(community) != length:  # truncated datagram
            return None
        return community
    except (IndexError, ValueError):
        return None


#: What is kept of the variables of one trap, in characters. A trap of a real device fits a
#: packet of 1,500 bytes. UDP carries 64 KB, and everybody in the network can send one: a
#: stream of those, each stored whole, filled the disk (E1553).
MAX_VARIABLES = 16_384


def kept_variables(variables: Any) -> tuple[dict[str, Any] | list[Any] | None, str]:
    """The variables of a trap that are stored, those that fit :data:`MAX_VARIABLES` in their
    order, and what the message says when some do not."""
    if isinstance(variables, dict):
        named = list(variables.items())
    elif isinstance(variables, list):
        named = list(enumerate(variables))
    else:
        return None, ""
    kept, room = [], MAX_VARIABLES
    for name, value in named:
        try:
            size = len(json.dumps([name, value], default=str))
        except (TypeError, ValueError, RecursionError):  # a number of thousands of digits
            continue
        if size <= room:
            kept.append((name, value))
            room -= size
    left_out = len(named) - len(kept)
    note = f", {left_out} variables not kept (too long)" if left_out else ""
    return dict(kept) if isinstance(variables, dict) else [value for _, value in kept], note


def _trap_name(trap_oid: str) -> str:
    """``linkUp`` for 1.3.6.1.6.3.1.1.5.4; any other trap OID as it is."""
    if trap_oid.startswith(_GENERIC_TRAP_OID_PREFIX):
        number = trap_oid[len(_GENERIC_TRAP_OID_PREFIX) :]
        if number.isdigit() and 1 <= int(number) <= len(_GENERIC_TRAPS):
            return _GENERIC_TRAPS[int(number) - 1]
    return trap_oid


def _parse_snmp_trap(data: bytes, source_ip: str) -> dict | None:
    """Parse SNMPv1 or v2c trap PDU.

    The row says which trap it is, as the edge agent's relayed traps already did:
    ``trap_type`` is the v2c snmpTrapOID (or ``generic:N/specific:M`` for v1), the
    message names the well-known traps (``linkDown``), and ``varbinds`` is the same
    ``{oid: value}`` map the agent sends and the Log Explorer reads. Before 27.01
    every trap said "SNMP trap from <ip>" with ``trap_type`` "v2c", and the
    varbinds were a list the page could not show (lab CHR, 2026-12-10).
    """
    try:
        offset = 0
        if data[offset] != _TAG_SEQUENCE:
            return None
        offset += 1
        _, offset = _decode_length(data, offset)

        # Version (INTEGER): 0 = v1, 1 = v2c
        offset += 1  # tag
        length, offset = _decode_length(data, offset)
        version_number = int.from_bytes(data[offset : offset + length], "big")
        offset += length

        # Community (OCTET STRING) — intentionally SKIPPED, never
        # decoded into a readable field. The community is a device credential and
        # must not land in the persisted log message (a free-text field that the
        # key-based redact_secrets cannot mask). The configured-community check
        # now happens in ``SNMPTrapReceiver._handle`` via ``_extract_community``
        # BEFORE this parser runs; it compares and discards, and nothing it
        # touches reaches the record built below.
        offset += 1  # tag
        length, offset = _decode_length(data, offset)
        offset += length  # skip the community bytes

        # PDU
        pdu_tag = data[offset]
        offset += 1
        _, offset = _decode_length(data, offset)

        varbinds: dict[str, Any] = {}
        enterprise_oid = ""
        trap_type = ""
        trap_name = ""

        if pdu_tag == _TAG_PDU_V1_TRAP:
            # Enterprise OID
            offset += 1  # tag
            length, offset = _decode_length(data, offset)
            enterprise_oid = _decode_oid(data, offset, length)
            offset += length
            # NOTE(C4): walk each TLV instead of skipping a hardcoded
            # 32 bytes. Fields are: agent-addr (NetworkAddress) +
            # generic-trap (INTEGER) + specific-trap (INTEGER) +
            # time-stamp (TimeTicks).
            offset = _skip_ber_field(data, offset)  # agent-addr
            generic, offset = _decode_value(data, offset)
            specific, offset = _decode_value(data, offset)
            offset = _skip_ber_field(data, offset)  # time-stamp
            trap_type = f"generic:{generic}/specific:{specific}"
            if isinstance(generic, int) and 0 <= generic < len(_GENERIC_TRAPS):
                trap_name = _GENERIC_TRAPS[generic]
            elif generic == 6:
                trap_name = f"enterprise-specific {specific}"
        elif pdu_tag in (_TAG_PDU_V2_TRAP, _TAG_PDU_INFORM):
            # v2c PDU prefix: request-id INTEGER, error-status INTEGER,
            # error-index INTEGER (all to be skipped before the varbind
            # list).
            for _ in range(3):
                offset = _skip_ber_field(data, offset)
                if offset >= len(data):
                    break

        # VarBindList (SEQUENCE)
        if offset < len(data) and data[offset] == _TAG_SEQUENCE:
            offset += 1
            _, offset = _decode_length(data, offset)
            while offset < len(data):
                # VarBind SEQUENCE
                if data[offset] != _TAG_SEQUENCE:
                    break
                offset += 1
                _, offset = _decode_length(data, offset)
                # OID
                offset += 1  # tag
                oid_len, offset = _decode_length(data, offset)
                oid = _decode_oid(data, offset, oid_len)
                offset += oid_len
                # Value
                val, offset = _decode_value(data, offset)
                varbinds[oid] = val

        if pdu_tag in (_TAG_PDU_V2_TRAP, _TAG_PDU_INFORM):
            trap_oid = varbinds.get(_SNMP_TRAP_OID)
            if isinstance(trap_oid, str) and trap_oid:
                trap_type = trap_oid
                trap_name = _trap_name(trap_oid)
            enterprise = varbinds.get(_SNMP_TRAP_ENTERPRISE)
            if isinstance(enterprise, str) and enterprise:
                enterprise_oid = enterprise

        kept, note = kept_variables(varbinds)
        version = "v1" if version_number == 0 else "v2c"
        what = f"{version} trap {trap_name}" if trap_name else f"{version} trap"
        return {
            "source_type": "snmp_trap",
            "source_ip": source_ip,
            "enterprise_oid": enterprise_oid[:200] or None,
            # the column is String(50); the agent path clips the same way
            "trap_type": trap_type[:50] or None,
            "varbinds": kept,
            # the community is redacted (and not decoded above) — it
            # is a device credential and this message is returned by /collector/logs
            # + /logs/{id} to any collector.logs.read holder (operator/site_admin).
            "message": f"SNMP {what} from {source_ip} (community=<redacted>){note}",
            "timestamp": datetime.now(UTC),
        }
    except Exception as exc:
        logger.debug("Failed to parse SNMP trap from %s: %s", source_ip, exc)
        return None


def _inform_answer(data: bytes) -> bytes | None:
    """What the sender of an inform waits for: its own message with the PDU's type changed
    to Response (RFC 3416, 4.2.7). None for a trap, which nobody answers."""
    try:
        _, offset = _decode_length(data, 1)
        offset = _skip_ber_field(data, offset)  # version
        offset = _skip_ber_field(data, offset)  # community
        if data[offset] != _TAG_PDU_INFORM:
            return None
    except IndexError:
        return None
    return data[:offset] + bytes([_TAG_PDU_RESPONSE]) + data[offset + 1 :]


class _SNMPProtocol(asyncio.DatagramProtocol):
    def __init__(self, receiver: SNMPTrapReceiver) -> None:
        self._receiver = receiver
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        source_ip = addr[0]
        # Admission BEFORE the task exists -- same reasoning as syslog, and it
        # matters more here: BER decoding an unauthorised packet is strictly
        # more expensive than discarding it, and the existing note on _handle
        # already said the allowlist runs first "so an unauthorised source never
        # consumes CPU on BER decoding". It did, one Task's worth, per packet.
        if not self._receiver.admit(source_ip):
            return
        task = asyncio.create_task(self._handle(data, addr))
        task.add_done_callback(_task_error_handler)
        task.add_done_callback(self._receiver.release)

    async def _handle(self, data: bytes, addr: tuple[str, int]) -> None:
        """Answer an inform once it is stored; without an answer its sender repeats it, and
        each repeat was stored as one more trap (E1195)."""
        if not await self._receiver._handle(data, addr[0]):
            return
        answer = _inform_answer(data)
        if answer and self._transport and not self._transport.is_closing():
            self._transport.sendto(answer, addr)

    def error_received(self, exc: Exception) -> None:
        logger.warning("SNMP UDP error: %s", exc)


class SNMPTrapReceiver:
    """asyncio UDP server for SNMP v1/v2c traps."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 162,
        session_factory: Callable[[], AsyncSession] | None = None,
        resolver: Any = None,
        publisher: Any = None,
        max_inflight: int = _MAX_INFLIGHT,
        allowlist: list[ipaddress._BaseNetwork] | None = None,
        community: str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self._session_factory = session_factory
        self._resolver = resolver
        # The community string an accepted trap must carry. CollectorManager
        # read this out of CollectorConfig and passed it to _start_snmp, which
        # declared the parameter and then never used it -- there was no
        # ``community`` argument on this constructor for it to reach. So the
        # editable "Community" box on the Observability page changed nothing:
        # every trap from any address inside the CIDR allowlist was accepted
        # whatever community it carried. Empty/None keeps that behaviour, and
        # is the explicit way to say "accept any community".
        self._community: bytes | None = (
            community.encode("utf-8", "surrogateescape") if community else None
        )
        # None disables publishing entirely, which is what the unit
        # tests and any embedded use want; the manager supplies one.
        self._publisher = publisher
        self._inflight = 0
        self._max_inflight = max_inflight
        self._dropped_overload = 0
        self._kind = "snmp_trap"
        self._allowlist = allowlist or []
        self._transport: asyncio.DatagramTransport | None = None
        # NOTE(C3): count packets rejected by allowlist for /status.
        self._rejected_packets: int = 0
        # Counted separately from the allowlist rejects, and surfaced on
        # /collector/status: "traps arriving but every one has the wrong
        # community" and "no traps arriving" are the same silence otherwise,
        # and the first is a one-line config fix on the device.
        self._rejected_community: int = 0
        # NOTE(C2): count rows dropped because source IP couldn't be
        # mapped to a known device → org.
        self._dropped_unknown_source: int = 0
        # Rows dropped because devices of several sites have the source IP.
        self._dropped_ambiguous_source: int = 0
        # Rows dropped because the database did not say whose the source IP is.
        self._dropped_lookup_failed: int = 0

    def admit(self, source_ip: str) -> bool:
        """Whether this datagram is worth spending a task on.

        Two cheap synchronous checks, both of which used to happen INSIDE the
        task -- so a flood cost one Task per packet before anything had decided
        the packet was even wanted. Measured: a 20,000-packet burst created
        20,000 pending tasks.

        The allowlist first. UDP source addresses are trivially spoofable and
        the port is open to anyone who can route to it, so the rejected case is
        the one under an attacker's control and must be the cheapest.

        Then a ceiling on work in flight. Dropping datagrams under overload is
        the correct behaviour for UDP -- syslog is lossy by design and the
        alternative is exhausting memory -- but it is counted, because a
        collector quietly discarding half a fleet's logs looks exactly like a
        fleet that went quiet.
        """
        from app.modules.collector.services.manager import ip_allowed

        if not ip_allowed(source_ip, self._allowlist):
            self._rejected_packets += 1
            return False

        if self._inflight >= self._max_inflight:
            self._dropped_overload += 1
            if self._dropped_overload % 1000 == 1:
                logger.warning(
                    "collector.%s.overload dropped=%d inflight=%d/%d",
                    self._kind,
                    self._dropped_overload,
                    self._inflight,
                    self._max_inflight,
                )
            return False

        self._inflight += 1
        return True

    def release(self, _task: object = None) -> None:
        self._inflight -= 1

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _SNMPProtocol(self),
            local_addr=(self.host, self.port),
            reuse_port=hasattr(socket, "SO_REUSEPORT"),  # seamless rebind on reload
        )
        self._transport = transport  # type: ignore[assignment]
        logger.info("SNMP trap receiver listening on %s:%s/udp", self.host, self.port)

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()
            self._transport = None

    async def _handle(self, data: bytes, source_ip: str) -> bool:
        """Store one trap or inform. False when it was refused, dropped or not stored."""
        # NOTE(C3): allowlist check happens BEFORE parsing — never let
        # an unauthorised source consume CPU on BER decoding.
        from app.modules.collector.services.manager import ip_allowed

        if not ip_allowed(source_ip, self._allowlist):
            self._rejected_packets += 1
            logger.info(
                "collector.snmp_trap.rejected source_ip=%s reason=allowlist",
                source_ip,
            )
            return False

        # Community check before the full BER walk, for the same reason the
        # allowlist runs first: rejecting is the attacker-controlled path and
        # must be the cheapest. compare_digest, because a naive == over a
        # shared secret leaks its prefix through timing to anyone who can send
        # UDP to this port. The value itself is never logged or stored.
        if self._community is not None:
            offered = _extract_community(data)
            if offered is None or not secrets.compare_digest(offered, self._community):
                self._rejected_community += 1
                logger.info(
                    "collector.snmp_trap.rejected source_ip=%s reason=community",
                    source_ip,
                )
                return False

        parsed = _parse_snmp_trap(data, source_ip)
        if not parsed:
            return False
        # An OCTET STRING may hold a zero byte (a C string, a DateAndTime), and PostgreSQL
        # refuses the whole trap for it.
        from app.services.discovered_hosts import plain_from_agent

        parsed = plain_from_agent(parsed)

        # NOTE(C2): resolve source IP → (org_id, device_id). Drop the
        # row if we can't map it — otherwise we'd leak cross-tenant
        # data into the global bucket.
        if self._resolver is not None:
            resolved = await self._resolver.resolve(source_ip)
            if resolved is None:
                if source_ip in getattr(self._resolver, "ambiguous", ()):
                    self._dropped_ambiguous_source += 1
                elif source_ip in getattr(self._resolver, "unanswered", ()):
                    self._dropped_lookup_failed += 1
                else:
                    self._dropped_unknown_source += 1
                logger.info(
                    "collector.snmp_trap.dropped source_ip=%s reason=unknown_source",
                    source_ip,
                )
                return False
            parsed["organization_id"], parsed["device_id"] = resolved

        # NOTE(C1): persistence is gated on session_factory being set
        # — historically this guard was always-False because the
        # singleton was constructed with session_factory=None.
        stored = True
        if self._session_factory is not None:
            try:
                from app.modules.collector.models import CollectorLog

                async with self._session_factory() as db:
                    db.add(CollectorLog(**parsed))
                    await db.commit()
            except Exception as exc:
                logger.warning("Failed to persist SNMP trap: %s", exc)
                stored = False

        # Onto the event bus after the commit, same contract as syslog: the
        # stored trap is the product, publishing is best-effort on top of it.
        if self._publisher is not None:
            await self._publisher.publish("snmp_trap", parsed)
        return stored
