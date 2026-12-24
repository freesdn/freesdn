# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Syslog Receiver
================================

asyncio UDP server for syslog (RFC 3164 + RFC 5424).
Parses incoming messages, correlates to devices, and persists to DB.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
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


# Syslog facility/severity tables
FACILITY_NAMES = {
    0: "kern",
    1: "user",
    2: "mail",
    3: "daemon",
    4: "auth",
    5: "syslog",
    6: "lpr",
    7: "news",
    8: "uucp",
    9: "cron",
    16: "local0",
    17: "local1",
    18: "local2",
    19: "local3",
    20: "local4",
    21: "local5",
    22: "local6",
    23: "local7",
}
SEVERITY_NAMES = {
    0: "emergency",
    1: "alert",
    2: "critical",
    3: "error",
    4: "warning",
    5: "notice",
    6: "informational",
    7: "debug",
}

# Hard cap on the bytes handed to the parsers. RFC 3164 sets 1024 as the
# maximum a relay must handle and RFC 5426 puts the practical UDP ceiling at
# 2048; 8 KB is generous for both while keeping the regexes bounded. A UDP
# datagram can carry 65507 bytes, and nothing capped it before.
_MAX_PARSE_BYTES = 8192

# RFC 3164 pattern.
#
# The quantifiers are BOUNDED, and that is load-bearing rather than tidiness.
# The unbounded form --
#     (?P<timestamp>...)?\s*(?P<hostname>\S+)?\s+(?P<tag>[^:]+):
# -- has three overlapping variable-length runs competing for the same
# characters: \s* against \s+ over a run of spaces, and \S+ against [^:]+ over
# the non-space tail. On input shaped like "<13>" + " "*n + "A"*n, which never
# contains the colon the tag needs, the engine explores every split of both
# runs before failing. Measured on the shipped pattern: 0.0023s at 204 bytes,
# 0.018s at 404, 0.145s at 804 -- a clean cubic, x8 per doubling. A single
# 4 KB datagram takes ~20 SECONDS.
#
# _process runs inline on the event loop (see datagram_received), so that is
# not one slow packet: it is the whole collector -- every other syslog source,
# every NetFlow packet, every HTTP request served by the same worker -- stalled
# for twenty seconds by one unauthenticated UDP datagram from any allowlisted
# source. The allowlist is the only thing standing in front of it.
#
# The bounds below are at or above the real protocol limits, so they cost nothing on
# valid input: RFC 3164 caps TAG at 32 characters, and a hostname at 255. Bounding
# the runs removes the combinatorial explosion at its source.
#
# The parts are told apart by what they may hold, so a line is never cut in its text
# (E1151). The tag used to be "anything up to the next colon", spaces included, and a
# line without a tag was cut at the first colon of its text or of its timestamp:
# "assigned 10.0.0.5 for AA" was the program of a DHCP lease, "Dec" the hostname.
#
# - A tag is one word with a colon and then a space or the end. The colon of an
#   address, a MAC or a number ("3:") ends no tag.
# - A hostname is one word that does not end in a colon: pfSense sends none, and its
#   program follows the timestamp. A UniFi access point names itself with a colon,
#   "788a20aabbcc,UAP-AC-Pro-6.6.77:"; the comma tells it from a program.
# - Whatever is left is the message, line breaks included.
# - Without a timestamp a first word is a hostname only in front of a tag, and only if
#   it looks like one ("firewall,info input: ..." has none). Without a timestamp and a
#   tag this is no RFC 3164 line, and ``_parse_priority`` keeps the text whole.
_RFC3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>[ \t]{0,64}"
    # "Oct 11 22:14:15", with a year or fractions as some devices write it, or ISO 8601
    # as rsyslog and RouterOS can.
    r"(?:(?P<timestamp>"
    r"\w{3}[ \t]{1,4}\d{1,2}[ \t]{1,4}(?:\d{4}[ \t]{1,4})?\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,9})?"
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?"
    r"):?[ \t]{1,64})?"
    r"(?:(?(timestamp)(?:(?=[^\s:,]{1,64},[^\s:]{1,190}:[ \t])(?P<colon>))?)"
    r"(?P<hostname>(?(timestamp)\S{0,254}[^\s:]|[\w.-]{1,255}))(?(colon):)[ \t]{1,64})?"
    r"(?:(?!\d{1,100}:)(?P<tag>[^\s:]{1,100}):(?=\s|$)[ \t]{0,64})?"
    r"(?(timestamp)|(?(tag)|(?!)))"
    r"(?P<message>.*)",
    re.DOTALL,
)

# What every syslog line starts with, whatever its format is after that.
_PRIORITY = re.compile(r"^<(?P<pri>\d{1,3})>[ \t]{0,64}(?P<message>\S.*)", re.DOTALL)

# RFC 5424 pattern
_RFC5424 = re.compile(
    r"^<(?P<pri>\d+)>(?P<version>\d+)\s+"
    r"(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<appname>\S+)\s+"
    r"(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s+"
    r"(?P<sd>-|\[.*?\])\s*"
    r"(?P<message>.*)$",
    re.DOTALL,
)


class _SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, receiver: SyslogReceiver) -> None:
        self._receiver = receiver
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        source_ip = addr[0]
        try:
            # Admission BEFORE the task exists. The allowlist used to be checked
            # inside _process, so an unauthorised flood -- and UDP source
            # addresses are trivially spoofable -- still bought a Task per
            # packet. The check is a pure function of the source IP, so there is
            # no reason for it to cost a task.
            if not self._receiver.admit(source_ip):
                return
            # Truncate BEFORE decoding/parsing. Without this the parsers see
            # the full datagram (up to 65507 bytes).
            line = data[:_MAX_PARSE_BYTES].decode("utf-8", errors="replace").strip()
            task = asyncio.create_task(self._receiver._process(line, source_ip))
            task.add_done_callback(_task_error_handler)
            task.add_done_callback(self._receiver.release)
        except Exception as exc:
            logger.debug("Syslog datagram error from %s: %s", source_ip, exc)

    def error_received(self, exc: Exception) -> None:
        logger.warning("Syslog UDP error: %s", exc)


class SyslogReceiver:
    """asyncio UDP server for syslog (RFC 3164 + RFC 5424)."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 514,
        session_factory: Callable[[], AsyncSession] | None = None,
        resolver: Any = None,
        publisher: Any = None,
        max_inflight: int = _MAX_INFLIGHT,
        allowlist: list[ipaddress._BaseNetwork] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self._session_factory = session_factory
        self._resolver = resolver
        # None disables publishing entirely, which is what the unit
        # tests and any embedded use want; the manager supplies one.
        self._publisher = publisher
        self._inflight = 0
        self._max_inflight = max_inflight
        self._dropped_overload = 0
        self._kind = "syslog"
        self._allowlist = allowlist or []
        self._transport: asyncio.DatagramTransport | None = None
        # NOTE(C3): packets dropped by source-IP allowlist.
        self._rejected_packets: int = 0
        # NOTE(C2): rows dropped because source IP could not be mapped
        # to a known device → org.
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
            lambda: _SyslogProtocol(self),
            local_addr=(self.host, self.port),
            # SO_REUSEPORT lets a config reload rebind the same port while the
            # previous socket is still closing (asyncio defers the close one loop
            # tick), avoiding an EADDRINUSE race. No-op where unsupported (Windows).
            reuse_port=hasattr(socket, "SO_REUSEPORT"),
        )
        self._transport = transport  # type: ignore[assignment]
        logger.info("Syslog receiver listening on %s:%s/udp", self.host, self.port)

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()
            self._transport = None

    def _parse_rfc3164(self, line: str) -> dict | None:
        m = _RFC3164.match(line)
        if not m:
            return None
        pri = int(m.group("pri"))
        facility = pri >> 3
        severity = pri & 0x07
        return {
            "source_type": "syslog",
            "facility": FACILITY_NAMES.get(facility, str(facility)),
            "severity": SEVERITY_NAMES.get(severity, str(severity)),
            "hostname": m.group("hostname") or "",
            "app_name": (m.group("tag") or "").strip(),
            "message": m.group("message"),
        }

    def _parse_rfc5424(self, line: str) -> dict | None:
        m = _RFC5424.match(line)
        if not m:
            return None
        pri = int(m.group("pri"))
        facility = pri >> 3
        severity = pri & 0x07
        return {
            "source_type": "syslog",
            "facility": FACILITY_NAMES.get(facility, str(facility)),
            "severity": SEVERITY_NAMES.get(severity, str(severity)),
            # Cut to what a log row holds: a longer name lost the whole line (E1195).
            "hostname": m.group("hostname")[:255] if m.group("hostname") != "-" else "",
            "app_name": m.group("appname")[:100] if m.group("appname") != "-" else "",
            "message": m.group("message"),
        }

    def _parse_priority(self, line: str) -> dict[str, Any] | None:
        """A line of neither format that starts with a priority: its severity, and the
        rest as it came. The priority was thrown away with the format (E1151), so the
        line was missing from every severity filter, and an unread severity passes the
        event publisher's floor: chatter of such a device reached the automation rules."""
        m = _PRIORITY.match(line)
        if not m:
            return None
        pri = int(m.group("pri"))
        facility = pri >> 3
        severity = pri & 0x07
        return {
            "source_type": "syslog",
            "facility": FACILITY_NAMES.get(facility, str(facility)),
            "severity": SEVERITY_NAMES.get(severity, str(severity)),
            "hostname": None,
            "app_name": None,
            "message": m.group("message"),
        }

    async def _process(self, line: str, source_ip: str) -> None:
        # NOTE(C3): allowlist enforced BEFORE regex parsing.
        from app.modules.collector.services.manager import ip_allowed

        if not ip_allowed(source_ip, self._allowlist):
            self._rejected_packets += 1
            logger.info(
                "collector.syslog.rejected source_ip=%s reason=allowlist",
                source_ip,
            )
            return

        # PostgreSQL stores no zero byte, and some senders end every line with one: not one
        # of their lines was kept.
        from app.services.discovered_hosts import plain_from_agent

        line = plain_from_agent(line).strip()
        parsed = (
            self._parse_rfc5424(line) or self._parse_rfc3164(line) or self._parse_priority(line)
        )
        if not parsed:
            parsed = {
                "source_type": "syslog",
                "facility": None,
                "severity": None,
                "hostname": None,
                "app_name": None,
                "message": line,
            }

        parsed["source_ip"] = source_ip
        parsed["timestamp"] = datetime.now(UTC)
        parsed["raw_data"] = line[:2000] if len(line) > 2000 else line

        # NOTE(C2): tag with organization_id + device_id from the
        # source-IP resolver; drop if unknown to avoid a global bucket
        # of un-tenanted rows.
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
                    "collector.syslog.dropped source_ip=%s reason=unknown_source",
                    source_ip,
                )
                return
            parsed["organization_id"], parsed["device_id"] = resolved

        # NOTE(C1): session_factory was historically None on the
        # singleton, making this branch dead code.
        if self._session_factory is not None:
            try:
                from app.modules.collector.models import CollectorLog

                async with self._session_factory() as db:
                    db.add(CollectorLog(**parsed))
                    await db.commit()
            except Exception as exc:
                logger.warning("Failed to persist syslog: %s", exc)

        # Onto the event bus, so an automation rule can act on this. Strictly
        # after the commit: the stored log is the product, and a bus problem
        # must never cost it. Publishing is gated by severity and rate inside
        # the publisher -- see collector/services/events.py for why.
        if self._publisher is not None:
            await self._publisher.publish("syslog", parsed)
