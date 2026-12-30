# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Remote Agent Service
====================================

Server-side infrastructure for managing remote site agents.
Remote agents enable network management at sites not directly accessible
from the FreeSDN server.

Features:
- WebSocket-based agent communication
- Network scanning at remote sites
- Device control proxying
- Health monitoring and heartbeat
- Credential caching at agent level
- Command queue with prioritization

Architecture:
    FreeSDN Server <--WebSocket--> Remote Agent <---> Local Devices

Ported from FreeSDN v1 with async/await improvements for v2.
"""

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import secrets
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING, Any, cast
from uuid import UUID, uuid4

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.url_secrets import reply_text
from app.services.release_signing import parse_agent_version

if TYPE_CHECKING:
    from app.models.agents import AgentHeartbeat, AgentTask, RemoteAgent

logger = logging.getLogger(__name__)

#: Hosts of one scan report that are kept, as the HTTP route takes them.
_MAX_HOSTS = 5000


# =============================================================================
# Enums
# =============================================================================


class AgentStatus(StrEnum):
    """Agent connection status."""

    ONLINE = "online"
    OFFLINE = "offline"
    CONNECTING = "connecting"
    ERROR = "error"
    MAINTENANCE = "maintenance"


class AgentCommandType(StrEnum):
    """Commands that can be sent to agents."""

    # Discovery
    SCAN_NETWORK = "scan_network"
    FINGERPRINT_DEVICE = "fingerprint_device"
    PROBE_API = "probe_api"

    # Device Control
    EXECUTE_ACTION = "execute_action"
    PUSH_CONFIG = "push_config"
    BACKUP_CONFIG = "backup_config"
    PROXY_HTTP = "proxy_http"  # edge bridge: agent proxies an HTTP request to a LAN device

    # Agent Management
    UPDATE_CREDENTIALS = "update_credentials"
    UPDATE_SCHEDULE = "update_schedule"  # backend pushes new scan schedule set
    REPORT_STATUS = "report_status"
    GET_HEALTH = "get_health"
    RESTART = "restart"
    UPDATE_AGENT = "update_agent"

    # Monitoring
    COLLECT_METRICS = "collect_metrics"
    GET_DEVICE_STATUS = "get_device_status"


#: Agent task types that change a device. They are refused while read-only mode
#: is on, when the task is asked for and again when it is handed to the agent.
DEVICE_WRITE_TASK_TYPES: frozenset[str] = frozenset(
    {AgentCommandType.EXECUTE_ACTION.value, AgentCommandType.PUSH_CONFIG.value}
)
#: ``task_data`` key naming the user who asked for a task, so a task handed out
#: later (scheduled, or queued for an offline agent) is re-authorized then.
REQUESTED_BY_KEY = "_requested_by"

#: Up to this version an agent ends every command after ten minutes, and a scan ended that
#: way reports no host at all. A full scan of more than a small network needs longer.
_LAST_AGENT_WITHOUT_LONG_SCANS = parse_agent_version("1.0.4")


def log_agent_update(agent_id: str | None, news: dict[str, Any]) -> None:
    """What an agent says of its own update: refused, failed or restarting. No command
    asked for it, so the log is where it can be seen."""
    logger.log(
        logging.INFO if news.get("success") else logging.WARNING,
        "Agent %s, update to %.60r: %.200r",
        agent_id,
        news.get("version"),
        news.get("detail"),
    )


def scan_for_agent(agent: "RemoteAgent", scan_type: str) -> tuple[str, str | None]:
    """The scan type to send to ``agent``, and what to tell the user when it is not the one
    they asked for."""
    if (
        scan_type != "full"
        or parse_agent_version(agent.version or "") > _LAST_AGENT_WITHOUT_LONG_SCANS
    ):
        return scan_type, None
    return "quick", (
        f"Agent version {agent.version or 'unknown'} may lose all it found in a full scan, "
        "so this is a quick scan. Update the agent to run full scans."
    )


async def record_device_task_handout(
    db: AsyncSession, task: Any, agent: Any, actor_id: Any, channel: str
) -> None:
    """Write the audit row for a device change about to be handed to an edge agent.

    Who asked, which agent, which task and type, and how it is delivered
    (``websocket`` or ``poll``); never the payload. Written BEFORE the task
    leaves and strict: it raises when the row cannot be written, so the caller
    withholds the task. The caller commits.
    """
    from app.services.audit import AuditAction, AuditService

    await AuditService(db=db).log(
        action=AuditAction.UPDATE,
        resource_type="agent",
        resource_id=agent.id,
        resource_name=agent.name,
        organization_id=agent.organization_id,
        site_id=agent.site_id,
        actor_id=actor_id,
        extra_metadata={
            "action": "agent_device_task_dispatched",
            "task_id": str(task.id),
            "task_type": str(task.task_type),
            "channel": channel,
        },
        strict=True,
    )


class AgentReportType(StrEnum):
    """Reports sent from agent to server."""

    HEARTBEAT = "heartbeat"
    SCAN_RESULT = "scan_result"
    SCAN_PROGRESS = "scan_progress"
    ACTION_RESULT = "action_result"
    DEVICE_EVENT = "device_event"
    TOPOLOGY_UPDATE = "topology_update"
    METRICS = "metrics"
    ERROR = "error"
    LOG = "log"


# =============================================================================
# Wire-value coercion
# =============================================================================
#
# Everything arriving over the agent WebSocket is untrusted JSON. The metrics
# below land in typed DB columns, so a string or null from an older/foreign
# agent build would otherwise surface as a DBAPI error inside a handler whose
# only recovery is to drop the report -- or, on the heartbeat path, to tear the
# connection down. Coerce once, at the edge, and clamp to the range the column
# and the UI both assume.


def _as_float(value: Any, *, default: float = 0.0, lo: float = 0.0, hi: float = 100.0) -> float:
    """A percentage from the wire, or ``default``. Never raises."""
    try:
        if isinstance(value, bool) or value is None:
            return default
        number = float(value)
    except (TypeError, ValueError):
        return default
    # NaN and infinities survive min/max: ``min(100.0, nan)`` is 100.0 because
    # every comparison against NaN is False. Clamping them would report a fake
    # 100% CPU rather than "unknown", so reject them before the clamp.
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return max(lo, min(hi, number))


def _as_int(value: Any, *, default: int = 0, lo: int = 0, hi: int = 2**31 - 1) -> int:
    """A counter from the wire, or ``default``. Never raises."""
    try:
        if isinstance(value, bool) or value is None:
            return default
        number = float(value)
        if number != number:  # NaN: int(nan) raises, and it means nothing here
            return default
        return max(lo, min(hi, int(number)))
    except (TypeError, ValueError, OverflowError):
        return default


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class AgentCommand:
    """Command to be sent to remote agent."""

    id: str = field(default_factory=lambda: str(uuid4()))
    type: AgentCommandType = AgentCommandType.REPORT_STATUS
    payload: dict[str, Any] = field(default_factory=dict)
    correlation_id: str | None = None
    priority: int = 5  # 1-10, lower is higher priority
    timeout_seconds: float = 30.0
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type.value,
            "payload": self.payload,
            "correlation_id": self.correlation_id,
            "priority": self.priority,
            "timeout_seconds": self.timeout_seconds,
            "created_at": self.created_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentCommand":
        """The inverse of to_dict, for a command relayed from another process."""
        return cls(
            id=str(data["id"]),
            type=AgentCommandType(data["type"]),
            payload=dict(data.get("payload") or {}),
            correlation_id=data.get("correlation_id"),
            priority=int(data.get("priority", 5)),
            timeout_seconds=float(data.get("timeout_seconds", 30.0)),
        )


@dataclass
class AgentReport:
    """Report received from remote agent.

    ``agent_id`` is stamped by :py:meth:`AgentConnection._handle_report`
    just before handlers run, so report handlers can attribute the
    payload to its source connection without re-scanning the registry.
    Wire format from the agent does not include this field.
    """

    type: AgentReportType
    payload: dict[str, Any]
    command_id: str | None = None
    correlation_id: str | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    agent_id: str | None = None
    #: The site of the connection that received it, stamped with ``agent_id``: a
    #: report handled after its connection left the registry still knows its site.
    site_id: UUID | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentReport":
        # ``payload`` is untrusted wire data. It is DECLARED dict and every
        # consumer in the codebase calls ``.get`` on it, but nothing enforced
        # the shape -- an agent (or anything holding an agent key) sending
        # ``"payload": []`` produced an AttributeError inside _handle_report,
        # which _receiver_loop catches with ``break``. One malformed frame
        # therefore tore the WebSocket down, and a persistently malformed one
        # became a reconnect loop. Coerce here, at the single boundary every
        # report crosses, rather than defending in each handler.
        payload = data.get("payload", {})
        if not isinstance(payload, dict):
            logger.warning(
                "Agent report payload is %s, not an object — discarding it",
                type(payload).__name__,
            )
            payload = {}
        return cls(
            type=AgentReportType(data.get("type", "heartbeat")),
            payload=payload,
            command_id=data.get("command_id"),
            correlation_id=data.get("correlation_id"),
            timestamp=datetime.fromisoformat(data["timestamp"])
            if "timestamp" in data
            else datetime.now(UTC),
        )


@dataclass
class AgentInfo:
    """Information about a connected agent."""

    agent_id: str
    site_id: UUID
    site_name: str

    # Connection info
    status: AgentStatus = AgentStatus.OFFLINE
    connected_at: datetime | None = None
    last_heartbeat: datetime | None = None

    # Agent details
    version: str = "unknown"
    hostname: str = "unknown"
    platform: str = "unknown"

    # Network info
    local_ip: str | None = None
    public_ip: str | None = None
    subnets: list[str] = field(default_factory=list)

    # Statistics
    uptime_seconds: float = 0.0
    commands_processed: int = 0
    errors_count: int = 0

    # Health
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    disk_percent: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "site_id": str(self.site_id),
            "site_name": self.site_name,
            "status": self.status.value,
            "connected_at": self.connected_at.isoformat() if self.connected_at else None,
            "last_heartbeat": self.last_heartbeat.isoformat() if self.last_heartbeat else None,
            "version": self.version,
            "hostname": self.hostname,
            "platform": self.platform,
            "local_ip": self.local_ip,
            "public_ip": self.public_ip,
            "subnets": self.subnets,
            "uptime_seconds": self.uptime_seconds,
            "commands_processed": self.commands_processed,
            "errors_count": self.errors_count,
            "cpu_percent": self.cpu_percent,
            "memory_percent": self.memory_percent,
            "disk_percent": self.disk_percent,
        }


@dataclass
class CommandResult:
    """Result of a command execution."""

    command_id: str
    success: bool
    result: Any = None
    error: str | None = None
    duration_ms: float = 0.0


# =============================================================================
# Exceptions
# =============================================================================


class ReportNotSaved(Exception):  # noqa: N818 - says what happened, as the others do
    """A report handler could not save the report for a reason a later send gets past
    (the database could not be reached): the report is not acknowledged, so the agent
    keeps it and sends it again on its next connection (R15)."""


def _save_may_succeed_later(exc: BaseException) -> bool:
    """Whether a failed save may succeed when tried again: the database or its pool
    could not be reached, or it ended this save for another one that waited for it, not a
    report that can never be saved. Such a report is still acknowledged, so the agent does
    not send it on every connection."""
    from sqlalchemy import exc as sa_exc

    from app.services.discovered_hosts import no_host_s_fault

    if no_host_s_fault(exc):
        return True
    return isinstance(
        exc,
        sa_exc.OperationalError
        | sa_exc.InterfaceError
        | sa_exc.TimeoutError
        | sa_exc.DisconnectionError
        | OSError
        | TimeoutError,
    )


class AgentError(Exception):
    """Base agent error."""

    pass


class AgentNotFoundError(AgentError):
    """Agent not found for site."""

    pass


class AgentConnectionError(AgentError):
    """Agent connection error."""

    pass


class CommandTimeoutError(AgentError):
    """Command timed out."""

    pass


# =============================================================================
# Agent Connection Handler
# =============================================================================


class _LinesOverTheRate:
    """The syslog lines and traps an agent sends past the rate of its connection.

    An agent up to 1.0.5 passes on up to 100 lines a second. Each of them waited its
    turn, so the agent's heartbeat and the answers to its keepalive waited behind them,
    and a live agent read as offline or lost its connection again and again (E1130).
    They are dropped here, counted and said once a minute. Every other report still
    waits its turn: it says something no later one repeats.
    """

    #: Frames looked at in a second to find these; past it a line waits as well, so a
    #: flood costs no more than this.
    READ_PER_SECOND = 200
    #: No line is longer: the agent cuts one at 8 KB, and JSON may write a character in 6.
    LONGEST_FRAME = 64 * 1024
    SAY_EVERY_SECONDS = 60.0

    def __init__(self, agent_id: str) -> None:
        from app.core.ws_rbac import ConnectionRateLimiter

        self._agent_id = agent_id
        self._reads = ConnectionRateLimiter(max_per_second=self.READ_PER_SECOND)
        self._count = 0
        self._said: float | None = None

    def dropped(self, raw: str) -> bool:
        """Whether this frame over the rate is one of them, and is dropped."""
        if len(raw) > self.LONGEST_FRAME or not self._reads.check():
            return False
        try:
            data = json.loads(raw)
        except ValueError:
            return False
        if not self._is_line(data):
            return False
        self._count += 1
        now = time.monotonic()
        if self._said is None or now - self._said >= self.SAY_EVERY_SECONDS:
            logger.warning(
                "Agent %s sends more syslog lines and traps than its connection takes; "
                "%d dropped since this was last said",
                self._agent_id,
                self._count,
            )
            self._said, self._count = now, 0
        return True

    @staticmethod
    def _is_line(data: Any) -> bool:
        if not isinstance(data, dict):
            return False
        if data.get("type") == AgentReportType.LOG:
            return True
        payload = data.get("payload")
        return (
            data.get("type") == AgentReportType.DEVICE_EVENT
            and isinstance(payload, dict)
            and payload.get("event_type") == "snmp_trap"
        )


#: A clock this many seconds off is named. What an agent finds carries its own time, and
#: from a clock a day behind no adopted device ever came online, without a word (E1142).
_CLOCK_OFF_SECONDS = 300

#: At most this many listeners that do not run are shown for an agent (E1199).
_MOST_LISTENERS_DOWN = 10


def _one_line(value: Any, longest: int) -> str:
    return " ".join(value.split())[:longest] if isinstance(value, str) else ""


def _listeners_down(said: Any) -> list[dict[str, str | None]]:
    """The listeners an agent says do not run: a few short plain texts, whatever it
    sent. ``since`` is an ISO time or None."""
    down: list[dict[str, str | None]] = []
    for row in said[:_MOST_LISTENERS_DOWN] if isinstance(said, list) else []:
        if isinstance(row, dict) and (name := _one_line(row.get("name"), 40)):
            since = _wire_time(row.get("since"))
            down.append(
                {
                    "name": name,
                    "reason": _one_line(row.get("reason"), 200),
                    "since": since.isoformat() if since else None,
                }
            )
    return down


class AgentConnection:
    """
    Manages WebSocket connection to a single remote agent.
    Handles message queuing, heartbeat, and reconnection.
    """

    HEARTBEAT_INTERVAL = 30  # seconds
    HEARTBEAT_TIMEOUT = 90  # seconds - disconnect if no heartbeat

    def __init__(
        self,
        agent_info: AgentInfo,
        websocket: Any,  # WebSocket from FastAPI/Starlette
    ):
        self.info = agent_info
        self.websocket = websocket

        # Inbound throttle: the browser WS path is rate-limited but
        # the agent path was not — a compromised/buggy agent could flood frames or
        # send a huge payload. The receiver handles at most 10 frames a second;
        # past that it waits (see _receive_forever) rather than hanging up.
        from app.core.ws_rbac import ConnectionRateLimiter

        self._rate_limiter = ConnectionRateLimiter(max_per_second=10)
        self._rate_warned = False
        self._clock_warned = False
        # Hard per-frame size cap (bytes). Big enough for a full 5000-host scan
        # batch, small enough to refuse a memory-bomb frame.
        self._max_frame_bytes = 16 * 1024 * 1024

        # Command queue; also the acknowledgements of reports (R15), so one task
        # writes to the socket.
        self._command_queue: asyncio.Queue[AgentCommand | dict[str, Any]] = asyncio.Queue()
        self._pending_commands: dict[str, asyncio.Future[CommandResult]] = {}

        # Message handlers
        self._report_handlers: dict[AgentReportType, list[Callable[..., Any]]] = {}

        # State
        self._running = False
        # Set once the connection is being closed (detached, stopped, or its peer gone):
        # it takes no command, also from a reference held from before.
        self._detached = False
        # Set while a report read from the socket is handled: a stop lets it finish.
        self._handling = False
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._sender_task: asyncio.Task[None] | None = None
        self._receiver_task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        """Start connection handlers."""
        self._running = True
        self.info.status = AgentStatus.ONLINE
        self.info.connected_at = datetime.now(UTC)

        # Start tasks
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        self._sender_task = asyncio.create_task(self._sender_loop())
        self._receiver_task = asyncio.create_task(self._receiver_loop())

        logger.info("Agent connection started for site %s", self.info.site_name)

    #: How long a stop waits for the report being handled before it cancels it.
    REPORT_GRACE_SECONDS = 5.0

    def detach(self) -> None:
        """Take no command from here on. A command sent through a reference taken before
        the connection left the registry (an interactive scan that found it, then wrote
        its task) was queued to the closing socket and its task left running, never
        delivered (SORT F56)."""
        self._detached = True

    async def stop(self) -> None:
        """Stop connection handlers. A report already read from the socket is handled
        first, for at most :data:`REPORT_GRACE_SECONDS`: cancelled, a scan result the
        rate limiter held was lost although the agent had sent it (SORT F57)."""
        self._running = False
        self._detached = True
        self.info.status = AgentStatus.OFFLINE

        receiver = self._receiver_task
        if receiver is not None and self._handling and not receiver.done():
            with contextlib.suppress(Exception):
                await asyncio.wait({receiver}, timeout=self.REPORT_GRACE_SECONDS)

        # Cancel tasks
        for task in [self._heartbeat_task, self._sender_task, self._receiver_task]:
            if task:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

        # Cancel pending commands
        for future in self._pending_commands.values():
            if not future.done():
                future.set_exception(AgentConnectionError("Agent disconnected"))

        logger.info("Agent connection stopped for site %s", self.info.site_name)

    async def send_command(
        self,
        command: AgentCommand,
        wait_result: bool = True,
    ) -> CommandResult | None:
        """Send command to agent and optionally wait for result. Refused once the
        connection is being closed (see :meth:`detach`)."""
        if self._detached:
            raise AgentNotFoundError(f"Agent {self.info.agent_id} is disconnecting")
        await self._command_queue.put(command)

        if wait_result:
            future: asyncio.Future[CommandResult] = asyncio.get_running_loop().create_future()
            self._pending_commands[command.id] = future

            try:
                result: CommandResult = await asyncio.wait_for(
                    future, timeout=command.timeout_seconds
                )
                return result
            except TimeoutError:
                self._pending_commands.pop(command.id, None)
                return CommandResult(
                    command_id=command.id,
                    success=False,
                    error="Command timed out",
                )

        return None

    def add_report_handler(
        self,
        report_type: AgentReportType,
        handler: Callable[[AgentReport], Any],
    ) -> None:
        """Register handler for specific report type."""
        if report_type not in self._report_handlers:
            self._report_handlers[report_type] = []
        self._report_handlers[report_type].append(handler)

    async def _heartbeat_loop(self) -> None:
        """Send periodic heartbeat requests."""
        while self._running:
            try:
                await asyncio.sleep(self.HEARTBEAT_INTERVAL)

                # Check for heartbeat timeout
                if self.info.last_heartbeat:
                    elapsed = (datetime.now(UTC) - self.info.last_heartbeat).total_seconds()
                    if elapsed > self.HEARTBEAT_TIMEOUT:
                        logger.warning("Agent %s heartbeat timeout", self.info.site_name)
                        self.info.status = AgentStatus.ERROR
                        break

                # Request heartbeat
                cmd = AgentCommand(
                    type=AgentCommandType.GET_HEALTH,
                    priority=1,  # High priority
                    timeout_seconds=10.0,
                )
                await self._command_queue.put(cmd)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Heartbeat error: %s", e)

    async def _sender_loop(self) -> None:
        """Send queued commands to agent."""
        while self._running:
            try:
                command = await self._command_queue.get()
                frame = command.to_dict() if isinstance(command, AgentCommand) else command

                if self.websocket:
                    await self.websocket.send_json(frame)
                    logger.debug("Sent %s to %s", frame.get("type"), self.info.site_name)
                else:
                    logger.error("Cannot send command, WebSocket closed")

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Sender error: %s", e)

    async def _receiver_loop(self) -> None:
        """Receive and process messages from agent.

        Exiting this loop means the peer is gone -- the socket closed or a
        frame could not be handled. Whatever
        the reason, ``_running`` MUST be cleared on the way out.

        It was not, and the WebSocket endpoint parks on
        ``while connection._running: await asyncio.sleep(1)``. So when an agent
        disconnected, this loop broke and that one spun forever: the endpoint
        coroutine never returned, its ``finally`` never ran, and the registry
        kept a connection whose socket was closed.

        Which matters because the registry is deliberately treated as ground
        truth over the DB status column -- ``run_interactive_scan`` says so in
        as many words and dispatches on ``find_connection``. So an
        operator hitting Scan got their command written into a dead socket.
        Meanwhile the row never flipped to offline, ``disconnected_at`` stayed
        null, and every disconnect leaked one coroutine and one registry entry
        for the life of the process.
        """
        try:
            await self._receive_forever()
        finally:
            self._running = False
            self._detached = True

    async def _receive_forever(self) -> None:
        lines = _LinesOverTheRate(str(self.info.agent_id))
        while self._running:
            try:
                # Read as text first so we can enforce a size cap + rate limit
                # before parsing/dispatching.
                raw = await self.websocket.receive_text()
                self._handling = True
                if len(raw) > self._max_frame_bytes:
                    logger.warning(
                        "Agent %s sent oversized frame (%d bytes) — dropping",
                        getattr(self.info, "agent_id", "?"),
                        len(raw),
                    )
                    continue
                if not self._rate_limiter.check():
                    if lines.dropped(raw):
                        continue
                    # Slow the agent down instead of hanging up on it. Closing
                    # lost every report still in flight: ten scans reporting at
                    # once (lab, 2026-12-10) cut the agent off and left five of
                    # their tasks "running" for ever. A flooding agent is held
                    # to the same rate either way.
                    if not getattr(self, "_rate_warned", False):
                        self._rate_warned = True
                        logger.warning(
                            "Agent %s sends more than %d messages a second; slowing it down",
                            getattr(self.info, "agent_id", "?"),
                            self._rate_limiter.max,
                        )
                    while not self._rate_limiter.check():
                        await asyncio.sleep(max(self._rate_limiter.retry_after(), 0.01))
                data = json.loads(raw)
                report = AgentReport.from_dict(data)
                saved = await self._handle_report(report)
                # The agent keeps a report that answers a command or carries a
                # scan's result until it is acknowledged here, once handled (R15):
                # one whose frame left the agent just before the connection dropped
                # was counted as sent and lost. Only a report naming its id gets one,
                # so an agent from before has nothing new to read. One a handler could
                # not save for an unreachable database gets none: the agent keeps it
                # and sends it again (12-19 review: it was acknowledged and dropped).
                ack = report_ack(data, report) if saved else None
                if ack is not None:
                    self._command_queue.put_nowait(ack)

            except asyncio.CancelledError:
                break
            except json.JSONDecodeError as e:
                logger.error("Invalid JSON from agent: %s", e)
            except Exception as e:
                logger.error("Receiver error: %s", e)
                break
            finally:
                self._handling = False

    def _clock_offset(self, sent: datetime, received: datetime) -> int | None:
        """How many seconds the agent's clock is ahead of this server's (below zero:
        behind), or None for one that is right. Said once per connection. The agent's
        times are not shifted by it: the clock that is wrong may be the server's."""
        if sent.tzinfo is None:
            sent = sent.replace(tzinfo=UTC)
        offset = int((sent - received).total_seconds())
        if abs(offset) <= _CLOCK_OFF_SECONDS:
            return None
        if not self._clock_warned:
            self._clock_warned = True
            logger.warning(
                "The clock of agent %s is %s %s this server's. The devices it finds can "
                "stay offline; set the time of both machines, best with NTP.",
                self.info.agent_id,
                timedelta(seconds=abs(offset)),
                "ahead of" if offset > 0 else "behind",
            )
        return offset

    async def _handle_report(self, report: AgentReport) -> bool:
        """Process incoming report from agent. False when a handler could not save it
        for a reason a later send gets past (:class:`ReportNotSaved`)."""
        # Stamp the connection's agent_id onto the report so handlers
        # (which only see the dataclass) can attribute the payload.
        report.agent_id = self.info.agent_id
        report.site_id = self.info.site_id

        # Update heartbeat time
        if report.type == AgentReportType.HEARTBEAT:
            self.info.last_heartbeat = datetime.now(UTC)
            self.info.status = AgentStatus.ONLINE

            from app.services.discovered_hosts import plain_from_agent

            # Update agent stats from heartbeat. One character the database cannot hold
            # cost all of it, the agent's sign of life too.
            payload = plain_from_agent(report.payload)
            self.info.uptime_seconds = _as_int(payload.get("uptime_seconds"))
            self.info.cpu_percent = _as_float(payload.get("cpu_percent"))
            self.info.memory_percent = _as_float(payload.get("memory_percent"))
            self.info.disk_percent = _as_float(payload.get("disk_percent"))
            self.info.version = payload.get("version") or self.info.version
            clock_offset = self._clock_offset(report.timestamp, self.info.last_heartbeat)

            # Persist heartbeat freshness + telemetry back to the DB.
            #
            # Without this, ``cleanup_stale_agents`` (which compares
            # remote_agents.last_heartbeat to a cutoff) would mark every live
            # agent offline once a minute, because the in-memory
            # ``AgentInfo.last_heartbeat`` update above never reaches the row.
            #
            # The metrics half was missing entirely. The shipped agent sends
            # cpu/memory/disk/uptime/version/platform/hostname every 30s over
            # this socket, and all of it stopped at AgentInfo -- an in-memory
            # object no API reads. So ``GET /agents`` reported
            # ``uptime_seconds: 0`` forever, and ``version`` kept showing
            # whatever the agent registered with, even after it self-updated.
            # WS is the only transport the shipped agent uses; the HTTP
            # ``POST /{id}/heartbeat`` endpoint that does persist all this is
            # dead code by comparison.
            #
            # Done in a fresh session because ``self.db`` is bound at
            # registry-construct time and goes stale on long-lived WS
            # connections.
            try:
                from sqlalchemy import update as _upd

                from app.db import async_session_factory
                from app.models.agents import RemoteAgent as _RA

                values: dict[str, Any] = {
                    "last_heartbeat": self.info.last_heartbeat,
                    "last_seen": self.info.last_heartbeat,
                    "status": AgentStatus.ONLINE.value,
                    "uptime_seconds": self.info.uptime_seconds,
                }
                # ``capabilities`` gates which scan_types the operator may
                # schedule, and it is read back as ``caps.get("scan_types")``.
                # A non-object here (an agent sending a bare list) used to be
                # stored verbatim and then 500'd every later read.
                caps = payload.get("capabilities")
                if isinstance(caps, dict) and caps:
                    # What is wrong there now; the next heartbeat after it takes it away.
                    down = _listeners_down(caps.pop("listeners_down", None))
                    caps.pop("clock_offset_seconds", None)
                    if down:
                        caps["listeners_down"] = down
                    if clock_offset is not None:
                        caps["clock_offset_seconds"] = clock_offset
                    values["capabilities"] = caps
                elif caps:
                    logger.warning(
                        "Agent %s reported capabilities as %s, not an object — ignoring",
                        self.info.agent_id,
                        type(caps).__name__,
                    )
                version = payload.get("version")
                if isinstance(version, str) and version:
                    values["version"] = version[:50]
                platform = payload.get("platform")
                if isinstance(platform, str) and platform:
                    values["platform"] = platform[:100]
                hostname = payload.get("hostname")
                if isinstance(hostname, str) and hostname:
                    values["last_hostname"] = hostname[:255]

                async with async_session_factory() as _s:
                    await _s.execute(
                        _upd(_RA).where(_RA.id == UUID(self.info.agent_id)).values(**values)
                    )
                    await _s.commit()
            except Exception:
                logger.debug(
                    "Failed to persist heartbeat freshness for %s",
                    self.info.agent_id,
                    exc_info=True,
                )

            # Time-series row, so the health history the UI and
            # ``GET /agents/{id}/heartbeats`` read is not permanently empty
            # for every agent that connects over the socket. Separate try so
            # a LogDB outage cannot cost us the freshness write above --
            # losing history is cosmetic, losing freshness marks a live agent
            # offline.
            await self._record_heartbeat_sample(payload)

        # Resolve pending command
        if report.command_id and report.command_id in self._pending_commands:
            future = self._pending_commands.pop(report.command_id)
            if not future.done():
                result = CommandResult(
                    command_id=report.command_id,
                    success=report.type != AgentReportType.ERROR,
                    result=report.payload,
                    # The agent's error reports say why under "message" (E371).
                    error=report.payload.get("error") or report.payload.get("message")
                    if report.type == AgentReportType.ERROR
                    else None,
                )
                future.set_result(result)

        # Call registered handlers
        saved = True
        handlers = self._report_handlers.get(report.type, [])
        for handler in handlers:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(report)
                else:
                    handler(report)
            except ReportNotSaved:
                saved = False
            except Exception as e:
                logger.error("Report handler error: %s", e)
        return saved

    async def _record_heartbeat_sample(self, payload: dict[str, Any]) -> None:
        """Append one ``agent_heartbeats`` row from a WS heartbeat.

        The same row ``POST /agents/{id}/heartbeat`` writes. That HTTP endpoint
        exists, has a read endpoint (``GET /agents/{id}/heartbeats``) and a
        retention endpoint (``DELETE /agents/heartbeats/old``) behind it -- but
        the shipped agent has always used this WebSocket instead, so nothing
        ever wrote a row and the whole health-history feature returned an empty
        list on every deployment.

        Best-effort and fully swallowed: heartbeat HISTORY is a nice-to-have,
        while heartbeat FRESHNESS (persisted by the caller) is what keeps a
        live agent from being marked offline.
        """
        try:
            from app.db.session import get_logdb_factory
            from app.models.agents import AgentHeartbeat as _HB

            factory = get_logdb_factory()
            async with factory() as _log:
                _log.add(
                    _HB(
                        agent_id=UUID(self.info.agent_id),
                        timestamp=self.info.last_heartbeat or datetime.now(UTC),
                        cpu_percent=_as_float(payload.get("cpu_percent")),
                        memory_percent=_as_float(payload.get("memory_percent")),
                        disk_percent=_as_float(payload.get("disk_percent")),
                        status=AgentStatus.ONLINE.value,
                        latency_ms=None,
                        managed_devices=_as_int(payload.get("managed_devices")),
                        active_tasks=_as_int(payload.get("active_tasks")),
                    )
                )
                await _log.commit()
        except Exception:
            logger.debug(
                "Failed to record heartbeat sample for %s",
                self.info.agent_id,
                exc_info=True,
            )


# =============================================================================
# Schedule-run notification dispatch
# =============================================================================


async def _maybe_notify_schedule_run(
    db,
    *,
    schedule,
    run_status: str,
    new_host_count: int,
    total_device_count: int,
    duration_seconds: float | None,
    error_message: str | None,
) -> None:
    """Dispatch schedule-run notifications via the shared helper.

    Triggers:
    - ``notify_on_failure=True`` + ``run_status="failed"`` → always notify.
    - ``notify_on_new_devices>0`` + run created at least that many
      previously-unseen hosts → notify.

    No-op if ``notification_channels`` is empty or the trigger
    conditions aren't met. Failure to deliver is logged but does NOT
    re-raise — the run record stays persisted regardless.
    """
    channels = schedule.notification_channels or {}
    if not channels:
        return

    should_notify = False
    title = ""
    body_lines: list[str] = []

    if schedule.notify_on_failure and run_status == "failed":
        should_notify = True
        title = f"[FreeSDN] Scheduled scan FAILED: {schedule.name}"
        body_lines.append(f"Schedule: {schedule.name}")
        body_lines.append(f"Cron: {schedule.cron}")
        body_lines.append("Status: failed")
        if error_message:
            body_lines.append(f"Error: {error_message}")
        if duration_seconds is not None:
            body_lines.append(f"Duration: {duration_seconds:.1f}s")

    elif (
        schedule.notify_on_new_devices > 0
        and run_status == "completed"
        and new_host_count >= schedule.notify_on_new_devices
    ):
        should_notify = True
        title = f"[FreeSDN] Scan found {new_host_count} new device(s): {schedule.name}"
        body_lines.append(f"Schedule: {schedule.name}")
        body_lines.append(f"New hosts: {new_host_count}")
        body_lines.append(f"Total observed this run: {total_device_count}")
        if duration_seconds is not None:
            body_lines.append(f"Duration: {duration_seconds:.1f}s")

    if not should_notify:
        return

    body_lines.append("")
    body_lines.append(f"Site ID: {schedule.site_id}")
    body_lines.append(f"Schedule ID: {schedule.id}")

    from app.services.notification_helpers import dispatch_notifications

    try:
        await dispatch_notifications(
            db,
            channels_config=channels,
            title=title,
            body="\n".join(body_lines),
            organization_id=schedule.organization_id,
            site_id=schedule.site_id,
            severity="warning" if run_status == "failed" else "info",
        )
        logger.info(
            "Dispatched notifications for schedule %s (status=%s, new=%d)",
            schedule.name,
            run_status,
            new_host_count,
        )
    except Exception:
        logger.exception(
            "dispatch_notifications failed for schedule %s",
            schedule.name,
        )


async def _notify_of_run(db: AsyncSession, **run: Any) -> None:
    """:func:`_maybe_notify_schedule_run` for a run that is stored: a delivery that fails
    takes nothing back."""
    try:
        await _maybe_notify_schedule_run(db, **run)
        await db.commit()
    except Exception:
        with contextlib.suppress(Exception):
            await db.rollback()
        logger.warning("Scheduled scan notification persistence failed")


# =============================================================================
# Agent Registry Service
# =============================================================================


class RemoteAgentConnection:
    """An agent whose socket another API process holds; commands go by relay.

    Offers what callers use of AgentConnection: ``info`` and ``send_command``.
    """

    def __init__(self, info: AgentInfo, registry: "AgentRegistryService", bus: Any) -> None:
        self.info = info
        self._registry = registry
        self._bus = bus

    async def send_command(
        self, command: AgentCommand, wait_result: bool = True
    ) -> CommandResult | None:
        try:
            answer = await self._bus.relay_agent_command(
                agent_id=self.info.agent_id,
                site_id=str(self.info.site_id),
                command=command.to_dict(),
                wait_result=wait_result,
                interactive=self._registry.is_interactive_task(command.id),
                result_timeout=command.timeout_seconds + 5.0,
            )
        except TimeoutError:
            return CommandResult(command_id=command.id, success=False, error="Command timed out")
        if answer is None:
            raise AgentNotFoundError(f"Agent {self.info.agent_id} is not connected")
        if not wait_result:
            return None
        return CommandResult(
            command_id=str(answer.get("command_id") or command.id),
            success=bool(answer.get("success")),
            result=answer.get("result"),
            error=answer.get("error"),
            duration_ms=float(answer.get("duration_ms") or 0.0),
        )


#: Reports that end an interactive task.
_TERMINAL_REPORTS = frozenset(
    {AgentReportType.SCAN_RESULT, AgentReportType.ACTION_RESULT, AgentReportType.ERROR}
)
#: The reports an agent keeps until they are acknowledged (R15): the agent's own
#: KEPT_REPORT_TYPES. A report sent again is recorded once (a run by its id, a
#: task by its first result).
ACKNOWLEDGED_REPORTS = _TERMINAL_REPORTS
#: The longest report id acknowledged; the agent sends 32 hex digits.
_REPORT_ID_MAX = 64


def report_ack(data: dict[str, Any], report: AgentReport) -> dict[str, Any] | None:
    """The acknowledgement of a handled report the agent keeps until it gets one, or
    None: another report, or one naming no id (an agent from before 27.01) or an id
    that is not letters, digits, ``-`` and ``_``.

    An agent also repeats that it refuses an update until the server knows of it."""
    report_id = data.get("report_id")
    awaited = report.type in ACKNOWLEDGED_REPORTS or (
        isinstance(report.payload, dict) and report.payload.get("event_type") == "agent_update"
    )
    if not awaited or not isinstance(report_id, str):
        return None
    bare = report_id.replace("-", "").replace("_", "")
    if not (0 < len(report_id) <= _REPORT_ID_MAX and bare.isascii() and bare.isalnum()):
        return None
    return {"type": "report_ack", "report_id": report_id}


def _wire_uuid(value: Any) -> UUID | None:
    """A UUID from the wire, or None. Never raises."""
    if not isinstance(value, str):
        return None
    try:
        return UUID(value)
    except ValueError:
        return None


def _wire_time(value: Any) -> datetime | None:
    """An aware ISO time from the wire, or None. Never raises."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


#: How far an agent's clock may run ahead of the server's, and how old a report the
#: agent held while it was offline may be, for its own times to be taken.
_RUN_CLOCK_SKEW = timedelta(minutes=5)
_RUN_REPORT_HELD = timedelta(days=30)
_RUN_LONGEST = timedelta(days=1)


def _run_times(
    reported_start: datetime | None,
    reported_end: datetime | None,
    duration: float | None,
    received: datetime,
) -> tuple[datetime, datetime]:
    """When a scheduled run started and ended, as the agent measured them.

    The server wrote the time it received the report as both start and end, so a run
    reported after a reconnect read as zero-length and as late as the reconnect
    (baseline review B34). The agent's times are kept when they are plausible; the
    receipt time stays on the row as ``created_at``."""
    end = received
    if reported_end is not None and received - _RUN_REPORT_HELD <= reported_end <= (
        received + _RUN_CLOCK_SKEW
    ):
        end = reported_end
    if reported_start is not None and end - _RUN_LONGEST <= reported_start <= end:
        return reported_start, end
    if duration is not None and 0 <= duration <= _RUN_LONGEST.total_seconds():
        return end - timedelta(seconds=duration), end
    return end, end


async def _interactive_task_of(session: AsyncSession, report: Any) -> Any:
    """The interactive task a scan result reports on, read locked: the task its command
    id names, if it is the reporting agent's own. ``None`` for a scheduled or manual scan
    (a command id no task has) and for another agent's task (R16)."""
    from app.models.agents import AgentTask

    command_id = getattr(report, "command_id", None)
    if not command_id:
        return None
    try:
        task_uuid = UUID(str(command_id))
    except (ValueError, TypeError):
        return None
    task = (
        await session.execute(select(AgentTask).where(AgentTask.id == task_uuid).with_for_update())
    ).scalar_one_or_none()
    if task is None or str(task.agent_id) != str(report.agent_id):
        return None
    return task


#: The mark a cancelled interactive task gets in its result when the agent's late scan
#: result is recorded: its hosts were saved, and a replay saves them no more (E66).
LATE_RESULT_SAVED = "late_result_saved_at"


def _result_recorded(task: Any) -> bool:
    """Whether ``task`` has its scan result recorded: completed, failed with the hosts
    found until then, or cancelled with its late result's hosts saved."""
    if task.status == "completed":
        return True
    if task.status == "failed":
        return "devices" in (task.result or {})
    return task.status == "cancelled" and LATE_RESULT_SAVED in (task.result or {})


def _site_of(report: Any, connections: dict[str, Any]) -> UUID | None:
    """The site of the connection that received ``report``: stamped on it, else the
    registered connection's."""
    site_id = getattr(report, "site_id", None)
    if site_id is not None:
        return cast(UUID, site_id)
    connection = connections.get(str(getattr(report, "agent_id", None)))
    return None if connection is None else cast(UUID, connection.info.site_id)


class AgentRegistryService:
    """
    Service for managing all remote agents.
    Handles registration, authentication, and connection management.
    """

    def __init__(self, db: AsyncSession):
        self.db = db
        self._connections: dict[str, AgentConnection] = {}
        self._api_keys: dict[str, str] = {}  # agent_id -> hashed_key
        # Interactive scan task IDs currently awaiting WS reports. The
        # scan-progress/result handler skips DB updates when the
        # command_id isn't in this set, so scheduled-scan progress (which
        # uses a random UUID) doesn't pay the per-tick DB cost.
        self._interactive_tasks: set[str] = set()
        self._relay_tasks: set[asyncio.Task[None]] = set()

    def register_interactive_task(self, task_id: str) -> None:
        """Mark an AgentTask as interactive — scan_progress/result reports
        with this command_id will mirror state into the agent_tasks row."""
        self._interactive_tasks.add(task_id)

    def unregister_interactive_task(self, task_id: str) -> None:
        """Drop an interactive task ID once it's terminal (or cancelled)."""
        self._interactive_tasks.discard(task_id)

    def is_interactive_task(self, task_id: str) -> bool:
        return task_id in self._interactive_tasks

    def find_connection(
        self, agent_id: str, site_id: UUID, *, db_status: str | None = None
    ) -> AgentConnection | RemoteAgentConnection | None:
        """This agent's socket here, or a relay to the process that holds it.

        An agent's socket lives in one API process; pro and max run several.
        The relay is offered only when the agent's row says it is online, so an
        offline agent is still refused before any task is recorded; whether a
        process really holds the socket is settled by its acknowledgement when
        the command is sent (no answer raises AgentNotFoundError). Looks the
        agent up by id: the site lookup returned the site's first socket, so a
        second agent at the same site was always "not connected".
        """
        local = self._connections.get(str(agent_id))
        if local is not None:
            return local if local.info.site_id == site_id else None
        if db_status != AgentStatus.ONLINE.value:
            return None
        from app.services.websocket_pubsub import get_ws_pubsub

        bus = get_ws_pubsub()
        if not bus.connected:
            return None
        return RemoteAgentConnection(
            AgentInfo(agent_id=str(agent_id), site_id=site_id, site_name=""), self, bus
        )

    async def run_relayed_command(self, order: dict[str, Any]) -> None:
        """Carry out a command another process relayed, if this process holds the socket."""
        from app.services.websocket_pubsub import get_ws_pubsub

        connection = self._connections.get(str(order.get("agent_id")))
        if connection is None or str(connection.info.site_id) != str(order.get("site_id")):
            return
        bus = get_ws_pubsub()
        reply_to = str(order.get("reply_to") or "")
        command = AgentCommand.from_dict(order["command"])
        if order.get("interactive"):
            # The agent's reports arrive here, so the mirror into the task row
            # must know the task here.
            self.register_interactive_task(command.id)
        if not order.get("wait_result"):
            await connection.send_command(command, wait_result=False)
            await bus.reply_agent_command(reply_to, command.id, "ack")
            return

        async def _answer() -> None:
            try:
                result = await connection.send_command(command, wait_result=True)
            except Exception as exc:
                result = CommandResult(command_id=command.id, success=False, error=reply_text(exc))
            payload = None
            if result is not None:
                payload = {
                    "command_id": result.command_id,
                    "success": result.success,
                    "result": result.result,
                    "error": reply_text(result.error),
                    "duration_ms": result.duration_ms,
                }
            await bus.reply_agent_command(reply_to, command.id, "result", payload)

        await bus.reply_agent_command(reply_to, command.id, "ack")
        # Never wait in the bus's listener: the result may take the command's
        # whole timeout, and every other reply would queue behind it.
        task = asyncio.create_task(_answer())
        self._relay_tasks.add(task)
        task.add_done_callback(self._relay_tasks.discard)

    def generate_agent_token(self, site_id: UUID, site_name: str) -> tuple[str, str]:
        """
        Generate a new agent registration token.

        Returns:
            Tuple of (agent_id, api_key)
        """
        agent_id = f"agent_{site_id.hex[:8]}_{secrets.token_hex(4)}"
        api_key = secrets.token_urlsafe(32)

        # Store hashed key
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        self._api_keys[agent_id] = key_hash

        return agent_id, api_key

    def verify_agent_token(self, agent_id: str, api_key: str) -> bool:
        """Verify agent API key."""
        stored_hash = self._api_keys.get(agent_id)
        if not stored_hash:
            return False

        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        return hmac.compare_digest(stored_hash, key_hash)

    async def register_connection(
        self,
        agent_id: str,
        site_id: UUID,
        site_name: str,
        websocket: Any,
    ) -> AgentConnection:
        """Register a new agent connection."""

        # Create agent info
        info = AgentInfo(
            agent_id=agent_id,
            site_id=site_id,
            site_name=site_name,
        )

        # Create connection handler
        connection = AgentConnection(info, websocket)

        # Register the SCAN_RESULT persistence handler. The audit found
        # that scan_result reports from daemon-scheduled scans were
        # silently dropped because no handler was registered for them.
        # This handler upserts the findings into devices.discovered_hosts
        # via the same service the REST /discovery/results endpoint uses.
        connection.add_report_handler(
            AgentReportType.SCAN_RESULT,
            self._persist_scan_result,
        )
        # Same drop-on-floor problem as SCAN_RESULT — the agent's LLDP
        # / CDP listeners emit ``topology_update`` reports but nothing
        # was subscribed. Persist into devices.topology_edges so the
        # observed L2 graph is queryable from the topology UI.
        connection.add_report_handler(
            AgentReportType.TOPOLOGY_UPDATE,
            self._persist_topology_update,
        )
        # Interactive-scan progress / completion mirror. Updates the
        # agent_tasks row so the web UI can poll for live state instead
        # of waiting for the agent to finish + push results.
        connection.add_report_handler(
            AgentReportType.SCAN_PROGRESS,
            self._update_interactive_task,
        )
        connection.add_report_handler(
            AgentReportType.SCAN_RESULT,
            self._update_interactive_task,
        )
        connection.add_report_handler(
            AgentReportType.ACTION_RESULT,
            self._update_interactive_task,
        )
        connection.add_report_handler(
            AgentReportType.ERROR,
            self._update_interactive_task,
        )

        # Store connection
        self._connections[agent_id] = connection

        # Start connection handlers
        await connection.start()

        logger.info("Agent registered: %s for site %s", agent_id, site_name)

        return connection

    async def _persist_scan_result(
        self,
        report: AgentReport,
        *,
        again: UUID | None = None,
        found: dict[Any, Any] | None = None,
        saved: int | None = None,
    ) -> None:
        """Persist a scan_result WS report into devices.discovered_hosts.

        Called by AgentConnection._handle_report whenever the agent emits
        a ``scan_result`` message. The payload shape mirrors the HTTP
        ``POST /discovery/results`` schema — ``payload["devices"]`` is a
        list of host dicts from the agent's ``ScanResult.to_dict()``.

        If ``payload["schedule_name"]`` is present (set by
        SchedulerService for scheduled runs), this also inserts an
        ``agent_schedule_runs`` row and bumps the schedule's
        ``last_fired_at`` so the operator can see when scheduled scans
        actually ran. Manual / GUI scans don't set schedule_name and
        skip that path.

        Uses a fresh DB session because the registry's ``self.db`` may
        be stale (it was bound at registry-construct time and the WS
        connection is long-lived).

        ``again`` is the run id of a save that is done once more after the database was
        lost. Whether that one was stored is not known; its run has this id then. Nothing
        has announced the devices it found again (``found``, its session's notes): when it
        was stored, this one finds them online. ``saved`` is the
        number of new hosts it had when its commit was lost: if it was stored, nobody was
        notified of the run.
        """
        from app.services.discovered_hosts import (
            no_host_s_fault,
            plain_from_agent,
            was_rolled_back,
        )

        own_run_id = again or uuid4()
        saving: int | None = None
        try:
            payload = plain_from_agent(report.payload or {})
            raw_hosts = payload.get("devices") or payload.get("results") or []
            # Bound the batch to the SAME cap the HTTP ingestion enforces
            # (DiscoveryResultsRequest max_length=5000) so the WS path can't be a
            # cap bypass for per-host DB-write amplification.
            #
            # The cap used to be guarded by ``isinstance(hosts, list)``, which
            # meant a non-list slipped past it AND straight into upsert_batch,
            # whose loop does ``h.get("ip_address")``. Iterating a dict yields
            # its keys, so the first element was a str and the whole scan died
            # on AttributeError -- swallowed by the except at the bottom of this
            # method. The operator saw a scan that "completed" with zero hosts
            # and no error anywhere. A dict payload also bypassed the cap
            # entirely, which was the exact amplification the cap exists for.
            #
            # NOTE the log arguments below: this method hangs off
            # AgentRegistryService, which has NO ``self.info`` -- that lives on
            # AgentConnection. The original truncation warning read
            # ``getattr(self.info, "agent_id", "?")``, and getattr evaluates
            # ``self.info`` before it can supply the default, so the warning
            # itself raised AttributeError. The except at the bottom of this
            # method caught it, which meant the 5000-host CAP -- whose entire
            # job is to truncate an oversized scan down to something safe --
            # instead discarded the scan whole, and logged nothing an operator
            # would ever see. Use ``report.agent_id``, which is stamped on
            # every report by _handle_report.
            if not isinstance(raw_hosts, list):
                logger.warning(
                    "Agent %s scan_result 'devices' is %s, not a list — dropping",
                    report.agent_id,
                    type(raw_hosts).__name__,
                )
                raw_hosts = []
            cut = len(raw_hosts) > _MAX_HOSTS
            if cut:
                logger.warning(
                    "Agent %s scan_result has %d hosts > cap %d — truncating",
                    report.agent_id,
                    len(raw_hosts),
                    _MAX_HOSTS,
                )
                raw_hosts = raw_hosts[:_MAX_HOSTS]
            # Drop non-object entries rather than letting one poison the batch:
            # upsert_batch runs in a single transaction, so one bad element used
            # to cost every good host beside it.
            hosts = [h for h in raw_hosts if isinstance(h, dict)]
            if len(hosts) != len(raw_hosts):
                logger.warning(
                    "Agent %s scan_result had %d non-object host entries — skipped",
                    report.agent_id,
                    len(raw_hosts) - len(hosts),
                )

            schedule_name = payload.get("schedule_name")
            if schedule_name is not None and not isinstance(schedule_name, str):
                schedule_name = None
            # The schedule's id and this run's id, from agents that send them (B34):
            # a run is found by its schedule's id, so a rename while it ran or a reused
            # name cannot move it, and a report sent again after a reconnect is
            # recorded once. An older agent sends the name only.
            schedule_id = _wire_uuid(payload.get("schedule_id"))
            run_id = _wire_uuid(payload.get("run_id")) or again
            reported_start = _wire_time(payload.get("started_at"))
            reported_end = _wire_time(payload.get("timestamp"))
            # These land in typed columns on agent_schedule_runs, and the INSERT
            # is what records that a scheduled scan ran at all. A wire value of
            # the wrong type or length fails it, and the failure is swallowed by
            # the except at the bottom of this method -- so the run silently
            # never happened as far as the operator can tell.
            #
            # ``status`` is String(16), not the 50 these columns usually get.
            run_status = str(payload.get("status") or "completed")[:16]
            raw_duration = payload.get("duration_seconds")
            # Nullable Float: None means "the agent did not say", which is a
            # different fact from "it took no time".
            duration = (
                None
                if raw_duration is None
                else _as_float(raw_duration, default=0.0, hi=float(2**31))
            )
            error_message = payload.get("error")
            if error_message is not None:
                # Text column, so no hard limit — bound it anyway so one agent
                # cannot write an unbounded blob per scheduled run.
                error_message = str(error_message)[:4000]
            if cut and not error_message:
                error_message = f"The report was cut at {_MAX_HOSTS} hosts"

            # Need the agent's site_id + organization_id: the site of the connection
            # that received the report. Looked up in the registry, a result handled
            # after its connection left it (a slow close) was dropped while its
            # interactive task was marked completed (SORT F57).
            site_id = _site_of(report, self._connections)
            if site_id is None:
                logger.warning(
                    "SCAN_RESULT from agent %s but no connection registered",
                    report.agent_id,
                )
                return

            from datetime import UTC as _UTC
            from datetime import datetime as _dt

            from sqlalchemy import select as _sel

            from app.db import async_session_factory
            from app.models.agents import AgentSchedule, AgentScheduleRun
            from app.models.core import Site
            from app.services.discovered_hosts import announce_found_again, upsert_batch
            from app.services.scan_sightings import count_misses

            async with async_session_factory() as bg_session:
                if found:
                    bg_session.info.update(found)
                site_q = await bg_session.execute(
                    _sel(Site).where(Site.id == site_id, Site.deleted_at.is_(None))
                )
                site = site_q.scalar_one_or_none()
                if not site:
                    logger.warning(
                        "SCAN_RESULT for site %s but site not found",
                        site_id,
                    )
                    return

                # An interactive scan's result (its command id names the reporting
                # agent's task): a report the agent sends again after a reconnect saved
                # its hosts a second time, stamped with the replay's time (R16). The task
                # is read locked, and a task that has its result saves nothing more; the
                # hosts and the task's result are saved in one transaction below, so two
                # workers handling one replay at once save them once. A task cancelled
                # while it ran saves its late result's hosts once too: the task keeps a
                # mark that they were saved (E66).
                interactive_task = None
                if not schedule_name and schedule_id is None:
                    interactive_task = await _interactive_task_of(bg_session, report)
                    if interactive_task is not None and _result_recorded(interactive_task):
                        logger.info(
                            "Scan result for task %s from agent %s is already recorded; its "
                            "hosts were saved with it",
                            interactive_task.id,
                            report.agent_id,
                        )
                        await announce_found_again(bg_session)
                        return

                # The schedule the run belongs to, and whether this report was recorded
                # already: a report sent again (the agent holds a report across a
                # reconnect until it is sent) is recorded once, its run id being the run
                # row's. Judged before the report's hosts are saved: a replay saved them
                # a second time (R8), stamped with the time of the replay.
                schedule: AgentSchedule | None = None
                if schedule_name or schedule_id is not None:
                    sched_q = await bg_session.execute(
                        _sel(AgentSchedule).where(
                            AgentSchedule.site_id == site_id,
                            AgentSchedule.id == schedule_id
                            if schedule_id is not None
                            else AgentSchedule.name == schedule_name,
                            AgentSchedule.deleted_at.is_(None),
                        )
                    )
                    schedule = sched_q.scalar_one_or_none()
                    if schedule and run_id is not None:
                        held = await bg_session.execute(
                            _sel(AgentScheduleRun.schedule_id).where(AgentScheduleRun.id == run_id)
                        )
                        holder = held.scalar_one_or_none()
                        if holder == schedule.id:
                            logger.info(
                                "Schedule run %s from agent %s is already recorded; its "
                                "hosts were saved with it",
                                run_id,
                                report.agent_id,
                            )
                            await announce_found_again(bg_session)
                            if saved is not None:
                                await _notify_of_run(
                                    bg_session,
                                    schedule=schedule,
                                    run_status=run_status,
                                    new_host_count=saved,
                                    total_device_count=len(hosts),
                                    duration_seconds=duration,
                                    error_message=error_message,
                                )
                            return
                        if holder is not None:
                            run_id = None  # another schedule's run: not this one's id

                # Persist devices (skipped if list is empty — still
                # records the schedule run for empty-but-completed scans). In the
                # transaction that records the run: a replay that two workers handle at
                # once fails on the run's id and takes its hosts back with it.
                summary: dict[str, Any] = {"created": 0, "updated": 0, "skipped": 0, "routed": {}}
                # Seen when the scan ran, not when a report that the agent held arrived.
                received = _dt.now(_UTC)
                started, ended = _run_times(reported_start, reported_end, duration, received)
                if hosts:
                    summary = await upsert_batch(
                        bg_session,
                        site_id=site_id,
                        organization_id=site.organization_id,
                        discovered_by_agent_id=UUID(report.agent_id),
                        hosts=hosts,
                        schedule_id=schedule.id if schedule else None,
                        seen_at=min(ended, received).astimezone(_UTC),
                    )
                    logger.info(
                        "Persisted scan_result from agent %s: %s",
                        report.agent_id,
                        summary,
                    )

                # Record schedule run + bump last_fired_at when this was
                # a scheduled scan.
                schedule_to_notify: AgentSchedule | None = None
                new_host_count = 0
                if schedule_name or schedule_id is not None:
                    if schedule:
                        run = AgentScheduleRun(
                            schedule_id=schedule.id,
                            agent_id=UUID(report.agent_id),
                            status=run_status,
                            device_count=len(hosts),
                            duration_seconds=duration,
                            error_message=error_message,
                            started_at=started,
                            completed_at=ended,
                            id=run_id or own_run_id,
                        )
                        bg_session.add(run)
                        await count_misses(bg_session, run, schedule, hosts)
                        # An older run reported late does not move it back.
                        if schedule.last_fired_at is None or started > schedule.last_fired_at:
                            schedule.last_fired_at = started
                        # Capture for after-commit notification dispatch
                        schedule_to_notify = schedule
                        # `summary["created"]` is brand-new discovered_hosts
                        # for this run; `updated` is re-observed. The
                        # operator cares about NEW because that's what
                        # represents new exposure on the network.
                        new_host_count = summary.get("created", 0)
                        logger.info(
                            "Recorded schedule run: %s (status=%s, devices=%d, new=%d)",
                            schedule_name,
                            run_status,
                            len(hosts),
                            new_host_count,
                        )
                    else:
                        logger.warning(
                            "scan_result tagged schedule %r (%s) but no matching schedule "
                            "at site %s",
                            schedule_name,
                            schedule_id,
                            site_id,
                        )

                if interactive_task is not None:
                    # The task's result with its hosts (R16): the interactive handler
                    # that runs next finds it completed and changes nothing.
                    await self._apply_interactive_report(bg_session, interactive_task.id, report)

                saving = new_host_count
                await bg_session.commit()
                saving = None
                await announce_found_again(bg_session)

                # Dispatch notifications AFTER commit so a delivery
                # failure can't roll back the run record. Same site
                # (multi-tenant scope) inherits its org from the schedule.
                if schedule_to_notify is not None:
                    await _notify_of_run(
                        bg_session,
                        schedule=schedule_to_notify,
                        run_status=run_status,
                        new_host_count=new_host_count,
                        total_device_count=len(hosts),
                        duration_seconds=duration,
                        error_message=error_message,
                    )
        except Exception as exc:
            if again is None and no_host_s_fault(exc):
                # Once more by itself: agents up to 1.0.4 do not send a report again.
                logger.warning(
                    "The database ended the save of a scan_result from agent %s, it is done again",
                    report.agent_id,
                )
                notes = None if was_rolled_back(exc) else dict(bg_session.info)
                await self._persist_scan_result(report, again=own_run_id, found=notes, saved=saving)
                return
            logger.exception(
                "Failed to persist scan_result from agent %s",
                report.agent_id,
            )
            if _save_may_succeed_later(exc):
                raise ReportNotSaved from exc

    async def _persist_topology_update(self, report: AgentReport) -> None:
        """Persist a topology_update WS report into devices.topology_edges.

        Called when the agent's LLDP or CDP listener parses a neighbor
        announcement frame. Uses the same fresh-session pattern as the
        scan_result persister.
        """
        try:
            from app.services.discovered_hosts import plain_from_agent

            payload = plain_from_agent(report.payload or {})  # A neighbour wrote the names
            site_id = _site_of(report, self._connections)
            if site_id is None:
                logger.warning(
                    "TOPOLOGY_UPDATE from agent %s but no connection registered",
                    report.agent_id,
                )
                return

            from sqlalchemy import select as _sel

            from app.db import async_session_factory
            from app.models.core import Site
            from app.services.agent_topology import (
                normalize_lldp_payload,
                upsert_topology_edge,
            )

            kwargs = normalize_lldp_payload(payload)
            if kwargs is None:
                # No chassis/port — nothing actionable to persist
                logger.debug(
                    "topology_update from %s skipped — missing chassis/port",
                    report.agent_id,
                )
                return

            async with async_session_factory() as bg_session:
                site_q = await bg_session.execute(
                    _sel(Site).where(Site.id == site_id, Site.deleted_at.is_(None))
                )
                site = site_q.scalar_one_or_none()
                if not site:
                    logger.warning(
                        "topology_update for site %s but site not found",
                        site_id,
                    )
                    return

                await upsert_topology_edge(
                    bg_session,
                    site_id=site_id,
                    organization_id=site.organization_id,
                    discovered_by_agent_id=UUID(report.agent_id),
                    **kwargs,
                )
                await bg_session.commit()
                logger.info(
                    "Persisted topology edge from agent %s: %r/%s → %r/%r",
                    report.agent_id,
                    kwargs.get("local_interface"),
                    site_id,
                    kwargs.get("neighbor_chassis_id"),
                    kwargs.get("neighbor_port_id"),
                )
        except Exception:
            logger.exception(
                "Failed to persist topology_update from agent %s",
                report.agent_id,
            )

    async def _update_interactive_task(self, report: AgentReport) -> None:
        """Mirror scan_progress/result/error reports into the agent_tasks row.

        Only acts when ``report.command_id`` is in the interactive-task
        registry — scheduled scan reports (which carry a random UUID
        command_id) short-circuit out so we don't pay a DB round-trip
        for every per-scanner progress tick.

        Wraps :py:meth:`_apply_interactive_report` in a fresh DB session
        (registry's ``self.db`` may be stale on long-lived WS connections).
        The split keeps the SQL-mutation logic testable independently of
        the session-management plumbing.

        A terminal report (result, action result, error) is applied also when this
        process does not know the id: the agent reconnected to another worker than
        the one that dispatched the task, and its result was ignored there until the
        task timed out. The task must be the reporting agent's own. The id leaves the
        set only once the commit succeeded: dropped before it, a commit that failed
        left the agent's replay of the report ignored (baseline review 19).
        """
        cmd_id = report.command_id
        if not cmd_id:
            news = report.payload or {}
            if news.get("action") == "auto_update":
                log_agent_update(report.agent_id, news)
            return
        if cmd_id not in self._interactive_tasks and report.type not in _TERMINAL_REPORTS:
            return

        try:
            task_uuid = UUID(cmd_id)
        except (ValueError, TypeError):
            return

        from app.db import async_session_factory

        try:
            async with async_session_factory() as bg_session:
                ended = await self._apply_interactive_report(
                    bg_session,
                    task_uuid,
                    report,
                )
                await bg_session.commit()
        except Exception as exc:
            logger.exception(
                "Failed to update interactive task %s from %s report",
                cmd_id,
                report.type,
            )
            if _save_may_succeed_later(exc):
                raise ReportNotSaved from exc
            return
        if ended:
            self._interactive_tasks.discard(cmd_id)

    async def _apply_interactive_report(
        self,
        session: AsyncSession,
        task_uuid: UUID,
        report: AgentReport,
    ) -> bool:
        """Apply a single scan_progress/result/error report to the task row.

        Pure DB logic — no commit. Caller owns the transaction so this
        can be unit-tested against a test session and run for real
        against a fresh background session.

        Progress reports bump ``progress`` (and capture the current
        scanner + devices_found into ``result`` so the UI can show
        them live). ``scan_result`` writes the device list and marks
        the task completed. ``error`` reports mark it failed.
        ``action_result`` is treated as a redundant terminal signal
        (``scan_result`` already wrote the data) but kept as a fallback
        in case the agent emits action_result without a prior scan_result.

        True when the task is done with (terminal, or gone): the caller drops its id
        from the interactive set once its commit succeeded. The first terminal result
        stands: a duplicate (the agent's replay) changes nothing, and an error after a
        completion no longer turns it into a failure. A report from another agent than
        the task's own is ignored.
        """
        from app.models.agents import AgentTask
        from app.services.discovered_hosts import plain_from_agent

        # The result is kept as it came, raw banners and all: one NUL in them failed the
        # commit, and with it the hosts that are saved in the same transaction.
        payload = plain_from_agent(report.payload or {})
        report_type = report.type

        row_q = await session.execute(select(AgentTask).where(AgentTask.id == task_uuid))
        task = row_q.scalar_one_or_none()
        if task is None:
            return True
        if report.agent_id is not None and str(task.agent_id) != str(report.agent_id):
            logger.warning(
                "Agent %s reported on task %s of another agent; ignored",
                report.agent_id,
                task_uuid,
            )
            return False

        terminal_already = task.status in (
            "completed",
            "failed",
            "cancelled",
        )

        if report_type == AgentReportType.SCAN_PROGRESS:
            if terminal_already:
                return False
            pct = int(payload.get("progress", task.progress or 0))
            task.progress = max(0, min(100, pct))
            if task.status == "pending":
                task.status = "running"
                task.started_at = task.started_at or datetime.now(UTC)
            live = dict(task.result or {})
            live["scanner"] = payload.get("scanner")
            live["devices_found"] = payload.get(
                "devices_found",
                live.get("devices_found", 0),
            )
            live["status"] = payload.get(
                "status",
                live.get("status", "running"),
            )
            task.result = live

        elif report_type == AgentReportType.SCAN_RESULT:
            # If the operator cancelled the task while it was running,
            # don't resurrect it as "completed" when the agent's late
            # scan_result eventually lands. Its id leaves the interactive
            # set so any further reports are ignored too. A completed task
            # keeps its first result (a replay of the report). A cancelled one is
            # marked: the late result's hosts are saved with this report, and a
            # replay of it saves them no more (E66).
            if task.status == "cancelled":
                if LATE_RESULT_SAVED not in (task.result or {}):
                    task.result = {
                        **(task.result or {}),
                        LATE_RESULT_SAVED: datetime.now(UTC).isoformat(),
                    }
                return True
            if task.status == "completed":
                return True
            devices = payload.get("devices") or []
            # As for the hosts it saves (``_persist_scan_result``): the agent, or a device
            # it asked, decides how long these are, and they are stored in one row (E1349).
            devices = devices[:_MAX_HOSTS] if isinstance(devices, list) else []
            # A scan that did not finish (its time ran out, a scanner failed) reports the
            # hosts it found with the reason, as a scheduled run does (E355, E371).
            unfinished = payload.get("status") == "failed"
            if not terminal_already:
                await self._count_finished_task(session, task, failed=unfinished)
            task.status = "failed" if unfinished else "completed"
            # None also when the server had given the task up before this came (E1586).
            task.error_message = (
                str(payload.get("error") or "The scan did not finish")[:4000]
                if unfinished
                else None
            )
            task.progress = 100
            task.completed_at = datetime.now(UTC)
            note = (task.result or {}).get("note")  # The server's own, from the dispatch
            task.result = {
                "devices": devices,
                "total": payload.get("total", len(devices)),
                **({"note": note} if note else {}),
            }
            return True

        elif report_type == AgentReportType.ACTION_RESULT:
            if not terminal_already:
                inner = payload.get("result")
                # How a handler of the agent says that it could not do it.
                error = inner.get("error") if isinstance(inner, dict) else None
                if error:
                    task.status = "failed"
                    task.error_message = str(error)
                else:
                    task.status = "completed"
                    task.progress = 100
                task.completed_at = datetime.now(UTC)
                if inner is not None and not task.result:
                    task.result = inner if isinstance(inner, dict) else {"data": inner}
                await self._count_finished_task(session, task, failed=bool(error))
            return True

        elif report_type == AgentReportType.ERROR:
            if not terminal_already:
                task.status = "failed"
                task.completed_at = datetime.now(UTC)
                task.error_message = str(payload.get("message", "Agent reported error"))
                await self._count_finished_task(session, task, failed=True)
            return True
        return False

    @staticmethod
    async def _count_finished_task(session: AsyncSession, task: Any, *, failed: bool) -> None:
        """The agent's task counters, which only ``PersistentAgentService.update_task``
        (an agent that reports over HTTP) moved."""
        from app.models.agents import RemoteAgent

        await session.execute(
            update(RemoteAgent)
            .where(RemoteAgent.id == task.agent_id, RemoteAgent.deleted_at.is_(None))
            .values(
                total_tasks_executed=RemoteAgent.total_tasks_executed + 1,
                failed_tasks=RemoteAgent.failed_tasks + int(failed),
            )
        )

    async def unregister_connection(
        self, agent_id: str, connection: AgentConnection | None = None
    ) -> None:
        """Unregister agent connection. With ``connection``, that one only: a socket that
        ends after its agent connected again stops its own connection and leaves the
        newer one registered (12-18 recheck)."""
        if connection is None:
            connection = self._connections.pop(agent_id, None)
        elif self._connections.get(agent_id) is connection:
            del self._connections[agent_id]
        if connection:
            await connection.stop()
            logger.info("Agent unregistered: %s", agent_id)

    def detach_connection(self, agent_id: str, connection: AgentConnection) -> None:
        """Take ``connection`` out of the registry, if it is still the one registered
        for ``agent_id``, without stopping it: a socket being closed takes no new
        command. Nothing here awaits, so no command finds it meanwhile, and
        the connection refuses commands sent through references taken before (F56)."""
        if self._connections.get(agent_id) is connection:
            del self._connections[agent_id]
        detach = getattr(connection, "detach", None)
        if callable(detach):
            detach()

    def get_connection(self, agent_id: str) -> AgentConnection | None:
        """Get agent connection by ID."""
        return self._connections.get(agent_id)

    def get_connection_for_site(self, site_id: UUID) -> AgentConnection | None:
        """Get agent connection for a site."""
        # Snapshot via list() so concurrent register/unregister don't
        # raise RuntimeError: dictionary changed size during iteration.
        for conn in list(self._connections.values()):
            if conn.info.site_id == site_id:
                return conn
        return None

    def connections_for_site(self, site_id: UUID) -> list[tuple[str, AgentConnection]]:
        """Snapshot list of (agent_id, connection) for the given site.

        external callers were reaching into the
        private ``_connections`` dict to iterate connections at a site,
        which races with the WS handler's register_connection /
        unregister_connection mutating that dict from a different
        coroutine. Calling list() takes a thread-safe snapshot of the
        ``dict_items`` view.
        """
        return [
            (aid, conn)
            for aid, conn in list(self._connections.items())
            if conn and conn.info and conn.info.site_id == site_id
        ]

    def list_agents(self) -> list[AgentInfo]:
        """List all connected agents."""
        return [conn.info for conn in list(self._connections.values())]

    async def send_command_to_site(
        self,
        site_id: UUID,
        command: AgentCommand,
        wait_result: bool = True,
    ) -> CommandResult | None:
        """Send command to agent for a specific site."""
        connection: AgentConnection | RemoteAgentConnection | None = self.get_connection_for_site(
            site_id
        )
        if connection is None:
            connection = await self._relay_for_site(site_id)
        if connection is None:
            raise AgentNotFoundError(f"No agent connected for site {site_id}")

        return await connection.send_command(command, wait_result)

    async def _relay_for_site(self, site_id: UUID) -> RemoteAgentConnection | None:
        """A relay to an online agent of the site whose socket another process holds."""
        from app.db import async_session_factory
        from app.models.agents import RemoteAgent

        async with async_session_factory() as session:
            agent_ids = (
                (
                    await session.execute(
                        select(RemoteAgent.id)
                        .where(
                            RemoteAgent.site_id == site_id,
                            RemoteAgent.deleted_at.is_(None),
                            RemoteAgent.is_approved.is_(True),
                            RemoteAgent.is_enabled.is_(True),
                            RemoteAgent.status == AgentStatus.ONLINE.value,
                        )
                        .order_by(RemoteAgent.last_heartbeat.desc().nulls_last())
                        .limit(1)
                    )
                )
                .scalars()
                .all()
            )
        for agent_id in agent_ids:
            found = self.find_connection(str(agent_id), site_id, db_status=AgentStatus.ONLINE.value)
            if isinstance(found, RemoteAgentConnection):
                return found
        return None

    async def proxy_http_via_site(
        self,
        site_id: UUID,
        *,
        url: str,
        allowed_hosts: Iterable[str] | None = None,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
        username: str | None = None,
        password: str | None = None,
        verify_ssl: bool = False,
        timeout: float = 15.0,
    ) -> CommandResult | None:
        """Edge bridge: have the site's agent proxy an HTTP request to a LAN device.

        For appliance sites the controller can't reach directly (the device — a
        camera/PBX — can't join the overlay), the agent on that LAN executes the
        request and returns the response. Pairs with the agent-side ``proxy_http``
        handler. Raises ``AgentNotFoundError`` if no agent is connected for the
        site. See docs.freesdn.org.

        The single chokepoint for every proxied request (``AgentHTTPTransport``
        and ``reach_device_http`` both end here), so the policy in
        ``app.services.agent_proxy_policy`` is applied here, before anything is
        sent: ``url`` must name one of ``allowed_hosts`` (the device the caller
        means to reach; no allow-list means nothing is allowed), never loopback,
        link-local or metadata, and FreeSDN's own credentials are stripped from
        ``headers``. A request-scoped site-limited caller must also hold a grant
        on ``site_id``. Raises ``AgentProxyRefused`` (a ``ValueError``) when the
        policy refuses.
        """
        from app.core.site_access import assert_site_access_for_request
        from app.services.agent_proxy_policy import check_proxy_target, scrub_request_headers

        check_proxy_target(url, allowed_hosts)
        assert_site_access_for_request(site_id, detail="Site not found")
        command = AgentCommand(
            type=AgentCommandType.PROXY_HTTP,
            payload={
                "url": url,
                "method": method,
                "headers": scrub_request_headers(headers),
                "body": body,
                "username": username,
                "password": password,
                "verify_ssl": verify_ssl,
                "timeout": timeout,
            },
            timeout_seconds=timeout + 10,
        )
        return await self.send_command_to_site(site_id, command, wait_result=True)

    async def broadcast_command(
        self,
        command: AgentCommand,
        site_ids: list[UUID] | None = None,
    ) -> dict[str, CommandResult]:
        """
        Broadcast command to multiple agents.

        Args:
            command: Command to send
            site_ids: Optional list of site IDs to target (all if None)

        Returns:
            Dict mapping agent_id to result
        """
        results = {}

        # list(): same race the "Audit HIGH #3 fix" note at :1353 describes and
        # that :1344, :1361 and :1367 already guard against -- this fourth
        # fan-out was missed by that sweep. send_command below awaits, and the
        # agent WebSocket handler mutates this dict from another coroutine.
        for agent_id, connection in list(self._connections.items()):
            if site_ids is None or connection.info.site_id in site_ids:
                try:
                    result = await connection.send_command(command, wait_result=True)
                    if result:
                        results[agent_id] = result
                except Exception as e:
                    results[agent_id] = CommandResult(
                        command_id=command.id,
                        success=False,
                        error=reply_text(e),
                    )

        return results


# =============================================================================
# Remote Discovery Service
# =============================================================================


class RemoteDiscoveryService:
    """
    Service for coordinating device discovery on remote sites via agents.
    """

    def __init__(self, agent_registry: AgentRegistryService):
        self.registry = agent_registry

    async def start_remote_scan(
        self,
        site_id: UUID,
        targets: list[str],
        methods: list[str] | None = None,
        ports: list[int] | None = None,
    ) -> str:
        """
        Start network scan on remote site.

        Returns:
            Scan ID for tracking progress
        """
        command = AgentCommand(
            type=AgentCommandType.SCAN_NETWORK,
            payload={
                "targets": targets,
                "methods": methods or ["tcp_connect", "mdns", "ssdp"],
                "ports": ports,
            },
            timeout_seconds=300.0,  # 5 minute timeout for scans
        )

        await self.registry.send_command_to_site(site_id, command, wait_result=False)

        # Return scan ID (command ID serves as scan ID)
        return command.id

    async def get_scan_progress(
        self,
        site_id: UUID,
        scan_id: str,
    ) -> dict[str, Any] | None:
        """Get progress of remote scan."""
        command = AgentCommand(
            type=AgentCommandType.REPORT_STATUS,
            payload={"scan_id": scan_id},
            timeout_seconds=10.0,
        )

        result = await self.registry.send_command_to_site(site_id, command)
        if result and result.success:
            return result.result  # type: ignore[no-any-return]
        return None

    async def fingerprint_remote_device(
        self,
        site_id: UUID,
        ip_address: str,
    ) -> dict[str, Any] | None:
        """Fingerprint a device on remote site."""
        command = AgentCommand(
            type=AgentCommandType.FINGERPRINT_DEVICE,
            payload={"ip_address": ip_address},
            timeout_seconds=60.0,
        )

        result = await self.registry.send_command_to_site(site_id, command)
        if result and result.success:
            return result.result  # type: ignore[no-any-return]
        return None


# =============================================================================
# Remote Control Service
# =============================================================================


class RemoteControlService:
    """
    Service for executing device control actions on remote sites via agents.
    """

    def __init__(self, agent_registry: AgentRegistryService):
        self.registry = agent_registry

    async def execute_action(
        self,
        site_id: UUID,
        device_id: str,
        action: str,
        params: dict[str, Any] | None = None,
    ) -> CommandResult:
        """Execute device action on remote site."""
        command = AgentCommand(
            type=AgentCommandType.EXECUTE_ACTION,
            payload={
                "device_id": device_id,
                "action": action,
                "params": params or {},
            },
            timeout_seconds=60.0,
        )

        result = await self.registry.send_command_to_site(site_id, command)
        return result or CommandResult(
            command_id=command.id,
            success=False,
            error="No response from agent",
        )

    async def push_config(
        self,
        site_id: UUID,
        device_id: str,
        config: dict[str, Any],
    ) -> CommandResult | None:
        """Push configuration to device on remote site."""
        command = AgentCommand(
            type=AgentCommandType.PUSH_CONFIG,
            payload={
                "device_id": device_id,
                "config": config,
            },
            timeout_seconds=120.0,
        )

        return await self.registry.send_command_to_site(site_id, command)

    async def backup_config(
        self,
        site_id: UUID,
        device_id: str,
    ) -> dict[str, Any] | None:
        """Backup configuration from device on remote site."""
        command = AgentCommand(
            type=AgentCommandType.BACKUP_CONFIG,
            payload={"device_id": device_id},
            timeout_seconds=60.0,
        )

        result = await self.registry.send_command_to_site(site_id, command)
        if result and result.success:
            return result.result  # type: ignore[no-any-return]
        return None


# =============================================================================
# Persistent Agent Service (DB-backed)
# =============================================================================


class PersistentAgentService:
    """
    Database-backed agent management service.

    Bridges in-memory WebSocket connections (AgentRegistryService) with
    PostgreSQL persistence for agent registration, heartbeats, tasks,
    and approval workflows.

    Usage pattern:
        - REST API endpoints use this service for CRUD operations
        - WebSocket handler uses AgentRegistryService for real-time comms
        - This service syncs state between the two layers
    """

    def __init__(self, db: AsyncSession):
        self.db = db

    # -------------------------------------------------------------------------
    # Agent Registration & CRUD
    # -------------------------------------------------------------------------

    async def register_agent(
        self,
        name: str,
        site_id: UUID,
        organization_id: UUID,
        description: str | None = None,
        agent_type: str = "site",
    ) -> tuple["RemoteAgent", str]:
        """
        Register a new agent and return the model + one-time API key.

        Returns:
            Tuple of (RemoteAgent, plaintext_api_key)
        """
        from app.models.agents import RemoteAgent

        # Generate credentials
        api_key = secrets.token_urlsafe(32)
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()

        agent = RemoteAgent(
            agent_key=key_hash,
            name=name,
            description=description,
            agent_type=agent_type,
            site_id=site_id,
            organization_id=organization_id,
            status="offline",
        )

        self.db.add(agent)
        await self.db.flush()
        await self.db.refresh(agent)

        return agent, api_key

    async def verify_credentials(
        self,
        agent_id: UUID,
        api_key: str,
    ) -> "RemoteAgent | None":
        """Verify agent credentials. Returns agent if valid.

        An agent of a deleted or deactivated organization is refused like a
        wrong key: the organization's users are signed out, and its machines
        stop too.
        """
        from app.core.organization_access import organization_admits
        from app.models.agents import RemoteAgent

        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        result = await self.db.execute(
            select(RemoteAgent).where(
                RemoteAgent.id == agent_id,
                RemoteAgent.agent_key == key_hash,
                RemoteAgent.deleted_at.is_(None),
            )
        )
        agent = result.scalar_one_or_none()
        if agent is None or not await organization_admits(self.db, agent):
            return None
        return agent

    async def get_agent(self, agent_id: UUID) -> "RemoteAgent | None":
        """Get agent by ID."""
        from app.models.agents import RemoteAgent

        result = await self.db.execute(
            select(RemoteAgent).where(
                RemoteAgent.id == agent_id,
                RemoteAgent.deleted_at.is_(None),
            )
        )
        return result.scalar_one_or_none()

    async def list_agents(
        self,
        organization_id: UUID | None = None,
        site_id: UUID | None = None,
        status: str | None = None,
        agent_type: str | None = None,
        is_approved: bool | None = None,
        is_enabled: bool | None = None,
        limit: int = 100,
        offset: int = 0,
        accessible_site_ids: set[UUID] | None = None,
    ) -> tuple[list["RemoteAgent"], int]:
        """
        List agents with filtering.

        Returns:
            Tuple of (agents, total_count)
        """
        from sqlalchemy import func as sa_func

        from app.models.agents import RemoteAgent

        query = select(RemoteAgent).where(RemoteAgent.deleted_at.is_(None))
        count_query = select(sa_func.count(RemoteAgent.id)).where(RemoteAgent.deleted_at.is_(None))

        if organization_id:
            query = query.where(RemoteAgent.organization_id == organization_id)
            count_query = count_query.where(RemoteAgent.organization_id == organization_id)
        if site_id:
            query = query.where(RemoteAgent.site_id == site_id)
            count_query = count_query.where(RemoteAgent.site_id == site_id)
        # site-limited callers only see agents in granted sites.
        if accessible_site_ids is not None:
            query = query.where(RemoteAgent.site_id.in_(accessible_site_ids))
            count_query = count_query.where(RemoteAgent.site_id.in_(accessible_site_ids))
        if status:
            query = query.where(RemoteAgent.status == status)
            count_query = count_query.where(RemoteAgent.status == status)
        if agent_type:
            query = query.where(RemoteAgent.agent_type == agent_type)
            count_query = count_query.where(RemoteAgent.agent_type == agent_type)
        if is_approved is not None:
            query = query.where(RemoteAgent.is_approved == is_approved)
            count_query = count_query.where(RemoteAgent.is_approved == is_approved)
        if is_enabled is not None:
            query = query.where(RemoteAgent.is_enabled == is_enabled)
            count_query = count_query.where(RemoteAgent.is_enabled == is_enabled)

        total = (await self.db.execute(count_query)).scalar() or 0

        query = query.order_by(RemoteAgent.created_at.desc())
        query = query.limit(limit).offset(offset)
        result = await self.db.execute(query)
        agents = list(result.scalars().all())

        return agents, total

    async def update_agent(
        self,
        agent_id: UUID,
        **kwargs: Any,
    ) -> "RemoteAgent | None":
        """Update agent fields."""
        agent = await self.get_agent(agent_id)
        if not agent:
            return None

        for key, value in kwargs.items():
            if hasattr(agent, key) and value is not None:
                setattr(agent, key, value)

        await self.db.flush()
        await self.db.refresh(agent)
        return agent

    async def approve_agent(
        self,
        agent_id: UUID,
        approved_by_id: UUID,
    ) -> "RemoteAgent | None":
        """Approve an agent for task execution."""
        agent = await self.get_agent(agent_id)
        if not agent:
            return None

        agent.is_approved = True
        agent.approved_at = datetime.now(UTC)
        agent.approved_by_id = approved_by_id

        await self.db.flush()
        await self.db.refresh(agent)
        return agent

    async def soft_delete_agent(
        self,
        agent_id: UUID,
        logdb_session: "AsyncSession | None" = None,
    ) -> bool:
        """Soft-delete an agent and purge its heartbeats.

        Revokes this agent's own access and nothing else: ``deleted_at`` makes
        ``verify_credentials`` refuse its key on every path (REST, the agent
        WebSocket, update checks). The caller drops its live socket.

        It deliberately leaves the site's ``SiteVPNConfiguration`` rows alone.
        This used to tombstone every WireGuard config at the agent's site
        (peer key, endpoint and allowed IPs cleared, disabled, status
        "revoked"), but that row is the site's VPN connection, not the agent's.
        Nothing binds a WireGuard config to an agent (the agent has no WireGuard
        key, ``/vpn/wireguard/provision-agent`` takes no agent id, and a
        brain-VPN import stores the brain server's key in the same column), so
        deleting any one agent switched the whole site's WireGuard link off for
        every other agent and for FreeSDN. It never touched the gateway either:
        a peer added there by hand has to be removed there by hand.
        """
        agent = await self.get_agent(agent_id)
        if not agent:
            return False

        # Purge heartbeats from LogDB (prevents orphaned time-series data)
        if logdb_session is None:
            raise RuntimeError(
                "logdb_session is required for soft_delete_agent. Ensure LOGDB_URL is configured."
            )
        from app.models.agents import AgentHeartbeat

        await logdb_session.execute(
            delete(AgentHeartbeat).where(AgentHeartbeat.agent_id == agent_id)
        )

        agent.deleted_at = datetime.now(UTC)
        agent.status = "offline"
        await self.db.flush()
        return True

    async def get_agent_stats(
        self,
        organization_id: UUID | None = None,
        scope: Any = None,
    ) -> dict[str, Any]:
        """Aggregate agent statistics.

        ``scope`` is an extra WHERE clause (a site-limited caller's
        ``site_scope_filter``), so the endpoint keeps one query instead of a copy.
        ``by_type`` and ``by_platform`` were declared in the response and never
        filled, so they were always empty; an agent that has not sent a heartbeat
        yet has no platform and counts as "unknown".
        """
        from sqlalchemy import case
        from sqlalchemy import func as sa_func

        from app.models.agents import RemoteAgent

        filters: list[Any] = [RemoteAgent.deleted_at.is_(None)]
        if organization_id:
            filters.append(RemoteAgent.organization_id == organization_id)
        if scope is not None:
            filters.append(scope)

        row = (
            await self.db.execute(
                select(
                    sa_func.count(RemoteAgent.id).label("total"),
                    sa_func.count(case((RemoteAgent.status == "online", 1))).label("online"),
                    sa_func.count(case((RemoteAgent.status == "offline", 1))).label("offline"),
                    sa_func.count(case((RemoteAgent.status == "error", 1))).label("error"),
                    sa_func.count(case((RemoteAgent.is_approved == False, 1))).label(  # noqa: E712
                        "pending_approval"
                    ),
                ).where(*filters)
            )
        ).one()

        by_type: dict[str, int] = {}
        for agent_type, count in (
            await self.db.execute(
                select(RemoteAgent.agent_type, sa_func.count(RemoteAgent.id))
                .where(*filters)
                .group_by(RemoteAgent.agent_type)
            )
        ).all():
            by_type[str(agent_type)] = int(count)

        by_platform: dict[str, int] = {}
        for platform, count in (
            await self.db.execute(
                select(RemoteAgent.platform, sa_func.count(RemoteAgent.id))
                .where(*filters)
                .group_by(RemoteAgent.platform)
            )
        ).all():
            key = str(platform) if platform else "unknown"
            by_platform[key] = by_platform.get(key, 0) + int(count)

        return {
            "total": row.total,
            "online": row.online,
            "offline": row.offline,
            "error": reply_text(row.error),
            "pending_approval": row.pending_approval,
            "by_type": by_type,
            "by_platform": by_platform,
        }

    # -------------------------------------------------------------------------
    # Heartbeats
    # -------------------------------------------------------------------------

    async def record_heartbeat(
        self,
        agent_id: UUID,
        cpu_percent: float,
        memory_percent: float,
        disk_percent: float,
        status: str = "online",
        latency_ms: float | None = None,
        managed_devices: int = 0,
        active_tasks: int = 0,
        logdb_session: "AsyncSession | None" = None,
    ) -> "AgentHeartbeat":
        """Record a heartbeat from an agent and update agent status.

        Args:
            logdb_session: Optional separate session for time-series writes.
                           If provided, heartbeat is written to logdb; agent
                           status is always updated via self.db (primary).
        """
        from app.models.agents import AgentHeartbeat, RemoteAgent

        now = datetime.now(UTC)
        if logdb_session is None:
            raise RuntimeError(
                "logdb_session is required for record_heartbeat. "
                "LogDB is mandatory for time-series data."
            )
        ts_session = logdb_session

        # Create heartbeat record (written to logdb when available)
        heartbeat = AgentHeartbeat(
            agent_id=agent_id,
            timestamp=now,
            cpu_percent=cpu_percent,
            memory_percent=memory_percent,
            disk_percent=disk_percent,
            status=status,
            latency_ms=latency_ms,
            managed_devices=managed_devices,
            active_tasks=active_tasks,
        )
        ts_session.add(heartbeat)

        # Update agent last_heartbeat and status (always primary DB)
        await self.db.execute(
            update(RemoteAgent)
            .where(RemoteAgent.id == agent_id)
            .values(
                last_heartbeat=now,
                last_seen=now,
                status=status,
            )
        )

        await ts_session.flush()
        await self.db.flush()
        return heartbeat

    async def get_heartbeats(
        self,
        agent_id: UUID,
        limit: int = 100,
        since: datetime | None = None,
        logdb_session: "AsyncSession | None" = None,
    ) -> list["AgentHeartbeat"]:
        """Get heartbeat history for an agent."""
        from app.models.agents import AgentHeartbeat

        if logdb_session is None:
            raise RuntimeError(
                "logdb_session is required for get_heartbeats. "
                "LogDB is mandatory for time-series data."
            )
        ts_session = logdb_session
        query = (
            select(AgentHeartbeat)
            .where(AgentHeartbeat.agent_id == agent_id)
            .order_by(AgentHeartbeat.timestamp.desc())
            .limit(limit)
        )
        if since:
            query = query.where(AgentHeartbeat.timestamp >= since)

        result = await ts_session.execute(query)
        return list(result.scalars().all())

    async def purge_old_heartbeats(
        self, days: int = 7, logdb_session: "AsyncSession | None" = None
    ) -> int:
        """Delete heartbeat records older than N days."""
        from datetime import timedelta

        from sqlalchemy import delete

        from app.models.agents import AgentHeartbeat

        if logdb_session is None:
            raise RuntimeError(
                "logdb_session is required for purge_old_heartbeats. "
                "LogDB is mandatory for time-series data."
            )
        ts_session = logdb_session
        cutoff = datetime.now(UTC) - timedelta(days=days)

        result = await ts_session.execute(
            delete(AgentHeartbeat).where(AgentHeartbeat.timestamp < cutoff)
        )
        await ts_session.flush()
        return result.rowcount or 0  # type: ignore[attr-defined]

    # -------------------------------------------------------------------------
    # Tasks
    # -------------------------------------------------------------------------

    async def create_task(
        self,
        agent_id: UUID,
        task_type: str,
        task_data: dict[str, Any] | None = None,
        priority: int = 5,
        scheduled_at: datetime | None = None,
        max_retries: int = 3,
    ) -> "AgentTask":
        """Create a task for an agent."""
        from app.models.agents import AgentTask

        task = AgentTask(
            agent_id=agent_id,
            task_type=task_type,
            task_data=task_data or {},
            priority=priority,
            scheduled_at=scheduled_at,
            max_retries=max_retries,
            status="pending",
        )
        self.db.add(task)
        await self.db.flush()
        await self.db.refresh(task)
        return task

    async def get_pending_tasks(
        self,
        agent_id: UUID,
    ) -> list["AgentTask"]:
        """Get the due pending tasks for an agent, ordered by priority.

        This is the due-time path: each task is re-checked as it is handed out.
        A task cancelled meanwhile is no longer pending and is not returned; a
        task whose requester may no longer run it, or a device change while
        read-only mode is on, is marked failed with the reason instead. A
        device change is handed out only once its audit record is committed; if
        the record cannot be written it stays pending.
        """
        from app.models.agents import AgentTask, RemoteAgent

        now = datetime.now(UTC)
        query = (
            select(AgentTask)
            .where(
                AgentTask.agent_id == agent_id,
                AgentTask.status == "pending",
            )
            .where((AgentTask.scheduled_at.is_(None)) | (AgentTask.scheduled_at <= now))
            .order_by(AgentTask.priority.asc(), AgentTask.created_at.asc())
            .with_for_update(skip_locked=True)
        )
        result = await self.db.execute(query)
        tasks = list(result.scalars().all())
        if not tasks:
            return tasks
        # freesdn:include-deleted - the agent is loaded deleted or not, so that
        # refusal_at_dispatch can refuse a deleted agent's tasks by name.
        agent = await self.db.get(RemoteAgent, agent_id)
        due: list[AgentTask] = []
        changed = False
        for task in tasks:
            reason = await self.refusal_at_dispatch(task, agent)
            if reason is None:
                if str(task.task_type) in DEVICE_WRITE_TASK_TYPES:
                    try:
                        await record_device_task_handout(
                            self.db,
                            task,
                            agent,
                            UUID(str((task.task_data or {})[REQUESTED_BY_KEY])),
                            "poll",
                        )
                    except Exception:
                        logger.error(
                            "Agent task %s withheld: its audit record could not be written",
                            task.id,
                        )
                        continue
                    changed = True
                due.append(task)
                continue
            task.status = "failed"
            task.error_message = reason
            task.completed_at = now
            changed = True
        if changed:
            # Nothing is handed out unless this commit, which carries the audit
            # rows, succeeds.
            await self.db.commit()
        if any(str(t.task_type) in DEVICE_WRITE_TASK_TYPES for t in due):
            # The audit writes can wait past a switch to read-only: read it again
            # (Postgres included: RO-1) before any device change is handed out.
            from app.core.runtime_flags import refresh_adapter_read_only
            from app.services.adapter_staging import AdapterStagingService

            await refresh_adapter_read_only()
            if AdapterStagingService.is_read_only():
                kept: list[AgentTask] = []
                for task in due:
                    if str(task.task_type) in DEVICE_WRITE_TASK_TYPES:
                        task.status = "failed"
                        task.error_message = "Read-only mode is on: the device change was not sent."
                        task.completed_at = now
                    else:
                        kept.append(task)
                await self.db.commit()
                due = kept
        return due

    async def refusal_at_dispatch(self, task: "AgentTask", agent: Any) -> str | None:
        """Why ``task`` may not be handed to ``agent`` now, or None when it may."""
        from app.services.adapter_staging import AdapterStagingService

        write = str(task.task_type) in DEVICE_WRITE_TASK_TYPES
        if write and AdapterStagingService.is_read_only():
            return "Read-only mode is on: the device change was not sent."
        if agent is None or agent.deleted_at is not None or not agent.is_approved:
            return "The agent is no longer approved."
        requester = (task.task_data or {}).get(REQUESTED_BY_KEY)
        if requester is None:
            # Tasks FreeSDN creates itself (discovery scans) carry no requester;
            # a device change always does.
            return "No requester is recorded for this device change." if write else None
        from app.tasks.bulk_operations import _load_user_for_authz

        try:
            user = await _load_user_for_authz(self.db, UUID(str(requester)))
        except ValueError:
            user = None
        if user is None or (
            not user.is_superuser and user.organization_id != agent.organization_id
        ):
            return "The person who asked for this task can no longer act."
        if not user.has_site_permission("agent:write", agent.site_id):
            return "The person who asked for this task may no longer run it at this site."
        return None

    async def update_task(
        self,
        task_id: UUID,
        **kwargs: Any,
    ) -> "AgentTask | None":
        """Update a task's status/progress/result."""
        from app.models.agents import AgentTask

        result = await self.db.execute(select(AgentTask).where(AgentTask.id == task_id))
        task = result.scalar_one_or_none()
        if not task:
            return None

        now = datetime.now(UTC)

        # refuse to mutate a task that has already reached a
        # terminal state. Without this guard, a key-holding agent could PATCH a
        # cancelled task back to running/completed (defeating an operator
        # cancel) or repeatedly PATCH status=failed to inflate
        # total_tasks_executed/failed_tasks. Mirrors the terminal_already guard
        # in _handle_report. A cancel of an already-terminal task becomes a
        # no-op, which is correct.
        if task.status in ("completed", "failed", "cancelled"):
            return task

        for key, value in kwargs.items():
            if hasattr(task, key) and value is not None:
                setattr(task, key, value)

        # Auto-set timestamps based on status transitions
        new_status = kwargs.get("status")
        if new_status == "running" and not task.started_at:
            task.started_at = now
        elif new_status in ("completed", "failed", "cancelled"):
            task.completed_at = now
            # Update agent stats
            agent = await self.get_agent(task.agent_id)
            if agent:
                agent.total_tasks_executed += 1
                if new_status == "failed":
                    agent.failed_tasks += 1

        await self.db.flush()
        await self.db.refresh(task)
        return task

    async def cancel_task(self, task_id: UUID) -> bool:
        """Cancel a pending/running task. False when it has finished before, or is not there."""
        task = await self.update_task(task_id, status="cancelled")
        return task is not None and task.status == "cancelled"

    async def get_agent_tasks(
        self,
        agent_id: UUID,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list["AgentTask"]:
        """Get tasks for an agent."""
        from app.models.agents import AgentTask

        query = (
            select(AgentTask)
            .where(AgentTask.agent_id == agent_id)
            .order_by(AgentTask.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        if status:
            query = query.where(AgentTask.status == status)

        result = await self.db.execute(query)
        return list(result.scalars().all())

    # -------------------------------------------------------------------------
    # Stale Agent Cleanup
    # -------------------------------------------------------------------------

    async def mark_stale_agents_offline(
        self,
        timeout_seconds: int = 120,
    ) -> int:
        """Mark agents as offline if no heartbeat within timeout."""
        from datetime import timedelta

        from app.models.agents import RemoteAgent

        cutoff = datetime.now(UTC) - timedelta(seconds=timeout_seconds)

        result = await self.db.execute(
            update(RemoteAgent)
            .where(
                RemoteAgent.status == "online",
                RemoteAgent.last_heartbeat < cutoff,
                RemoteAgent.deleted_at.is_(None),
            )
            .values(
                status="offline",
                disconnected_at=datetime.now(UTC),
            )
        )
        await self.db.flush()
        return result.rowcount or 0  # type: ignore[attr-defined]

    async def get_agents_for_site(
        self,
        site_id: UUID,
    ) -> list["RemoteAgent"]:
        """Get all agents assigned to a site."""
        from app.models.agents import RemoteAgent

        result = await self.db.execute(
            select(RemoteAgent).where(
                RemoteAgent.site_id == site_id,
                RemoteAgent.deleted_at.is_(None),
            )
        )
        return list(result.scalars().all())
