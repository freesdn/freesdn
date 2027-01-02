# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Notification Service
===================================

Multi-channel notification system with templates and preferences.

Features:
- Email notifications (SMTP, SendGrid, SES)
- Slack/Teams webhooks
- In-app notifications
- Template rendering with Jinja2
- User notification preferences
- Delivery tracking
"""

import asyncio
import base64
import contextvars
import hashlib
import hmac
import html
import io
import json
import logging
import re
import smtplib
import socket
import ssl
import threading
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

# ---------------------------------------------------------------------------
# Email header injection hardening
# ---------------------------------------------------------------------------
# Any CR, LF, or NUL byte inside a header value allows an attacker to inject
# additional headers ("BCC: attacker@evil.tld", a fresh message body, etc.).
# We reject these characters outright rather than trying to encode them.
_EMAIL_HEADER_INJECTION_PATTERN = re.compile(r"[\r\n\x00]")


class _NotificationInputError(ValueError):
    """An input refusal with a fixed diagnostic, never the supplied value."""

    def __init__(self, reason: str):
        messages = {
            "type": "Invalid email header value: expected a string",
            "injection": "Email header value contains newline or NUL byte (header injection attempt)",
            "address": "Invalid email address",
            "smtp_host": "SMTP host blocked (SSRF): it is, or resolves to, an address "
            "FreeSDN does not connect to (config error)",
        }
        super().__init__(messages.get(reason, "Invalid notification input (config error)"))


def _sanitize_header_value(value: str, max_length: int = 998) -> str:
    """Sanitize a value for use in an email header.

    Rejects newlines (CR/LF) and NUL bytes which are used for header
    injection. Truncates to ``max_length`` characters (default 998, the
    RFC 5322 line length limit).
    """
    if not isinstance(value, str):
        raise _NotificationInputError("type")
    if _EMAIL_HEADER_INJECTION_PATTERN.search(value):
        raise _NotificationInputError("injection")
    return value[:max_length]


def _validate_email_address(address: str) -> str:
    """Validate an email address and return it sanitized.

    Performs injection-safe sanitization then a permissive RFC 5322 shape
    check via :func:`email.utils.parseaddr`.
    """
    # RFC 5321 caps a complete path at 256 octets; we allow a little more slack
    # for display-name + angle-addr forms commonly used in From headers.
    sanitized = _sanitize_header_value(address, max_length=320)

    from email.utils import parseaddr

    _name, addr = parseaddr(sanitized)
    if not addr or "@" not in addr:
        raise _NotificationInputError("address")
    # Re-check the parsed components for injection, just in case parseaddr
    # ever returns unsanitized content.
    if _EMAIL_HEADER_INJECTION_PATTERN.search(addr):
        raise _NotificationInputError("injection")
    return addr


import jinja2
from jinja2 import BaseLoader, select_autoescape
from jinja2.sandbox import SandboxedEnvironment
from sqlalchemy import and_, func, or_, select, text
from sqlalchemy import update as sa_update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from app.core.kept_secrets import same_receiver
from app.core.security_utils import HostNotResolvedError, safe_http_request
from app.core.tls_errors import tls_verify_failure
from app.core.url_secrets import reply_text
from app.models.notification import (
    InAppNotification,
    NotificationDelivery,
    NotificationPreference,
    NotificationProviderRecord,
)

logger = logging.getLogger(__name__)

# Notification template directory
_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates" / "notifications"
_TEMPLATE_CACHE: dict[str, dict[str, Any]] = {}


def _load_notification_templates(locale: str = "en") -> dict[str, Any]:
    """Load notification templates for the given locale, with English fallback."""
    if locale in _TEMPLATE_CACHE:
        return _TEMPLATE_CACHE[locale]

    template_file = _TEMPLATES_DIR / f"{locale}.json"
    if not template_file.exists():
        # Fallback to English
        template_file = _TEMPLATES_DIR / "en.json"
        if not template_file.exists():
            return {}

    try:
        with open(template_file, encoding="utf-8") as f:
            templates = json.load(f)
        _TEMPLATE_CACHE[locale] = templates
        return templates
    except Exception as e:
        logger.error("Failed to load notification templates for locale '%s': %s", locale, e)
        return {}


# =============================================================================
# Enums
# =============================================================================


class NotificationChannel(StrEnum):
    """Notification delivery channels."""

    EMAIL = "email"
    SLACK = "slack"
    TEAMS = "teams"
    WEBHOOK = "webhook"
    IN_APP = "in_app"
    SMS = "sms"
    WHATSAPP = "whatsapp"


class NotificationSeverity(StrEnum):
    """Notification severity levels."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class NotificationCategory(StrEnum):
    """Notification categories."""

    SYSTEM = "system"
    SECURITY = "security"
    DEVICE = "device"
    NETWORK = "network"
    ALERT = "alert"
    USER = "user"
    BILLING = "billing"


class DeliveryStatus(StrEnum):
    """Notification delivery status.

    SKIPPED is returned (with ``success=True``) when a channel send was
    intentionally suppressed by user preferences, category mute, quiet
    hours, or similar policy gates. Analytics MUST bucket SKIPPED
    separately from SENT — counting skips as "delivered" inflates the
    success rate. See ``NotificationService.send()`` for the gate points.
    """

    PENDING = "pending"
    SENT = "sent"
    DELIVERED = "delivered"
    FAILED = "failed"
    BOUNCED = "bounced"
    SKIPPED = "skipped"


# =============================================================================
# Exceptions
# =============================================================================


class NotificationError(Exception):
    """Base notification error."""

    pass


class DeliveryError(NotificationError):
    """Delivery failed error."""

    pass


class ProviderError(NotificationError):
    """Provider configuration error."""

    pass


class CredentialNotSealed(NotificationError):
    """A provider setting that holds a credential could not be encrypted, so nothing
    is stored: it was kept in plain text before (security review, Low)."""


class ProviderSecretWouldMove(NotificationError):
    """A change of a provider's address that keeps a stored secret: refused, so the
    secret is never sent to an address it was not given for (gate S4)."""

    def __init__(self, moved: list[str], held: list[str]) -> None:
        self.moved = moved
        self.held = held
        super().__init__(
            f"Changing this provider's {', '.join(moved)} needs its "
            f"{', '.join(held)} again in the same request; a stored secret is never "
            "sent to a new address."
        )


def _same_address(new: Any, old: Any) -> bool:
    """Whether two spellings of a provider's address name the same place: case,
    spaces and a trailing slash or dot aside; a port or a flag compares as text."""

    def norm(value: Any) -> str:
        return str(value if value is not None else "").strip().rstrip("/.").lower()

    return norm(new) == norm(old)


class TemplateError(NotificationError):
    """Template rendering error."""

    pass


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class NotificationPayload:
    """Notification content payload."""

    title: str
    body: str
    body_html: str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    action_url: str | None = None
    action_text: str | None = None
    # For the push services, which show it. Not in ``data``, which a webhook sends on.
    severity: str | None = None


@dataclass
class DeliveryResult:
    """Result of a notification delivery attempt."""

    success: bool
    channel: NotificationChannel
    status: DeliveryStatus
    message_id: str | None = None
    error: str | None = None
    provider_response: dict[str, Any] | None = None
    # NOTE: Provider type string (e.g. "smtp", "slack_webhook", "gmail_smtp")
    # used to populate ``NotificationDelivery.provider``. Each runtime
    # provider sets this before returning so analytics can break down
    # delivery success rates by provider. Previously this field did not
    # exist and ``_track_delivery`` raised AttributeError on every send,
    # silently breaking delivery tracking.
    provider: str | None = None
    # Identity of this attempt's tracking row, assigned only after its flush.
    # This is not proof of transaction commit or final recipient delivery.
    delivery_id: str | None = None
    # The one provider (its record's id) a failed message may be tried through again: its
    # try had no clear end, so it may have the message, and another would send it twice.
    through: str | None = None

    @property
    def unclear(self) -> bool:
        """Whether a failed try may have delivered the message all the same
        (:data:`_MAY_HAVE_ARRIVED`)."""
        return not self.success and _MAY_HAVE_ARRIVED in (self.error or "")

    @property
    def final_error(self) -> str | None:
        """Why it failed, from a sender that does not send it again (a password reset, an
        automation action, the page's own Send): with no clear end nobody else is asked,
        as that could deliver it twice, and whoever reads the reason must know."""
        error = reply_text(self.error)
        return f"{error}. It is not sent again" if self.unclear else error


@dataclass
class NotificationPreferences:
    """User notification preferences.

    ``category_settings`` holds per-category overrides as JSONB-shape, including
    mute state, e.g.::

        {
          "security": {"muted_until": "2026-06-01T00:00:00+00:00"},
          "billing":  {"muted_until": null},  # permanent mute
        }

    A category is considered muted when an entry exists and either
    ``muted_until`` is ``null`` (permanent) or is a future ISO-8601 timestamp.
    Past timestamps mean the snooze has expired (effectively unmuted).
    """

    user_id: UUID
    enabled_channels: list[NotificationChannel] = field(default_factory=list)
    category_settings: dict[str, dict[str, Any]] = field(default_factory=dict)
    quiet_hours: tuple[int, int] | None = None  # (start_hour, end_hour)
    email: str | None = None
    slack_user_id: str | None = None

    def is_category_muted(self, category: str | None) -> tuple[bool, str | None]:
        """Return ``(muted, reason)`` for a given category.

        ``muted_until=null`` -> permanently muted.
        Future ISO-8601 timestamp -> snoozed until that point.
        Past timestamp / missing entry -> not muted.
        """
        if not category:
            return False, None
        entry = self.category_settings.get(category) or {}
        if "muted_until" not in entry:
            return False, None
        muted_until_raw = entry.get("muted_until")
        if muted_until_raw is None:
            return True, f"category '{category}' permanently muted"
        try:
            muted_until = datetime.fromisoformat(str(muted_until_raw))
        except (TypeError, ValueError):
            return False, None
        if muted_until.tzinfo is None:
            muted_until = muted_until.replace(tzinfo=UTC)
        if muted_until > datetime.now(UTC):
            return True, f"category '{category}' snoozed until {muted_until.isoformat()}"
        return False, None

    def turned_off(self, channel: NotificationChannel, category: str) -> str | None:
        """Why the user turned this channel off, for everything or for ``category``; None
        when it is on. Quiet hours are not read here (:func:`turned_off_by_user`)."""
        if channel not in self.enabled_channels:
            return f"Channel {channel.value} disabled in user preferences"
        # The page's category table: {"alert": {"email": false}}.
        if (self.category_settings.get(category) or {}).get(channel.value) is False:
            return f"Channel {channel.value} disabled for category '{category}'"
        return self.is_category_muted(category)[1]

    def is_in_quiet_hours(self, now: datetime | None = None) -> bool:
        """Return True if ``now`` falls inside the user's quiet-hours window.

        Quiet hours that wrap midnight (e.g. 22:00 → 07:00) are handled.
        """
        if self.quiet_hours is None:
            return False
        start, end = self.quiet_hours
        current = (now or datetime.now(UTC)).hour
        if start == end:
            return False
        if start < end:
            return start <= current < end
        # Wraps midnight
        return current >= start or current < end


# =============================================================================
# Template Renderer
# =============================================================================


class TemplateRenderer:
    """Jinja2-based notification template renderer."""

    def __init__(self):
        self.env = SandboxedEnvironment(
            loader=BaseLoader(),
            autoescape=select_autoescape(["html"]),
            undefined=jinja2.StrictUndefined,
        )
        # Add custom filters
        self.env.filters["datetime"] = self._format_datetime
        self.env.filters["truncate"] = self._truncate
        #: For text that is not HTML: ``env`` escapes every value it is given.
        self.text_env = self.env.overlay(autoescape=False)

    @staticmethod
    def _format_datetime(value: Any, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
        if isinstance(value, datetime):
            return value.strftime(fmt)
        return str(value)

    @staticmethod
    def _truncate(value: str, length: int = 100) -> str:
        if len(value) > length:
            return value[: length - 3] + "..."
        return value

    def render(self, template_str: str, variables: dict[str, Any], *, is_html: bool = True) -> str:
        """Render a template string with variables, their values escaped when it is HTML."""
        try:
            template = (self.env if is_html else self.text_env).from_string(template_str)
            return template.render(**variables)
        except Exception as e:
            logger.error("Template rendering error: %s", e)
            raise TemplateError(f"Failed to render template: {e}")

    def render_notification(
        self,
        title_template: str,
        body_template: str,
        body_html_template: str | None,
        variables: dict[str, Any],
    ) -> NotificationPayload:
        """Render a full notification from templates. The title and the body are plain
        text (a mail's subject and its text part, a chat message, which its provider
        escapes its own way): escaped here, a device "R&D" read "R&amp;D" there."""
        title = self.render(title_template, variables, is_html=False)
        body = self.render(body_template, variables, is_html=False)
        body_html = None
        if body_html_template:
            body_html = self.render(body_html_template, variables)

        return NotificationPayload(
            title=title,
            body=body,
            body_html=body_html,
            data=variables,
        )


# =============================================================================
# Notification Providers
# =============================================================================


class NotificationProvider:
    """Base class for notification providers."""

    channel: NotificationChannel
    # Identifier persisted on NotificationDelivery.provider so analytics
    # can attribute deliveries to a specific provider type. Subclasses
    # override.
    provider_type: str = "unknown"
    #: Set by NotificationService._attach_limits when built from a DB record.
    #: Zero or None means "no limit", which is what an unconfigured provider
    #: and every legacy in-memory provider get.
    provider_record_id: UUID | None = None
    #: The name its administrator gave it, from the same record.
    provider_name: str | None = None
    rate_limit_per_hour: int = 0
    rate_limit_per_day: int = 0
    #: The hour and day a message about to be sent was counted in, to take it out again
    #: when it certainly was not taken (:meth:`NotificationService.give_back`).
    counted_in: tuple[str, ...] = ()

    def __init__(self, config: dict[str, Any]):
        self.config = config

    async def send(
        self,
        recipient: str,
        payload: NotificationPayload,
    ) -> DeliveryResult:
        """Send a notification."""
        raise NotImplementedError

    async def verify(self) -> tuple[bool, str]:
        """Verify provider configuration."""
        raise NotImplementedError


# Per-socket and whole-conversation bounds for the blocking SMTP client.
# Neither existed on the send path, so a silent SMTP host froze the worker.
_SMTP_TIMEOUT_SECONDS = 10
_SMTP_TOTAL_TIMEOUT_SECONDS = 30
#: The time a message's submission (MAIL, RCPT, DATA and the message) starts with at
#: least: a relay that used most of the sender's bound before it is not sent the message
#: with a moment left to acknowledge it (12-18 recheck).
_SMTP_SUBMIT_RESERVE_SECONDS = _SMTP_TIMEOUT_SECONDS
#: A message whose last line went out and whose answer never came: the relay may have
#: taken it, so it is recorded as sent and not sent again (12-18, High: its retry
#: delivered it twice). Said with the delivery, as it may not have arrived either.
_SMTP_UNCONFIRMED = "SMTP relay did not confirm the message; it may not have arrived"


class _Submission(threading.Event):
    """Set while the message itself may have reached the relay (``_PinnedSMTP.send``).
    ``refusal`` is the code the relay refused it with once it answered a refusal, and
    the mark is then cleared (``_PinnedSMTP._refused``)."""

    refusal: int | None = None


#: The sender's bound for the session this thread opens (``SMTPProvider.send``): the
#: session holds it from its connect on, so the greeting is read within it too. Held
#: from after the greeting, a thread started late spent a whole connect timeout and
#: another reading the greeting past the sender's bound.
_SessionHold = tuple[float, threading.Event, threading.Event | None]
_SESSION_HOLD: contextvars.ContextVar[_SessionHold | None] = contextvars.ContextVar(
    "smtp_session_hold", default=None
)


def _safe_provider_http_error(status_code: int) -> str:
    """Keep the protocol status without copying URLs or vendor response bodies."""
    if type(status_code) is not int or not 100 <= status_code <= 599:
        return "Notification provider returned an invalid HTTP status"
    message = f"Notification provider returned HTTP {status_code}"
    if status_code == 429:
        return message + " (rate limit)"
    if status_code == 401:
        return message + " (unauthorized)"
    if status_code == 403:
        return message + " (forbidden)"
    if status_code == 404:
        return message + " (not found)"
    if 400 <= status_code < 500:
        return message + " (bad request)"
    return message


async def _provider_request(method: str, url: Any, **kwargs: Any) -> Any:
    """``safe_http_request`` for a provider. A name that cannot be looked up is a service
    out of reach, as it is for a mail server, and is tried again: a short DNS failure was
    recorded as an address that was refused, and ended every message sent meanwhile."""
    import httpx

    try:
        return await safe_http_request(method, url, **kwargs)
    except HostNotResolvedError as exc:
        raise httpx.ConnectError("the name of the provider's host was not found") from exc


_TIMED_OUT = "Notification provider timed out"
_UNREACHABLE = "Notification provider unreachable"
#: Said with a failure that does not mean the message was not taken: it was handed over
#: and the answer never came (:attr:`DeliveryResult.unclear`).
_MAY_HAVE_ARRIVED = "the message may have arrived"


def _safe_send_http_error(status_code: int) -> str:
    """:func:`_safe_provider_http_error` for the answer to a message. A gateway that got a
    broken answer from the service behind it (502) or waited for it in vain (504,
    Cloudflare's 524), and a success other than the expected ones, do not say that the
    message was refused; one that has no service to ask (503) does."""
    message = _safe_provider_http_error(status_code)
    if status_code in (502, 504, 524) or 200 <= status_code < 300:
        return f"{message} ({_MAY_HAVE_ARRIVED})"
    return message


def _safe_send_error(error: Exception) -> str:
    """:func:`_safe_provider_error` for the request that carries a message. Any other end
    than a connection that was never made and an answer leaves open whether the service
    took it."""
    import httpx

    if isinstance(error, httpx.HTTPStatusError):
        return _safe_send_http_error(error.response.status_code)
    if isinstance(error, json.JSONDecodeError):  # it answered, and what it said is lost
        return f"{_safe_provider_error(error)} ({_MAY_HAVE_ARRIVED})"
    never_sent = (
        httpx.ConnectError,
        httpx.ConnectTimeout,
        httpx.PoolTimeout,
        httpx.ProxyError,
        httpx.UnsupportedProtocol,
        httpx.LocalProtocolError,
    )
    if not isinstance(error, httpx.RequestError) or isinstance(error, never_sent):
        return _safe_provider_error(error)
    if isinstance(error, httpx.TimeoutException):
        return f"{_TIMED_OUT} ({_MAY_HAVE_ARRIVED})"
    return f"Notification provider did not answer ({_MAY_HAVE_ARRIVED})"


def _safe_provider_error(error: Exception) -> str:
    """Map known failure types to fixed diagnostics, without exception text.

    Transport exceptions and server replies can contain credentials, message
    content or private endpoint addresses. Only local validation messages and
    bounded numeric protocol codes may cross this diagnostic boundary.

    The worker's time limit is no failure of a provider: raised again, or the message
    went on to the next one while this one may have taken it.
    """
    import smtplib

    import httpx

    from app.core.task_time_limit import time_limit_in

    if time_limit_in(error):
        raise error
    if type(error) is _NotificationInputError:
        return str(error)
    if isinstance(error, httpx.HTTPStatusError):
        return _safe_provider_http_error(error.response.status_code)
    if isinstance(error, smtplib.SMTPResponseException):
        code = error.smtp_code
        if type(code) is int and 400 <= code <= 599:
            kind = "temporary" if code < 500 else "permanent"
            return f"SMTP {kind} failure (code {code})"
        return "SMTP request failed"
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        replies = error.recipients
        codes = (
            [
                reply[0]
                for reply in replies.values()
                if isinstance(reply, (tuple, list))
                and len(reply) == 2
                and type(reply[0]) is int
                and 400 <= reply[0] <= 599
            ]
            if isinstance(replies, dict)
            else []
        )
        if codes and len(codes) == len(replies) and all(code >= 500 for code in codes):
            return "SMTP permanent failure (recipients refused)"
        return "SMTP temporary failure (recipients unavailable)"
    if tls_verify_failure(error):  # also when the HTTP library wrapped it
        return "Notification TLS certificate verification failed (config error)"
    if isinstance(error, json.JSONDecodeError):
        return "Notification provider returned invalid JSON"
    if isinstance(error, ValueError):
        return "Notification configuration error (config error)"
    if isinstance(error, (TimeoutError, httpx.TimeoutException)):
        return _TIMED_OUT
    if isinstance(error, (OSError, httpx.RequestError)):
        return _UNREACHABLE
    return "Notification provider request failed"


async def _smtp_address(host: Any, port: Any) -> tuple[str, ...]:
    """The addresses an SMTP session with ``host`` connects to, in the order the name
    gave them: the name resolved once and every answer checked (no loopback,
    link-local or cloud metadata; a relay on the LAN is fine), so a second lookup
    cannot answer otherwise. SMTP resolved its host unchecked (security review
    2026-12-12, Low). The session tries each in turn, as a connect to the name does:
    held to the first, a relay whose name answers with an IPv6 address first was
    unreachable from a host without IPv6 (12-17 evening reviews). A name that does
    not resolve stays an unreachable host (``socket.gaierror``, retried); a refused
    one is a configuration error (``_NotificationInputError``)."""
    import socket

    from app.core.http_client import checked_addresses

    try:
        return tuple(await checked_addresses(str(host), int(port)))
    except socket.gaierror:
        raise
    except (OSError, TypeError, ValueError):
        raise _NotificationInputError("smtp_host") from None


class _ReplyReader(socket.SocketIO):
    """The socket an SMTP session reads its replies from, each read given only what the
    reply has left (``_PinnedSMTP._reply_left``). smtplib reads a reply line by line,
    and a line in as many reads as the relay sends it in, each with the whole timeout:
    a relay trickling its greeting, or any reply, a byte at a time held the thread and
    the connection long past the sender's bound (12-18)."""

    def __init__(self, sock: socket.socket, session: "_PinnedSMTP") -> None:
        super().__init__(sock, "rb")
        self._held = sock
        self._session = session

    def readinto(self, b: Any) -> int | None:
        left = self._session._reply_left()
        if left is not None:
            if left <= 0:
                raise TimeoutError("the SMTP reply ran out of time")
            self._held.settimeout(left)
        return super().readinto(b)


class _PinnedSMTP(smtplib.SMTP):
    """An SMTP session with a host, over a connection to the first of its addresses
    that ``_smtp_address`` checked which answers. smtplib keeps the name it was given
    for STARTTLS (the certificate is checked against it); only the socket goes to the
    address."""

    def __init__(self, host: str, address: str | Sequence[str], port: int, timeout: float) -> None:
        self._addresses = (address,) if isinstance(address, str) else tuple(address)
        hold = _SESSION_HOLD.get()
        if hold is not None:
            # Before the connect: the connect and the greeting are within the bound.
            self.hold_to(*hold)
        super().__init__(host, port, timeout=timeout)

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        """A connection to the first address that answers, all of them within one
        ``timeout``: each address taking its own let three slow ones outlast the
        sender's outer bound, and the thread went on to deliver through a fourth after
        the send was recorded as failed and set for a retry (12-17 late review, High)."""
        if timeout is not None and not timeout:
            raise ValueError("Non-blocking socket (timeout=0) is not supported")
        deadline = None if timeout is None else time.monotonic() + timeout
        held = self._left()
        if held is not None:
            # Never past the sender's bound either.
            if held <= 0:
                raise TimeoutError("the SMTP session ran out of time")
            bound = time.monotonic() + held
            deadline = bound if deadline is None else min(deadline, bound)
        failed: OSError | None = None
        for address in self._addresses:
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0:
                break
            try:
                sock = socket.create_connection((address, port), left, self.source_address)
            except OSError as exc:
                failed = exc
                continue
            # The connects share one budget; each read and write of the session gets the
            # whole timeout again, as smtplib gives it. What was left of the budget became
            # the socket's I/O timeout, so a relay answered at the end of it had a moment
            # to acknowledge the message, and a send it took was retried (12-18 review).
            sock.settimeout(timeout)
            return sock
        raise failed or TimeoutError(f"{host} did not answer in time")

    #: The sender's bound for this session, and the event it sets once it stops waiting
    #: for it (``hold_to``). None: smtplib's own timeout alone (the connection test).
    _deadline: float | None = None
    _given_up: threading.Event | None = None
    #: Set while the message itself may have reached the relay (``hold_to``).
    _submitted: threading.Event | None = None
    #: The sends of the DATA under way (its command, then the message); None outside one.
    _data_sends: int | None = None
    #: When the reply being read must be in by (``getreply``); None outside one.
    _reply_by: float | None = None

    def hold_to(
        self,
        deadline: float,
        given_up: threading.Event,
        submitted: threading.Event | None = None,
    ) -> None:
        """Keep the rest of the session within the sender's bound (12-18 recheck, High).

        The sender records the send as failed, and sets it for a retry, once its outer
        bound passes. With each step given the whole timeout (12-18 review), a relay
        slow at every step still took the message after that, and the retry delivered
        it again. Now no command is sent once the bound has passed or the sender gave
        up, no reply is awaited past it, and the message's submission starts only with
        a whole step's time left (``_SMTP_SUBMIT_RESERVE_SECONDS``): a relay reached
        after a slow connect still has its whole timeout for each of those steps, and
        one that took most of the bound before them is not sent the message.

        The reserve is checked again before the message itself: one sent with a moment
        left was acknowledged after the sender gave up, and its retry delivered it twice
        (12-18, High). ``submitted`` is set once the message's last line may
        have gone out: a send that ends without the relay's answer after that is not a
        failed send to retry. A refusal the relay answers the message with clears it
        (``_refused``)."""
        self._deadline = deadline
        self._given_up = given_up
        self._submitted = submitted

    def _left(self) -> float | None:
        """The seconds the sender still waits, or None when no bound is held."""
        if self._deadline is None:
            return None
        if self._given_up is not None and self._given_up.is_set():
            return 0.0
        return self._deadline - time.monotonic()

    def _within_bound(self) -> None:
        """Before each command and each reply: none past the bound, and none waits
        beyond it."""
        left = self._left()
        if left is None:
            return
        if left <= 0:
            raise TimeoutError("the SMTP session ran out of time")
        if self.sock is not None:
            self.sock.settimeout(min(self.timeout, left))

    def _step_timeout(self) -> None:
        """After a reply, the socket's timeout is a whole step's again, never past the
        bound. The reply's reader left on it what the reply had left: a STARTTLS
        invitation whose last bytes came late left its handshake a moment, and a
        healthy handshake failed."""
        sock = self.sock
        step: Any = getattr(self, "timeout", None)
        if sock is None or not isinstance(step, (int, float)) or step <= 0:
            return
        left = self._left()
        if left is not None:
            if left <= 0:
                return  # the next command or reply refuses (``_within_bound``)
            step = min(step, left)
        sock.settimeout(step)

    def _refused(self, code: int) -> None:
        """The relay answered the message with a refusal: it did not take it.

        Only a negative completion (4xx, 5xx) says so. smtplib raises on any answer but
        250, and the sender read every such answer as a refusal: a reply cut short (25
        of 250) or one it could not read may be the relay's acceptance, and its retry
        delivered the message twice (High). The mark is cleared at once: a
        refusal whose cleanup (RSET, QUIT) then stalled past the sender's bound was
        recorded as a message possibly taken, and its retry was lost (High)."""
        submitted = self._submitted
        if submitted is None:
            return
        if isinstance(submitted, _Submission):
            submitted.refusal = code
        submitted.clear()

    def _reply_left(self) -> float | None:
        """The seconds the reply being read has left: the session's timeout for the
        whole reply (smtplib gave it to each read), never past the sender's bound."""
        left = self._left()
        if self._reply_by is not None:
            step = self._reply_by - time.monotonic()
            left = step if left is None else min(left, step)
        return left

    def _reserve_left(self) -> None:
        """A whole step's time left for the message's submission, or nothing is sent."""
        left = self._left()
        if left is not None and left < _SMTP_SUBMIT_RESERVE_SECONDS:
            raise TimeoutError("too little time was left to send the message")

    def send(self, s: Any) -> None:
        if self._data_sends != 1:
            self._within_bound()
            super().send(s)
            if self._data_sends == 0:
                self._data_sends = 1  # DATA's command went out; next, the message
            return
        # The message itself, after the relay's invitation.
        self._data_sends = 2
        self._reserve_left()
        if self._submitted is not None:
            # Marked before the bound is checked, and the sender gives up before it
            # reads the mark: a message that went out is always seen as possibly taken,
            # and one the sender read as not sent never goes out.
            self._submitted.set()
        try:
            self._within_bound()
            super().send(s)
        except BaseException:
            # Its last line did not go out: the relay cannot have taken it.
            if self._submitted is not None:
                self._submitted.clear()
            raise

    def getreply(self) -> tuple[int, bytes]:
        self._within_bound()
        if self.file is None and isinstance(self.sock, socket.socket):
            # smtplib makes a plain reader here (again after STARTTLS, with the new
            # socket); this one keeps the whole reply within its time.
            self.file = io.BufferedReader(_ReplyReader(self.sock, self))
        step: Any = getattr(self, "timeout", None)
        if isinstance(step, (int, float)) and step > 0:
            self._reply_by = time.monotonic() + step
        try:
            return super().getreply()
        finally:
            self._reply_by = None
            self._step_timeout()

    def mail(self, sender: str, options: Sequence[str] = ()) -> tuple[int, bytes]:
        self._reserve_left()
        return super().mail(sender, options)

    def data(self, msg: Any) -> tuple[int, bytes]:
        self._reserve_left()
        self._data_sends = 0
        try:
            code, reply = super().data(msg)
            # The message went out and this is the relay's answer to it.
            if self._data_sends == 2 and type(code) is int and 400 <= code <= 599:
                self._refused(code)
            return code, reply
        finally:
            self._data_sends = None

    def __exit__(self, *args: Any) -> None:
        left = self._left()
        if left is not None and left <= 0:
            # Past the bound: closed without a QUIT, which would wait on the relay, and
            # whose refusal would replace the session's own outcome.
            self.close()
            return
        super().__exit__(*args)


def _open_smtp(host: str, address: str | Sequence[str], port: int, timeout: float) -> smtplib.SMTP:
    """The SMTP session both senders open (a test replaces it)."""
    return _PinnedSMTP(host, address, port, timeout)


class SMTPProvider(NotificationProvider):
    """SMTP email provider."""

    channel = NotificationChannel.EMAIL
    provider_type = "smtp"

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.host = config.get("host", "localhost")
        self.port = config.get("port", 587)
        self.username = config.get("username")
        self.password = config.get("password")
        self.from_email = config.get("from_email")
        self.from_name = config.get("from_name", "FreeSDN")
        self.use_tls = config.get("use_tls", True)

    async def send(
        self,
        recipient: str,
        payload: NotificationPayload,
    ) -> DeliveryResult:
        """Send email via SMTP.

        All user-controlled header fields (recipient, sender, subject,
        display name) are sanitized against header injection
        before being placed into the :class:`EmailMessage`. The message is
        dispatched via ``send_message`` (never raw string concatenation) so
        that the standard library handles header encoding.
        """
        try:
            from email.message import EmailMessage

            # --- sanitize every user-supplied header field ----------------
            safe_recipient = _validate_email_address(recipient)
            safe_from_email = _validate_email_address(self.from_email or "")
            safe_from_name = _sanitize_header_value(self.from_name or "", max_length=255)
            safe_subject = _sanitize_header_value(payload.title or "", max_length=255)

            msg = EmailMessage()
            msg["Subject"] = safe_subject
            # ``EmailMessage`` will properly quote the display name.
            if safe_from_name:
                msg["From"] = f"{safe_from_name} <{safe_from_email}>"
            else:
                msg["From"] = safe_from_email
            msg["To"] = safe_recipient

            # Bodies are safe — only headers are injectable.
            msg.set_content(payload.body or "")
            if payload.body_html:
                msg.add_alternative(payload.body_html, subtype="html")

            # smtplib is BLOCKING, and this is an async method running on the
            # event loop. Two things were wrong with calling it directly:
            #
            #  * No timeout. smtplib.SMTP() with timeout=None waits on the
            #    socket indefinitely, so an SMTP host that accepts the TCP
            #    connection and then goes quiet -- a firewall blackhole, an
            #    overloaded relay, a greylister -- froze the ENTIRE worker.
            #    Not just notifications: every request that worker was serving,
            #    forever, with no error and nothing in the logs.
            #  * Even bounded, a multi-second SMTP conversation on the loop
            #    stalls every other coroutine for its duration.
            #
            # verify() ten lines below already passed timeout=10, which is what
            # makes the omission here an oversight rather than a policy.
            #
            # to_thread moves the whole conversation off the loop; the timeout
            # bounds the socket itself. The host is resolved and checked once, and
            # the session connects to that address (``_smtp_address``).
            address = await asyncio.wait_for(
                _smtp_address(self.host, self.port), timeout=_SMTP_TIMEOUT_SECONDS
            )

            # The outer bound below is the session's too: past it, or once this send
            # gives up sooner (a cancel), the session sends nothing more (``hold_to``).
            given_up = threading.Event()
            accepted = threading.Event()
            submitted = _Submission()
            deadline = time.monotonic() + _SMTP_TOTAL_TIMEOUT_SECONDS

            def _deliver() -> None:
                # This thread's copy of the context: the session holds the bound from
                # its connect on (``_PinnedSMTP``).
                _SESSION_HOLD.set((deadline, given_up, submitted))
                with _open_smtp(self.host, address, self.port, _SMTP_TIMEOUT_SECONDS) as server:
                    hold_to = getattr(server, "hold_to", None)
                    if hold_to is not None:
                        hold_to(deadline, given_up, submitted=submitted)
                    if self.use_tls:
                        server.starttls(context=ssl.create_default_context())
                    if self.username and self.password:
                        server.login(self.username, self.password)
                    server.send_message(
                        msg,
                        from_addr=safe_from_email,
                        to_addrs=[safe_recipient],
                    )
                    accepted.set()

            # Outer bound too: a timeout on the socket does not cover a server
            # that trickles one byte at a time through a long conversation.
            unconfirmed = False
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(_deliver),
                    timeout=_SMTP_TOTAL_TIMEOUT_SECONDS,
                )
            except Exception as exc:
                # Given up first, then the mark read: the session sends no message
                # after this, and one it sent before is seen (``_PinnedSMTP.send``).
                given_up.set()
                # The relay took the message: what came after it (its QUIT, the bound
                # passing while the session closed) does not make it a failed send to
                # retry, which delivered it twice (12-18 recheck). Nor does a message
                # sent whose answer never came, or came cut short: the relay may have
                # taken it (12-18 and, High). A refusal it answered with
                # stays a failed send, also when its cleanup then ran out of time.
                # And it stays that refusal, whatever the cleanup raised: smtplib's exit
                # raises a QUIT answered 550 over the message's 451, which made a
                # refusal to retry a permanent failure, and the reverse retried a
                # message the relay refused for good (High).
                if not accepted.is_set():
                    if submitted.is_set():
                        unconfirmed = True
                    elif submitted.refusal is not None:
                        raise smtplib.SMTPDataError(submitted.refusal, b"refused") from exc
                    else:
                        raise
            finally:
                given_up.set()

            if unconfirmed:
                logger.warning(
                    "SMTP relay did not confirm a message sent to it; recorded as sent and "
                    "not sent again"
                )
            return DeliveryResult(
                success=True,
                channel=self.channel,
                status=DeliveryStatus.SENT,
                message_id=str(uuid4()),
                error=_SMTP_UNCONFIRMED if unconfirmed else None,
                provider=self.provider_type,
            )
        except Exception as e:
            logger.error("SMTP delivery failed: %s", _safe_provider_error(e))
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=reply_text(_safe_provider_error(e)),
                provider=self.provider_type,
            )

    async def verify(self) -> tuple[bool, str]:
        """Verify SMTP configuration."""
        try:
            address = await asyncio.wait_for(
                _smtp_address(self.host, self.port), timeout=_SMTP_TIMEOUT_SECONDS
            )

            def _probe() -> None:
                with _open_smtp(self.host, address, self.port, _SMTP_TIMEOUT_SECONDS) as server:
                    if self.use_tls:
                        server.starttls(context=ssl.create_default_context())
                    if self.username and self.password:
                        server.login(self.username, self.password)

            # Same reasoning as send(): bounded, and off the event loop.
            await asyncio.wait_for(asyncio.to_thread(_probe), timeout=_SMTP_TOTAL_TIMEOUT_SECONDS)
            return True, "SMTP connection successful"
        except Exception as e:
            return False, f"SMTP error: {_safe_provider_error(e)}"


class GmailOAuthProvider(NotificationProvider):
    """Google Gmail OAuth2 email provider.

    Uses Gmail API via OAuth2 refresh-token flow so users can send email
    directly from their own Gmail account without an app-specific password.

    Required config:
      - client_id        – Google OAuth2 client ID
      - client_secret     – Google OAuth2 client secret
      - refresh_token     – Long-lived OAuth2 refresh token
      - from_email        – Sender address (the Gmail account)

    Optional:
      - from_name         – Display name (default "FreeSDN")
    """

    channel = NotificationChannel.EMAIL
    provider_type = "google_gmail"

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.client_id = config.get("client_id", "")
        self.client_secret = config.get("client_secret", "")
        self.refresh_token = config.get("refresh_token", "")
        self.from_email = config.get("from_email", "")
        self.from_name = config.get("from_name", "FreeSDN")
        self._access_token: str = ""

    # -- helpers -----------------------------------------------------------

    def _validate_config(self) -> str | None:
        """Return an error string if required config is missing, else None."""
        if not self.client_id:
            return "Missing client_id"
        if not self.client_secret:
            return "Missing client_secret"
        if not self.refresh_token:
            return "Missing refresh_token"
        if not self.from_email or "@" not in self.from_email:
            return "Missing or invalid from_email"
        return None

    async def _get_access_token(self, force_refresh: bool = False) -> str:
        """Exchange the refresh token for a fresh access token."""
        if self._access_token and not force_refresh:
            return self._access_token

        # DNS-rebinding-safe request
        resp = await _provider_request(
            "POST",
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "refresh_token": self.refresh_token,
                "grant_type": "refresh_token",
            },
            timeout=15.0,
        )
        resp.raise_for_status()
        data = resp.json()
        self._access_token = data["access_token"]
        return self._access_token

    @staticmethod
    def _build_raw_email(
        from_email: str,
        from_name: str,
        to: str,
        subject: str,
        body_plain: str,
        body_html: str | None = None,
    ) -> str:
        """Build a RFC 5322 email and return its base64url-encoded form.

        All user-controlled header fields are sanitized against header
        injection before being placed into the ``EmailMessage``.
        """
        import base64
        from email.message import EmailMessage

        safe_from_email = _validate_email_address(from_email or "")
        safe_to = _validate_email_address(to)
        safe_from_name = _sanitize_header_value(from_name or "", max_length=255)
        safe_subject = _sanitize_header_value(subject or "", max_length=255)

        msg = EmailMessage()
        msg["Subject"] = safe_subject
        if safe_from_name:
            msg["From"] = f"{safe_from_name} <{safe_from_email}>"
        else:
            msg["From"] = safe_from_email
        msg["To"] = safe_to
        msg.set_content(body_plain or "")
        if body_html:
            msg.add_alternative(body_html, subtype="html")
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
        return raw

    # -- send / verify -----------------------------------------------------

    async def send(
        self,
        recipient: str,
        payload: NotificationPayload,
    ) -> DeliveryResult:
        """Send email via Gmail API (users.messages.send)."""
        # Validate config before attempting network calls
        config_err = self._validate_config()
        if config_err:
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=f"Gmail config error: {config_err}",
                provider=self.provider_type,
            )
        handed_over = False
        try:
            raw = self._build_raw_email(
                from_email=self.from_email,
                from_name=self.from_name,
                to=recipient,
                subject=payload.title,
                body_plain=payload.body,
                body_html=payload.body_html,
            )

            gmail_send_url = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
            token = await self._get_access_token()
            handed_over = True
            # DNS-rebinding-safe request
            resp = await _provider_request(
                "POST",
                gmail_send_url,
                headers={"Authorization": f"Bearer {token}"},
                json={"raw": raw},
                timeout=30.0,
            )

            # Retry once on 401 (expired cached token)
            if resp.status_code == 401:
                handed_over = False  # it was refused
                token = await self._get_access_token(force_refresh=True)
                handed_over = True
                resp = await _provider_request(
                    "POST",
                    gmail_send_url,
                    headers={"Authorization": f"Bearer {token}"},
                    json={"raw": raw},
                    timeout=30.0,
                )

            resp.raise_for_status()
            data = resp.json()

            return DeliveryResult(
                success=True,
                channel=self.channel,
                status=DeliveryStatus.SENT,
                message_id=data.get("id", str(uuid4())),
                provider=self.provider_type,
            )
        except Exception as e:
            logger.error("Gmail API delivery failed: %s", _safe_provider_error(e))
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=reply_text((_safe_send_error if handed_over else _safe_provider_error)(e)),
                provider=self.provider_type,
            )

    async def verify(self) -> tuple[bool, str]:
        """Verify Gmail OAuth2 credentials by fetching the user profile."""
        config_err = self._validate_config()
        if config_err:
            return False, f"Gmail config error: {config_err}"
        try:
            token = await self._get_access_token(force_refresh=True)
            # DNS-rebinding-safe request
            resp = await _provider_request(
                "GET",
                "https://gmail.googleapis.com/gmail/v1/users/me/profile",
                headers={"Authorization": f"Bearer {token}"},
                timeout=15.0,
            )
            resp.raise_for_status()
            profile = resp.json()
            email = profile.get("emailAddress", "unknown")
            return True, f"Gmail OAuth2 verified — authenticated as {email}"
        except Exception as e:
            return False, f"Gmail OAuth2 error: {_safe_provider_error(e)}"


def _fitted(text: str | None, limit: int) -> str:
    """``text`` cut to ``limit`` characters, with an ellipsis where it was cut."""
    text = text or ""
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _slack_text(text: str | None, limit: int) -> str:
    """``text`` as Slack's mrkdwn shows it, cut to ``limit`` characters. Slack reads
    ``<!channel>`` as a call to everyone in the channel and ``<https://...|text>`` as a
    link, and the text holds names of devices and rules: its three control characters
    are escaped, and an escape is never cut in half."""
    escaped = html.escape(text or "", quote=False)
    if len(escaped) <= limit:
        return escaped
    cut = escaped[: limit - 1]
    if cut.rfind("&") > cut.rfind(";"):
        cut = cut[: cut.rfind("&")]
    return cut + "\u2026"


#: What makes a link, an image, a heading, a table or a style of plain text in the
#: markdown of a Teams card; or a character reference, which is left as it is.
_TEAMS_MARKDOWN = re.compile(r"&#?\w+;|[\\`*_~\[\]#|]")


def _teams_text(text: str | None, *, is_html: bool = False) -> str:
    """``text`` as a Teams card shows it: a card reads markdown and HTML, and the text
    holds names of devices and rules (``[text](https://...)`` is a link). Written as
    character references, which both read as the character itself. A text that is HTML
    already keeps its tags (its values were escaped when it was made)."""
    text = text or ""
    return _TEAMS_MARKDOWN.sub(
        lambda found: found[0] if found[0].startswith("&") else f"&#{ord(found[0])};",
        text if is_html else html.escape(text, quote=False),
    )


class SlackProvider(NotificationProvider):
    """Slack webhook provider."""

    channel = NotificationChannel.SLACK
    provider_type = "slack_webhook"

    #: The most characters Slack takes in a header block and in a section's text.
    MAX_TITLE = 150
    MAX_TEXT = 3000

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.webhook_url = config.get("webhook_url")
        self.default_channel = config.get("channel", "#alerts")

    async def send(
        self,
        recipient: str,
        payload: NotificationPayload,
    ) -> DeliveryResult:
        """Send notification via Slack webhook."""
        try:
            # Slack refuses the whole message (invalid_blocks) for a section without a
            # text (E964) or a text past its limit (E967).
            title = _fitted(payload.title, self.MAX_TITLE)
            body = _slack_text(payload.body or payload.title, self.MAX_TEXT)
            blocks = [
                {"type": "header", "text": {"type": "plain_text", "text": title}},
                {"type": "section", "text": {"type": "mrkdwn", "text": body}},
            ]

            if payload.action_url:
                blocks.append(
                    {
                        "type": "actions",
                        "elements": [
                            {
                                "type": "button",
                                "text": {
                                    "type": "plain_text",
                                    "text": payload.action_text or "View",
                                },
                                "url": payload.action_url,
                            }
                        ],
                    }
                )

            slack_payload = {
                "channel": recipient or self.default_channel,
                "blocks": blocks,
            }

            # DNS-rebinding-safe request
            response = await _provider_request(
                "POST",
                self.webhook_url,
                json=slack_payload,
                timeout=15.0,
            )
            response.raise_for_status()

            return DeliveryResult(
                success=True,
                channel=self.channel,
                status=DeliveryStatus.SENT,
                message_id=str(uuid4()),
                provider=self.provider_type,
            )
        except ValueError:
            logger.warning("Slack webhook URL blocked (SSRF)")
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error="Webhook URL blocked (SSRF)",
                provider=self.provider_type,
            )
        except Exception as e:
            logger.error("Slack delivery failed: %s", _safe_provider_error(e))
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=reply_text(_safe_send_error(e)),
                provider=self.provider_type,
            )

    async def verify(self) -> tuple[bool, str]:
        """Verify Slack webhook."""
        try:
            # DNS-rebinding-safe request
            response = await _provider_request(
                "POST",
                self.webhook_url,
                json={"text": "FreeSDN verification test"},
                timeout=15.0,
            )
            if response.status_code == 200:
                return True, "Slack webhook verified"
            return False, f"Slack did not accept verification (HTTP {response.status_code})"
        except ValueError:
            return False, "Slack webhook URL blocked (SSRF)"
        except Exception as e:
            return False, f"Slack error: {_safe_provider_error(e)}"


class WebhookProvider(NotificationProvider):
    """Generic webhook provider."""

    channel = NotificationChannel.WEBHOOK
    provider_type = "generic_webhook"

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.url = config.get("url")
        self.headers = config.get("headers") or {}
        self.secret = config.get("secret")
        # The two the form offers; a provider saved before it did has none (E554).
        self.method = "PUT" if str(config.get("method") or "").upper() == "PUT" else "POST"

    async def send(
        self,
        recipient: str,
        payload: NotificationPayload,
    ) -> DeliveryResult:
        """Send notification via webhook."""
        try:
            import hashlib
            import hmac

            body = json.dumps(
                {
                    "title": payload.title,
                    "body": payload.body,
                    "data": payload.data,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            )

            headers = dict(self.headers)
            headers["Content-Type"] = "application/json"

            # Add signature if secret configured
            if self.secret:
                signature = hmac.new(
                    self.secret.encode(),
                    body.encode(),
                    hashlib.sha256,
                ).hexdigest()
                headers["X-Signature"] = f"sha256={signature}"

            # DNS-rebinding-safe request. The allowlist is the same
            # deploy-owner setting the push providers use: an internal webhook
            # receiver was unreachable here too, which is the pre-existing half
            # of the problem ntfy and Gotify made obvious.
            response = await _provider_request(
                self.method,
                self.url,
                content=body,
                headers=headers,
                timeout=30.0,
                allow_hosts=_notification_allowed_hosts(),
            )
            response.raise_for_status()

            return DeliveryResult(
                success=True,
                channel=self.channel,
                status=DeliveryStatus.SENT,
                message_id=str(uuid4()),
                provider_response={"status_code": response.status_code},
                provider=self.provider_type,
            )
        except ValueError:
            logger.warning("Webhook URL blocked (SSRF)")
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=f"Webhook URL blocked (SSRF): {_OWN_NETWORK}",
                provider=self.provider_type,
            )
        except Exception as e:
            logger.error("Webhook delivery failed: %s", _safe_provider_error(e))
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=reply_text(_safe_send_error(e)),
                provider=self.provider_type,
            )

    async def verify(self) -> tuple[bool, str]:
        """Verify webhook endpoint.

        This used to return ``True`` for ANY status code that came back, so a
        404, a 500 or an auth-rejecting 403 all set ``is_verified`` and showed
        the provider as Verified in the UI. That is worse than not verifying:
        the operator gets a green check on an endpoint that will drop every
        alert. The Slack and Teams verifies right beside it already checked the
        status; this one did not.

        OPTIONS is the right probe -- it must not deliver a real notification --
        but plenty of endpoints answer it with 405 while accepting POST
        perfectly well, so 405 counts as reachable. 501 likewise: it means
        "method not implemented", not "endpoint absent".
        """
        if not self.url:
            return False, "No webhook URL configured"
        try:
            # DNS-rebinding-safe request, with the same deploy-owner allowlist as
            # send(): without it a self-hosted receiver that send() reaches was
            # reported "blocked (SSRF)" (lab, 2026-12-10).
            response = await _provider_request(
                "OPTIONS", self.url, timeout=15.0, allow_hosts=_notification_allowed_hosts()
            )
        except ValueError:
            return False, f"Webhook URL blocked (SSRF): {_OWN_NETWORK}"
        except Exception as e:
            return False, f"Webhook error: {_safe_provider_error(e)}"

        code = response.status_code
        # A redirect is not reachable: send() follows none (raise_for_status refuses
        # it), so a 3xx read "reachable" here and then dropped every alert (S13
        # follow-up).
        if 300 <= code < 400:
            return False, (
                f"Webhook answered with a redirect (HTTP {code}); notifications do not "
                "follow it: use the address it points to"
            )
        if code < 400 or code in (405, 501):
            return True, f"Webhook reachable (status: {code})"
        if code in (401, 403):
            return False, f"Webhook rejected the request (HTTP {code}) — check the URL secret"
        return False, f"Webhook returned HTTP {code}"


#: There are three lists; a rule's webhook failed with the platform webhooks' one set (E1784).
_OWN_NETWORK = (
    "a host on your own network has to be listed in NOTIFICATION_ALLOWED_HOSTS; loopback, "
    "link-local and cloud metadata addresses are always refused"
)


def _notification_allowed_hosts() -> frozenset[str]:
    """Hosts the deploy owner has declared reachable for notifications.

    Read per call rather than cached at import: an operator who adds their
    Gotify host should not have to restart the API to use it.
    """
    from app.core.config import settings as _settings

    return frozenset(
        h.strip() for h in (_settings.NOTIFICATION_ALLOWED_HOSTS or "").split(",") if h.strip()
    )


class _PushProvider(NotificationProvider):
    """Shared plumbing for the small push services.

    Discord, ntfy and Gotify are all "POST JSON at a URL" services that differ
    only in payload shape and where the credential goes. They were previously
    reachable only through the notify-hub plugin, which had to bypass the
    notification system entirely: ``_providers`` is keyed by channel and every
    dispatcher goes through it, so a plugin doing its own HTTP POST is invisible
    to alert rules, SLA policies, agent schedules, delivery history, retries and
    per-user preferences.

    They ride the WEBHOOK channel with distinct ``provider_type`` values, the
    same way SMTP and Gmail OAuth both ride EMAIL. That means no change to the
    channel enum, and everything that already dispatches picks them up for free.
    """

    channel = NotificationChannel.WEBHOOK

    #: Ceiling on the body these services will accept. Each truncates or
    #: rejects differently and none of them say so clearly, so a long alert
    #: message is trimmed here rather than silently mangled downstream.
    MAX_BODY = 1800

    @staticmethod
    def _severity(payload: NotificationPayload) -> str:
        """The severity these services show, one of the four they have a sign for. Asked of
        ``data`` alone, which no alert fills, every critical alert read as "info"."""
        named = str(payload.severity or (payload.data or {}).get("severity") or "info").lower()
        return {"high": "error", "medium": "warning", "low": "info"}.get(named, named)

    def _trim(self, text: str) -> str:
        return _fitted(text, self.MAX_BODY)

    async def _post(
        self,
        url: str,
        body: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> DeliveryResult:
        try:
            # safe_http_request, not a raw client: these URLs are
            # operator-supplied and a notification provider is a perfect SSRF
            # pivot -- it takes a URL from config and posts to it on a schedule.
            #
            # NOTIFICATION_ALLOWED_HOSTS is what makes a SELF-HOSTED ntfy or
            # Gotify reachable at all. Without it the guard refuses every
            # private address, and these two are self-hosted by default.
            response = await _provider_request(
                "POST",
                url,
                content=json.dumps(body),
                headers={"Content-Type": "application/json", **(headers or {})},
                timeout=30.0,
                allow_hosts=_notification_allowed_hosts(),
            )
            response.raise_for_status()
            return DeliveryResult(
                success=True,
                channel=self.channel,
                status=DeliveryStatus.SENT,
                message_id=str(uuid4()),
                provider_response={"status_code": response.status_code},
                provider=self.provider_type,
            )
        except ValueError:
            logger.warning("%s URL blocked (SSRF)", self.provider_type)
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=f"URL blocked (SSRF): {_OWN_NETWORK}",
                provider=self.provider_type,
            )
        except Exception as e:
            logger.error("%s delivery failed: %s", self.provider_type, _safe_provider_error(e))
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=reply_text(_safe_send_error(e)),
                provider=self.provider_type,
            )


class DiscordProvider(_PushProvider):
    """Discord incoming webhook."""

    provider_type = "discord_webhook"

    #: Discord's own limits. An embed description over 4096 or a title over 256
    #: is a 400, not a truncation, so the message never arrives at all.
    MAX_BODY = 4000

    _COLOURS = {
        "info": 0x3B82F6,
        "warning": 0xF59E0B,
        "error": 0xEF4444,
        "critical": 0xDC2626,
    }

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.url = config.get("webhook_url") or config.get("url")
        self.username = config.get("username") or "FreeSDN"

    @staticmethod
    def _is_webhook(address: str) -> bool:
        """Whether ``address`` is the address of a Discord webhook."""
        try:
            parts = urlsplit(address)
            port = parts.port
        except ValueError:
            return False
        host, start = parts.hostname or "", "/api/webhooks/"
        return (
            parts.scheme == "https"
            and port in (None, 443)
            and "@" not in parts.netloc
            and any(
                host == own or host.endswith(f".{own}") for own in ("discord.com", "discordapp.com")
            )
            and parts.path.startswith(start)
            and len(parts.path) > len(start)
        )

    async def send(self, recipient: str, payload: NotificationPayload) -> DeliveryResult:
        severity = self._severity(payload)
        embed: dict[str, Any] = {
            "title": (payload.title or "")[:256],
            "description": self._trim(payload.body),
            "color": self._COLOURS.get(severity, self._COLOURS["info"]),
            "timestamp": datetime.now(UTC).isoformat(),
        }
        if payload.action_url:
            embed["url"] = payload.action_url
        # An embed carries the colour band that makes severity readable at a
        # glance in a busy channel; content would be a wall of grey text.
        # On this channel the recipient is a rule's URL or a placeholder
        # (_PROVIDER_ADDRESSED; E579). A rule may name another Discord channel by its
        # webhook, which gets nothing of this provider's but its name; anything else
        # means this provider's own address.
        return await self._post(
            recipient if self._is_webhook(recipient) else self.url,
            {"username": self.username, "embeds": [embed]},
        )

    async def verify(self) -> tuple[bool, str]:
        if not self.url:
            return False, "webhook_url is required"
        if "discord.com/api/webhooks/" not in self.url and "discordapp.com" not in self.url:
            return False, "does not look like a Discord webhook URL"
        return True, "Discord webhook configured"


#: What ntfy takes as the name of a topic.
_NTFY_TOPIC = re.compile(r"[-_A-Za-z0-9]{1,64}")


class NtfyProvider(_PushProvider):
    """ntfy.sh, or a self-hosted ntfy server."""

    provider_type = "ntfy"

    #: ntfy priority is 1-5; FreeSDN severity is four names.
    _PRIORITY = {"info": 3, "warning": 4, "error": 4, "critical": 5}
    _TAGS = {
        "info": ["information_source"],
        "warning": ["warning"],
        "error": ["rotating_light"],
        "critical": ["rotating_light", "sos"],
    }

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        # Self-hosting is the norm for ntfy, so the server is configurable and
        # defaults to the public one rather than being hardcoded to it.
        self.server = str(config.get("server") or "https://ntfy.sh").rstrip("/")
        self.topic = config.get("topic")
        self.token = config.get("token")

    async def send(self, recipient: str, payload: NotificationPayload) -> DeliveryResult:
        severity = self._severity(payload)
        body: dict[str, Any] = {
            # Another topic of this server when the recipient is the name of one; an
            # address or the placeholder means its own (E579).
            "topic": recipient if _NTFY_TOPIC.fullmatch(recipient) else self.topic,
            "title": (payload.title or "")[:250],
            "message": self._trim(payload.body),
            "priority": self._PRIORITY.get(severity, 3),
            "tags": self._TAGS.get(severity, []),
        }
        if payload.action_url:
            body["actions"] = [
                {
                    "action": "view",
                    "label": payload.action_text or "Open",
                    "url": payload.action_url,
                }
            ]
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        return await self._post(self.server, body, headers)

    async def verify(self) -> tuple[bool, str]:
        if not self.topic:
            return False, "topic is required"
        if not self.server.startswith(("http://", "https://")):
            return False, "server must be an http(s) URL"
        return True, f"ntfy topic {self.topic} on {self.server}"


class GotifyProvider(_PushProvider):
    """Gotify, self-hosted push."""

    provider_type = "gotify"

    #: Gotify priority is an open integer; 0-10 is the conventional band and 8+
    #: is what most clients treat as "make a noise".
    _PRIORITY = {"info": 2, "warning": 5, "error": 8, "critical": 10}

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.server = str(config.get("server") or "").rstrip("/")
        self.token = config.get("token")

    async def send(self, recipient: str, payload: NotificationPayload) -> DeliveryResult:
        severity = self._severity(payload)
        body = {
            "title": (payload.title or "")[:100],
            "message": self._trim(payload.body),
            "priority": self._PRIORITY.get(severity, 5),
        }
        # Token in the header, not the query string: a URL with the token in it
        # lands in access logs, proxies and error reports.
        return await self._post(
            f"{self.server}/message",
            body,
            {"X-Gotify-Key": str(self.token or "")},
        )

    async def verify(self) -> tuple[bool, str]:
        if not self.server:
            return False, "server is required"
        if not self.token:
            return False, "token is required"
        if not self.server.startswith(("http://", "https://")):
            return False, "server must be an http(s) URL"
        return True, f"Gotify at {self.server}"


class TeamsProvider(NotificationProvider):
    """Microsoft Teams incoming-webhook provider (Adaptive Card)."""

    channel = NotificationChannel.TEAMS
    provider_type = "teams_webhook"

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.webhook_url = config.get("webhook_url")
        self.theme_color = config.get("theme_color", "#0078D4")

    async def send(
        self,
        recipient: str,
        payload: NotificationPayload,
    ) -> DeliveryResult:
        try:
            card = {
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "themeColor": self.theme_color,
                "summary": payload.title,
                "sections": [
                    {
                        "activityTitle": _teams_text(payload.title),
                        "text": _teams_text(payload.body_html, is_html=True)
                        or _teams_text(payload.body),
                        "markdown": True,
                    }
                ],
            }
            if payload.action_url:
                card["potentialAction"] = [
                    {
                        "@type": "OpenUri",
                        "name": payload.action_text or "View",
                        "targets": [{"os": "default", "uri": payload.action_url}],
                    }
                ]

            # DNS-rebinding-safe request
            response = await _provider_request("POST", self.webhook_url, json=card, timeout=15.0)
            response.raise_for_status()

            return DeliveryResult(
                success=True,
                channel=self.channel,
                status=DeliveryStatus.SENT,
                message_id=str(uuid4()),
                provider=self.provider_type,
            )
        except ValueError:
            logger.warning("Teams webhook URL blocked (SSRF)")
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error="Webhook URL blocked (SSRF)",
                provider=self.provider_type,
            )
        except Exception as e:
            logger.error("Teams delivery failed: %s", _safe_provider_error(e))
            return DeliveryResult(
                success=False,
                channel=self.channel,
                status=DeliveryStatus.FAILED,
                error=reply_text(_safe_send_error(e)),
                provider=self.provider_type,
            )

    async def verify(self) -> tuple[bool, str]:
        try:
            # DNS-rebinding-safe request
            response = await _provider_request(
                "POST",
                self.webhook_url,
                json={
                    "@type": "MessageCard",
                    "@context": "http://schema.org/extensions",
                    "summary": "FreeSDN verification",
                    "text": "FreeSDN connectivity test — you can ignore this.",
                },
                timeout=15.0,
            )
            if response.status_code in (200, 202):
                return True, "Teams webhook verified"
            return False, f"Teams returned HTTP {response.status_code}"
        except ValueError:
            return False, "Teams webhook URL blocked (SSRF)"
        except Exception as e:
            return False, f"Teams error: {_safe_provider_error(e)}"


# =============================================================================
# Transactional email + SMS providers
# =============================================================================
#
# Every type below was ADVERTISED in `get_provider_catalog` with a complete,
# provider-specific config schema (Mailgun wants an api_key + domain + region,
# SendGrid a bearer key, SES a SigV4 credential pair, Twilio an account SID),
# and each one was then built as a bare `WebhookProvider`.
#
# WebhookProvider reads exactly one config key: `url`. None of these schemas
# has a `url` field, so `self.url` was always None and every send hit
# `safe_http_request("POST", None, ...)`, raised, and returned
# `DeliveryResult(success=False)`. Eight of the fifteen offered provider types
# could be configured, enabled, marked default and shown as healthy in the UI,
# and could never deliver a single message. The failure only surfaced at the
# moment an alert actually needed to go out.
#
# The generic body WebhookProvider posts (`{title, body, data, timestamp}`) is
# not a shape any of these APIs accept either, so a URL alone would not have
# been enough — each needs its own request. These classes are that request,
# written against each vendor's documented API and the config schema the
# catalogue already collects.
#
# HONESTY NOTE, in the spirit of `app/adapters/maturity.py`: these are
# implemented against published API specifications and covered by tests that
# pin the exact wire shape. They are NOT live-validated against a real vendor
# account — nobody here holds one. `verify()` is what proves a given
# deployment's credentials work, and it makes a real authenticated call rather
# than returning True.


class _HTTPEmailProvider(NotificationProvider):
    """Shared plumbing for the HTTP-API email providers.

    Subclasses supply `_endpoint()`, `_headers()` and `_body()`. Everything
    else -- header sanitisation, the SSRF-safe request, success classification,
    error shaping -- is identical across vendors and belongs in one place.
    """

    channel = NotificationChannel.EMAIL
    #: Status codes the vendor returns for "accepted for delivery".
    accepted_statuses: tuple[int, ...] = (200, 201, 202)

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.from_email = config.get("from_email") or ""
        self.from_name = config.get("from_name") or "FreeSDN"

    # -- subclass contract ------------------------------------------------

    def _endpoint(self) -> str:
        raise NotImplementedError

    def _headers(self) -> dict[str, str]:
        raise NotImplementedError

    def _body(self, recipient: str, payload: NotificationPayload) -> dict[str, Any]:
        """Return kwargs for the request (`json=` or `data=`)."""
        raise NotImplementedError

    def _missing_config(self) -> str | None:
        """Name the first required setting that is absent, if any."""
        if not self.from_email:
            return "from_email"
        return None

    # -- shared behaviour -------------------------------------------------

    def _safe_fields(self, recipient: str, payload: NotificationPayload) -> tuple[str, str, str]:
        """Validated recipient / from / subject, same rules as SMTPProvider."""
        return (
            _validate_email_address(recipient),
            _validate_email_address(self.from_email),
            _sanitize_header_value(payload.title or "", max_length=255),
        )

    async def send(self, recipient: str, payload: NotificationPayload) -> DeliveryResult:
        missing = self._missing_config()
        if missing:
            # Loud and specific. The whole point of this class is that a
            # misconfigured provider must not look like a transient send
            # failure the retry queue will eventually resolve.
            return self._failure(f"{self.provider_type} is missing required setting: {missing}")
        # Build the request FIRST, in its own guard. _safe_fields raises
        # ValueError on a header-injection attempt, and folding that into the
        # request's own except would report an injection attempt as an SSRF
        # block -- the wrong incident in the operator's log.
        try:
            request_kwargs = self._body(recipient, payload)
        except ValueError as e:
            return self._failure(
                f"{self.provider_type} rejected the message: {_safe_provider_error(e)}"
            )

        try:
            response = await _provider_request(
                "POST",
                self._endpoint(),
                headers=self._headers(),
                timeout=30.0,
                **request_kwargs,
            )
        except ValueError:
            return self._failure(f"{self.provider_type} endpoint blocked (SSRF)")
        except Exception as e:
            logger.error("%s delivery failed: %s", self.provider_type, _safe_provider_error(e))
            return self._failure(_safe_send_error(e))

        if response.status_code not in self.accepted_statuses:
            # Keep the refusal code and retry class. Vendor reply bodies can
            # reflect credentials or message content and are not diagnostics.
            return self._failure(_safe_send_http_error(response.status_code))

        return DeliveryResult(
            success=True,
            channel=self.channel,
            status=DeliveryStatus.SENT,
            message_id=self._message_id(response),
            provider_response={"status_code": response.status_code},
            provider=self.provider_type,
        )

    def _message_id(self, response: Any) -> str:
        """The vendor's own id when it gives one, so a bounce can be traced."""
        try:
            data = response.json()
        except Exception:
            return str(uuid4())
        if isinstance(data, dict):
            for key in ("id", "MessageID", "messageId", "message-id"):
                value = data.get(key)
                if isinstance(value, str) and value:
                    return value
        return str(uuid4())

    def _failure(self, error: str) -> DeliveryResult:
        return DeliveryResult(
            success=False,
            channel=self.channel,
            status=DeliveryStatus.FAILED,
            error=error,
            provider=self.provider_type,
        )

    async def verify(self) -> tuple[bool, str]:
        """Prove the credential works, without sending mail to anyone.

        Subclasses that have a cheap authenticated read override
        `_verify_request`. The default reports what is missing rather than
        claiming success it has not established.
        """
        missing = self._missing_config()
        if missing:
            return False, f"Missing required setting: {missing}"
        probe = self._verify_request()
        if probe is None:
            return True, f"{self.provider_type} configuration is complete"
        method, url, kwargs = probe
        try:
            response = await _provider_request(method, url, timeout=15.0, **kwargs)
        except ValueError:
            return False, "Endpoint blocked (SSRF)"
        except Exception as e:
            return False, f"{self.provider_type} error: {_safe_provider_error(e)}"
        if response.status_code in (200, 201, 202, 204):
            return True, f"{self.provider_type} credentials verified"
        if response.status_code in (401, 403):
            return (
                False,
                f"{self.provider_type} rejected the credentials (HTTP {response.status_code})",
            )
        return False, f"{self.provider_type} returned HTTP {response.status_code}"

    def _verify_request(self) -> tuple[str, str, dict[str, Any]] | None:
        return None


class MailgunProvider(_HTTPEmailProvider):
    """Mailgun Messages API (form-encoded, HTTP basic auth as ``api:<key>``)."""

    provider_type = "mailgun"

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.api_key = config.get("api_key") or ""
        self.domain = config.get("domain") or ""
        # Mailgun runs two independent stacks; a EU-region key is rejected by
        # the US host, which is why the catalogue asks for the region.
        self.region = (config.get("region") or "us").lower()

    @property
    def _base(self) -> str:
        host = "api.eu.mailgun.net" if self.region == "eu" else "api.mailgun.net"
        return f"https://{host}/v3"

    def _missing_config(self) -> str | None:
        for name, value in (("api_key", self.api_key), ("domain", self.domain)):
            if not value:
                return name
        return super()._missing_config()

    def _endpoint(self) -> str:
        return f"{self._base}/{self.domain}/messages"

    def _headers(self) -> dict[str, str]:
        token = base64.b64encode(f"api:{self.api_key}".encode()).decode()
        return {"Authorization": f"Basic {token}"}

    def _body(self, recipient: str, payload: NotificationPayload) -> dict[str, Any]:
        to, sender, subject = self._safe_fields(recipient, payload)
        name = _sanitize_header_value(self.from_name, max_length=255)
        data = {
            "from": f"{name} <{sender}>" if name else sender,
            "to": to,
            "subject": subject,
            "text": payload.body or "",
        }
        if payload.body_html:
            data["html"] = payload.body_html
        return {"data": data}

    def _verify_request(self) -> tuple[str, str, dict[str, Any]] | None:
        # Cheapest authenticated read that also proves the domain exists.
        return ("GET", f"{self._base}/domains/{self.domain}", {"headers": self._headers()})


class SendGridProvider(_HTTPEmailProvider):
    """SendGrid v3 Mail Send API."""

    provider_type = "sendgrid"
    accepted_statuses = (200, 202)

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.api_key = config.get("api_key") or ""

    def _missing_config(self) -> str | None:
        if not self.api_key:
            return "api_key"
        return super()._missing_config()

    def _endpoint(self) -> str:
        return "https://api.sendgrid.com/v3/mail/send"

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    def _body(self, recipient: str, payload: NotificationPayload) -> dict[str, Any]:
        to, sender, subject = self._safe_fields(recipient, payload)
        content = [{"type": "text/plain", "value": payload.body or ""}]
        if payload.body_html:
            # SendGrid requires content parts in increasing MIME preference.
            content.append({"type": "text/html", "value": payload.body_html})
        return {
            "json": {
                "personalizations": [{"to": [{"email": to}]}],
                "from": {
                    "email": sender,
                    "name": _sanitize_header_value(self.from_name, max_length=255),
                },
                "subject": subject,
                "content": content,
            }
        }

    def _verify_request(self) -> tuple[str, str, dict[str, Any]] | None:
        return (
            "GET",
            "https://api.sendgrid.com/v3/scopes",
            {"headers": {"Authorization": f"Bearer {self.api_key}"}},
        )


class BrevoProvider(_HTTPEmailProvider):
    """Brevo (formerly Sendinblue) transactional email API."""

    provider_type = "brevo"
    accepted_statuses = (200, 201, 202)

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.api_key = config.get("api_key") or ""

    def _missing_config(self) -> str | None:
        if not self.api_key:
            return "api_key"
        return super()._missing_config()

    def _endpoint(self) -> str:
        return "https://api.brevo.com/v3/smtp/email"

    def _headers(self) -> dict[str, str]:
        return {"api-key": self.api_key, "Content-Type": "application/json"}

    def _body(self, recipient: str, payload: NotificationPayload) -> dict[str, Any]:
        to, sender, subject = self._safe_fields(recipient, payload)
        body: dict[str, Any] = {
            "sender": {
                "email": sender,
                "name": _sanitize_header_value(self.from_name, max_length=255),
            },
            "to": [{"email": to}],
            "subject": subject,
            "textContent": payload.body or "",
        }
        if payload.body_html:
            body["htmlContent"] = payload.body_html
        return {"json": body}

    def _verify_request(self) -> tuple[str, str, dict[str, Any]] | None:
        return ("GET", "https://api.brevo.com/v3/account", {"headers": {"api-key": self.api_key}})


class PostmarkProvider(_HTTPEmailProvider):
    """Postmark single-send API."""

    provider_type = "postmark"
    accepted_statuses = (200,)

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.server_token = config.get("server_token") or ""
        self.message_stream = config.get("message_stream") or "outbound"

    def _missing_config(self) -> str | None:
        if not self.server_token:
            return "server_token"
        return super()._missing_config()

    def _endpoint(self) -> str:
        return "https://api.postmarkapp.com/email"

    def _headers(self) -> dict[str, str]:
        return {
            "X-Postmark-Server-Token": self.server_token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _body(self, recipient: str, payload: NotificationPayload) -> dict[str, Any]:
        to, sender, subject = self._safe_fields(recipient, payload)
        name = _sanitize_header_value(self.from_name, max_length=255)
        body: dict[str, Any] = {
            "From": f"{name} <{sender}>" if name else sender,
            "To": to,
            "Subject": subject,
            "TextBody": payload.body or "",
            "MessageStream": self.message_stream,
        }
        if payload.body_html:
            body["HtmlBody"] = payload.body_html
        return {"json": body}

    def _verify_request(self) -> tuple[str, str, dict[str, Any]] | None:
        return (
            "GET",
            "https://api.postmarkapp.com/server",
            {
                "headers": {
                    "X-Postmark-Server-Token": self.server_token,
                    "Accept": "application/json",
                }
            },
        )


class ResendProvider(_HTTPEmailProvider):
    """Resend email API."""

    provider_type = "resend"
    accepted_statuses = (200, 201, 202)

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.api_key = config.get("api_key") or ""

    def _missing_config(self) -> str | None:
        if not self.api_key:
            return "api_key"
        return super()._missing_config()

    def _endpoint(self) -> str:
        return "https://api.resend.com/emails"

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    def _body(self, recipient: str, payload: NotificationPayload) -> dict[str, Any]:
        to, sender, subject = self._safe_fields(recipient, payload)
        name = _sanitize_header_value(self.from_name, max_length=255)
        body: dict[str, Any] = {
            "from": f"{name} <{sender}>" if name else sender,
            "to": [to],
            "subject": subject,
            "text": payload.body or "",
        }
        if payload.body_html:
            body["html"] = payload.body_html
        return {"json": body}

    def _verify_request(self) -> tuple[str, str, dict[str, Any]] | None:
        return (
            "GET",
            "https://api.resend.com/domains",
            {"headers": {"Authorization": f"Bearer {self.api_key}"}},
        )


class AmazonSESProvider(_HTTPEmailProvider):
    """Amazon SES v2 SendEmail, signed with SigV4.

    SES is the only provider here that cannot authenticate with a static
    header: every request carries a signature over its own method, path, query,
    headers, body and timestamp. The signing below is the documented SigV4
    algorithm, kept inline rather than pulling boto3 in for one call.
    """

    provider_type = "amazon_ses"
    accepted_statuses = (200,)
    _SERVICE = "ses"

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.access_key_id = config.get("access_key_id") or ""
        self.secret_access_key = config.get("secret_access_key") or ""
        self.region = config.get("region") or "us-east-1"
        self.configuration_set = config.get("configuration_set") or ""

    def _missing_config(self) -> str | None:
        for name, value in (
            ("access_key_id", self.access_key_id),
            ("secret_access_key", self.secret_access_key),
            ("region", self.region),
        ):
            if not value:
                return name
        return super()._missing_config()

    @property
    def _host(self) -> str:
        return f"email.{self.region}.amazonaws.com"

    _PATH = "/v2/email/outbound-emails"

    def _endpoint(self) -> str:
        return f"https://{self._host}{self._PATH}"

    def _headers(self) -> dict[str, str]:
        # Signed per-request in _body, which is the only place the payload
        # (and therefore its hash) is known.
        return {}

    @staticmethod
    def _sign(key: bytes, message: str) -> bytes:
        return hmac.new(key, message.encode(), hashlib.sha256).digest()

    def _sigv4_headers(self, body: str, now: datetime) -> dict[str, str]:
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body.encode()).hexdigest()

        canonical_headers = (
            f"content-type:application/json\n"
            f"host:{self._host}\n"
            f"x-amz-content-sha256:{payload_hash}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date"
        canonical_request = "\n".join(
            ["POST", self._PATH, "", canonical_headers, signed_headers, payload_hash]
        )

        scope = f"{date_stamp}/{self.region}/{self._SERVICE}/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode()).hexdigest(),
            ]
        )

        k_date = self._sign(f"AWS4{self.secret_access_key}".encode(), date_stamp)
        k_region = self._sign(k_date, self.region)
        k_service = self._sign(k_region, self._SERVICE)
        k_signing = self._sign(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()

        return {
            "Content-Type": "application/json",
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": payload_hash,
            "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={self.access_key_id}/{scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            ),
        }

    def _body(self, recipient: str, payload: NotificationPayload) -> dict[str, Any]:
        to, sender, subject = self._safe_fields(recipient, payload)
        name = _sanitize_header_value(self.from_name, max_length=255)
        content: dict[str, Any] = {
            "Simple": {
                "Subject": {"Data": subject, "Charset": "UTF-8"},
                "Body": {"Text": {"Data": payload.body or "", "Charset": "UTF-8"}},
            }
        }
        if payload.body_html:
            content["Simple"]["Body"]["Html"] = {"Data": payload.body_html, "Charset": "UTF-8"}
        request: dict[str, Any] = {
            "FromEmailAddress": f"{name} <{sender}>" if name else sender,
            "Destination": {"ToAddresses": [to]},
            "Content": content,
        }
        if self.configuration_set:
            request["ConfigurationSetName"] = self.configuration_set

        raw = json.dumps(request, separators=(",", ":"))
        return {"content": raw, "headers": self._sigv4_headers(raw, datetime.now(UTC))}

    async def send(self, recipient: str, payload: NotificationPayload) -> DeliveryResult:
        # _body already carries the signed headers; passing _headers() as well
        # would overwrite them with an empty dict.
        missing = self._missing_config()
        if missing:
            return self._failure(f"{self.provider_type} is missing required setting: {missing}")
        try:
            kwargs = self._body(recipient, payload)
        except ValueError as e:
            return self._failure(
                f"{self.provider_type} rejected the message: {_safe_provider_error(e)}"
            )

        try:
            response = await _provider_request("POST", self._endpoint(), timeout=30.0, **kwargs)
        except ValueError:
            return self._failure(f"{self.provider_type} endpoint blocked (SSRF)")
        except Exception as e:
            logger.error("%s delivery failed: %s", self.provider_type, _safe_provider_error(e))
            return self._failure(_safe_send_error(e))

        if response.status_code not in self.accepted_statuses:
            return self._failure(_safe_send_http_error(response.status_code))
        return DeliveryResult(
            success=True,
            channel=self.channel,
            status=DeliveryStatus.SENT,
            message_id=self._message_id(response),
            provider_response={"status_code": response.status_code},
            provider=self.provider_type,
        )

    def _message_id(self, response: Any) -> str:
        try:
            data = response.json()
        except Exception:
            return str(uuid4())
        if isinstance(data, dict):
            value = data.get("MessageId")
            if isinstance(value, str) and value:
                return value
        return str(uuid4())


class TwilioSMSProvider(NotificationProvider):
    """Twilio Messages API (form-encoded, HTTP basic auth)."""

    channel = NotificationChannel.SMS
    provider_type = "twilio_sms"
    #: Prefix Twilio requires on the To/From addresses for this channel.
    address_prefix = ""

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        self.account_sid = config.get("account_sid") or ""
        self.auth_token = config.get("auth_token") or ""
        self.from_number = config.get("from_number") or ""

    def _missing_config(self) -> str | None:
        for name, value in (
            ("account_sid", self.account_sid),
            ("auth_token", self.auth_token),
            ("from_number", self.from_number),
        ):
            if not value:
                return name
        return None

    def _headers(self) -> dict[str, str]:
        token = base64.b64encode(f"{self.account_sid}:{self.auth_token}".encode()).decode()
        return {"Authorization": f"Basic {token}"}

    def _address(self, number: str) -> str:
        """Apply the channel prefix, without doubling one already present."""
        number = number.strip()
        if not self.address_prefix or number.startswith(self.address_prefix):
            return number
        return f"{self.address_prefix}{number}"

    def _failure(self, error: str) -> DeliveryResult:
        return DeliveryResult(
            success=False,
            channel=self.channel,
            status=DeliveryStatus.FAILED,
            error=error,
            provider=self.provider_type,
        )

    async def send(self, recipient: str, payload: NotificationPayload) -> DeliveryResult:
        missing = self._missing_config()
        if missing:
            return self._failure(f"{self.provider_type} is missing required setting: {missing}")

        # SMS is one field: title and body run together, capped at the
        # concatenated-segment limit so Twilio does not reject the request.
        text = " ".join(part for part in (payload.title, payload.body) if part).strip()
        try:
            response = await _provider_request(
                "POST",
                f"https://api.twilio.com/2010-04-01/Accounts/{self.account_sid}/Messages.json",
                headers=self._headers(),
                data={
                    "To": self._address(recipient),
                    "From": self._address(self.from_number),
                    "Body": text[:1600],
                },
                timeout=30.0,
            )
        except ValueError:
            return self._failure(f"{self.provider_type} endpoint blocked (SSRF)")
        except Exception as e:
            logger.error("%s delivery failed: %s", self.provider_type, _safe_provider_error(e))
            return self._failure(_safe_send_error(e))

        if response.status_code not in (200, 201):
            return self._failure(_safe_send_http_error(response.status_code))

        message_id = str(uuid4())
        try:
            data = response.json()
            if isinstance(data, dict) and isinstance(data.get("sid"), str):
                message_id = data["sid"]
        except Exception:
            pass
        return DeliveryResult(
            success=True,
            channel=self.channel,
            status=DeliveryStatus.SENT,
            message_id=message_id,
            provider_response={"status_code": response.status_code},
            provider=self.provider_type,
        )

    async def verify(self) -> tuple[bool, str]:
        missing = self._missing_config()
        if missing:
            return False, f"Missing required setting: {missing}"
        try:
            response = await _provider_request(
                "GET",
                f"https://api.twilio.com/2010-04-01/Accounts/{self.account_sid}.json",
                headers=self._headers(),
                timeout=15.0,
            )
        except ValueError:
            return False, "Endpoint blocked (SSRF)"
        except Exception as e:
            return False, f"{self.provider_type} error: {_safe_provider_error(e)}"
        if response.status_code == 200:
            return True, "Twilio credentials verified"
        if response.status_code in (401, 403):
            return False, "Twilio rejected the Account SID / Auth Token"
        return False, f"Twilio returned HTTP {response.status_code}"


class TwilioWhatsAppProvider(TwilioSMSProvider):
    """Twilio WhatsApp — same API, addresses prefixed ``whatsapp:``."""

    channel = NotificationChannel.WHATSAPP
    provider_type = "twilio_whatsapp"
    address_prefix = "whatsapp:"


class _UnusableProvider(NotificationProvider):
    """Stands in the order for an enabled provider whose stored settings cannot be used:
    it sends nothing and says so, so that the next one is tried and the history has it."""

    def __init__(self, record: NotificationProviderRecord, failure: Exception | None):
        super().__init__({})
        self.failure = failure
        self.channel = NotificationChannel(record.channel)
        self.provider_type = record.provider_type
        self.provider_record_id = record.id
        self.provider_name = record.name

    async def send(self, recipient: str, payload: NotificationPayload) -> DeliveryResult:
        return DeliveryResult(
            success=False,
            channel=self.channel,
            status=DeliveryStatus.FAILED,
            error="Notification provider could not be set up (config error)",
            provider=self.provider_type,
        )

    async def verify(self) -> tuple[bool, str]:
        return False, "Notification provider could not be set up"


# =============================================================================
# Notification Service
# =============================================================================


def provider_order(
    records: Iterable[NotificationProviderRecord],
) -> list[NotificationProviderRecord]:
    """The enabled providers of a channel as a message tries them: the first one sends, and
    the next ones only when those before them failed or are at their own limit (E547,
    decided 2026-12-22). The default first, then the newest to the oldest. With no default
    set, which is how a provider is saved unless someone marks it, the newest sends, as it
    did when a channel had only one: after an upgrade the oldest, a mail server replaced
    long ago, would have sent the alerts and the password resets."""
    enabled = sorted((record for record in records if record.is_enabled), key=lambda r: r.id)
    enabled.sort(key=lambda record: (record.is_default, record.created_at), reverse=True)
    return enabled


def failed_tries(tries: Sequence[DeliveryResult]) -> str | None:
    """Why no provider took a message. With several, those that may take it later are
    named, if there are any: they decide whether it is tried again."""
    from app.tasks.notification_retry import is_transient_error

    if len(tries) == 1:
        return tries[0].error
    later = [result for result in tries if is_transient_error(result.error)]
    return "; ".join(f"{result.provider}: {result.error}" for result in later or tries)


class NotificationService:
    """
    Multi-channel notification service.

    Features:
    - Multiple providers per channel
    - Template rendering
    - User preferences
    - Delivery tracking
    """

    def __init__(self, db: AsyncSession):
        self.db = db
        self.renderer = TemplateRenderer()
        #: The first of each channel's providers (:meth:`providers_for`).
        self._providers: dict[NotificationChannel, NotificationProvider] = {}
        #: Every enabled provider of a channel, in :func:`provider_order`.
        self._enabled: dict[NotificationChannel, list[NotificationProvider]] = {}
        #: Those a message of this service just found unreachable (:meth:`send`).
        self._no_answer: set[int] = set()

    def register_provider(
        self,
        channel: NotificationChannel,
        provider: NotificationProvider,
    ) -> None:
        """Register a notification provider for a channel."""
        self._providers[channel] = provider
        self._enabled[channel] = [provider]
        logger.info("Registered provider for channel: %s", channel)

    def providers_for(self, channel: NotificationChannel) -> list[NotificationProvider]:
        """The enabled providers of ``channel`` in the order a message tries them."""
        first = self._providers.get(channel)
        return self._enabled.get(channel) or ([first] if first is not None else [])

    async def try_provider(
        self,
        provider: NotificationProvider,
        recipient: str,
        payload: NotificationPayload,
        *,
        channel: NotificationChannel,
        instead_of: str | None = None,
    ) -> DeliveryResult:
        """One try of a message through one provider. ``instead_of``: the name of the
        first of the order it stands in for, which is said with a message it took. One
        that certainly was not taken does not count against the provider's limits."""
        from app.core.task_time_limit import time_limit_in

        try:
            result = await provider.send(recipient, payload)
        except Exception as exc:
            if time_limit_in(exc):
                raise
            error = reply_text(_safe_send_error(exc))
            logger.error("Notification delivery failed via %s: %s", channel.value, error)
            result = DeliveryResult(
                success=False,
                channel=channel,
                status=DeliveryStatus.FAILED,
                error=error,
                provider=getattr(provider, "provider_type", None),
            )
        if not result.success and not result.unclear:
            await self.give_back(provider)
        record_id = getattr(provider, "provider_record_id", None)
        if result.unclear and record_id is not None:
            result.through = str(record_id)
        if result.success and instead_of is not None:
            note = f'Sent in place of the provider "{instead_of}"'
            own = reply_text(result.error)
            result.error = f"{note}. {own}" if own else note
        return result

    def configure_providers(self, config: dict[str, dict[str, Any]]) -> None:
        """Configure providers from settings."""
        if smtp_config := config.get("smtp"):
            self.register_provider(
                NotificationChannel.EMAIL,
                SMTPProvider(smtp_config),
            )

        if slack_config := config.get("slack"):
            self.register_provider(
                NotificationChannel.SLACK,
                SlackProvider(slack_config),
            )

        if webhook_config := config.get("webhook"):
            self.register_provider(
                NotificationChannel.WEBHOOK,
                WebhookProvider(webhook_config),
            )

    # =========================================================================
    # Sending Notifications
    # =========================================================================

    async def send(
        self,
        channel: NotificationChannel,
        recipient: str,
        title: str,
        body: str,
        body_html: str | None = None,
        data: dict[str, Any] | None = None,
        action_url: str | None = None,
        action_text: str | None = None,
        user_id: UUID | None = None,
        organization_id: UUID | None = None,
        category: str | None = None,
        severity: str | None = None,
    ) -> DeliveryResult:
        """
        Send a notification through a specific channel: through the first provider of
        :func:`provider_order`, and through the next one only when those before it certainly
        did not take the message: they failed, or are at their own limit and were not asked.
        A try with no clear end is not passed on (that could deliver it twice).

        Args:
            channel: Delivery channel
            recipient: Recipient address (email, channel, URL, etc.)
            title: Notification title
            body: Plain text body
            body_html: HTML body (optional)
            data: Additional data
            action_url: Action button URL
            action_text: Action button text
            user_id: Target user ID (for preferences/tracking)
            organization_id: Organization context
            category: Optional category for preference/mute checks.
            severity: Optional severity. Critical+ severities route through
                push/SMS during quiet hours; lower severities are suppressed.

        Returns:
            DeliveryResult, one for the message whatever the number of tries; each try
            has its own delivery row. When all failed, it carries the first one's row,
            the one a retry goes on with. ``status == DeliveryStatus.SKIPPED`` (with
            ``success=True``) when suppressed by user preferences,
            category mute, or quiet hours. Analytics bucket SKIPPED
            separately from SENT.
        """
        providers = self.providers_for(channel)
        if not providers:
            return DeliveryResult(
                success=False,
                channel=channel,
                status=DeliveryStatus.FAILED,
                error=f"No provider configured for channel: {channel}",
            )

        payload = NotificationPayload(
            title=title,
            body=body,
            body_html=body_html,
            data=data or {},
            action_url=action_url,
            action_text=action_text,
            severity=severity,
        )

        # Check user preferences (channel-disabled / category-muted / quiet-hours).
        # When any gate fires we return a SKIPPED result with success=True so
        # callers do not retry, but analytics can bucket skips separately
        # from successful sends. _track_delivery records SKIPPED rows too,
        # giving ops visibility into mute volume.
        if user_id:
            prefs = await self._get_user_preferences(user_id)
            if prefs:
                if channel not in prefs.enabled_channels:
                    skip = DeliveryResult(
                        success=True,
                        channel=channel,
                        status=DeliveryStatus.SKIPPED,
                        message_id=None,
                        error=f"Channel {channel.value} disabled in user preferences",
                    )
                    await self._track_delivery(
                        user_id=user_id,
                        organization_id=organization_id,
                        channel=channel,
                        result=skip,
                        payload=payload,
                        category_override=category,
                        severity_override=severity,
                    )
                    return skip
                muted, reason = prefs.is_category_muted(category)
                if muted:
                    skip = DeliveryResult(
                        success=True,
                        channel=channel,
                        status=DeliveryStatus.SKIPPED,
                        message_id=None,
                        error=reason or f"Category '{category}' muted",
                    )
                    await self._track_delivery(
                        user_id=user_id,
                        organization_id=organization_id,
                        channel=channel,
                        result=skip,
                        payload=payload,
                        category_override=category,
                        severity_override=severity,
                    )
                    return skip
                # Quiet hours: suppress non-urgent channels. Critical
                # severity may still page via SMS / push; lower
                # severities are skipped on email/in-app/slack/teams.
                if prefs.is_in_quiet_hours():
                    is_critical = (severity or "").lower() in {"critical", "error"}
                    urgent_channels = {NotificationChannel.SMS, NotificationChannel.WHATSAPP}
                    if not (is_critical and channel in urgent_channels):
                        skip = DeliveryResult(
                            success=True,
                            channel=channel,
                            status=DeliveryStatus.SKIPPED,
                            message_id=None,
                            error="Suppressed during user quiet hours",
                        )
                        await self._track_delivery(
                            user_id=user_id,
                            organization_id=organization_id,
                            channel=channel,
                            result=skip,
                            payload=payload,
                            category_override=category,
                            severity_override=severity,
                        )
                        return skip

        first = getattr(providers[0], "provider_name", None) or "default"
        tries: list[DeliveryResult] = []
        for provider in providers:
            untried: str | None = None
            if id(provider) in self._no_answer and provider is not providers[-1]:
                # Ten seconds for each recipient of an alert outlasted the pass that sends
                # it: cut off, it was made again, also to those the next provider reached.
                untried = f"{_UNREACHABLE} for the message before this one"
            else:
                # Spend cap, checked immediately before the send so nothing slips
                # between the check and the call.
                limited = await self._rate_limit_exceeded(provider)
                untried = f"Provider {limited}" if limited else None
            if untried is not None:
                result = DeliveryResult(
                    success=False,
                    channel=channel,
                    status=DeliveryStatus.FAILED,
                    error=untried,
                    provider=getattr(provider, "provider_type", None),
                )
            else:
                result = await self.try_provider(
                    provider,
                    recipient,
                    payload,
                    channel=channel,
                    instead_of=first if tries else None,
                )
                if result.error in (_TIMED_OUT, _UNREACHABLE):
                    self._no_answer.add(id(provider))
            await self._track_delivery(
                user_id=user_id,
                organization_id=organization_id,
                channel=channel,
                result=result,
                payload=payload,
                category_override=category,
                severity_override=severity,
            )
            tries.append(result)
            if result.success or result.unclear:
                return result
        if len(tries) == 1:
            return tries[0]
        return replace(tries[0], error=failed_tries(tries))

    async def send_template(
        self,
        template_id: str,
        channel: NotificationChannel,
        recipient: str,
        variables: dict[str, Any],
        user_id: UUID | None = None,
        organization_id: UUID | None = None,
        locale: str = "en",
    ) -> DeliveryResult:
        """
        Send a notification using a template.

        Args:
            template_id: Template identifier
            channel: Delivery channel
            recipient: Recipient address
            variables: Template variables
            user_id: Target user ID
            organization_id: Organization context
            locale: Locale for template translation (default: en)

        Returns:
            DeliveryResult
        """
        template = await self._get_template(template_id, locale=locale)
        if not template:
            return DeliveryResult(
                success=False,
                channel=channel,
                status=DeliveryStatus.FAILED,
                error=f"Template not found: {template_id}",
            )

        # Render template
        payload = self.renderer.render_notification(
            title_template=template.get("title", "Notification"),
            body_template=template.get("body", ""),
            body_html_template=template.get("body_html"),
            variables=variables,
        )

        return await self.send(
            channel=channel,
            recipient=recipient,
            title=payload.title,
            body=payload.body,
            body_html=payload.body_html,
            data=variables,
            user_id=user_id,
            organization_id=organization_id,
        )

    async def send_multi_channel(
        self,
        channels: list[NotificationChannel],
        recipients: dict[NotificationChannel, str],
        title: str,
        body: str,
        body_html: str | None = None,
        user_id: UUID | None = None,
        organization_id: UUID | None = None,
    ) -> dict[NotificationChannel, DeliveryResult]:
        """Send notification through multiple channels."""
        results = {}
        for channel in channels:
            recipient = recipients.get(channel)
            if recipient:
                results[channel] = await self.send(
                    channel=channel,
                    recipient=recipient,
                    title=title,
                    body=body,
                    body_html=body_html,
                    user_id=user_id,
                    organization_id=organization_id,
                )
        return results

    # =========================================================================
    # In-App Notifications
    # =========================================================================

    async def create_in_app(
        self,
        user_id: UUID,
        title: str,
        body: str,
        category: NotificationCategory = NotificationCategory.SYSTEM,
        severity: NotificationSeverity = NotificationSeverity.INFO,
        action_url: str | None = None,
        data: dict[str, Any] | None = None,
        organization_id: UUID | None = None,
        commit: bool = True,
    ) -> dict[str, Any]:
        """Persist a bell row and its pending event in the same transaction.

        Standalone callers may keep commit=True. Shared dispatch uses False:
        only the business transaction's owner commits or rolls back its work.
        A beat worker publishes committed events; this method never publishes.
        """
        from app.models.core import Organization, User
        from app.models.notification_outbox import InAppNotificationEvent

        statement = (
            select(User.id, User.organization_id)
            .outerjoin(Organization, Organization.id == User.organization_id)
            .where(
                User.id == user_id,
                User.is_active.is_(True),
                User.deleted_at.is_(None),
                (User.organization_id.is_(None))
                | (Organization.is_active.is_(True) & Organization.deleted_at.is_(None)),
            )
        )
        if organization_id is not None:
            statement = statement.where(User.organization_id == organization_id)
        try:
            recipient = (await self.db.execute(statement)).one_or_none()
        except Exception:
            raise NotificationError("In-app notification recipient unavailable") from None
        if recipient is None:
            raise NotificationError("In-app notification recipient unavailable")
        # A platform-originated personal notification still belongs to the
        # target user's current organization, never to a global broadcast.
        organization_id = recipient[1]
        created_at = datetime.now(UTC)
        record = InAppNotification(
            id=uuid4(),
            user_id=user_id,
            organization_id=organization_id,
            title=title,
            body=body,
            category=category.value,
            severity=severity.value,
            action_url=action_url,
            data=data or {},
            created_at=created_at,
        )
        try:
            self.db.add(record)
            await self.db.flush()
            self.db.add(
                InAppNotificationEvent(
                    notification_id=record.id, user_id=user_id, organization_id=organization_id
                )
            )
            await self.db.flush()
            if commit:
                await self.db.commit()
        except Exception:
            logger.error("Failed to persist in-app notification and pending event")
            if commit:
                with __import__("contextlib").suppress(Exception):
                    await self.db.rollback()
            raise NotificationError("In-app notification persistence failed") from None
        return {
            "id": str(record.id),
            "user_id": str(user_id),
            "title": title,
            "body": body,
            "category": category.value,
            "severity": severity.value,
            "action_url": action_url,
            "data": data or {},
            "read": False,
            "created_at": created_at.isoformat(),
        }

    async def get_in_app_notifications(
        self,
        user_id: UUID,
        unread_only: bool = False,
        limit: int = 20,
        offset: int = 0,
        include_dismissed: bool = False,
    ) -> dict[str, Any]:
        """Get paginated in-app notifications for a user.

        Returns ``{items, total, limit, offset, unread_count}``. Previously
        returned a bare list — the envelope is required for the bell
        drawer to know when to stop paging and for the badge to stay in
        sync without a separate roundtrip.

        - ``include_dismissed=False`` (default) returns Active items only.
        - ``include_dismissed=True`` returns dismissed (Archive) rows only.

        ``total`` reflects the count matching the active filter (so the
        Active tab and Archive tab show their own totals). ``unread_count``
        is always the global unread count for the badge.
        """
        conditions = [InAppNotification.user_id == user_id]
        if include_dismissed:
            conditions.append(InAppNotification.dismissed == True)  # noqa: E712
        else:
            conditions.append(InAppNotification.dismissed == False)  # noqa: E712
        if unread_only:
            conditions.append(InAppNotification.read == False)  # noqa: E712

        # Total matching the filter (for pagination terminus on the FE).
        total_q = select(func.count(InAppNotification.id)).where(and_(*conditions))
        total = (await self.db.execute(total_q)).scalar() or 0

        result = await self.db.execute(
            select(InAppNotification)
            .where(and_(*conditions))
            .order_by(InAppNotification.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
        rows = result.scalars().all()

        items = [
            {
                "id": str(r.id),
                "user_id": str(r.user_id),
                "title": r.title,
                "body": r.body,
                "category": r.category,
                "severity": r.severity,
                "action_url": r.action_url,
                "data": r.data or {},
                "read": r.read,
                "dismissed": r.dismissed,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
        unread_count = await self.get_unread_count(user_id)
        return {
            "items": items,
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "unread_count": unread_count,
        }

    async def mark_read(
        self,
        notification_id: UUID,
        user_id: UUID,
    ) -> bool:
        """Mark a notification as read."""
        result = await self.db.execute(
            sa_update(InAppNotification)
            .where(
                InAppNotification.id == notification_id,
                InAppNotification.user_id == user_id,
            )
            .values(read=True, read_at=datetime.now(UTC))
        )
        return (result.rowcount or 0) > 0

    async def mark_all_read(self, user_id: UUID) -> int:
        """Mark all notifications as read for a user."""
        result = await self.db.execute(
            sa_update(InAppNotification)
            .where(
                InAppNotification.user_id == user_id,
                InAppNotification.read == False,  # noqa: E712
            )
            .values(read=True, read_at=datetime.now(UTC))
        )
        return result.rowcount or 0

    async def get_unread_count(self, user_id: UUID) -> int:
        """Get count of unread notifications for a user."""
        result = await self.db.execute(
            select(func.count(InAppNotification.id)).where(
                InAppNotification.user_id == user_id,
                InAppNotification.read == False,  # noqa: E712
                InAppNotification.dismissed == False,  # noqa: E712
            )
        )
        return result.scalar() or 0

    async def dismiss(self, notification_id: UUID, user_id: UUID) -> bool:
        """Dismiss a notification (mark as dismissed/hidden)."""
        result = await self.db.execute(
            sa_update(InAppNotification)
            .where(
                InAppNotification.id == notification_id,
                InAppNotification.user_id == user_id,
            )
            .values(dismissed=True)
        )
        return (result.rowcount or 0) > 0

    # =========================================================================
    # User Preferences
    # =========================================================================

    async def _get_user_preferences(
        self,
        user_id: UUID,
    ) -> NotificationPreferences | None:
        """Get notification preferences for a user."""
        result = await self.db.execute(
            select(NotificationPreference).where(NotificationPreference.user_id == user_id)
        )
        record = result.scalar_one_or_none()
        if not record:
            return None

        channels = []
        for ch in record.enabled_channels or []:
            try:
                channels.append(NotificationChannel(ch))
            except ValueError:
                continue

        quiet = None
        if record.quiet_hours:
            start = record.quiet_hours.get("start")
            end = record.quiet_hours.get("end")
            if start is not None and end is not None:
                quiet = (start, end)

        return NotificationPreferences(
            user_id=user_id,
            enabled_channels=channels,
            category_settings=record.category_settings or {},
            quiet_hours=quiet,
        )

    # =========================================================================
    # Mute / Snooze API
    # =========================================================================

    async def mute_categories(
        self,
        user_id: UUID,
        categories: list[str],
        expires_at: datetime | None,
    ) -> dict[str, Any]:
        """Mute one or more notification categories.

        ``expires_at=None`` → permanent mute. A timezone-aware datetime
        snoozes until that point; past timestamps are rejected.

        Stored in ``NotificationPreference.category_settings`` JSONB as::

            {category: {"muted_until": "<iso8601>" | null}}

        Returns the updated muted-categories map (sanitized for response).
        """
        if not categories:
            raise ValueError("At least one category is required")
        if expires_at is not None:
            # Normalize to UTC and reject past timestamps.
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            if expires_at <= datetime.now(UTC):
                raise ValueError("expires_at must be in the future")
        result = await self.db.execute(
            select(NotificationPreference).where(NotificationPreference.user_id == user_id)
        )
        record = result.scalar_one_or_none()
        if record is None:
            record = NotificationPreference(
                user_id=user_id,
                enabled_channels=[c.value for c in NotificationChannel],
                category_settings={},
            )
            self.db.add(record)
            await self.db.flush()

        settings = dict(record.category_settings or {})
        muted_until_value = expires_at.isoformat() if expires_at else None
        for cat in categories:
            entry = dict(settings.get(cat) or {})
            entry["muted_until"] = muted_until_value
            settings[cat] = entry
        # Reassign to trigger SQLAlchemy change tracking on JSONB.
        record.category_settings = settings
        record.updated_at = datetime.now(UTC)
        try:
            await self.db.flush()
        except Exception as exc:
            logger.error("Failed to persist mute state: %s", exc)
            raise
        return {
            "muted_categories": {
                c: {"muted_until": (settings[c] or {}).get("muted_until")} for c in categories
            },
        }

    async def unmute_category(
        self,
        user_id: UUID,
        category: str,
    ) -> bool:
        """Remove the mute entry for a single category.

        Returns True if a mute entry existed and was removed.
        """
        result = await self.db.execute(
            select(NotificationPreference).where(NotificationPreference.user_id == user_id)
        )
        record = result.scalar_one_or_none()
        if record is None or not record.category_settings:
            return False
        settings = dict(record.category_settings)
        entry = settings.get(category)
        if not entry or "muted_until" not in entry:
            return False
        # Drop only the mute key — preserve other per-category overrides.
        new_entry = {k: v for k, v in entry.items() if k != "muted_until"}
        if new_entry:
            settings[category] = new_entry
        else:
            settings.pop(category, None)
        record.category_settings = settings
        record.updated_at = datetime.now(UTC)
        try:
            await self.db.flush()
        except Exception as exc:
            logger.error("Failed to persist unmute: %s", exc)
            raise
        return True

    async def update_preferences(
        self,
        user_id: UUID,
        enabled_channels: list[NotificationChannel] | None = None,
        category_settings: dict[str, dict[str, Any]] | None = None,
        quiet_hours: dict[str, int | None] | None = None,
    ) -> NotificationPreferences:
        """Update user notification preferences.

        What was left out (None) stays as it is saved. ``quiet_hours`` holds the ``start``
        and ``end`` that were sent: one left out stays too, and one sent as None turns the
        quiet hours off. Raises when the preferences could not be saved.
        """
        prefs = NotificationPreferences(
            user_id=user_id,
            # An empty list is the page's master switch turned off; it was saved as every
            # channel on (E124).
            enabled_channels=(
                list(NotificationChannel) if enabled_channels is None else enabled_channels
            ),
            category_settings=category_settings or {},
        )

        # Upsert to database
        result = await self.db.execute(
            select(NotificationPreference).where(NotificationPreference.user_id == user_id)
        )
        record = result.scalar_one_or_none()
        if not record:
            record = NotificationPreference(user_id=user_id)
            self.db.add(record)
        if enabled_channels is None and isinstance(record.enabled_channels, list):
            # Left out: a save that did not name them turned every channel on (E124).
            prefs.enabled_channels = [
                NotificationChannel(name)
                for name in record.enabled_channels
                if name in NotificationChannel
            ]
        if category_settings is None:
            # Left out: what is saved stays. The categories a user had muted
            # (``mute_categories``) were unmuted by a save that did not name them (E124).
            prefs.category_settings = dict(record.category_settings or {})
        # Likewise: a save that did not name the quiet hours turned them off (E124).
        hours = {**(record.quiet_hours or {}), **(quiet_hours or {})}
        start, end = hours.get("start"), hours.get("end")
        if start is not None and end is not None:
            prefs.quiet_hours = (start, end)

        record.enabled_channels = [ch.value for ch in prefs.enabled_channels]
        record.category_settings = prefs.category_settings
        record.quiet_hours = {"start": start, "end": end} if prefs.quiet_hours else None
        record.updated_at = datetime.now(UTC)

        # One that fails is the caller's to answer: it was logged, and the page was told
        # that the preferences were saved (E124).
        await self.db.flush()

        return prefs

    # =========================================================================
    # Templates
    # =========================================================================

    async def _get_template(self, template_id: str, locale: str = "en") -> dict[str, Any] | None:
        """Get a notification template with locale support.

        Loads templates from app/templates/notifications/{locale}.json.
        Falls back to English if the requested locale file doesn't exist.
        """
        templates = _load_notification_templates(locale)
        template = templates.get(template_id)
        if template is None and locale != "en":
            # Fallback to English for missing individual templates
            en_templates = _load_notification_templates("en")
            template = en_templates.get(template_id)
        return template

    # =========================================================================
    # Delivery Tracking
    # =========================================================================

    async def _track_delivery(
        self,
        user_id: UUID | None,
        organization_id: UUID | None,
        channel: NotificationChannel,
        result: DeliveryResult,
        payload: NotificationPayload,
        category_override: str | None = None,
        severity_override: str | None = None,
    ) -> None:
        """Track notification delivery for analytics.

        ``category_override`` / ``severity_override`` take precedence over
        the values embedded in ``payload.data``; callers should pass them
        explicitly so SKIPPED rows record the policy that suppressed the
        send rather than falling back to ``"system"`` / ``"info"``.

        The row is written in a savepoint and fitted to its columns: a provider's
        message id past 255 characters failed the flush, the caller's transaction
        stayed failed, and an alert check rolled back the alert whose notification had
        gone out, so the next check could send it again (G05-10).
        A message id that does not fit is not kept (a cut one matches nothing).
        """

        def _fit(value: Any, size: int) -> str | None:
            return None if value is None else str(value)[:size]

        message_id = result.message_id
        record = NotificationDelivery(
            user_id=user_id,
            organization_id=organization_id,
            channel=_fit(channel.value, 20),
            category=_fit(
                category_override
                or (payload.data.get("category") if payload.data else None)
                or "system",
                30,
            ),
            severity=_fit(
                severity_override
                or (payload.data.get("severity") if payload.data else None)
                or "info",
                20,
            ),
            subject=_fit(payload.title, 255),
            success=result.success,
            status=_fit(result.status, 20),
            error_message=reply_text(result.error),
            provider=_fit(result.provider, 50),
            message_id=(message_id if message_id is None or len(str(message_id)) <= 255 else None),
        )
        # Providers cannot supply a tracking-row identity. Clear any stale
        # identity and never let a failed flush borrow another attempt's row.
        result.delivery_id = None
        try:
            async with self.db.begin_nested():
                self.db.add(record)
                await self.db.flush()
            result.delivery_id = str(record.id)
        except Exception:
            logger.error("Failed to track notification delivery")

        logger.debug(
            f"Notification delivery: channel={channel}, "
            f"success={result.success}, status={result.status}"
        )

    # =========================================================================
    # Provider Management (persistent CRUD)
    # =========================================================================

    # ---- Provider type registry -------------------------------------------

    PROVIDER_TYPES: list[dict[str, Any]] = [
        {
            "type": "smtp",
            "name": "SMTP Email",
            "channel": "email",
            "icon": "mail",
            "config_schema": {
                "host": {
                    "type": "string",
                    "label": "SMTP Host",
                    "required": True,
                    "placeholder": "smtp.example.com",
                },
                "port": {"type": "number", "label": "Port", "required": True, "default": 587},
                "username": {"type": "string", "label": "Username", "required": False},
                "password": {"type": "password", "label": "Password", "required": False},
                "from_email": {
                    "type": "string",
                    "label": "From Email",
                    "required": True,
                    "placeholder": "noreply@example.com",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
                "use_tls": {
                    "type": "boolean",
                    "label": "Use TLS",
                    "required": False,
                    "default": True,
                },
            },
        },
        {
            "type": "slack_webhook",
            "name": "Slack Incoming Webhook",
            "channel": "slack",
            "icon": "hash",
            "config_schema": {
                "webhook_url": {
                    "type": "password",
                    "label": "Webhook URL",
                    "required": True,
                    "placeholder": "https://hooks.slack.com/services/...",
                },
                "channel": {
                    "type": "string",
                    "label": "Default Channel",
                    "required": False,
                    "default": "#alerts",
                },
                "username": {
                    "type": "string",
                    "label": "Bot Name",
                    "required": False,
                    "default": "FreeSDN",
                },
                "icon_emoji": {
                    "type": "string",
                    "label": "Icon Emoji",
                    "required": False,
                    "default": ":bell:",
                },
            },
        },
        {
            "type": "teams_webhook",
            "name": "Microsoft Teams Webhook",
            "channel": "teams",
            "icon": "message-square",
            "config_schema": {
                "webhook_url": {
                    "type": "password",
                    "label": "Webhook URL",
                    "required": True,
                    "placeholder": "https://outlook.office.com/webhook/...",
                },
                "theme_color": {
                    "type": "string",
                    "label": "Theme Color",
                    "required": False,
                    "default": "#0078D4",
                },
            },
        },
        {
            "type": "discord_webhook",
            "name": "Discord",
            "channel": "webhook",
            "icon": "message-circle",
            "config_schema": {
                "webhook_url": {
                    "type": "string",
                    "label": "Webhook URL",
                    "required": True,
                    "placeholder": "https://discord.com/api/webhooks/...",
                },
                "username": {
                    "type": "string",
                    "label": "Display Name",
                    "required": False,
                    "default": "FreeSDN",
                },
            },
        },
        {
            "type": "ntfy",
            "name": "ntfy",
            "channel": "webhook",
            "icon": "bell",
            "config_schema": {
                "server": {
                    "type": "string",
                    "label": "Server URL",
                    "required": False,
                    "default": "https://ntfy.sh",
                    "placeholder": "https://ntfy.example.com",
                },
                "topic": {
                    "type": "string",
                    "label": "Topic",
                    "required": True,
                    "placeholder": "freesdn-alerts",
                },
                "token": {"type": "password", "label": "Access Token", "required": False},
            },
        },
        {
            "type": "gotify",
            "name": "Gotify",
            "channel": "webhook",
            "icon": "bell-ring",
            "config_schema": {
                "server": {
                    "type": "string",
                    "label": "Server URL",
                    "required": True,
                    "placeholder": "https://gotify.example.com",
                },
                "token": {"type": "password", "label": "Application Token", "required": True},
            },
        },
        {
            "type": "generic_webhook",
            "name": "Generic Webhook",
            "channel": "webhook",
            "icon": "globe",
            "config_schema": {
                "url": {
                    "type": "string",
                    "label": "Endpoint URL",
                    "required": True,
                    "placeholder": "https://api.example.com/hooks/...",
                },
                "secret": {"type": "password", "label": "HMAC Secret", "required": False},
                "headers": {
                    "type": "json",
                    "label": "Custom Headers",
                    "required": False,
                    "default": {},
                },
                "method": {
                    "type": "select",
                    "label": "HTTP Method",
                    "required": False,
                    "default": "POST",
                    "options": ["POST", "PUT"],
                },
            },
        },
        {
            "type": "twilio_sms",
            "name": "Twilio SMS",
            "channel": "sms",
            "icon": "smartphone",
            "config_schema": {
                "account_sid": {"type": "string", "label": "Account SID", "required": True},
                "auth_token": {"type": "password", "label": "Auth Token", "required": True},
                "from_number": {
                    "type": "string",
                    "label": "From Number",
                    "required": True,
                    "placeholder": "+15551234567",
                },
            },
        },
        {
            "type": "twilio_whatsapp",
            "name": "Twilio WhatsApp",
            "channel": "whatsapp",
            "icon": "message-circle",
            "config_schema": {
                "account_sid": {"type": "string", "label": "Account SID", "required": True},
                "auth_token": {"type": "password", "label": "Auth Token", "required": True},
                "from_number": {
                    "type": "string",
                    "label": "WhatsApp Number",
                    "required": True,
                    "placeholder": "+15551234567",
                },
            },
        },
        # ── Transactional Email Providers ──────────────────────────────
        {
            "type": "mailgun",
            "name": "Mailgun",
            "channel": "email",
            "icon": "mail",
            "config_schema": {
                "api_key": {
                    "type": "password",
                    "label": "API Key",
                    "required": True,
                    "placeholder": "key-xxxxxxxx",
                },
                "domain": {
                    "type": "string",
                    "label": "Sending Domain",
                    "required": True,
                    "placeholder": "mg.example.com",
                },
                "from_email": {
                    "type": "string",
                    "label": "From Email",
                    "required": True,
                    "placeholder": "noreply@example.com",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
                "region": {
                    "type": "select",
                    "label": "Region",
                    "required": False,
                    "default": "us",
                    "options": ["us", "eu"],
                },
            },
        },
        {
            "type": "sendgrid",
            "name": "SendGrid",
            "channel": "email",
            "icon": "mail",
            "config_schema": {
                "api_key": {
                    "type": "password",
                    "label": "API Key",
                    "required": True,
                    "placeholder": "SG.xxxx",
                },
                "from_email": {
                    "type": "string",
                    "label": "From Email",
                    "required": True,
                    "placeholder": "noreply@example.com",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
            },
        },
        {
            "type": "brevo",
            "name": "Brevo (Sendinblue)",
            "channel": "email",
            "icon": "mail",
            "config_schema": {
                "api_key": {"type": "password", "label": "API Key", "required": True},
                "from_email": {
                    "type": "string",
                    "label": "From Email",
                    "required": True,
                    "placeholder": "noreply@example.com",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
            },
        },
        {
            "type": "amazon_ses",
            "name": "Amazon SES",
            "channel": "email",
            "icon": "mail",
            "config_schema": {
                "access_key_id": {"type": "string", "label": "Access Key ID", "required": True},
                "secret_access_key": {
                    "type": "password",
                    "label": "Secret Access Key",
                    "required": True,
                },
                "region": {
                    "type": "select",
                    "label": "AWS Region",
                    "required": True,
                    "default": "us-east-1",
                    "options": [
                        "us-east-1",
                        "us-east-2",
                        "us-west-2",
                        "eu-west-1",
                        "eu-central-1",
                        "ap-south-1",
                        "ap-southeast-1",
                        "ap-southeast-2",
                        "ap-northeast-1",
                    ],
                },
                "from_email": {
                    "type": "string",
                    "label": "From Email (verified)",
                    "required": True,
                    "placeholder": "noreply@example.com",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
                "configuration_set": {
                    "type": "string",
                    "label": "Configuration Set",
                    "required": False,
                    "placeholder": "optional",
                },
            },
        },
        {
            "type": "postmark",
            "name": "Postmark",
            "channel": "email",
            "icon": "mail",
            "config_schema": {
                "server_token": {"type": "password", "label": "Server API Token", "required": True},
                "from_email": {
                    "type": "string",
                    "label": "From Email (sender signature)",
                    "required": True,
                    "placeholder": "noreply@example.com",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
                "message_stream": {
                    "type": "string",
                    "label": "Message Stream",
                    "required": False,
                    "default": "outbound",
                },
            },
        },
        {
            "type": "resend",
            "name": "Resend",
            "channel": "email",
            "icon": "mail",
            "config_schema": {
                "api_key": {
                    "type": "password",
                    "label": "API Key",
                    "required": True,
                    "placeholder": "re_xxxx",
                },
                "from_email": {
                    "type": "string",
                    "label": "From Email",
                    "required": True,
                    "placeholder": "noreply@example.com",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
            },
        },
        {
            "type": "google_gmail",
            "name": "Google Gmail (OAuth2)",
            "channel": "email",
            "icon": "mail",
            "config_schema": {
                "client_id": {
                    "type": "string",
                    "label": "OAuth2 Client ID",
                    "required": True,
                    "placeholder": "123456789-abc.apps.googleusercontent.com",
                },
                "client_secret": {
                    "type": "password",
                    "label": "OAuth2 Client Secret",
                    "required": True,
                    "placeholder": "GOCSPX-xxxx",
                },
                "refresh_token": {
                    "type": "password",
                    "label": "OAuth2 Refresh Token",
                    "required": True,
                    "placeholder": "1//0xxxx",
                },
                "from_email": {
                    "type": "string",
                    "label": "Gmail Address",
                    "required": True,
                    "placeholder": "you@gmail.com",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
            },
        },
        {
            "type": "gmail_smtp",
            "name": "Gmail SMTP (App Password)",
            "channel": "email",
            "icon": "mail",
            "description": "Send email via Gmail SMTP using an App Password. Simpler setup than OAuth2 — just enable 2FA on your Google account and generate an App Password.",
            "config_schema": {
                "email": {
                    "type": "string",
                    "label": "Gmail Address",
                    "required": True,
                    "placeholder": "you@gmail.com",
                },
                "app_password": {
                    "type": "password",
                    "label": "App Password",
                    "required": True,
                    "placeholder": "xxxx xxxx xxxx xxxx",
                    "description": "Generate at myaccount.google.com/apppasswords (requires 2FA enabled)",
                },
                "from_name": {
                    "type": "string",
                    "label": "From Name",
                    "required": False,
                    "default": "FreeSDN",
                },
            },
        },
    ]

    @classmethod
    def get_provider_types(cls) -> list[dict[str, Any]]:
        """Return the static list of supported provider types."""
        return cls.PROVIDER_TYPES

    # ---- CRUD helpers -----------------------------------------------------

    async def list_providers(
        self,
        organization_id: UUID | None = None,
        channel: str | None = None,
        enabled_only: bool = False,
    ) -> list[NotificationProviderRecord]:
        """List all stored provider records, optionally filtered."""
        clauses = []
        if organization_id:
            clauses.append(NotificationProviderRecord.organization_id == organization_id)
        if channel:
            clauses.append(NotificationProviderRecord.channel == channel)
        if enabled_only:
            clauses.append(NotificationProviderRecord.is_enabled.is_(True))

        q = select(NotificationProviderRecord)
        if clauses:
            q = q.where(and_(*clauses))
        q = q.order_by(NotificationProviderRecord.created_at.desc())

        result = await self.db.execute(q)
        return list(result.scalars().all())

    async def get_provider(
        self,
        provider_id: UUID,
        organization_id: UUID | None = None,
    ) -> NotificationProviderRecord | None:
        """Fetch a single provider by ID, optionally scoped to an organization."""
        clauses = [NotificationProviderRecord.id == provider_id]
        if organization_id is not None:
            clauses.append(NotificationProviderRecord.organization_id == organization_id)
        result = await self.db.execute(select(NotificationProviderRecord).where(and_(*clauses)))
        return result.scalar_one_or_none()

    # Fields safe to update via partial update
    _UPDATABLE_FIELDS: frozenset[str] = frozenset(
        {
            "name",
            "config",
            "is_enabled",
            "is_default",
            "rate_limit_per_hour",
            "rate_limit_per_day",
        }
    )

    async def _serialize_provider_writes(self, organization_id: UUID | None) -> None:
        """Serialize provider management until the caller commits or rolls back.

        Lock a stable ownership scope even when no default row exists. Platform
        providers have their own NULL-owner scope; administrative all-tenant
        lookup does not make a tenant provider a platform-owned provider.
        """
        scope = str(organization_id) if organization_id is not None else "platform"
        digest = hashlib.sha256(
            ("freesdn:notification-provider-management:" + scope).encode()
        ).digest()
        key = int.from_bytes(digest[:8], "big", signed=True)
        await self.db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})

    async def _get_provider_for_write(
        self, provider_id: UUID, organization_id: UUID | None
    ) -> NotificationProviderRecord | None:
        record = await self.get_provider(provider_id, organization_id=organization_id)
        if record is None:
            return None
        owner = record.organization_id
        await self._serialize_provider_writes(owner)
        # A waiter must use current configuration and cannot resurrect a row
        # deleted or moved by an earlier writer. Keep administrative lookup
        # semantics separate from this exact ownership recheck.
        result = await self.db.execute(
            select(NotificationProviderRecord)
            .where(
                NotificationProviderRecord.id == provider_id,
                NotificationProviderRecord.organization_id == owner,
            )
            .execution_options(populate_existing=True)
        )
        return result.scalar_one_or_none()

    async def _demote_other_defaults(
        self,
        channel: str,
        organization_id: UUID | None,
        keep_id: UUID | None = None,
    ) -> None:
        """Demote only the exact owner/channel while its transaction lock is held."""
        clauses = [
            NotificationProviderRecord.channel == channel,
            NotificationProviderRecord.organization_id == organization_id,
            NotificationProviderRecord.is_default.is_(True),
        ]
        if keep_id is not None:
            clauses.append(NotificationProviderRecord.id != keep_id)
        await self.db.execute(
            sa_update(NotificationProviderRecord).where(and_(*clauses)).values(is_default=False)
        )

    async def create_provider(
        self,
        *,
        name: str,
        provider_type: str,
        config: dict[str, Any],
        is_enabled: bool = True,
        is_default: bool = False,
        rate_limit_per_hour: int = 500,
        rate_limit_per_day: int = 10000,
        organization_id: UUID | None = None,
    ) -> NotificationProviderRecord:
        """Create a new provider record."""
        # Validate provider_type against known types
        valid_types = {t["type"] for t in self.PROVIDER_TYPES}
        if provider_type not in valid_types:
            raise ValueError(
                f"Unsupported provider type: {provider_type}. "
                f"Valid types: {', '.join(sorted(valid_types))}"
            )
        # Resolve channel from provider_type
        channel = self._channel_for_provider_type(provider_type)
        await self._serialize_provider_writes(organization_id)
        if is_default:
            await self._demote_other_defaults(channel, organization_id)
        # NOTE: Encrypt sensitive keys (SMTP password, webhook URL,
        # OAuth refresh token, …) BEFORE persisting. Previously these
        # were written plaintext to JSONB, exposing them to anyone with
        # DB read access including backup operators.
        safe_config = self._encrypt_sensitive_config(config)
        record = NotificationProviderRecord(
            name=name,
            provider_type=provider_type,
            channel=channel,
            config=safe_config,
            is_enabled=is_enabled,
            is_default=is_default,
            rate_limit_per_hour=rate_limit_per_hour,
            rate_limit_per_day=rate_limit_per_day,
            organization_id=organization_id,
        )
        self.db.add(record)
        await self.db.flush()
        await self.db.refresh(record)
        return record

    async def update_provider(
        self,
        provider_id: UUID,
        organization_id: UUID | None = None,
        **kwargs: Any,
    ) -> NotificationProviderRecord | None:
        """Partial update of a provider record (org-scoped, whitelisted fields only)."""
        record = await self._get_provider_for_write(provider_id, organization_id)
        if not record:
            return None
        for key, value in kwargs.items():
            if key not in self._UPDATABLE_FIELDS:
                logger.warning("Ignored disallowed update field: %s", key)
                continue
            if key == "config" and isinstance(value, dict):
                # PATCH ``{"config": {}}`` used to wipe the entire
                # encrypted-secret blob. Merge into the existing config
                # so admins can update non-secret keys without having
                # to re-enter SMTP password / webhook URL on every
                # save. Sensitive keys still get re-encrypted on write.
                existing = dict(record.config or {})
                # Decrypt existing values so the merge sees plaintext on
                # both sides; the result is re-encrypted below.
                existing_plain = self._decrypt_sensitive_config(existing)
                # the edit dialog seeds its form from the
                # MASKED ``config_summary`` (secrets shown as "••••••••",
                # *url keys truncated to ``value[:25] + "…"``) and submits
                # the whole config back. Drop those masked echoes so a
                # routine save does not re-encrypt the mask over the real
                # secret/URL and silently break delivery; keep the stored
                # plaintext whenever the client echoed the display mask.
                clean = {
                    k: v for k, v in value.items() if not self._is_masked_echo(k, v, existing_plain)
                }
                self._hold_secrets_to_their_address(existing_plain, clean)
                self._keep_masked_headers(existing_plain, clean)
                merged = {**existing_plain, **clean}
                if merged != existing_plain:
                    record.is_verified = False
                value = self._encrypt_sensitive_config(merged)
            if key == "is_default" and value is True:
                await self._demote_other_defaults(
                    record.channel,
                    record.organization_id,
                    keep_id=record.id,
                )
            setattr(record, key, value)
        record.updated_at = datetime.now(UTC)
        await self.db.flush()
        await self.db.refresh(record)
        return record

    async def delete_provider(
        self,
        provider_id: UUID,
        organization_id: UUID | None = None,
    ) -> bool:
        """Delete a provider record (org-scoped). Returns True if deleted."""
        record = await self._get_provider_for_write(provider_id, organization_id)
        if not record:
            return False
        await self.db.delete(record)
        await self.db.flush()
        return True

    @staticmethod
    def _sanitize_last_error(msg: str | None) -> str | None:
        """Strip URLs from provider error messages and cap length.

        ``httpx.HTTPStatusError.__str__`` includes the full request URL.
        For ``slack_webhook`` / ``teams_webhook`` / ``generic_webhook``
        that URL embeds the org's bearer-equivalent secret. Without
        this, anyone with ``provider:read`` listing providers can read
        another admin's webhook secrets out of ``last_error``.
        """
        if msg is None:
            return None
        # Replace any http(s) URL with the scheme + opaque marker.
        msg = re.sub(r"https?://\S+", "<redacted-url>", msg)
        return msg[:1024]

    @staticmethod
    def _provider_probe_snapshot(record: NotificationProviderRecord) -> dict[str, Any]:
        """Bind a result to the owner and configuration used before network I/O."""
        snapshot = {
            name: getattr(record, name)
            for name in (
                "id",
                "organization_id",
                "provider_type",
                "channel",
                "is_enabled",
                "updated_at",
            )
        }
        # Keep an independent JSON value even if the ORM instance is refreshed.
        snapshot["config"] = json.loads(json.dumps(record.config))
        return snapshot

    async def _record_provider_probe(
        self, snapshot: dict[str, Any], values: dict[str, Any]
    ) -> bool:
        """Write metadata only if the tested configuration is still current.

        External I/O has already finished. The brief owner lock coordinates
        management writers, and the conditional UPDATE also rechecks its exact
        binding atomically instead of flushing the stale ORM instance by ID.
        """
        await self._serialize_provider_writes(snapshot["organization_id"])
        result = await self.db.execute(
            sa_update(NotificationProviderRecord)
            .where(
                *(
                    getattr(NotificationProviderRecord, name) == value
                    for name, value in snapshot.items()
                )
            )
            .values(**values)
            .returning(NotificationProviderRecord.id)
            .execution_options(synchronize_session=False)
        )
        return result.scalar_one_or_none() is not None

    async def verify_stored_provider(
        self,
        provider_id: UUID,
        organization_id: UUID | None = None,
    ) -> tuple[bool, str]:
        """Instantiate the runtime provider from a stored record and verify it (org-scoped)."""
        record = await self.get_provider(provider_id, organization_id=organization_id)
        if not record:
            return False, "Provider not found"
        snapshot = self._provider_probe_snapshot(record)
        runtime = self._build_runtime_provider(record)
        if not runtime:
            return False, f"Unsupported provider type: {record.provider_type}"
        ok, msg = await runtime.verify()
        applied = await self._record_provider_probe(
            snapshot,
            {
                "is_verified": ok,
                "last_verified_at": datetime.now(UTC),
                "last_error": None if ok else self._sanitize_last_error(msg),
            },
        )
        if not applied:
            return False, "Provider changed during verification; verify again"
        return ok, msg

    @staticmethod
    def _test_recipient(channel: str, recipient: str) -> str:
        """Where the test of a provider goes. ntfy publishes to the topic a recipient
        names, and whatever is typed into the test can be the name of one, on a public
        server somebody else's: a test goes to the provider's own. The other providers of
        that channel do not use such a name either."""
        named = channel == NotificationChannel.WEBHOOK.value and _NTFY_TOPIC.fullmatch(recipient)
        return "" if named else recipient

    async def test_stored_provider(
        self,
        provider_id: UUID,
        recipient: str,
        organization_id: UUID | None = None,
    ) -> DeliveryResult:
        """Send a test notification through a stored provider (org-scoped)."""
        record = await self.get_provider(provider_id, organization_id=organization_id)
        if not record:
            return DeliveryResult(
                success=False,
                channel=NotificationChannel.EMAIL,
                status=DeliveryStatus.FAILED,
                error="Provider not found",
            )
        snapshot = self._provider_probe_snapshot(record)
        runtime = self._build_runtime_provider(record)
        if not runtime:
            return DeliveryResult(
                success=False,
                channel=NotificationChannel(record.channel),
                status=DeliveryStatus.FAILED,
                error=f"Unsupported provider type: {record.provider_type}",
            )
        payload = NotificationPayload(
            title="FreeSDN Test Notification",
            body="This is a test notification from FreeSDN. If you received this, the provider is configured correctly.",
            body_html="<p>This is a <strong>test notification</strong> from FreeSDN.</p><p>If you received this, the provider is configured correctly.</p>",
        )
        result = await runtime.send(self._test_recipient(record.channel, recipient), payload)
        # Preserve the actual send outcome even if the provider changed while
        # the transport was running. A completed send cannot be recalled, but
        # it must not certify or overwrite diagnostics for a new configuration.
        values: dict[str, Any] = {
            "last_error": reply_text(
                None if result.success else self._sanitize_last_error(result.error)
            )
        }
        if result.success:
            values.update(is_verified=True, last_verified_at=datetime.now(UTC))
        await self._record_provider_probe(snapshot, values)
        return result

    # ---- In-memory provider registry (legacy) -----------------------------

    async def verify_provider(
        self,
        channel: NotificationChannel,
    ) -> tuple[bool, str]:
        """Verify a provider's configuration."""
        provider = self._providers.get(channel)
        if not provider:
            return False, f"No provider for channel: {channel}"
        return await provider.verify()

    async def test_provider(
        self,
        channel: NotificationChannel,
        recipient: str,
    ) -> DeliveryResult:
        """Send a test notification through a provider."""
        return await self.send(
            channel=channel,
            recipient=self._test_recipient(channel.value, recipient),
            title="FreeSDN Test Notification",
            body="This is a test notification from FreeSDN.",
            body_html="<p>This is a <strong>test notification</strong> from FreeSDN.</p>",
        )

    # ---- internal helpers -------------------------------------------------

    @staticmethod
    def _channel_for_provider_type(provider_type: str) -> str:
        """Map a provider_type string to its channel."""
        mapping = {
            "smtp": "email",
            "slack_webhook": "slack",
            "teams_webhook": "teams",
            "generic_webhook": "webhook",
            "twilio_sms": "sms",
            "twilio_whatsapp": "whatsapp",
            # Transactional email providers
            "mailgun": "email",
            "sendgrid": "email",
            "brevo": "email",
            "amazon_ses": "email",
            "postmark": "email",
            "resend": "email",
            "google_gmail": "email",
            "gmail_smtp": "email",
        }
        return mapping.get(provider_type, "webhook")

    @staticmethod
    def _attach_limits(provider: NotificationProvider, record: NotificationProviderRecord) -> None:
        """Carry the record's rate limits onto the runtime instance.

        ``load_providers_from_db`` copies runtime providers into the in-memory
        ``_providers`` dict and drops the record, so without this the limits
        are unreachable from the send path.
        """
        provider.provider_record_id = record.id
        provider.provider_name = record.name
        provider.rate_limit_per_hour = record.rate_limit_per_hour
        provider.rate_limit_per_day = record.rate_limit_per_day

    async def _rate_limit_exceeded(
        self, provider: NotificationProvider, *, fail_closed: bool = False
    ) -> str | None:
        """Name the window a send would breach, or None to proceed
        (:meth:`_rate_limit_closed`)."""
        closed = await self._rate_limit_closed(provider, fail_closed=fail_closed)
        return closed[0] if closed is not None else None

    async def _rate_limit_closed(
        self, provider: NotificationProvider, *, fail_closed: bool = False
    ) -> tuple[str, datetime] | None:
        """The window a send would breach and when it opens again, or None to proceed.
        A send that may proceed is counted against the limits, and one that is refused is
        not: it takes the place of none (:meth:`give_back`).

        ``rate_limit_per_hour`` / ``rate_limit_per_day`` were collected by the
        provider form, stored on the record, returned by the API and rendered
        in the UI -- and read by nothing. An operator who set "200/hour" on a
        Twilio account to cap their bill got no cap at all, and an alert storm
        billed every message.

        Counters live in Redis keyed on the provider record and the wall-clock
        bucket, so they hold across API workers and Celery retry workers alike.
        FAIL-OPEN by design: a Redis outage must not silence alerting, which is
        the failure this system exists to prevent. That is a deliberate trade,
        and it is why this is a spend cap rather than a security control.
        """
        record_id = getattr(provider, "provider_record_id", None)
        if record_id is None:
            return None
        windows = (
            ("hour", getattr(provider, "rate_limit_per_hour", 0), 3600, "%Y%m%d%H"),
            ("day", getattr(provider, "rate_limit_per_day", 0), 86400, "%Y%m%d"),
        )
        if not any(limit and limit > 0 for _, limit, _, _ in windows):
            return None

        now = datetime.now(UTC)
        closed: tuple[str, datetime] | None = None
        counted: list[str] = []
        try:
            from app.core.redis_client import get_async_redis

            redis = get_async_redis(decode_responses=True)
            for name, limit, ttl, fmt in windows:
                if not limit or limit <= 0:
                    continue
                key = f"notif:ratelimit:{record_id}:{name}:{now.strftime(fmt)}"
                used = await redis.incr(key)
                counted.append(key)
                if used == 1:
                    # Only the first writer sets the TTL, so a long-running
                    # bucket is not repeatedly extended into never expiring.
                    await redis.expire(key, ttl)
                if used > limit:
                    # The buckets are whole UTC hours and days, as the epoch counts them.
                    opens_at = datetime.fromtimestamp((now.timestamp() // ttl + 1) * ttl, UTC)
                    closed = f"{name}ly rate limit reached ({limit}/{name})", opens_at
                    break
        except Exception:
            logger.debug("Notification rate-limit check unavailable", exc_info=True)
            closed = ("rate_limit_unavailable", now) if fail_closed else None
        provider.counted_in = tuple(counted)
        if closed is not None:
            await self.give_back(provider)
        return closed

    #: Takes one from a count, never below zero: a count that expired meanwhile stays gone.
    _GIVE_BACK_LUA = (
        "if tonumber(redis.call('GET', KEYS[1]) or '0') > 0 "
        "then return redis.call('DECR', KEYS[1]) end return 0"
    )

    async def give_back(self, provider: NotificationProvider) -> None:
        """Take the message last counted against ``provider``'s limits out of the hour and
        the day it was counted in: it certainly was not taken. A server that was down used
        up its limit with messages nobody got, and had none left when it was back. Best
        effort: a count that stays too high holds messages back until its window ends."""
        keys = getattr(provider, "counted_in", ())
        if not keys:
            return
        provider.counted_in = ()
        try:
            from app.core.redis_client import get_async_redis

            redis = get_async_redis(decode_responses=True)
            for key in keys:
                await redis.eval(self._GIVE_BACK_LUA, 1, key)
        except Exception as exc:
            from app.core.task_time_limit import time_limit_in

            if time_limit_in(exc):
                raise
            logger.debug("A notification's count was not given back", exc_info=True)

    def _build_runtime_provider(
        self, record: NotificationProviderRecord
    ) -> NotificationProvider | None:
        """Instantiate a runtime provider from a DB record."""
        builders: dict[str, type[NotificationProvider]] = {
            "smtp": SMTPProvider,
            "slack_webhook": SlackProvider,
            "teams_webhook": TeamsProvider,
            "generic_webhook": WebhookProvider,
            "discord_webhook": DiscordProvider,
            "ntfy": NtfyProvider,
            "gotify": GotifyProvider,
            "twilio_sms": TwilioSMSProvider,
            "twilio_whatsapp": TwilioWhatsAppProvider,
            "mailgun": MailgunProvider,
            "sendgrid": SendGridProvider,
            "brevo": BrevoProvider,
            "amazon_ses": AmazonSESProvider,
            "postmark": PostmarkProvider,
            "resend": ResendProvider,
            "google_gmail": GmailOAuthProvider,
            "gmail_smtp": SMTPProvider,
        }
        # Decrypt sensitive config keys before instantiating the runtime
        # provider. Backward-compatible with rows persisted before the
        # encryption-at-rest fix (those keys are still plaintext).
        cfg = self._decrypt_sensitive_config(dict(record.config))
        # Gmail SMTP: remap config keys to standard SMTP fields
        if record.provider_type == "gmail_smtp":
            cfg.setdefault("host", "smtp.gmail.com")
            cfg.setdefault("port", 587)
            cfg.setdefault("use_tls", True)
            cfg.setdefault("username", cfg.get("email", ""))
            cfg.setdefault("password", cfg.get("app_password", ""))
            cfg.setdefault("from_email", cfg.get("email", ""))
            cls_type = builders.get(record.provider_type)
            if cls_type is None:
                return None
            inst = cls_type(cfg)
            # Override provider_type so DeliveryResult.provider reflects
            # gmail_smtp rather than the bare smtp identifier.
            inst.provider_type = "gmail_smtp"
            self._attach_limits(inst, record)
            return inst
        cls = builders.get(record.provider_type)
        if cls is None:
            logger.warning("No runtime builder for provider type: %s", record.provider_type)
            return None
        inst = cls(cfg)
        # Reflect the *stored* provider_type in delivery analytics. Each type
        # now has its own class, so this is normally a no-op; it still matters
        # for gmail_smtp, which reuses SMTPProvider.
        inst.provider_type = record.provider_type
        self._attach_limits(inst, record)
        return inst

    async def load_providers_from_db(self, organization_id: UUID | None = None) -> None:
        """Replace delivery providers from one exact organization scope.

        None means platform-owned providers, unlike the administrative
        list_providers(None) operation which intentionally lists every tenant.
        A failed reload must not leave the previous scope authorized to send.
        """
        self._providers = {}
        self._enabled = {}
        enabled: dict[NotificationChannel, list[NotificationProvider]] = {}
        failure: Exception | None = None
        usable = False
        for rec in await self.enabled_providers(organization_id):
            try:
                channel = NotificationChannel(rec.channel)
            except ValueError:
                logger.warning("Unknown notification channel in stored provider")
                continue
            runtime = self.runtime_provider(rec)
            if isinstance(runtime, _UnusableProvider):
                failure = failure or runtime.failure
            else:
                usable = True
            enabled.setdefault(channel, []).append(runtime)
        if failure is not None and not usable:
            raise failure  # nothing can send: the caller is told why, as before
        self._enabled = enabled
        self._providers = {channel: providers[0] for channel, providers in enabled.items()}

    async def enabled_providers(
        self, organization_id: UUID | None, channel: NotificationChannel | None = None
    ) -> list[NotificationProviderRecord]:
        """The enabled providers of exactly this organization (None: the platform's own),
        of one channel or of all, in :func:`provider_order`."""
        statement = select(NotificationProviderRecord).where(
            NotificationProviderRecord.organization_id == organization_id,
            NotificationProviderRecord.is_enabled.is_(True),
        )
        if channel is not None:
            statement = statement.where(NotificationProviderRecord.channel == channel.value)
        return provider_order((await self.db.execute(statement)).scalars().all())

    async def send_orders(self, records: Sequence[NotificationProviderRecord]) -> dict[UUID, int]:
        """The place of each of ``records`` in its organization's and channel's
        :func:`provider_order`: 1 sends, 2 and on only when those before it failed or are
        at their own limit. One that is switched off is not in it."""
        groups = {(record.organization_id, record.channel) for record in records}
        if not groups:
            return {}
        same_group = (
            and_(
                NotificationProviderRecord.organization_id.is_not_distinct_from(owner),
                NotificationProviderRecord.channel == channel,
            )
            for owner, channel in groups
        )
        found = await self.db.execute(select(NotificationProviderRecord).where(or_(*same_group)))
        members: dict[tuple[UUID | None, str], list[NotificationProviderRecord]] = {}
        for record in found.scalars().all():
            members.setdefault((record.organization_id, record.channel), []).append(record)
        return {
            record.id: place
            for group in members.values()
            for place, record in enumerate(provider_order(group), 1)
        }

    def runtime_provider(self, record: NotificationProviderRecord) -> NotificationProvider:
        """The provider of ``record`` to send through, or in its place one that says it
        could not be set up."""
        failure: Exception | None = None
        try:
            runtime = self._build_runtime_provider(record)
            if runtime is not None:
                return runtime
        except Exception as exc:  # noqa: BLE001 - the others still send
            failure = exc
        logger.error(
            "Notification provider %s could not be set up (%s)",
            record.id,
            type(failure).__name__ if failure is not None else "unknown type",
        )
        return _UnusableProvider(record, failure)

    #: Where a provider sends what it holds: a mail server, a webhook, a push server.
    _ADDRESS_CONFIG_KEYS: tuple[str, ...] = (
        "host",
        "port",
        "use_tls",
        "url",
        "server",
        "webhook_url",
    )
    #: What a provider uses when its settings leave the key out (SMTP, ntfy), so a form
    #: that sends the default is not a move.
    _ADDRESS_DEFAULTS: dict[str, Any] = {
        "host": "localhost",
        "port": 587,
        "use_tls": True,
        "server": "https://ntfy.sh",
    }

    @classmethod
    def _hold_secrets_to_their_address(
        cls, existing_plain: dict[str, Any], sent: dict[str, Any]
    ) -> None:
        """Refuse a change of a provider's address that keeps a stored secret (S4).

        An administrator who cannot read a provider's password or token could point it
        at a server of their own, and the next message or test would send the secret
        there. A change of host, port, TLS, URL or server now needs every stored secret
        again in the same request, as a controller's address change does; a masked
        echo of the secret (dropped before this) does not count.
        """
        moved = [
            key
            for key in cls._ADDRESS_CONFIG_KEYS
            if key in sent
            and not (same_receiver if key.endswith("url") else _same_address)(
                sent[key], existing_plain.get(key, cls._ADDRESS_DEFAULTS.get(key))
            )
        ]
        if not moved:
            return
        held = sorted(
            key
            for key, value in existing_plain.items()
            if key.lower() in cls._SENSITIVE_CONFIG_KEYS
            and value
            and key not in sent
            and key not in cls._ADDRESS_CONFIG_KEYS
        )
        if cls._headers_held(existing_plain, sent):
            held = sorted([*held, "headers"])
        if held:
            raise ProviderSecretWouldMove(moved, held)

    @classmethod
    def _headers_held(cls, existing_plain: dict[str, Any], sent: dict[str, Any]) -> bool:
        """Whether a generic webhook's stored header values would stay through an
        address change: the request sends no headers, or sends one back masked. A
        header holds a credential as often as not (``Authorization``), so a move
        needs each value typed again, as any other stored secret (SORT row N9)."""
        for key in cls._HEADER_CONFIG_KEYS:
            stored = existing_plain.get(key)
            if not isinstance(stored, dict) or not any(stored.values()):
                continue
            if key not in sent:
                return True
            given = sent.get(key)
            if isinstance(given, dict) and any(
                stored.get(name) and item == cls._CONFIG_MASK for name, item in given.items()
            ):
                return True
        return False

    @classmethod
    def _keep_masked_headers(cls, existing_plain: dict[str, Any], clean: dict[str, Any]) -> None:
        """Put each header value the edit form sent back masked back to its stored
        value, under the same header name only: a mask under another name is never
        given the stored value. Headers sent are the headers kept: one left out is
        removed (SORT row N9)."""
        for key in cls._HEADER_CONFIG_KEYS:
            stored = existing_plain.get(key)
            given = clean.get(key)
            if not isinstance(stored, dict) or not isinstance(given, dict):
                continue
            clean[key] = {
                name: stored[name] if item == cls._CONFIG_MASK and stored.get(name) else item
                for name, item in given.items()
            }

    @staticmethod
    def _is_masked_echo(key: str, value: Any, existing_plain: dict[str, Any]) -> bool:
        """True when the client echoed back a value produced by
        :meth:`_safe_config_summary` rather than a real edit, so the merge
        in :meth:`update_provider` must keep the existing stored secret.

        Matches both mask forms: the "••••••••" bullet string and the
        ``value[:25] + "…"`` URL truncation. Only applies when a stored
        value already exists for the key (so a genuinely new value is never
        dropped).
        """
        if key not in existing_plain or not isinstance(value, str):
            return False
        return value == "••••••••" or value.endswith("…")

    @staticmethod
    def _safe_config_summary(config: dict[str, Any]) -> dict[str, Any]:
        """Strip secrets from config for API responses."""
        _SECRET_KEYWORDS = ("password", "token", "secret", "auth", "api_key", "apikey")
        mask = NotificationService._CONFIG_MASK
        safe = {}
        for key, value in (config or {}).items():  # an edit could store null (E1686)
            k = key.lower()
            if k in NotificationService._HEADER_CONFIG_KEYS:
                # A generic webhook's headers: their names shown, every value masked
                # (``Authorization`` and any API key header alike; SORT row N9).
                if isinstance(value, dict):
                    safe[key] = {name: mask if item else item for name, item in value.items()}
                else:
                    safe[key] = mask if value else value
            elif any(s in k for s in _SECRET_KEYWORDS):
                safe[key] = "••••••••" if value else None
            elif k.endswith("url") and isinstance(value, str):
                # Mask webhook URLs — they often embed secrets in the path
                if is_encrypted(value):
                    # A sealed address's first characters are ciphertext, meaningless to
                    # a reader: shown as the mask, which an edit may send back (E44).
                    safe[key] = mask
                else:
                    safe[key] = value[:25] + "…" if len(value) > 25 else "••••••••"
            else:
                safe[key] = value
        return safe

    # ---------------------------------------------------------------------
    # Encryption helpers for provider config secrets
    # ---------------------------------------------------------------------
    # NOTE: Provider configs are stored in a JSONB column. Several keys
    # are sensitive (SMTP passwords, webhook URLs that embed secrets,
    # Slack/Twilio tokens, OAuth refresh tokens). Previously they went
    # straight to the database in plaintext. The encryption helpers wrap
    # ``app.core.crypto`` (Fernet) and use :func:`is_encrypted` to remain
    # backward-compatible with rows persisted before this fix.
    #: The mask a reply shows for a hidden provider setting.
    _CONFIG_MASK = "••••••••"
    #: A generic webhook's custom headers (name to value): each value is sealed and
    #: masked as a credential, the names stay as they are (SORT row N9).
    _HEADER_CONFIG_KEYS: frozenset[str] = frozenset({"headers"})
    _SENSITIVE_CONFIG_KEYS: frozenset[str] = frozenset(
        {
            "smtp_password",
            "password",
            "app_password",
            "token",
            "auth_token",
            "client_secret",
            "refresh_token",
            "api_key",
            "api_secret",
            "secret",
            "server_token",
            "secret_access_key",
            "webhook_url",
            # A generic webhook's endpoint, which can carry a credential as any webhook
            # URL can; it was never sealed.
            "url",
        }
    )

    @classmethod
    def _encrypt_sensitive_config(cls, config: dict[str, Any]) -> dict[str, Any]:
        """Return a copy of ``config`` with known-sensitive string values encrypted."""
        out: dict[str, Any] = {}
        for k, v in config.items():
            key_l = k.lower()
            if key_l in cls._HEADER_CONFIG_KEYS and isinstance(v, dict):
                out[k] = {name: cls._sealed_value(k, item) for name, item in v.items()}
            elif (
                key_l in cls._SENSITIVE_CONFIG_KEYS
                and isinstance(v, str)
                and v
                and not is_encrypted(v)
            ):
                try:
                    out[k] = encrypt_credential(v)
                except Exception as exc:
                    # Never the value: it is the credential.
                    logger.error(
                        "Config key %s could not be encrypted (%s); nothing is stored",
                        k,
                        type(exc).__name__,
                    )
                    raise CredentialNotSealed(k) from None
            else:
                out[k] = v
        return out

    @classmethod
    def _sealed_value(cls, key: str, value: Any) -> Any:
        """A header value sealed as a credential; anything empty, not text or
        already sealed as it is. Never stored plain when sealing fails."""
        if not isinstance(value, str) or not value or is_encrypted(value):
            return value
        try:
            return encrypt_credential(value)
        except Exception as exc:
            # Never the value, nor the header's name: the key it is under.
            logger.error(
                "Config key %s could not be encrypted (%s); nothing is stored",
                key,
                type(exc).__name__,
            )
            raise CredentialNotSealed(key) from None

    @classmethod
    def _decrypt_sensitive_config(cls, config: dict[str, Any]) -> dict[str, Any]:
        """Return a copy of ``config`` with known-sensitive Fernet-encoded values decrypted.

        Plaintext rows persisted before the encryption fix are passed
        through unchanged (backward compatible).
        """
        out: dict[str, Any] = {}
        for k, v in config.items():
            if k.lower() in cls._HEADER_CONFIG_KEYS and isinstance(v, dict):
                out[k] = {name: cls._opened_value(k, item) for name, item in v.items()}
            elif isinstance(v, str) and v and is_encrypted(v):
                try:
                    out[k] = decrypt_credential(v)
                except Exception as exc:
                    logger.warning("Failed to decrypt config key %s: %s", k, exc)
                    out[k] = v
            else:
                out[k] = v
        return out

    @staticmethod
    def _opened_value(key: str, value: Any) -> Any:
        """A sealed header value opened; one stored before values were sealed as it is."""
        if not isinstance(value, str) or not value or not is_encrypted(value):
            return value
        try:
            return decrypt_credential(value)
        except Exception as exc:
            logger.warning("Failed to decrypt config key %s: %s", key, type(exc).__name__)
            return value
