# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded SMTP notice transport with conservative acceptance semantics."""

import asyncio
import smtplib
import socket
import ssl
import threading
import time
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate

from app.services.notification import (
    _SESSION_HOLD,
    SMTPProvider,
    _open_smtp,
    _smtp_address,
    _Submission,
    _validate_email_address,
)

TOTAL_TIMEOUT_SECONDS = 35


@dataclass(frozen=True)
class MailOutcome:
    state: str
    error_code: str | None = None


def _refused(code: int) -> MailOutcome:
    return MailOutcome("retry" if 400 <= code < 500 else "failed", "smtp_refused")


def _send(
    provider: SMTPProvider,
    address: str | Sequence[str],
    recipient: str,
    url: str,
    message_id: str,
    deadline: float,
    given_up: threading.Event,
    submitted: _Submission,
) -> MailOutcome:
    """Send the notice in a session held to ``deadline``: no command goes out once it
    has passed or ``send_notice`` gave up, and ``submitted`` is set while the message
    itself may have reached the relay (``_PinnedSMTP.hold_to``)."""
    server = None
    # The session holds the bound from its connect on, the greeting included.
    _SESSION_HOLD.set((deadline, given_up, submitted))
    try:
        if provider.use_tls is not True:
            return MailOutcome("failed", "verified_tls_required")
        sender = _validate_email_address(provider.from_email or "")
        recipient = _validate_email_address(recipient)
        message = EmailMessage()
        message["From"] = sender
        message["To"] = recipient
        message["Subject"] = "Your FreeSDN SLA report is ready"
        message["Message-ID"] = message_id
        message["Date"] = formatdate(localtime=False)
        # No report contents, resource names, credentials, attachments or bearer links.
        message.set_content(
            "A scheduled SLA report is available in FreeSDN. Sign in to view it:\n\n"
            + url
            + "\n\nAccess requires your current organization and site permissions.\n"
        )
        # ``address``: the host's addresses checked by ``_smtp_address``; STARTTLS
        # still checks the certificate against the host's name.
        server = _open_smtp(provider.host, address, provider.port, 10)
        hold_to = getattr(server, "hold_to", None)
        if hold_to is not None:
            hold_to(deadline, given_up, submitted=submitted)
        server.starttls(context=ssl.create_default_context())
        if provider.username and provider.password:
            server.login(provider.username, provider.password)
        refused = server.send_message(message, from_addr=sender, to_addrs=[recipient])
        if refused:
            return _refused(next(iter(refused.values()))[0])
        return MailOutcome("accepted")
    except smtplib.SMTPRecipientsRefused as exc:
        return _refused(next(iter(exc.recipients.values()))[0])
    except smtplib.SMTPResponseException as exc:
        if submitted.is_set():
            # The message went out and its answer was no refusal (4xx, 5xx): one cut
            # short ("25" of "250") or unreadable may be the relay's acceptance. It
            # was recorded as a refusal (SORT F26, as the notification sender's 12-18
            # High).
            return MailOutcome("unknown", "smtp_connection_interrupted")
        if submitted.refusal is not None:
            # The relay refused the message; what its cleanup answered is not that.
            return _refused(submitted.refusal)
        return _refused(exc.smtp_code)
    except ssl.SSLCertVerificationError:
        return MailOutcome("failed", "smtp_certificate_invalid")
    except (ValueError, smtplib.SMTPNotSupportedError):
        return MailOutcome("failed", "smtp_configuration_invalid")
    except Exception:
        # A lost acknowledgement after DATA can mean that mail was accepted. Before the
        # message itself went out (the sender, the recipient, DATA's own answer) the
        # relay cannot have taken it, so it is tried again; it was left unknown, and the
        # notice never sent (SORT F26). A refusal the relay answered stays one.
        # Never put exception text (possibly credentials/addresses) in logs or DB.
        if submitted.is_set():
            return MailOutcome("unknown", "smtp_connection_interrupted")
        if submitted.refusal is not None:
            return _refused(submitted.refusal)
        return MailOutcome("retry", "smtp_connection_interrupted")
    finally:
        if server is not None:
            # QUIT failure must not turn acknowledged DATA into a retry. Closing
            # locally also avoids another network wait after an accepted message.
            with suppress(OSError):
                server.close()


async def send_notice(
    provider: SMTPProvider, recipient: str, url: str, message_id: str
) -> MailOutcome:
    if provider.use_tls is not True:
        return MailOutcome("failed", "verified_tls_required")
    # The host is resolved and checked once; the session connects to that address.
    # Nothing has been sent yet, so a name that does not answer in time is a retry.
    try:
        address = await asyncio.wait_for(_smtp_address(provider.host, provider.port), timeout=10)
    except (TimeoutError, socket.gaierror):
        return MailOutcome("retry", "smtp_connection_interrupted")
    except ValueError:
        return MailOutcome("failed", "smtp_host_refused")
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    given_up = threading.Event()
    submitted = _Submission()
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(
                _send,
                provider,
                address,
                recipient,
                url,
                message_id,
                deadline,
                given_up,
                submitted,
            ),
            timeout=TOTAL_TIMEOUT_SECONDS,
        )
    except TimeoutError:
        # Cancelling to_thread does not kill the SMTP thread. Given up first, then the
        # mark read: the session sends no command after this, and a message it sent
        # before is seen. One that may have gone out forbids another automatic
        # attempt; one that never did is tried again (SORT F26).
        given_up.set()
        if submitted.is_set():
            return MailOutcome("unknown", "smtp_deadline_exceeded")
        if submitted.refusal is not None:
            return _refused(submitted.refusal)
        return MailOutcome("retry", "smtp_deadline_exceeded")
    finally:
        given_up.set()
