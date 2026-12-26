# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Grandstream Phone HTTP Client (GXP2170-class firmware)
================================================================

Per-phone HTTP client for Grandstream's CGI-based admin API.

The earlier client targeted an older firmware family and silently 404'd on
every modern GXP-21xx / GRP-26xx / GXP-22xx phone (it used
``/cgi-bin/api-send_request`` style endpoints that simply do not exist on
firmware ≥ 1.0.11). The rewrite below mirrors the *actual* protocol the
phone speaks — extracted from the GWT permutation bundle on a live unit
and confirmed end-to-end against a lab GXP2170 (firmware 1.0.11.106).

Protocol summary
----------------
* 3-step challenge-response auth using ``sjcl.codec.hex.fromBits(sjcl.hash.sha256.hash(x))``:

  1. ``POST /cgi-bin/access`` with ``access=sha256_hex(username)`` →
     returns a 31-char base64-ish token.
  2. ``POST /cgi-bin/dologin`` with
     ``username=<u>&password=sha256_hex(password + token)`` →
     returns ``{sid, role, mac, ver}``.
  3. Every subsequent request appends ``&sid=<sid>`` as a query param —
     the phone does NOT use Set-Cookie for the session.

* ``Origin:`` and ``Referer:`` headers are MANDATORY. Missing them yields
  a 403 *before* the auth code even runs.

* 5 failed dologins lock the user account (queryable via ``/cgi-bin/api-get_lockout``).
  Treat that as a hard error — don't retry on ``"locked"``.

* The session expires unless ``POST /cgi-bin/dorefresh`` is hit every ~30 s.
  This client starts a background task to do that automatically.

Public API (preserved from the old client so ``adapter.py`` works unchanged):
    connect / disconnect / get_status / get_config / set_config / reboot /
    factory_reset. New methods added: ``get_accounts``, ``get_line_status``,
    ``get_screenshot``, ``make_call``, ``phone_operation``, ``get_lockout``.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import re
from typing import Any
from urllib.parse import urlencode

import aiohttp

from app.adapters import io_policy
from app.adapters.apply_context import (
    answered_as_refused,
    count_device_read,
    count_device_write,
)
from app.adapters.base import answer_lost
from app.core.http_client import build_aiohttp_session, checked_connector
from app.core.url_host import url_host

from .constants import (
    PHONE_API_ACCESS,
    PHONE_API_CONFIG_GET,
    PHONE_API_CONFIG_UPDATE,
    PHONE_API_DOLOGIN,
    PHONE_API_DOLOGOUT,
    PHONE_API_DOREFRESH,
    PHONE_API_GET_ACCOUNTS,
    PHONE_API_GET_LINE_STATUS,
    PHONE_API_GET_LOCKOUT,
    PHONE_API_GET_PHONE_STATUS,
    PHONE_API_GET_SCREENSHOT,
    PHONE_API_GET_SYSTEM_STATUS,
    PHONE_API_GET_TIME,
    PHONE_API_MAKE_CALL,
    PHONE_API_MPK_DOWNLOAD,
    PHONE_API_MPK_SAVE,
    PHONE_API_PHONE_OPERATION,
    PHONE_API_SYS_OPERATION,
    PHONE_DEFAULT_HTTPS_PORT,
    PHONE_DEFAULT_PORT,
    PHONE_DEFAULT_USERNAME,
    PHONE_KEEPALIVE_INTERVAL,
    PHONE_MAX_RETRIES,
    PHONE_REQUEST_TIMEOUT,
)
from .exceptions import (
    GrandstreamApiError,
    GrandstreamAuthError,
    GrandstreamConnectionError,
    GrandstreamLoginRefusedError,
    GrandstreamUnsettledWriteError,
)
from .models import (
    PhoneInfo,
    PhoneStatus,
    RegistrationStatus,
    SIPAccountStatus,
)

logger = logging.getLogger("freesdn.adapters.grandstream.client")

#: Methods safe to replay after an ambiguous transport failure. A mutation that
#: may already have reached the phone is transmitted exactly once; its failure is
#: surfaced so the staged change becomes ``reconciliation_required`` rather than
#: being silently applied twice.
_IDEMPOTENT_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
#: A POST that changes nothing on the phone: counted as a read (row 142).
_READ_POST_PATHS: frozenset[str] = frozenset({PHONE_API_GET_PHONE_STATUS})


def _sha256_hex(value: str) -> str:
    """sjcl-compatible: hex-encoded SHA-256."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# "day", "days" or the phone's own "day(s)"; "min", "minutes" or "minute(s)".
_UPTIME_DAYS = re.compile(r"(\d+)\s*day(?:s|\(s\))?,?\s*")
_UPTIME_HOURS = re.compile(r"(\d+):\s*(\d+)")
_UPTIME_MINUTES = re.compile(r"(\d+)\s*min(?:ute)?(?:s|\(s\))?")


def uptime_seconds(text: str) -> int:
    """The phone's uptime text (``api-get_time``) in seconds; 0 when unreadable.

    The lab GXP2170 (firmware 1.0.11.106) writes hours and minutes, " 2: 7" (it read
    " 2:14" 75 s after " 2:13", 2026-12-09), and "8 minute(s)" in its first hour: after
    a reboot the phone row kept the uptime it had before, because only "8 min" was read.
    BusyBox's "N days," and "N min" forms are read as well.
    """
    rest = text.strip()
    total = 0
    days = _UPTIME_DAYS.match(rest)
    if days:
        total += int(days.group(1)) * 86400
        rest = rest[days.end() :]
    if hours := _UPTIME_HOURS.fullmatch(rest):
        return total + int(hours.group(1)) * 3600 + int(hours.group(2)) * 60
    if minutes := _UPTIME_MINUTES.fullmatch(rest):
        return total + int(minutes.group(1)) * 60
    return total


class GrandstreamPhoneClient:
    """
    Async HTTP client for a single Grandstream phone.

    Usage::

        client = GrandstreamPhoneClient(
            host="192.0.2.10",
            password="<phone-admin-password>",
            username="admin",          # default
            use_ssl=False,
            acknowledge_plaintext=True,
        )
        async with client:
            status = await client.get_status()
            await client.set_config({"P35": "203"})
            await client.reboot()
    """

    def __init__(
        self,
        host: str,
        password: str,
        *,
        username: str = PHONE_DEFAULT_USERNAME,
        port: int | None = None,
        use_ssl: bool = True,
        verify_ssl: bool = False,
        acknowledge_plaintext: bool = False,
    ):
        if not use_ssl and not acknowledge_plaintext:
            raise GrandstreamConnectionError(
                f"Refusing to connect to {host} over plain HTTP: "
                "set acknowledge_plaintext=True on the phone record to opt in"
            )
        # The same host check as every adapter (app/adapters/base.py): a phone
        # record's address is where its admin password is sent (26.11.3). A name is
        # looked up at the connect, by the connector that checks each address.
        from app.adapters.base import validate_host

        self.host = validate_host(host, resolve=False)
        # No port given: the scheme's own. A fixed 80 sent every HTTPS phone (the
        # default) a TLS handshake on its HTTP port, so no phone action ever reached
        # a phone that serves HTTPS (the lab GXP2170, 2026-12-09).
        if port is None:
            port = PHONE_DEFAULT_HTTPS_PORT if use_ssl else PHONE_DEFAULT_PORT
        self.port = port
        self.username = username
        self.password = password
        self.use_ssl = use_ssl

        self._scheme = "https" if use_ssl else "http"
        self._base_url = f"{self._scheme}://{url_host(self.host)}:{self.port}"

        self._session: aiohttp.ClientSession | None = None
        self._connected = False
        self._sid: str | None = None
        # Captured at login time from the dologin response body
        self._role: str | None = None
        self._mac: str | None = None
        self._ver: str | None = None
        self._keepalive_task: asyncio.Task[None] | None = None
        self._connector_ssl: bool | None = verify_ssl if use_ssl else None

    # ── properties ─────────────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def sid(self) -> str | None:
        return self._sid

    @property
    def mac(self) -> str | None:
        return self._mac

    @property
    def role(self) -> str | None:
        return self._role

    # ── headers ────────────────────────────────────────────────────────

    def _headers(self, *, json_body: bool = False) -> dict[str, str]:
        """Build the Origin/Referer headers the phone requires."""
        h = {
            "User-Agent": "FreeSDN/1.0 GrandstreamClient",
            "Accept": "*/*",
            "Origin": self._base_url,
            "Referer": f"{self._base_url}/",
            "X-Requested-With": "XMLHttpRequest",
        }
        if json_body:
            h["Content-Type"] = "application/json"
        return h

    # ── lifecycle ──────────────────────────────────────────────────────

    async def connect(self) -> None:
        """Create session, run the 3-step auth, start the keep-alive task."""
        if self._connected:
            return

        connector = checked_connector(ssl=self._connector_ssl)
        # sock_connect caps the TCP-connect phase so an unreachable phone fails
        # fast (~8s) instead of hanging up to the (long) total request timeout.
        timeout = aiohttp.ClientTimeout(total=PHONE_REQUEST_TIMEOUT, sock_connect=8.0)
        # NOTE: aiohttp's default CookieJar refuses to store cookies for
        # IP-address-based URLs (RFC 6265). The phone is always reached
        # by IP, and uses Set-Cookie for ``session-identity`` /
        # ``session-role`` which is how every ``/cgi-bin/api-*`` endpoint
        # authenticates. We MUST use ``CookieJar(unsafe=True)`` here, or
        # every authenticated call after dologin will 401.
        cookie_jar = aiohttp.CookieJar(unsafe=True)
        self._session = build_aiohttp_session(
            connector=connector,
            timeout=timeout,
            cookie_jar=cookie_jar,
            # Credentials ride on these requests: never follow a redirect to
            # another host (26.11.3).
            same_host_redirects=True,
        )

        try:
            # NOTE: we used to call ``_check_lockout()`` here as a pre-flight,
            # but it racy-times-out on busy phones and silently lengthens
            # connect latency. ``_login()`` already raises
            # ``GrandstreamAuthError("…is locked out…")`` when the phone
            # responds with ``body="locked"`` — that's the authoritative
            # signal. External callers can still invoke ``get_lockout()``
            # directly if they want to probe lockout state explicitly.
            await self._login()
        except Exception:
            if self._session and not self._session.closed:
                await self._session.close()
            self._session = None
            raise

        self._connected = True

        # Background keep-alive — the phone tears the session down after
        # ~60 s of silence. The browser polls dorefresh every ~30 s.
        self._keepalive_task = asyncio.create_task(self._keepalive_loop())

        # Orphan-task hygiene: if the keepalive loop crashes
        # (Grandstream firmware reboot, NAT timeout, etc.) the
        # exception used to vanish into asyncio's task GC and the
        # phone session silently went stale. Log at warning so
        # operators can see why a phone "lost" its admin session.
        def _on_keepalive_done(t: asyncio.Task[Any]) -> None:
            if t.cancelled():
                return
            e = t.exception()
            if e is not None:
                logger.warning(
                    "Grandstream keepalive task crashed (%s mac=%s): %s",
                    self.host,
                    self._mac,
                    e,
                )

        self._keepalive_task.add_done_callback(_on_keepalive_done)
        logger.info(
            "Connected to Grandstream phone at %s (role=%s mac=%s)",
            self.host,
            self._role,
            self._mac,
        )

    async def disconnect(self) -> None:
        """Stop the keep-alive, call dologout, close the session."""
        if self._keepalive_task:
            self._keepalive_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._keepalive_task
            self._keepalive_task = None

        if self._sid and self._session and not self._session.closed:
            # Best-effort logout — don't raise if the phone already
            # tore the session down.
            with contextlib.suppress(Exception):
                await self._session.post(
                    f"{self._base_url}{PHONE_API_DOLOGOUT}",
                    data={"sid": self._sid},
                    headers=self._headers(),
                )

        self._connected = False
        self._sid = None
        self._role = None
        self._mac = None
        self._ver = None
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    async def close(self) -> None:
        await self.disconnect()

    async def __aenter__(self) -> GrandstreamPhoneClient:
        await self.connect()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.disconnect()

    # ── auth flow ──────────────────────────────────────────────────────

    async def _check_lockout(self) -> None:
        """Fail fast if the phone has locked the admin out (5 failed logins).

        Best-effort: only ``"lockout"`` causes us to raise. Network timeouts,
        404s, or other probe failures fall through silently — the subsequent
        ``_login()`` will surface any real connectivity problem with a clearer
        error.
        """
        assert self._session is not None
        try:
            # Short timeout so a busy phone doesn't block login.
            async with self._session.get(
                f"{self._base_url}{PHONE_API_GET_LOCKOUT}",
                headers=self._headers(),
                timeout=aiohttp.ClientTimeout(total=3),
            ) as resp:
                if resp.status != 200:
                    return
                try:
                    body = await resp.json(content_type=None)
                except Exception:
                    return
                if str(body.get("body", "")).lower() == "lockout":
                    raise GrandstreamAuthError(
                        f"Grandstream phone {self.host} is locked out "
                        "(5+ failed logins). Wait for the phone-side timeout "
                        "or factory-reset before retrying."
                    )
        except GrandstreamAuthError:
            raise
        except (aiohttp.ClientError, TimeoutError):
            # Phone may be slow / probe path may not exist on some firmware.
            # Let _login() be the authoritative connectivity test.
            return

    async def _login(self) -> None:
        """Run the 3-step challenge-response auth."""
        assert self._session is not None
        # A login starts from no session: with an ended session's cookies still in the
        # jar the phone refuses the challenge with 403, so the re-login after an expired
        # or ended session never got through (lab GXP2170, 2026-12-09).
        self._session.cookie_jar.clear()

        # Step 1 — access challenge. Body must be ``access=sha256_hex(username)``.
        try:
            async with self._session.post(
                f"{self._base_url}{PHONE_API_ACCESS}",
                data={"access": _sha256_hex(self.username)},
                headers=self._headers(),
            ) as resp:
                if resp.status == 403:
                    raise GrandstreamAuthError(
                        f"Grandstream phone at {self.host} returned 403 — "
                        "missing Origin/Referer headers or wrong scheme"
                    )
                if resp.status != 200:
                    raise GrandstreamApiError(
                        f"Access challenge failed: HTTP {resp.status}",
                        status_code=resp.status,
                    )
                challenge = await resp.json(content_type=None)
        except aiohttp.ClientError as exc:
            raise GrandstreamConnectionError(
                f"Cannot reach Grandstream phone at {self.host}: {exc}"
            ) from exc

        if challenge.get("response") != "success" or not challenge.get("body"):
            raise GrandstreamLoginRefusedError(
                f"Grandstream phone at {self.host} rejected access challenge: {challenge!r}"
            )
        token = str(challenge["body"])

        # Step 2 — dologin. Password is ``sha256_hex(password + token)``.
        try:
            async with self._session.post(
                f"{self._base_url}{PHONE_API_DOLOGIN}",
                data={
                    "username": self.username,
                    "password": _sha256_hex(self.password + token),
                },
                headers=self._headers(),
            ) as resp:
                if resp.status != 200:
                    raise GrandstreamApiError(
                        f"dologin failed: HTTP {resp.status}",
                        status_code=resp.status,
                    )
                login = await resp.json(content_type=None)
        except aiohttp.ClientError as exc:
            raise GrandstreamConnectionError(
                f"Cannot reach Grandstream phone at {self.host}: {exc}"
            ) from exc

        # Body shape on success:
        #   {response: "success",
        #    body: {sid, role, ver, mac, defaultAuth}}
        # On failure:
        #   {response: "error", body: "wrong4" | "wrong3" | … | "locked"}
        body = login.get("body")
        if login.get("response") != "success" or not isinstance(body, dict):
            err = body if isinstance(body, str) else "unknown"
            if err == "locked":
                raise GrandstreamLoginRefusedError(
                    f"Phone {self.host} is locked out (5+ failed logins). "
                    "Wait for timeout or factory-reset."
                )
            raise GrandstreamLoginRefusedError(f"Phone {self.host} rejected credentials: {err}")

        self._sid = body.get("sid")
        self._role = body.get("role")
        self._mac = body.get("mac")
        self._ver = body.get("ver")
        if not self._sid:
            raise GrandstreamAuthError(f"Phone {self.host} login succeeded but returned no sid")

    async def _keepalive_loop(self) -> None:
        """Periodically POST /cgi-bin/dorefresh to keep the session alive."""
        try:
            while self._connected and self._sid:
                await asyncio.sleep(PHONE_KEEPALIVE_INTERVAL)
                if not self._connected or not self._sid:
                    return
                with contextlib.suppress(Exception):
                    assert self._session is not None
                    await self._session.post(
                        f"{self._base_url}{PHONE_API_DOREFRESH}",
                        data={"sid": self._sid},
                        headers=self._headers(),
                    )
        except asyncio.CancelledError:
            return

    # ── internal request helper ────────────────────────────────────────

    async def _request(
        self,
        method: str,
        path: str,
        *,
        data: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        json_body: list | dict | None = None,
        include_sid: bool = False,
    ) -> dict[str, Any] | list | str:
        """``_request_uncounted``, a write counted for the staged apply that sends it
        (``count_device_write``) and a read that fails before the apply sent any write
        marked as such (``count_device_read``): phone writes were not counted, so a
        config save the phone answered in words FreeSDN does not read (not its JSON
        ``success``) was recorded failed, though the phone may have saved it (row 142).
        An answer that says it saved nothing is refused (``answered_as_refused``)."""
        send = self._request_uncounted(
            method,
            path,
            data=data,
            params=params,
            json_body=json_body,
            include_sid=include_sid,
        )
        verb = method.upper()
        if verb in _IDEMPOTENT_METHODS or (verb == "POST" and path in _READ_POST_PATHS):
            return await count_device_read(send)
        return await count_device_write(send)

    async def _request_uncounted(
        self,
        method: str,
        path: str,
        *,
        data: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        json_body: list | dict | None = None,
        include_sid: bool = False,
    ) -> dict[str, Any] | list | str:
        """Send an authenticated request to the phone.

        The phone sets two cookies at dologin time:
          ``session-identity=<sid>``  and  ``session-role=<role>``
        (HttpOnly, path=/cgi-bin) and ALL ``/cgi-bin/api-*`` endpoints
        authenticate via those cookies. aiohttp carries them in the same
        ``ClientSession`` automatically, so the default is ``include_sid=False``.

        ONLY ``/cgi-bin/config_get`` and ``/cgi-bin/config_update`` also
        require the sid to be threaded through the query string —
        :meth:`get_config` and :meth:`set_config` pass ``include_sid=True``
        for that.

        Re-login once on a 401 (session expired) before failing.
        """
        if not self._session:
            raise GrandstreamConnectionError("Not connected to phone")

        # The SID must be read PER ATTEMPT, not once before the loop.
        #
        # A 401 triggers ``_login()``, which replaces ``self._sid`` -- but the URL
        # and any sid-bearing body were built before the loop, so the retry
        # re-sent the OLD session identifier. A phone that accepts only the new
        # one answered 401 again, and the re-authentication this transport
        # advertises never actually worked for config writes.
        def _build_url() -> str:
            query = dict(params or {})
            # Most endpoints rely on the cookie aiohttp already carries. Only
            # config_get / config_update need the explicit sid query.
            if include_sid and self._sid:
                query["sid"] = self._sid
            qs = ("?" + urlencode(query)) if query else ""
            return f"{self._base_url}{path}{qs}"

        def _build_data() -> dict[str, Any] | None:
            # ``_sys_operation`` puts the sid in the FORM BODY. Copy rather than
            # mutating the caller's dict, and refresh the value each attempt.
            if data is None:
                return None
            body = dict(data)
            if "sid" in body:
                body["sid"] = self._sid or ""
            return body

        url = _build_url()

        # Retry only what is safe to replay.
        #
        # A phone commonly drops the connection AS IT BEGINS REBOOTING, and
        # ``reboot()`` is written to read that drop as acknowledgement. But
        # ``ServerDisconnectedError`` is an ``aiohttp.ClientError``, so the
        # handler below used to catch it and RETRANSMIT before ``reboot()`` ever
        # saw it -- sending a second REBOOT (or RESET, or make-call) to a device
        # that had already accepted the first. Bounding the loop by method lets
        # the drop propagate to the caller that knows how to interpret it.
        #
        # Same rule as proxmox/freepbx/unifi: GET/HEAD may be replayed, a
        # mutation gets exactly one transmission and its failure is surfaced.
        # Grandstream reads are GET; every mutation is POST/PUT.
        is_idempotent = method.upper() in _IDEMPOTENT_METHODS
        # Two jobs share this budget. Replaying an AMBIGUOUS TRANSPORT failure is
        # only safe when idempotent (the phone may already have acted -- that is
        # the whole point of this guard). Replaying after a DEFINITIVE 401 is
        # safe for any method, because a rejected request was not acted on, and
        # the handler below re-logs-in and retries exactly once. Collapsing the
        # budget to 1 for writes killed that documented re-login and reported
        # "exhausted retries" instead. Keep room for it; gate the transport path.
        max_attempts = PHONE_MAX_RETRIES if is_idempotent else 2

        last_exc: Exception | None = None
        for attempt in range(1, max_attempts + 1):
            # Rebuild per attempt: a re-login between attempts changes self._sid.
            url = _build_url()
            body = _build_data()
            try:
                if json_body is not None:
                    req = self._session.request(
                        method,
                        url,
                        json=json_body,
                        headers=self._headers(json_body=True),
                    )
                else:
                    req = self._session.request(
                        method,
                        url,
                        data=body,
                        headers=self._headers(),
                    )
                async with req as resp:
                    # 401: the session expired. 403: another client of the same user
                    # logged out, which ends every session of that user (lab GXP2170,
                    # 2026-12-09): FreeSDN's own phone poll did, mid-way through a key
                    # write, and the write's undo was refused. Neither request was acted
                    # on (the refused save left the key as it was), so log in again and
                    # send it once more.
                    if resp.status in (401, 403):
                        if attempt == 1:
                            with contextlib.suppress(Exception):
                                await self._login()
                            continue
                        if resp.status == 401:
                            raise GrandstreamAuthError("Phone session expired")

                    if resp.status >= 400:
                        # A write answered with a server error may have been made:
                        # only a 4xx refuses it (SORT E80; ``http_answer_verdict``).
                        writes = not is_idempotent and path not in _READ_POST_PATHS
                        unsettled = writes and resp.status >= 500
                        raise (
                            GrandstreamUnsettledWriteError if unsettled else GrandstreamApiError
                        )(
                            f"Phone API error: HTTP {resp.status}",
                            status_code=resp.status,
                        )

                    content_type = resp.content_type or ""
                    if "json" in content_type:
                        return await resp.json(content_type=None)
                    text = await resp.text()
                    # Many of the api-* endpoints return JSON with
                    # text/plain content-type. Try to parse defensively.
                    try:
                        return json.loads(text)
                    except (ValueError, json.JSONDecodeError):
                        return text

            except aiohttp.ClientError as exc:
                last_exc = exc
                if not is_idempotent:
                    # Never retransmit -- but do NOT erase the exception type
                    # either. A phone acknowledges a reboot by DROPPING the
                    # connection, and reboot()/factory_reset() are written to read
                    # ServerDisconnectedError / ClientPayloadError as exactly that.
                    # Wrapping it in GrandstreamConnectionError meant those handlers
                    # never fired, so a phone that DID reboot was recorded as a
                    # definite failure -- inviting the operator to send it again.
                    #
                    # Re-raise the original: callers that know how to interpret it
                    # can, and the staged-write path sees the real transport error,
                    # which outcome_is_unknown classifies as UNKNOWN rather than
                    # failed. That is the honest answer.
                    raise
                # io_policy: only a dropped connection is replayed; a phone that
                # timed out or refused the connection is not asked again.
                if attempt < max_attempts and io_policy.may_retry_exception(exc, idempotent=True):
                    await asyncio.sleep(1.0)
                    continue
                raise GrandstreamConnectionError(f"Phone request failed: {exc}") from exc

        raise GrandstreamConnectionError(f"Phone request exhausted retries: {last_exc}")

    # ═══════════════════════════════════════════════════════════════════
    # Configuration read/write
    # ═══════════════════════════════════════════════════════════════════

    async def get_config(self, p_values: list[str] | None = None) -> dict[str, str]:
        """
        Read configuration values from the phone.

        ``p_values`` accepts BOTH the legacy numeric P-values (``P35``,
        ``P124``, …) and the firmware-1.0.11+ named keys
        (``phone_model``, ``vendor_fullname``, ``AccountRegistered1``,
        ``AccountRegisteredServer1``, …). Older numeric P-values that
        don't exist on this firmware return empty strings rather than
        erroring — be defensive.

        Calling with ``p_values=None`` returns a small default set
        (model + vendor + 6 account registration statuses) — the same
        bundle the status_account.js page requests.
        """
        if p_values is None:
            p_values = [
                "phone_model",
                "vendor_fullname",
                "AccountRegistered1",
                "AccountRegisteredServer1",
                "AccountRegistered2",
                "AccountRegisteredServer2",
                "AccountRegistered3",
                "AccountRegisteredServer3",
                "AccountRegistered4",
                "AccountRegisteredServer4",
                "AccountRegistered5",
                "AccountRegisteredServer5",
                "AccountRegistered6",
                "AccountRegisteredServer6",
                # The program (firmware) version: the login reply's "ver" is 0.0.0.0
                # on the lab GXP2170 (firmware 1.0.11.106, 2026-12-09).
                "68",
                # The SIP user IDs for accounts 1-6
                "35",
                "404",
                "504",
                "604",
                "704",
                "804",
            ]

        result = await self._request(
            "GET",
            PHONE_API_CONFIG_GET,
            params={"pvalues": ",".join(p_values)},
            include_sid=True,
        )

        # Expected shape: { "configs": [ { alias, pvalue, value }, ... ] }
        config: dict[str, str] = {}
        if isinstance(result, dict):
            for row in result.get("configs", []):
                if isinstance(row, dict) and "pvalue" in row:
                    config[str(row["pvalue"])] = str(row.get("value", ""))
        return config

    async def set_config(self, p_values: dict[str, str]) -> bool:
        """
        Write configuration values to the phone.

        Uses ``/cgi-bin/config_update`` with a JSON body of the shape the
        GWT bundle builds — split into two maps:

            {
              "alias":  { "@call.dial.clickToDial.enable": "1", ... },
              "pvalue": { "P35": "203", "P3": "Display Name", ... }
            }

        Keys starting with ``@`` are routed to ``alias``; everything else
        (``P35``, ``35``, ``AccountRegistered1``, etc.) goes to ``pvalue``.

        Returns True if the phone acknowledged the write with
        ``{response: "success"}``.
        """
        if not p_values:
            return True

        alias_map: dict[str, str] = {}
        pvalue_map: dict[str, str] = {}
        for k, v in p_values.items():
            key = str(k)
            val = str(v)
            if key.startswith("@"):
                alias_map[key] = val
            else:
                # Strip a leading 'P' since the phone accepts the
                # numeric form too. ``P35`` and ``35`` both target the
                # SIP user-ID field.
                pvalue_map[key[1:] if key.startswith("P") and key[1:].isdigit() else key] = val

        body = {"alias": alias_map, "pvalue": pvalue_map}
        # NOTE: config_update uses HTTP PUT (not POST) — extracted from
        # the GWT bundle's RequestBuilder.PUT constant for this endpoint.
        # POST returns ``501 Not Implemented`` on this firmware.
        result = await self._request(
            "PUT",
            PHONE_API_CONFIG_UPDATE,
            json_body=body,
            include_sid=True,
        )
        if isinstance(result, dict):
            ok = result.get("response") == "success"
            if not ok:
                # The phone's own answer: it saved nothing (row 142).
                answered_as_refused()
                from app.modules.voip.setting_secrets import secret_values, shown_provider_text

                # The reply can echo the values written, a SIP password among
                # them (found in review of 26.11.3).
                logger.warning(
                    "config_update failed for %s: %s",
                    self.host,
                    shown_provider_text(
                        result.get("body", result.get("response")),
                        secrets=[self.password, *secret_values(body)],
                    ),
                )
            return ok
        # Some firmware revs return a plain "OK" string
        return isinstance(result, str) and "success" in result.lower()

    # ═══════════════════════════════════════════════════════════════════
    # Status
    # ═══════════════════════════════════════════════════════════════════

    async def get_status(self) -> PhoneStatus:
        """Get the phone's current status (model, firmware, SIP registration).

        Aggregates four endpoints to build the same PhoneStatus shape the
        old adapter promised — but using the real ones the GXP firmware
        actually exposes.
        """
        # 1. Phone state (available / in_call / ringing / ...)
        phone_state_resp = await self._request(
            "POST",
            PHONE_API_GET_PHONE_STATUS,
            data={},
        )
        phone_state = ""
        if isinstance(phone_state_resp, dict):
            phone_state = str(phone_state_resp.get("body", ""))

        # 2. Time + uptime
        time_resp = await self._request("GET", PHONE_API_GET_TIME)
        uptime_str = ""
        if isinstance(time_resp, dict):
            uptime_str = str(time_resp.get("uptime", ""))

        # 3. Config: model + accounts
        config = await self.get_config()

        # 4. System (process VSZ) — best-effort
        sys_resp = await self._request(
            "GET",
            PHONE_API_GET_SYSTEM_STATUS,
        )
        system_processes = []
        if isinstance(sys_resp, dict):
            system_processes = sys_resp.get("results", []) or []

        login_ver = self._ver if self._ver and self._ver != "0.0.0.0" else ""
        info = PhoneInfo(
            mac_address=self._mac or "",
            model=config.get("phone_model", ""),
            firmware_version=config.get("68", "") or login_ver,
            ip_address=self.host,
            uptime=uptime_seconds(uptime_str),
        )

        accounts: list[SIPAccountStatus] = []
        for i in range(1, 7):
            registered_raw = config.get(f"AccountRegistered{i}", "")
            server = config.get(f"AccountRegisteredServer{i}", "")
            sip_user = config.get(_account_user_pvalue(i), "")
            reg_status = (
                RegistrationStatus.REGISTERED
                if registered_raw.lower() in ("true", "yes", "1")
                else RegistrationStatus.UNREGISTERED
            )
            if not sip_user and reg_status == RegistrationStatus.UNREGISTERED:
                continue
            accounts.append(
                SIPAccountStatus(
                    account_index=i - 1,
                    active=bool(sip_user) or reg_status == RegistrationStatus.REGISTERED,
                    sip_user_id=sip_user,
                    sip_server=server,
                    registration_status=reg_status,
                )
            )

        return PhoneStatus(
            info=info,
            accounts=accounts,
            network={
                "ip_address": self.host,
                "phone_state": phone_state,
                "uptime": uptime_str,
                "system_processes": system_processes,
            },
        )

    async def get_phone_info(self) -> PhoneInfo:
        return (await self.get_status()).info

    async def get_lockout(self) -> str:
        """Return the lockout state of the admin user (``ok`` or ``lockout``)."""
        resp = await self._request("GET", PHONE_API_GET_LOCKOUT, include_sid=False)
        if isinstance(resp, dict):
            return str(resp.get("body", "?"))
        return "?"

    async def get_accounts(self, *, registered_only: bool = False) -> list[dict[str, Any]]:
        """Return the SIP accounts as the phone's web UI sees them.

        Uses ``/cgi-bin/api-get_accounts``. With ``registered_only=True``
        the phone returns only accounts in the REGISTERED state.
        """
        params: dict[str, Any] = {}
        if registered_only:
            params["registered"] = "true"
        resp = await self._request("GET", PHONE_API_GET_ACCOUNTS, params=params)
        if isinstance(resp, dict):
            return resp.get("body", []) or resp.get("results", []) or []
        return []

    async def get_line_status(self) -> dict[str, Any]:
        """Return per-line SIP state (used to render the dot-status icons in the UI)."""
        resp = await self._request("GET", PHONE_API_GET_LINE_STATUS)
        return resp if isinstance(resp, dict) else {}

    async def get_screenshot(self) -> dict[str, Any]:
        """Return the list of available LCD screenshots (and trigger capture).

        The phone caches screenshots in /tmp; the api-get_screenshot
        response gives you the list — you'd then GET each via the
        ``/images`` endpoint to render them in the UI.
        """
        resp = await self._request("GET", PHONE_API_GET_SCREENSHOT)
        return resp if isinstance(resp, dict) else {"results": []}

    # ═══════════════════════════════════════════════════════════════════
    # System operations
    # ═══════════════════════════════════════════════════════════════════

    async def _sys_operation(self, op: str) -> bool:
        """Run ``api-sys_operation`` with form-encoded body.

        Body shape from the GWT bundle::

            request=<op>&sid=<sid>

        ``op`` is one of: ``REBOOT``, ``RESET`` (factory reset),
        ``PROV`` (provision now), ``KILLGUI`` (restart UI process).
        Content-Type is ``application/x-www-form-urlencoded`` —
        JSON body returns 501 on this firmware.

        True when the phone took it, False when it says no: whatever it answered counted
        as taken (E1505). An answer that says neither leaves it unknown.
        """
        resp: Any = None
        with contextlib.suppress(json.JSONDecodeError):  # called JSON, and is none
            resp = await self._request(
                "POST",
                PHONE_API_SYS_OPERATION,
                data={"request": op, "sid": self._sid or ""},
            )
        if isinstance(resp, dict):
            if resp.get("response") == "success":
                return True
            # The phone's own answer: it does nothing (as ``save_line_keys``).
            answered_as_refused()
            logger.warning("Phone %s refused %s", self.host, op)
            return False
        raise GrandstreamUnsettledWriteError(
            f"Phone {self.host} answered {op} in words FreeSDN does not read; "
            "it may be carrying it out"
        )

    def _no_answer_to(self, op: str, exc: Exception) -> None:
        """No answer to a system operation came: raises when the phone may have got it, for
        that is neither done nor refused (E1505). Returns when it was never sent."""
        if answer_lost(exc):
            raise GrandstreamUnsettledWriteError(
                f"Phone {self.host} did not answer {op}; it may be carrying it out"
            ) from exc
        logger.warning("%s was not sent to %s: %s", op, self.host, exc)

    async def reboot(self) -> bool:
        """Reboot the phone.

        Mirrors :meth:`factory_reset`: True ONLY when the phone
        acknowledged the command, either with a response or by dropping
        the connection as it goes down. A rejection (expired sid, auth
        failure) is NOT a reboot, and the blanket ``except Exception:
        return True`` this used to end with reported one as a success.
        Raises ``GrandstreamUnsettledWriteError`` when the phone may have got it and
        said nothing: a phone that hangs times out as one that restarts does (E1505).
        """
        try:
            taken = await self._sys_operation("REBOOT")
            if taken:
                logger.info("Reboot command sent to %s", self.host)
            return taken
        except (aiohttp.ServerDisconnectedError, aiohttp.ClientPayloadError):
            # Connection went away mid-response — phone is rebooting.
            logger.info("Reboot acknowledged via dropped connection at %s", self.host)
            return True
        except (GrandstreamConnectionError, aiohttp.ClientError, OSError) as exc:
            self._no_answer_to("REBOOT", exc)
            return False

    async def factory_reset(self) -> bool:
        """Factory reset the phone.

        Returns True ONLY when the phone acknowledged the reset (either
        with a JSON response or by dropping the connection while the
        reset begins). False when it refused or was never sent; raises
        ``GrandstreamUnsettledWriteError`` when no answer came (E1505).
        """
        try:
            return await self._sys_operation("RESET")
        except (aiohttp.ServerDisconnectedError, aiohttp.ClientPayloadError):
            logger.info("Factory reset acknowledged via dropped connection at %s", self.host)
            return True
        except (GrandstreamConnectionError, aiohttp.ClientError, OSError) as exc:
            self._no_answer_to("RESET", exc)
            return False

    async def provision_now(self) -> bool:
        """Trigger an immediate provisioning fetch.

        Same endpoint as reboot/factory_reset, op=PROV.
        Lets the operator manually re-fetch from the FreeSDN provisioning
        server without waiting for the next scheduled check-in.
        """
        try:
            taken = await self._sys_operation("PROV")
            if taken:
                logger.info("Provision command sent to %s", self.host)
            return taken
        except Exception as exc:
            logger.warning("provision_now failed for %s: %s", self.host, exc)
            return False

    # ═══════════════════════════════════════════════════════════════════
    # Call control
    # ═══════════════════════════════════════════════════════════════════

    async def make_call(self, number: str, *, account: int = 0) -> bool:
        """Initiate an outbound call from the phone."""
        resp = await self._request(
            "POST",
            PHONE_API_MAKE_CALL,
            json_body={"number": str(number), "account": int(account)},
        )
        if isinstance(resp, dict):
            return resp.get("response") == "success"
        return False

    async def phone_operation(self, op: str, arg: str = "") -> bool:
        """An in-call operation on the phone: ``ANSWER``, ``HANGUP`` or ``HOLD``.

        The phone's call API is a form post of ``cmd``, ``arg`` and the session id, as
        its own web app sends it. This sent JSON ``{"request": "ANSWER"}``, which the
        lab GXP2170 (firmware 1.0.11.106) refused (2026-12-09). ``acceptcall`` answered
        a ringing line there; ``endcall`` and ``holdcall`` are the commands in the
        phone's web app. Nothing else is offered: transfer, conference and DTMF had no
        command behind them.
        """
        cmd = _PHONE_OPERATION_COMMANDS.get(op.upper())
        if cmd is None:
            raise ValueError(f"Phone operation {op!r} is not supported")
        resp = await self._request(
            "POST",
            PHONE_API_PHONE_OPERATION,
            data={"cmd": cmd, "arg": arg, "sid": ""},
        )
        if isinstance(resp, dict):
            return resp.get("response") == "success"
        return False

    async def get_line_keys(self) -> list[dict[str, Any]]:
        """The phone's live key table, as its key manager holds it.

        ``api-mpk_download?type=1&page=0`` answers ``{"results": [...]}``, one row per key
        with ``VKID`` (the key number), ``TypeMode``, ``Account``, ``Description``,
        ``ValueName``, ``Priority`` and ``Locked``: all 48 keys of the lab GXP2170
        (firmware 1.0.11.106, 2026-12-09) in that one page. ``TypeMode`` uses the key
        table's own mode numbers (``provisioner.LINE_KEY_TABLE_MODES``).
        """
        resp = await self._request("GET", PHONE_API_MPK_DOWNLOAD, params={"type": "1", "page": "0"})
        rows = resp.get("results") if isinstance(resp, dict) else None
        if not isinstance(rows, list) or not rows:
            raise GrandstreamApiError("Phone did not return its key table")
        return [dict(row) for row in rows if isinstance(row, dict)]

    async def save_line_keys(self, rows: list[dict[str, Any]]) -> bool:
        """Save the whole key table, as the phone's web app does (``api-save_mpk``).

        The only key write the lab GXP2170 acts on at once: it updates the live keys and
        the config together. Writing the same keys' P-values with ``set_config`` is
        stored, but the keys stay as they were (lab, 2026-12-09).
        """
        resp = await self._request("POST", PHONE_API_MPK_SAVE, json_body=rows)
        if isinstance(resp, dict) and resp.get("response") == "success":
            return True
        if isinstance(resp, dict):
            # The phone's own answer: it saved nothing (row 142).
            answered_as_refused()
        logger.warning("Phone %s refused the key table save", self.host)
        return False


# FreeSDN's in-call operations -> the phone's call API commands (see phone_operation).
_PHONE_OPERATION_COMMANDS = {"ANSWER": "acceptcall", "HANGUP": "endcall", "HOLD": "holdcall"}


def _account_user_pvalue(account_idx: int) -> str:
    """Numeric P-value for the SIP user-id of a given account index (1-based).

    Account 1 → P35, Account 2 → P404, Account 3 → P504, Account 4 → P604,
    Account 5 → P704, Account 6 → P804. This matches the layout the
    status_account.js page requests.
    """
    return {1: "35", 2: "404", 3: "504", 4: "604", 5: "704", 6: "804"}.get(account_idx, "")


def _parse_reg_status(raw: str) -> RegistrationStatus:
    """Parse a raw registration status string."""
    raw_lower = raw.lower()
    if "registered" in raw_lower and "un" not in raw_lower:
        return RegistrationStatus.REGISTERED
    if "unregistered" in raw_lower or "not registered" in raw_lower:
        return RegistrationStatus.UNREGISTERED
    if "trying" in raw_lower:
        return RegistrationStatus.TRYING
    if "fail" in raw_lower or "error" in raw_lower:
        return RegistrationStatus.FAILED
    return RegistrationStatus.UNKNOWN
