# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN — TrueNAS WebSocket JSON-RPC client (API 25.04+ / 26.0).

TrueNAS SCALE 25.04 (Fangtooth) deprecated the REST v2.0 API and
later builds (25.10, 26.0) removed it entirely — ``/api/v2.0/*``
returns 404. The supported surface is now a **JSON-RPC 2.0 API over a
WebSocket** at ``/api/current``. This client speaks that protocol for
the read-only calls the adapter needs, mirroring the public method
names of the REST :class:`TrueNASClient` so the adapter + normalized
models work against either transport unchanged.

CRITICAL — TLS is mandatory for API-key auth
---------------------------------------------
TrueNAS 25.x **auto-revokes** an API key the instant it is used over a
plaintext (``ws://``) connection — the revoke reason is literally
"Attempt to use over an insecure transport". So this client connects
over ``wss://`` **only**, and maps the plain-HTTP port 80 to 443 (the
HTTPS listener carries the WS endpoint). Verification defaults to True.
Private appliance CAs can be mounted through FREESDN_DEVICE_CA_BUNDLE;
False remains an explicit insecure exception.

Auth: ``auth.login_ex`` with the ``API_KEY_PLAIN`` mechanism — the
``username`` MUST be the key's owning account, and that account must be
login-enabled. On 25.x the ``root`` account is disabled by default, so
operators use a key owned by ``truenas_admin``.

Writes ARE implemented over this transport (the REST client stays read-only):
staged config writes (snapshot create/delete, dataset create, scrub) behind the
dual gate, and a backup data plane (blob put/get, dataset-per-backup for
retention). All validated live on 26.0. The REST fallback remains read-only.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

from websockets.asyncio.client import connect as WebSocketConnect
from websockets.exceptions import WebSocketException

from app.adapters.appliance_tls import appliance_tls_context
from app.adapters.apply_context import (
    answered_as_refused,
    count_device_read,
    count_device_write,
    http_answer_verdict,
)
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterTimeoutError,
)
from app.adapters.http_utils import CircuitBreaker
from app.adapters.truenas.client import TrueNASAPIError, TrueNASLoginLimitError
from app.adapters.truenas.constants import (
    BREAKER_FAILURE_THRESHOLD,
    BREAKER_RESET_TIMEOUT_SEC,
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_READ_TIMEOUT,
    JOB_POLL_INTERVAL_SEC,
    JOB_POLL_TIMEOUT_SEC,
    MAX_RESPONSE_BYTES,
    SCRUB_REFUSAL_WAIT_SEC,
    UPLOAD_PATH,
    UPLOAD_POST_TIMEOUT_SEC,
    WS_METHOD_ALERTS,
    WS_METHOD_CLOUDSYNC,
    WS_METHOD_CORE_GET_JOBS,
    WS_METHOD_DATASET_CREATE,
    WS_METHOD_DATASET_DELETE,
    WS_METHOD_DATASETS,
    WS_METHOD_DISK_DETAILS,
    WS_METHOD_DISK_TEMPS,
    WS_METHOD_DISK_UNUSED_LEGACY,
    WS_METHOD_DISKS,
    WS_METHOD_FILESYSTEM_GET,
    WS_METHOD_FILESYSTEM_MKDIR,
    WS_METHOD_FILESYSTEM_PUT,
    WS_METHOD_FILESYSTEM_STAT,
    WS_METHOD_POOL_CREATE,
    WS_METHOD_POOLS,
    WS_METHOD_REPLICATION,
    WS_METHOD_SCRUB,
    WS_METHOD_SERVICES,
    WS_METHOD_SNAPSHOT_CREATE,
    WS_METHOD_SNAPSHOT_CREATE_LEGACY,
    WS_METHOD_SNAPSHOT_DELETE,
    WS_METHOD_SNAPSHOT_DELETE_LEGACY,
    WS_METHOD_SNAPSHOT_TASKS,
    WS_METHOD_SNAPSHOTS,
    WS_METHOD_SNAPSHOTS_LEGACY,
    WS_METHOD_SYSTEM_INFO,
    WS_PATH,
)
from app.core.http_client import build_async_client, checked_addresses
from app.core.tls_errors import with_tls_reason
from app.core.url_host import url_host

logger = logging.getLogger(__name__)

# JSON-RPC / middleware error sentinels.
_JSONRPC_METHOD_NOT_FOUND = -32601
_ERRNAME_NOT_AUTHENTICATED = "ENOTAUTHENTICATED"

#: The calls that change the appliance, counted as writes for the staged apply that
#: sends them (row 142); every other call is a read.
_WRITE_METHODS: frozenset[str] = frozenset(
    {
        WS_METHOD_DATASET_CREATE,
        WS_METHOD_DATASET_DELETE,
        WS_METHOD_SNAPSHOT_CREATE,
        WS_METHOD_SNAPSHOT_CREATE_LEGACY,
        WS_METHOD_SNAPSHOT_DELETE,
        WS_METHOD_SNAPSHOT_DELETE_LEGACY,
        WS_METHOD_SCRUB,
        WS_METHOD_POOL_CREATE,
        WS_METHOD_FILESYSTEM_MKDIR,
    }
)


class _NoRedirectConnect(WebSocketConnect):
    """Credentials are sent in the first frame, not HTTP headers.

    The library strips authentication headers on cross-origin redirects, but
    cannot protect our subsequent auth.login_ex frame. Refuse all redirects.
    """

    def process_redirect(self, exc: Exception) -> Exception:
        return exc


class TrueNASWSClient:
    """Async JSON-RPC-over-WebSocket client for TrueNAS 25.04+ / 26.0.

    Parameters mirror :class:`TrueNASClient` so the adapter can build
    either transport from the same kwargs.

    Notes
    -----
    A single WebSocket carries all calls, so requests are serialized
    behind a lock and matched to responses by JSON-RPC ``id`` (server
    event pushes — which arrive without a matching id — are skipped).
    """

    def __init__(
        self,
        host: str,
        username: str = "",
        password: str = "",
        *,
        api_key: str | None = None,
        port: int = 443,
        verify_ssl: bool = True,
        timeout: float | None = None,
    ):
        self.host = host
        self.username = username
        self.password = password
        self.api_key = api_key
        # The secret auth.login_ex accepted as an API key: an explicit key, or the
        # stored password tried as one (see _authenticate). The file channels
        # (/_upload, /_download) authenticate with it too.
        self._login_key: str | None = None
        self.port = port
        self.verify_ssl = verify_ssl
        self.timeout = timeout or DEFAULT_READ_TIMEOUT

        # API keys MUST ride TLS or TrueNAS auto-revokes them. The WS
        # JSON-RPC endpoint lives on the HTTPS listener; map the plain
        # port 80 to 443 so an operator who copied ":80" from the
        # browser address bar still lands on the TLS port.
        tls_port = 443 if port in (80, 0) else port
        self._uri = f"wss://{url_host(host)}:{tls_port}{WS_PATH}"

        self._ws: Any = None
        self._id = 0
        self._lock = asyncio.Lock()
        self._breaker = CircuitBreaker(
            failure_threshold=BREAKER_FAILURE_THRESHOLD,
            reset_timeout=BREAKER_RESET_TIMEOUT_SEC,
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def _ssl_context(self) -> ssl.SSLContext:
        return appliance_tls_context(self.verify_ssl, adapter_id="truenas", host=self.host)

    async def connect(self) -> None:
        """Open the WebSocket and authenticate.

        Raises
        ------
        AdapterConnectionError
            The endpoint is unreachable / not the new API (e.g. a
            pre-25.04 box where ``/api/current`` 404s). The adapter
            uses this to fall back to the REST transport.
        AdapterAuthenticationError
            The endpoint IS the new API but the credential was
            rejected — do NOT fall back, surface the auth failure.
        """
        try:
            # Connect to the checked address of the host (the name stays in TLS
            # and the Host header), so a second lookup cannot send the login
            # frame elsewhere (found in review of 26.11.3).
            target = urlsplit(self._uri)
            port = target.port or 443
            addresses = await asyncio.wait_for(
                checked_addresses(target.hostname or self.host, port), DEFAULT_CONNECT_TIMEOUT
            )
            failure: OSError | None = None
            for address in addresses:
                try:
                    self._ws = await _NoRedirectConnect(
                        self._uri,
                        host=address,
                        port=port,
                        ssl=self._ssl_context(),
                        max_size=MAX_RESPONSE_BYTES,
                        open_timeout=DEFAULT_CONNECT_TIMEOUT,
                        ping_interval=None,  # we drive traffic; no idle pings needed
                    )
                    break
                except ssl.SSLError:
                    raise
                except OSError as exc:
                    # Refused or unreachable: the next checked address, if any.
                    failure = exc
            else:
                assert failure is not None
                raise failure
        except ssl.SSLCertVerificationError as exc:
            # Certificate failure is terminal; do not try the legacy transport.
            raise AdapterAuthenticationError(
                with_tls_reason("TrueNAS could not be reached safely", exc)
            ) from exc
        except TimeoutError as exc:
            # A handshake TIMEOUT means the host is unreachable — surface it as a
            # timeout (504) so the adapter does NOT fall back to a doomed REST
            # connect against the same dead host (its ``except AdapterConnectionError``
            # fallback deliberately does not catch this). A connection-REFUSED
            # (legacy box without the WS endpoint) still raises
            # AdapterConnectionError below and correctly falls back to REST.
            raise AdapterTimeoutError(
                f"TrueNAS WS at {self.host} timed out during handshake",
            ) from exc
        except (WebSocketException, OSError, ssl.SSLError) as exc:
            # Includes InvalidStatus (404 on /api/current for old boxes),
            # refused connections, and TLS errors. Caller may fall back.
            raise AdapterConnectionError(
                f"Cannot open TrueNAS WS at {self.host}: {exc}",
            ) from exc

        try:
            await self._authenticate()
        except Exception:
            await self.disconnect()
            raise

    async def disconnect(self) -> None:
        if self._ws is not None:
            with contextlib.suppress(Exception):
                await self._ws.close()
            self._ws = None

    async def __aenter__(self) -> TrueNASWSClient:
        await self.connect()
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.disconnect()

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------

    async def _authenticate(self) -> None:
        """Authenticate via ``auth.login_ex``.

        Prefers API-key auth (``API_KEY_PLAIN``). When no explicit key is
        configured the stored secret is tried as a key FIRST and then as a
        password, because FreeSDN keeps whatever the operator supplied in
        ``config.password`` and for TrueNAS that is usually an API key.
        """
        # Which secrets to try, in order.
        #
        # An explicit api_key means the caller already knows what it holds.
        # Otherwise the secret came from the controller's `config.password`,
        # which for TrueNAS is USUALLY an API key and occasionally a real
        # password -- the storage shape does not say which. Trying the key
        # mechanism first and falling back on AUTH_ERR supports both without
        # every call site having to know. Before this, any caller that did not
        # pass `api_key=` went straight to PASSWORD_PLAIN and an API key failed
        # there every time.
        if self.api_key:
            attempts = [("API_KEY_PLAIN", "api_key", self.api_key)]
        elif self.password:
            attempts = [
                ("API_KEY_PLAIN", "api_key", self.password),
                ("PASSWORD_PLAIN", "password", self.password),
            ]
        else:
            attempts = [("PASSWORD_PLAIN", "password", self.password)]

        response_type: object = None
        for mechanism, field, secret in attempts:
            login = {
                "mechanism": mechanism,
                "username": self.username,
                field: secret,
            }
            try:
                result = await self._call("auth.login_ex", [login])
            except TrueNASAPIError as exc:
                # The same name also means a login in several steps that went out of step.
                if exc.errname != "EBUSY" or "rate limit" not in str(exc).lower():
                    raise
                raise TrueNASLoginLimitError from exc
            response_type = (result or {}).get("response_type")
            if response_type == "SUCCESS":
                if mechanism == "API_KEY_PLAIN":
                    self._login_key = secret
                return
            if str(response_type) != "AUTH_ERR":
                # EXPIRED / OTP_REQUIRED / REDIRECT are not "wrong mechanism";
                # retrying with another secret shape cannot help and would only
                # burn a second login attempt against the appliance.
                break

        # Map the documented non-success outcomes to a clear auth error.
        hint = {
            "AUTH_ERR": "credentials rejected (bad key, or the key's owner account is login-disabled — note root is disabled by default on 25.x)",
            "EXPIRED": "the account credential is expired — reset the user's password in the TrueNAS UI",
            "OTP_REQUIRED": "two-factor auth is enabled for this account; API-key auth without OTP is not supported",
            "REDIRECT": "the server requested an auth redirect (unsupported)",
        }.get(str(response_type), f"login_ex returned {response_type!r}")
        raise AdapterAuthenticationError(
            f"TrueNAS rejected credentials at {self.host}: {hint}",
        )

    # ------------------------------------------------------------------
    # Low-level JSON-RPC call
    # ------------------------------------------------------------------

    async def _call(self, method: str, params: list[Any]) -> Any:
        """``_call_uncounted``, a write counted for the staged apply that sends it
        (``count_device_write``) and a read that fails before the apply sent any write
        marked as such (``count_device_read``): TrueNAS writes were not counted, so a
        write the appliance took whose answer then did not read right (a dataset create
        answered without its row) was recorded failed (row 142)."""
        send = self._call_uncounted(method, params)
        if method in _WRITE_METHODS:
            return await count_device_write(send)
        return await count_device_read(send)

    async def _call_uncounted(self, method: str, params: list[Any]) -> Any:
        """Issue one JSON-RPC request and return its ``result``.

        Serialized behind a lock (single socket). Reads until the
        response whose ``id`` matches the request — interleaved server
        event notifications (no matching id) are discarded. The circuit
        breaker records transport success/failure.
        """
        if self._ws is None:
            raise AdapterConnectionError("TrueNAS WS client is not connected")
        if not self._breaker.allow_request():
            raise AdapterConnectionError(
                f"TrueNAS WS at {self.host}: circuit breaker open — refusing call",
            )

        async with self._lock:
            self._id += 1
            req_id = self._id
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
            )
            try:
                await self._ws.send(payload)
                # Read until our response arrives (skip event pushes).
                while True:
                    raw = await asyncio.wait_for(self._ws.recv(), self.timeout)
                    msg = json.loads(raw)
                    if msg.get("id") != req_id:
                        continue  # unsolicited notification / other id
                    break
            except TimeoutError as exc:
                self._breaker.record_failure()
                raise AdapterTimeoutError(
                    f"TrueNAS WS {method} timed out",
                ) from exc
            except (WebSocketException, OSError) as exc:
                self._breaker.record_failure()
                raise AdapterConnectionError(
                    f"TrueNAS WS {method} failed: {exc}",
                ) from exc
            except (json.JSONDecodeError, ValueError) as exc:
                self._breaker.record_failure()
                raise TrueNASAPIError(
                    f"TrueNAS WS {method} returned non-JSON: {exc}",
                ) from exc

        self._breaker.record_success()

        if "error" in msg and msg["error"]:
            err = msg["error"] or {}
            data = err.get("data") or {}
            errname = data.get("errname")
            if errname == _ERRNAME_NOT_AUTHENTICATED:
                raise AdapterAuthenticationError(
                    f"TrueNAS WS {method}: not authenticated",
                )
            # Surface the nested reason, not just the generic top-level
            # message: 26.0 reports "Method call error" for everything and puts
            # the real cause ("[ENOENT] Path ... not found") under data.reason.
            reason = data.get("reason") or err.get("message") or errname or str(err)
            raise TrueNASAPIError(
                f"TrueNAS WS {method} error: {str(reason).strip()}",
                status_code=int(err.get("code") or 0),
                body=str(data)[:512],
                errname=str(errname or ""),
                reason=str(data.get("reason") or err.get("message") or errname or "").strip(),
            )
        return msg.get("result")

    # ------------------------------------------------------------------
    # Public read API — mirrors TrueNASClient
    # ------------------------------------------------------------------

    async def get_system_info(self) -> dict[str, Any]:
        data = await self._call(WS_METHOD_SYSTEM_INFO, [])
        if not isinstance(data, dict):
            raise TrueNASAPIError("TrueNAS system.info returned non-object")
        return data

    async def list_pools(self) -> list[dict[str, Any]]:
        data = await self._call(WS_METHOD_POOLS, [])
        if not isinstance(data, list):
            raise TrueNASAPIError("TrueNAS pool.query returned non-list")
        return data

    async def list_datasets(self, names: list[str] | None = None) -> list[dict[str, Any]]:
        """List datasets, flattened; with ``names`` those only, without what is under them:
        a pool with thousands of datasets answered with all of them, and an answer that is
        too large closes the connection (E1019).

        ``pool.dataset.query`` returns a nested tree (each dataset
        carries a ``children`` list). The REST surface was top-level
        only; flattening here surfaces child datasets too, which the
        normalized :class:`Dataset` parser handles one node at a time.
        """
        only = [[["id", "in", names]], {"extra": {"retrieve_children": False}}] if names else []
        data = await self._call(WS_METHOD_DATASETS, only)
        if not isinstance(data, list):
            raise TrueNASAPIError("TrueNAS pool.dataset.query returned non-list")
        return _flatten_datasets(data)

    async def list_snapshots(self) -> list[dict[str, Any]]:
        """List snapshots via ``pool.snapshot.query``.

        Falls back to the older ``zfs.snapshot.query`` method name if a
        given build doesn't expose the newer one.
        """
        try:
            data = await self._call(WS_METHOD_SNAPSHOTS, [])
        except TrueNASAPIError as exc:
            if getattr(exc, "status_code", 0) == _JSONRPC_METHOD_NOT_FOUND:
                data = await self._call(WS_METHOD_SNAPSHOTS_LEGACY, [])
            else:
                raise
        if not isinstance(data, list):
            raise TrueNASAPIError("TrueNAS snapshot query returned non-list")
        return data

    async def list_disks(self) -> list[dict[str, Any]]:
        data = await self._call(WS_METHOD_DISKS, [])
        if not isinstance(data, list):
            raise TrueNASAPIError("TrueNAS disk.query returned non-list")
        return data

    async def list_alerts(self) -> list[dict[str, Any]]:
        """Active middleware alerts (``alert.list``) — disk faults, pool
        degradation, temperature thresholds, etc."""
        data = await self._call(WS_METHOD_ALERTS, [])
        if not isinstance(data, list):
            raise TrueNASAPIError("TrueNAS alert.list returned non-list")
        return data

    async def disk_temperatures(self) -> dict[str, float]:
        """Per-disk temperatures in °C (``disk.temperatures`` with an empty
        name list = all disks). Returns ``{devname: tempC}``."""
        data = await self._call(WS_METHOD_DISK_TEMPS, [[]])
        if not isinstance(data, dict):
            raise TrueNASAPIError("TrueNAS disk.temperatures returned non-object")
        return data

    async def list_services(self) -> list[dict[str, Any]]:
        """System services (``service.query``) — SMB/NFS/iSCSI/SSH state."""
        data = await self._call(WS_METHOD_SERVICES, [])
        if not isinstance(data, list):
            raise TrueNASAPIError("TrueNAS service.query returned non-list")
        return data

    async def data_protection_counts(self) -> dict[str, int | None]:
        """Counts of the data-protection tasks that run (snapshot / replication /
        cloud-sync). A zero count is a real coverage gap worth surfacing; one that
        could not be read is None, not 0 (E265). A task switched off on the appliance
        protects nothing and is not counted (E906), nor is one that pulls: it brings
        another system's data here, and copies none of this one's."""

        def protects(task: Any) -> bool:
            return not isinstance(task, dict) or (
                task.get("enabled") is not False and task.get("direction") != "PULL"
            )

        out: dict[str, int | None] = {}
        for key, method in (
            ("snapshot_tasks", WS_METHOD_SNAPSHOT_TASKS),
            ("replication", WS_METHOD_REPLICATION),
            ("cloudsync", WS_METHOD_CLOUDSYNC),
        ):
            try:
                r = await self._call(method, [])
                out[key] = sum(map(protects, r)) if isinstance(r, list) else None
            except (TrueNASAPIError, AdapterConnectionError, AdapterTimeoutError):
                out[key] = None
        return out

    # ------------------------------------------------------------------
    # Write surface (jobs) — used only by the staged-apply path
    # ------------------------------------------------------------------

    async def get_job_status(self, job_id: int) -> dict[str, Any]:
        """Return one middleware job row (``core.get_jobs`` filtered by id)."""
        rows = await self._call(WS_METHOD_CORE_GET_JOBS, [[["id", "=", job_id]]])
        if not isinstance(rows, list) or not rows:
            raise TrueNASAPIError(f"TrueNAS job {job_id} not found")
        first = rows[0]
        if not isinstance(first, dict):
            raise TrueNASAPIError(f"TrueNAS job {job_id} returned non-object")
        return first

    async def job_wait(
        self, job_id: int, *, timeout: float = JOB_POLL_TIMEOUT_SEC
    ) -> dict[str, Any]:
        """Poll ``core.get_jobs`` until the job leaves RUNNING/WAITING.

        Returns the final job row. Raises :class:`AdapterTimeoutError` if it
        does not settle within ``timeout`` (a stuck upload surfaces as a clear
        timeout rather than a hang).
        """
        deadline = time.monotonic() + timeout
        while True:
            st = await self.get_job_status(job_id)
            state = str(st.get("state") or "").upper()
            if state in ("SUCCESS", "FAILED", "ABORTED"):
                return st
            if time.monotonic() > deadline:
                raise AdapterTimeoutError(
                    f"TrueNAS job {job_id} did not finish within {timeout}s (state={state})"
                )
            await asyncio.sleep(JOB_POLL_INTERVAL_SEC)

    def _file_key(self) -> str | None:
        """The API key for the HTTPS file channels: the configured one, else the one
        the WebSocket login accepted. A key kept in the password field (how a TrueNAS
        controller usually stores it) logged in over the socket, but the uploads and
        downloads sent no key and TrueNAS answered 401 (lab TrueNAS 25.10.8,
        2026-12-07)."""
        return self.api_key or self._login_key

    async def upload_blob(self, *, dest_path: str, blob: bytes, mode: int | None = None) -> int:
        """Upload ``blob`` to ``dest_path`` via the ``/_upload`` job channel.

        SCALE 25.04+/26.0 file upload is two-channel: the WS JSON-RPC socket
        cannot stream binary, so the bytes ride a multipart HTTPS POST to
        ``/_upload`` (on the same TLS listener as the WS endpoint). The ``data``
        part carries the ``filesystem.put`` job spec; the POST creates+runs the
        job and returns its id, which the caller then waits on via
        :meth:`job_wait`. Returns the integer job id.

        The POST is a write, counted for the staged apply that sends it by its
        answer (``count_device_write``, ``http_answer_verdict``). It went outside the
        ledger, and the job polls after it are counted reads, so a poll that failed
        once the file had gone out was recorded as a change that sent nothing
        (SORT E77).
        """
        import httpx

        # Defense-in-depth: a credential carrying CR/LF/NUL would inject a
        # second header line into the Authorization value. The key is
        # operator-supplied, not from an event payload, but we refuse it at the
        # sink rather than rely on the HTTP client to reject it.
        key = self._file_key()
        if key and any(c in key for c in ("\r", "\n", "\x00")):
            raise AdapterAuthenticationError("TrueNAS API key contains illegal control characters")

        tls_port = 443 if self.port in (80, 0) else self.port
        base = f"https://{url_host(self.host)}:{tls_port}"
        # Omit ``mode`` entirely when unset (idiomatic JSON-RPC: absent, not
        # ``null``) so filesystem.put applies the default permissions.
        opts: dict[str, Any] = {"append": False}
        if mode is not None:
            opts["mode"] = mode
        data = {
            "data": json.dumps({"method": WS_METHOD_FILESYSTEM_PUT, "params": [dest_path, opts]})
        }
        files = {"file": ("blob", blob, "application/octet-stream")}
        # API keys ride TLS only (same revoke rule as the WS channel); auth the
        # upload with the key as a Bearer token. verify follows verify_ssl.
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        try:
            # The POST streams the whole blob — use the dedicated upload timeout,
            # NOT the (short) WS read timeout, so a slow multi-MB upload isn't
            # cut off mid-stream (which would orphan a half-created job).
            async with build_async_client(
                base_url=base,
                verify=self._ssl_context(),
                trust_env=False,
                follow_redirects=False,
                timeout=UPLOAD_POST_TIMEOUT_SEC,
            ) as client:
                resp = await count_device_write(
                    client.post(UPLOAD_PATH, data=data, files=files, headers=headers),
                    lambda answer: http_answer_verdict(answer.status_code),
                )
                resp.raise_for_status()
        except httpx.HTTPStatusError as exc:
            try:
                said = exc.response.text[:256]
            except httpx.ResponseNotRead:
                # A redirect refused before its body was read (S13).
                said = ""
            raise TrueNASAPIError(
                f"TrueNAS /_upload rejected the request: {exc.response.status_code} {said}",
                status_code=exc.response.status_code,
            ) from exc
        except httpx.HTTPError as exc:
            raise AdapterConnectionError(f"TrueNAS /_upload failed: {exc}") from exc

        # The endpoint returns the job id — tolerate {"job_id": N} or a bare int.
        try:
            body = resp.json()
        except ValueError:
            body = resp.text.strip()
        job_id = body.get("job_id") if isinstance(body, dict) else body
        try:
            return int(job_id)
        except (TypeError, ValueError) as exc:
            raise TrueNASAPIError(f"TrueNAS /_upload did not return a job id: {body!r}") from exc

    # ------------------------------------------------------------------
    # Data plane — reading back, sizing, removing
    # ------------------------------------------------------------------

    async def stat_path(self, path: str) -> dict[str, Any] | None:
        """``filesystem.stat``, or None when the path is not there.

        A missing path is an ANSWER, not a failure -- "does this backup
        already exist" is asked far more often than not, and raising would make
        the caller wrap every existence check in a try. Genuine faults (auth,
        transport, a malformed reply) still raise.
        """
        try:
            row = await self._call(WS_METHOD_FILESYSTEM_STAT, [path])
        except TrueNASAPIError as exc:
            text = str(exc).lower()
            if "enoent" in text or "no such file" in text or "not found" in text:
                return None
            raise
        return row if isinstance(row, dict) else None

    async def unlink_path(self, path: str) -> None:
        """There is no file-delete in the TrueNAS middleware, on any version.

        Discovered live against 26.0.0-BETA.3: filesystem.unlink / .remove /
        .rmdir / .move / .rename are all absent. The plugin exposes put, get,
        stat, mkdir, listdir, chown and setperm -- it is a permission/ACL and
        config-file surface, not a general file manager. ``pool.dataset.delete``
        exists but destroys a whole dataset, not a file.

        This method existed because an earlier version GUESSED filesystem.unlink
        from memory, and it failed on the first real appliance with "Method does
        not exist". It now says so up front rather than calling a phantom.
        """
        raise TrueNASAPIError(
            "TrueNAS middleware exposes no file-delete method; a backup file "
            "cannot be removed through this transport (verified on 26.0)"
        )

    async def mkdir_path(self, path: str) -> bool:
        """``filesystem.mkdir``, tolerating a directory that already exists.

        Backups are laid out under a date prefix, so the first write of each
        day creates a directory and every later one finds it there.
        """
        try:
            await self._call(
                WS_METHOD_FILESYSTEM_MKDIR,
                [{"path": path, "options": {"mode": "755", "raise_chmod_error": False}}],
            )
        except TrueNASAPIError as exc:
            if getattr(exc, "errname", "") == "EEXIST":
                return False
            raise
        return True

    async def download_blob(self, path: str) -> bytes:
        """Read a file back off the appliance via the ``/_download`` channel.

        The mirror of :meth:`upload_blob` and the reason it exists: a
        destination you cannot restore from is not a backup, it is a copy you
        find out is unusable on the worst possible day.

        Same two-channel shape as upload -- ``core.download`` creates the job
        and hands back a one-shot URL on the same TLS listener, which is then
        fetched over HTTPS. The WS socket cannot carry the bytes.
        """
        import httpx

        key = self._file_key()
        if key and any(c in key for c in ("\r", "\n", "\x00")):
            raise AdapterAuthenticationError("TrueNAS API key contains illegal control characters")

        job_id, url = await self._begin_download(path)
        # The appliance returns a relative, one-shot download path. Never send
        # the API key to a response-selected origin or downgrade it to HTTP.
        target = urlsplit(url)
        if (
            target.scheme
            or target.netloc
            or target.fragment
            or not target.path.startswith("/_download/")
            or "\\" in url
            or any(ord(char) < 33 or ord(char) == 127 for char in url)
        ):
            raise AdapterConnectionError("TrueNAS returned an unsafe download URL")

        tls_port = 443 if self.port in (80, 0) else self.port
        base = f"https://{url_host(self.host)}:{tls_port}"
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        try:
            async with build_async_client(
                base_url=base,
                verify=self._ssl_context(),
                trust_env=False,
                follow_redirects=False,
                timeout=UPLOAD_POST_TIMEOUT_SEC,
            ) as client:
                resp = await client.get(url, headers=headers)
                resp.raise_for_status()
                return resp.content
        except httpx.HTTPStatusError as exc:
            raise TrueNASAPIError(
                f"TrueNAS download rejected: {exc.response.status_code}",
                status_code=exc.response.status_code,
            ) from exc
        except httpx.HTTPError as exc:
            raise AdapterConnectionError(f"TrueNAS download failed: {exc}") from exc
        finally:
            # The job is transient; nothing to clean up, but the id is kept in
            # the log so a stuck download can be found on the appliance.
            logger.debug("TrueNAS download job %s for %s", job_id, path)

    async def _begin_download(self, path: str) -> tuple[int, str]:
        """Create the download job. Returns ``(job_id, one-shot url)``."""
        result = await self._call(
            "core.download", [WS_METHOD_FILESYSTEM_GET, [path], path.rsplit("/", 1)[-1]]
        )
        if not isinstance(result, list) or len(result) != 2:
            raise TrueNASAPIError(f"TrueNAS core.download returned {result!r}")
        job_id, url = result
        return int(job_id), str(url)

    # ------------------------------------------------------------------
    # Management writes — reached only through the staged dual gate
    # ------------------------------------------------------------------

    async def _call_with_legacy(self, method: str, legacy: str, params: list[Any]) -> Any:
        """Call ``method``, retrying under its pre-25.x name on METHOD_NOT_FOUND.

        The same shape ``list_snapshots`` already uses. Worth having for writes
        too: a build that answers reads under the modern names can still expose
        the write under the old one, and the failure mode without this is an
        operator's staged snapshot failing at apply time with a JSON-RPC error
        that names a method they have never heard of.
        """
        try:
            return await self._call(method, params)
        except TrueNASAPIError as exc:
            if getattr(exc, "status_code", 0) == _JSONRPC_METHOD_NOT_FOUND:
                return await self._call(legacy, params)
            raise

    async def delete_dataset(
        self, name: str, *, recursive: bool = True, force: bool = True
    ) -> bool:
        """``pool.dataset.delete`` -- destroys a dataset and (recursive) its data.

        This is how a backup is pruned: each backup is its own child dataset, so
        deleting the dataset reclaims its space. Verified live on 26.0: returns
        True immediately.

        Caller-supplied ``name`` is NOT trusted here -- ``pool.dataset.delete``
        on a pool root would destroy everything. The adapter validates the name
        against the configured base before this is ever reached, and this call
        is only wired to the backup data plane.
        """
        result = await self._call(
            WS_METHOD_DATASET_DELETE, [name, {"recursive": recursive, "force": force}]
        )
        return bool(result)

    async def create_dataset(self, name: str, *, comments: str | None = None) -> dict[str, Any]:
        """Create a filesystem dataset. ``name`` is pool-relative (``tank/backups``)."""
        spec: dict[str, Any] = {"name": name, "type": "FILESYSTEM"}
        if comments:
            spec["comments"] = comments
        row = await self._call(WS_METHOD_DATASET_CREATE, [spec])
        if not isinstance(row, dict):
            raise TrueNASAPIError(f"{WS_METHOD_DATASET_CREATE} returned {row!r}")
        return row

    async def create_snapshot(
        self, dataset: str, name: str, *, recursive: bool = False
    ) -> dict[str, Any]:
        """Take a snapshot of ``dataset``."""
        spec = {"dataset": dataset, "name": name, "recursive": recursive}
        row = await self._call_with_legacy(
            WS_METHOD_SNAPSHOT_CREATE, WS_METHOD_SNAPSHOT_CREATE_LEGACY, [spec]
        )
        if not isinstance(row, dict):
            raise TrueNASAPIError(f"{WS_METHOD_SNAPSHOT_CREATE} returned {row!r}")
        return row

    async def delete_snapshot(self, snapshot_id: str) -> bool:
        """Delete one snapshot by its full ``dataset@name`` id."""
        await self._call_with_legacy(
            WS_METHOD_SNAPSHOT_DELETE, WS_METHOD_SNAPSHOT_DELETE_LEGACY, [snapshot_id]
        )
        return True

    async def start_scrub(self, pool_name: str) -> int:
        """Start a scrub. Returns the job id.

        A scrub is a job, so this returns as soon as it is queued -- the
        dashboard already surfaces scrub state, which is where progress belongs.
        Waiting here would hold the apply request open for hours. No job id
        means no scrub started, and that is an error, not a success.

        TrueNAS refuses a scrub inside the job (one already runs on the pool, no such
        pool): the call answers a job id all the same, and the job fails at once. So the
        job is looked at for a moment (E264); one still running then is a scrub.
        """
        answer = await self._call(WS_METHOD_SCRUB, [pool_name, "START"])
        try:
            job_id = int(answer)
        except (TypeError, ValueError) as exc:
            raise TrueNASAPIError(
                f"{WS_METHOD_SCRUB} started no scrub on {pool_name}: it answered {answer!r}"
            ) from exc
        try:
            job = await self.job_wait(job_id, timeout=SCRUB_REFUSAL_WAIT_SEC)
        except Exception as exc:  # noqa: BLE001 - the scrub was sent; only its job is unread
            logger.debug("TrueNAS scrub job %s not settled: %s", job_id, exc)
            return job_id
        if str(job.get("state") or "").upper() != "SUCCESS":
            answered_as_refused()
            raise TrueNASAPIError(
                f"TrueNAS did not scrub {pool_name}: {job.get('error') or job.get('state')}",
                reason=str(job.get("error") or "the scrub did not start"),
            )
        return job_id

    async def unused_disks(self) -> list[dict[str, Any]]:
        """Disks in no imported pool: ``disk.details`` (24.10 and later; a list for
        ``{"type": "UNUSED"}`` on 25.10, a ``{"used", "unused"}`` object for BOTH),
        else ``disk.get_unused``. A row's ``exported_zpool`` names a pool the disk
        still holds."""
        try:
            result = await self._call(WS_METHOD_DISK_DETAILS, [{"type": "UNUSED"}])
        except TrueNASAPIError as exc:
            if getattr(exc, "status_code", 0) != _JSONRPC_METHOD_NOT_FOUND:
                raise
            result = await self._call(WS_METHOD_DISK_UNUSED_LEGACY, [])
        rows = result.get("unused", []) if isinstance(result, dict) else result
        return [row for row in rows or [] if isinstance(row, dict)]

    async def create_pool(self, name: str, topology: dict[str, Any]) -> int:
        """Start ``pool.create`` (a job). Returns the job id."""
        job_id = await self._call(WS_METHOD_POOL_CREATE, [{"name": name, "topology": topology}])
        try:
            return int(job_id)
        except (TypeError, ValueError) as exc:
            raise TrueNASAPIError(f"{WS_METHOD_POOL_CREATE} returned {job_id!r}") from exc


def _flatten_datasets(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Depth-first flatten of the dataset tree, deduped by ``id``.

    ``pool.dataset.query`` is inconsistent across builds: some return a
    pure tree (roots only, children nested), while 26.0 returns every
    dataset at top-level *and also* nests it under its parent's
    ``children`` — so a naive recursive flatten double-counts. We
    recurse to cover the tree shape, then dedupe by the unique dataset
    ``id`` (the full ZFS path) to cover the flat-with-redundant-children
    shape. ``children`` is stripped from each row (the parser ignores
    unknown keys, but carrying nested trees per row is wasteful).
    """
    out: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _walk(items: list[dict[str, Any]]) -> None:
        for node in items:
            if not isinstance(node, dict):
                continue
            children = node.get("children") or []
            key = str(node.get("id") or node.get("name") or "")
            if key and key not in seen:
                seen.add(key)
                out.append({k: v for k, v in node.items() if k != "children"})
            if isinstance(children, list) and children:
                _walk(children)

    _walk(nodes)
    return out
