# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Record-or-replay for JSON-RPC over a WebSocket (TrueNAS 25.04 and later).

TrueNAS 25.04+ answers only JSON-RPC 2.0 over ``wss://<host>/api/current``, which the
HTTP cassette (``use_cassette``) cannot see: it injects an httpx transport. This does the
same for the TrueNAS WebSocket client, one level down:

- Record (``FREESDN_RECORD_FIXTURES=1``, ``FREESDN_CASSETTE_DIR`` off the repo): the real
  socket is wrapped; each request frame (method and params) is stored with the reply that
  carries its id. Event frames (no matching id) reach the client but are not stored.
  Sanitized as HTTP cassettes are: secret-named fields (the login frame's ``api_key`` or
  ``password``) become REDACTED, and the recording's own login values are scrubbed
  wherever they turn up (name lab objects ``fsdn-...``).
- Replay: the client gets a fake socket. Each request is answered with the next unused
  recorded exchange for the same method, preferring one whose params match; then the
  params are compared as data (sanitized the same way, ``username`` and the keys in
  ``ignore_param_keys`` left out) and a difference fails, as a write cassette must prove
  the adapter still sends what the device accepted. A request the recording does not
  cover fails. A missing cassette skips the test.

Usage::

    with use_ws_cassette("truenas/reads"):
        async with await cassette_adapter("truenas", host="truenas.invalid", ...) as a:
            pools = await a.get_pools()

HTTP calls the same code makes (TrueNAS file transfer) still need ``use_cassette``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tests.fixtures_harness import (
    _ALWAYS_IGNORED,
    _DIR_ENV,
    _RECORD_ENV,
    IN_REPO_CASSETTE_DIR,
    REDACTED,
    CassetteNotReplaced,
    _first_difference,
    _login_values,
    external_cassette_dir,
    is_secret_name,
    recording_enabled,
    sanitize_data,
    scrub_login,
)

WS_CASSETTE_FORMAT = 1
_REPLAY_ADDRESS = "192.0.2.10"  # TEST-NET-1: a replay never resolves the host


_QUERY_PAIR_RE = re.compile(r"([?&])([^=&#\s]+)=([^&#\s]+)")


def _scrub_url_queries(value: Any) -> Any:
    """Secret-named query values in URL strings (``core.download`` answers a one-shot
    ``/_download/<job>?auth_token=...``) become REDACTED; ``sanitize_data`` sees only
    field names, not a URL inside a value."""
    if isinstance(value, dict):
        return {k: _scrub_url_queries(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_url_queries(v) for v in value]
    if isinstance(value, str) and "?" in value:
        return _QUERY_PAIR_RE.sub(
            lambda m: (
                f"{m.group(1)}{m.group(2)}={REDACTED}" if is_secret_name(m.group(2)) else m.group(0)
            ),
            value,
        )
    return value


def _stored(value: Any, ignore: frozenset[str] = frozenset()) -> Any:
    """What a cassette keeps of a value, and what a replay compares."""
    return _scrub_url_queries(scrub_login(sanitize_data(value, ignore), _login_values()))


def _answered(exchanges: list[dict[str, Any]]) -> int:
    """How many JSON-RPC calls got a result rather than an error."""
    return sum(
        1
        for ex in exchanges
        if isinstance(ex.get("reply"), dict)
        and "result" in ex["reply"]
        and not ex["reply"].get("error")
    )


class WsCassette:
    """A recorded list of JSON-RPC (request -> reply) exchanges on disk."""

    def __init__(self, name: str, *, ignore_param_keys: Iterable[str] = ()) -> None:
        self.name = name
        self.exchanges: list[dict[str, Any]] = []
        self.ignore = frozenset(ignore_param_keys) | _ALWAYS_IGNORED
        self._used: set[int] = set()
        ext = external_cassette_dir()
        self.save_path = (ext or IN_REPO_CASSETTE_DIR) / f"{name}.json"
        candidates = [p / f"{name}.json" for p in (ext, IN_REPO_CASSETTE_DIR) if p is not None]
        self.load_path: Path | None = next((p for p in candidates if p.exists()), None)

    def load(self) -> None:
        if self.load_path is None:
            raise FileNotFoundError(self.name)
        data = json.loads(self.load_path.read_text(encoding="utf-8"))
        self.exchanges = data.get("exchanges", [])
        self._used = set()

    def save(self) -> None:
        # As the HTTP cassettes: a recording that got no result (it never reached the
        # box, or every call failed) does not replace one that did (2026-12-09).
        if self.save_path.exists() and not _answered(self.exchanges):
            try:
                old = json.loads(self.save_path.read_text(encoding="utf-8"))
                kept = _answered(old.get("exchanges", []))
            except (OSError, ValueError, AttributeError):
                kept = 0
            if kept:
                raise CassetteNotReplaced(
                    f"WebSocket recording '{self.name}' got no result in "
                    f"{len(self.exchanges)} calls, so the cassette on disk ({kept} results) "
                    "was kept. Check that the recording points at the right device."
                )
        self.save_path.parent.mkdir(parents=True, exist_ok=True)
        meta = {
            "format": WS_CASSETTE_FORMAT,
            "transport": "jsonrpc-websocket",
            "recorded_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sanitized": True,
            "login_scrubbed": True,
        }
        self.save_path.write_text(
            json.dumps({"meta": meta, "exchanges": self.exchanges}, indent=2) + "\n",
            encoding="utf-8",
        )

    def record(self, method: str, params: Any, reply: dict[str, Any]) -> None:
        kept = {k: v for k, v in reply.items() if k not in ("id", "jsonrpc")}
        self.exchanges.append({"method": method, "params": _stored(params), "reply": _stored(kept)})

    def answer(self, method: str, params: Any) -> dict[str, Any]:
        want = _stored(params, self.ignore)
        candidates = [
            i
            for i, ex in enumerate(self.exchanges)
            if i not in self._used and ex["method"] == method
        ]
        if not candidates:
            raise AssertionError(
                f"WS cassette '{self.name}' has no recorded call for {method} (used "
                f"{len(self._used)}/{len(self.exchanges)}). The adapter made a call the "
                f"recording does not cover; re-record against the device ({_RECORD_ENV}=1)."
            )
        chosen = next(
            (
                i
                for i in candidates
                if sanitize_data(self.exchanges[i]["params"], self.ignore) == want
            ),
            candidates[0],
        )
        recorded = sanitize_data(self.exchanges[chosen]["params"], self.ignore)
        if recorded != want:
            raise AssertionError(
                f"WS cassette '{self.name}': {method} params differ from the recording at "
                f"{_first_difference(recorded, want)}. The adapter no longer sends what the "
                "device accepted; re-record, or name a volatile key in ignore_param_keys."
            )
        self._used.add(chosen)
        return self.exchanges[chosen]["reply"]


class _ReplaySocket:
    """Stands in for a connected ``websockets`` client socket."""

    def __init__(self, cassette: WsCassette) -> None:
        self._cassette = cassette
        self._pending: list[str] = []

    async def send(self, raw: str) -> None:
        msg = json.loads(raw)
        reply = self._cassette.answer(msg["method"], msg.get("params", []))
        self._pending.append(json.dumps({"jsonrpc": "2.0", "id": msg["id"], **reply}))

    async def recv(self) -> str:
        if not self._pending:
            raise AssertionError(f"WS cassette '{self._cassette.name}': recv with nothing sent")
        return self._pending.pop(0)

    async def close(self) -> None:
        return None


class _RecordingSocket:
    """Wraps the real socket; stores each request with the reply that carries its id."""

    def __init__(self, sock: Any, cassette: WsCassette) -> None:
        self._sock = sock
        self._cassette = cassette
        self._open: dict[Any, tuple[str, Any]] = {}

    async def send(self, raw: str) -> None:
        msg = json.loads(raw)
        self._open[msg.get("id")] = (msg["method"], msg.get("params", []))
        await self._sock.send(raw)

    async def recv(self) -> Any:
        raw = await self._sock.recv()
        try:
            msg = json.loads(raw)
        except (TypeError, ValueError):
            return raw
        if isinstance(msg, dict) and msg.get("id") in self._open:
            method, params = self._open.pop(msg["id"])
            self._cassette.record(method, params, msg)
        return raw

    async def close(self) -> None:
        await self._sock.close()


@contextmanager
def use_ws_cassette(name: str, *, ignore_param_keys: Iterable[str] = ()) -> Iterator[WsCassette]:
    """Record or replay the TrueNAS WebSocket client's JSON-RPC calls (see module doc)."""
    from app.adapters.truenas import ws_client

    cassette = WsCassette(name, ignore_param_keys=ignore_param_keys)
    record = recording_enabled()
    real_connect = ws_client._NoRedirectConnect
    real_addresses = ws_client.checked_addresses
    real_poll = ws_client.JOB_POLL_INTERVAL_SEC
    if record:
        if external_cassette_dir() is None:
            raise RuntimeError(
                f"Recording requires {_DIR_ENV} set to a folder OUTSIDE the repo: "
                "real-device cassettes hold lab fingerprints."
            )

        async def _connect(*args: Any, **kwargs: Any) -> Any:
            return _RecordingSocket(await real_connect(*args, **kwargs), cassette)

    else:
        try:
            cassette.load()
        except FileNotFoundError:
            import pytest

            pytest.skip(
                f"no WS cassette '{name}': set {_DIR_ENV} to your recordings folder, "
                f"or record with {_RECORD_ENV}=1 (in your lab)."
            )

        async def _connect(*_args: Any, **_kwargs: Any) -> Any:
            return _ReplaySocket(cassette)

        async def _addresses(*_args: Any, **_kwargs: Any) -> list[str]:
            return [_REPLAY_ADDRESS]

        ws_client.checked_addresses = _addresses  # type: ignore[assignment]
        # A job is polled as often as the recording polled it; no need to wait.
        ws_client.JOB_POLL_INTERVAL_SEC = 0.0

    ws_client._NoRedirectConnect = _connect  # type: ignore[assignment,misc]
    try:
        yield cassette
    finally:
        ws_client._NoRedirectConnect = real_connect  # type: ignore[misc]
        ws_client.checked_addresses = real_addresses  # type: ignore[assignment]
        ws_client.JOB_POLL_INTERVAL_SEC = real_poll
        if record:
            cassette.save()
