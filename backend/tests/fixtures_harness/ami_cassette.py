# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Record-or-replay for Asterisk's manager interface (AMI) over TCP (FreePBX).

AMI is a text protocol on a plain TCP socket (port 5038): blocks of ``Key: Value``
lines, each ended by a blank line. The HTTP cassette (``use_cassette``) cannot see it,
so this does for the FreePBX AMI client what ``ws_cassette`` does for TrueNAS: it
replaces the connection the client opens (``ami_client.open_checked_connection``).

- Record (``FREESDN_RECORD_FIXTURES=1``, ``FREESDN_CASSETTE_DIR`` off the repo): the real
  connection is wrapped; the greeting and every message in both directions are stored in
  the order they passed. The client's random ActionIDs become ``A1``, ``A2``...; the
  Login ``Secret`` and every secret-named field become REDACTED and the recording's own
  login values are scrubbed wherever they turn up. Keepalive ``Ping`` actions and their
  answers are left out: their timing is not the scenario's.
- Replay: the client gets an in-memory connection. Each action it sends must equal the
  next recorded one (``ActionID``, ``Username`` and ``Secret`` aside), or the test fails:
  a write cassette proves the adapter still sends what the PBX accepted. Then the
  messages the PBX sent after that action, up to the next recorded one, are delivered
  with the client's own ActionIDs. A ``Ping`` is answered locally. A recorded action the
  scenario never sent (``Logoff`` aside) fails when the cassette closes. A missing
  cassette skips the test.

Usage::

    with use_ami_cassette("freepbx/ami_reads"):
        pbx = FreePBXAdapter(host=..., username=..., password=..., read_only=False)
        await pbx.ami.connect()
        calls = await pbx.get_active_calls()
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tests.fixtures_harness import (
    _DIR_ENV,
    _RECORD_ENV,
    IN_REPO_CASSETTE_DIR,
    REDACTED,
    CassetteNotReplaced,
    _login_values,
    external_cassette_dir,
    is_secret_name,
    recording_enabled,
    scrub_login,
)

AMI_CASSETTE_FORMAT = 1
_END = "\r\n\r\n"
# Left out of the replay comparison: random per run, or the login (a replay logs in as
# "replay").
_UNCOMPARED = frozenset({"actionid", "username", "secret"})

Pairs = list[list[str]]


def parse(block: str) -> Pairs:
    """One AMI message as ``[key, value]`` pairs, in order (keys may repeat)."""
    pairs: Pairs = []
    for line in block.split("\r\n"):
        if not line:
            continue
        key, sep, value = line.partition(":")
        if sep:
            pairs.append([key.strip(), value[1:] if value.startswith(" ") else value])
        else:
            pairs.append(["", line])
    return pairs


def render(pairs: Pairs) -> str:
    return "".join(f"{k}: {v}\r\n" if k else f"{v}\r\n" for k, v in pairs) + "\r\n"


def _value(pairs: Pairs, key: str) -> str | None:
    return next((v for k, v in pairs if k.lower() == key), None)


def _sanitized(pairs: Pairs) -> Pairs:
    logins = _login_values()
    out: Pairs = []
    for key, value in pairs:
        if is_secret_name(key) and value:
            value = REDACTED
        out.append([key, scrub_login(value, logins)])
    return out


def _compared(pairs: Pairs) -> Pairs:
    return [
        [k, REDACTED if is_secret_name(k) and v else v]
        for k, v in pairs
        if k.lower() not in _UNCOMPARED
    ]


class _Blocks:
    """Splits a byte stream into AMI message blocks."""

    def __init__(self) -> None:
        self._buffer = ""

    def feed(self, data: bytes) -> list[str]:
        self._buffer += data.decode("utf-8", errors="replace")
        blocks = []
        while _END in self._buffer:
            block, self._buffer = self._buffer.split(_END, 1)
            if block.strip():
                blocks.append(block)
        return blocks


def _answered(greeting: str, messages: list[dict[str, Pairs]]) -> int:
    """How many answers said ``Response: Success``; none without a greeting (the
    recording never reached an AMI)."""
    if not greeting:
        return 0
    return sum(
        1
        for m in messages
        if "recv" in m and (_value(m["recv"], "response") or "").lower() == "success"
    )


class AmiCassette:
    """A recorded AMI conversation on disk: the greeting, then messages both ways."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.greeting = ""
        self.messages: list[dict[str, Pairs]] = []
        ext = external_cassette_dir()
        self.save_path = (ext or IN_REPO_CASSETTE_DIR) / f"{name}.json"
        candidates = [p / f"{name}.json" for p in (ext, IN_REPO_CASSETTE_DIR) if p is not None]
        self.load_path: Path | None = next((p for p in candidates if p.exists()), None)

    def load(self) -> None:
        if self.load_path is None:
            raise FileNotFoundError(self.name)
        data = json.loads(self.load_path.read_text(encoding="utf-8"))
        self.greeting = data["greeting"]
        self.messages = data["messages"]

    def save(self) -> None:
        # As the HTTP cassettes: a recording that never reached an AMI, or got no
        # successful answer, does not replace one that did (2026-12-09).
        if self.save_path.exists() and not _answered(self.greeting, self.messages):
            try:
                old = json.loads(self.save_path.read_text(encoding="utf-8"))
                kept = _answered(old.get("greeting", ""), old.get("messages", []))
            except (OSError, ValueError, AttributeError):
                kept = 0
            if kept:
                raise CassetteNotReplaced(
                    f"AMI recording '{self.name}' got no successful answer, so the "
                    f"cassette on disk ({kept} successful answers) was kept. Check that the "
                    "recording points at the right PBX."
                )
        self.save_path.parent.mkdir(parents=True, exist_ok=True)
        meta = {
            "format": AMI_CASSETTE_FORMAT,
            "transport": "asterisk-ami",
            "recorded_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sanitized": True,
            "login_scrubbed": True,
        }
        body = {"meta": meta, "greeting": self.greeting, "messages": self.messages}
        self.save_path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")


class _Recorder:
    """Stores what passes through the real connection (see the module doc)."""

    def __init__(self, cassette: AmiCassette) -> None:
        self._cassette = cassette
        self._sent, self._received = _Blocks(), _Blocks()
        self._ids: dict[str, str] = {}
        self._pings: set[str] = set()

    def greeting(self, line: bytes) -> None:
        self._cassette.greeting = line.decode("utf-8", errors="replace").strip()

    def client(self, data: bytes) -> None:
        for block in self._sent.feed(data):
            pairs = parse(block)
            action_id = _value(pairs, "actionid")
            if (_value(pairs, "action") or "").lower() == "ping":
                self._pings.add(action_id or "")
                continue
            if action_id is not None:
                self._ids.setdefault(action_id, f"A{len(self._ids) + 1}")
            self._cassette.messages.append({"send": _sanitized(self._renamed(pairs))})

    def server(self, data: bytes) -> None:
        for block in self._received.feed(data):
            pairs = parse(block)
            if _value(pairs, "actionid") in self._pings:
                continue
            self._cassette.messages.append({"recv": _sanitized(self._renamed(pairs))})

    def _renamed(self, pairs: Pairs) -> Pairs:
        return [[k, self._ids.get(v, v) if k.lower() == "actionid" else v] for k, v in pairs]


class _RecordingReader:
    def __init__(self, reader: Any, recorder: _Recorder) -> None:
        self._reader, self._recorder = reader, recorder

    async def readline(self) -> bytes:
        line: bytes = await self._reader.readline()
        self._recorder.greeting(line)
        return line

    async def read(self, n: int = -1) -> bytes:
        data: bytes = await self._reader.read(n)
        self._recorder.server(data)
        return data


class _RecordingWriter:
    def __init__(self, writer: Any, recorder: _Recorder) -> None:
        self._writer, self._recorder = writer, recorder

    def write(self, data: bytes) -> None:
        self._recorder.client(data)
        self._writer.write(data)

    async def drain(self) -> None:
        await self._writer.drain()

    def close(self) -> None:
        self._writer.close()

    async def wait_closed(self) -> None:
        await self._writer.wait_closed()


class _Player:
    """Answers the client from the cassette (see the module doc)."""

    def __init__(self, cassette: AmiCassette) -> None:
        self._cassette = cassette
        self._messages = cassette.messages
        self._cursor = 0
        self._ids: dict[str, str] = {}
        self._sent = _Blocks()
        self._chunks: asyncio.Queue[bytes] = asyncio.Queue()
        self.errors: list[str] = []
        self._deliver()  # whatever the PBX sent before the first action

    # The client's side of the connection.
    async def readline(self) -> bytes:
        return (self._cassette.greeting + "\r\n").encode()

    async def read(self, n: int = -1) -> bytes:
        return await self._chunks.get()

    def write(self, data: bytes) -> None:
        for block in self._sent.feed(data):
            self._answer(parse(block))

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self._chunks.put_nowait(b"")

    async def wait_closed(self) -> None:
        return None

    def _answer(self, pairs: Pairs) -> None:
        action_id = _value(pairs, "actionid") or ""
        if (_value(pairs, "action") or "").lower() == "ping":
            self._chunks.put_nowait(
                render(
                    [["Response", "Success"], ["ActionID", action_id], ["Ping", "Pong"]]
                ).encode()
            )
            return
        recorded = self._messages[self._cursor] if self._cursor < len(self._messages) else None
        if recorded is None or "send" not in recorded:
            self._fail(
                f"the client sent {_value(pairs, 'action')!r}, which the recording "
                "does not have at this point"
            )
            return
        want = recorded["send"]
        if _compared(want) != _compared(pairs):
            self._fail(
                f"{_value(pairs, 'action')!r} differs from the recording: sent "
                f"{_compared(pairs)}, recorded {_compared(want)}"
            )
            return
        recorded_id = _value(want, "actionid")
        if recorded_id is not None:
            self._ids[recorded_id] = action_id
        self._cursor += 1
        self._deliver()

    def _deliver(self) -> None:
        out = []
        while self._cursor < len(self._messages) and "recv" in self._messages[self._cursor]:
            pairs = self._messages[self._cursor]["recv"]
            out.append(
                render(
                    [[k, self._ids.get(v, v) if k.lower() == "actionid" else v] for k, v in pairs]
                )
            )
            self._cursor += 1
        if out:
            self._chunks.put_nowait("".join(out).encode())

    def _fail(self, why: str) -> None:
        message = (
            f"AMI cassette '{self._cassette.name}': {why}. The adapter no longer sends "
            f"what the PBX accepted; re-record against the lab PBX ({_RECORD_ENV}=1)."
        )
        self.errors.append(message)
        raise AssertionError(message)

    def unsent(self) -> list[str]:
        return [
            str(_value(m["send"], "action"))
            for m in self._messages[self._cursor :]
            if "send" in m and (_value(m["send"], "action") or "").lower() != "logoff"
        ]


@contextmanager
def use_ami_cassette(name: str) -> Iterator[AmiCassette]:
    """Record or replay the FreePBX AMI client's conversation (see the module doc)."""
    from app.adapters.freepbx import ami_client

    cassette = AmiCassette(name)
    record = recording_enabled()
    real_open = ami_client.open_checked_connection
    players: list[_Player] = []
    if record:
        if external_cassette_dir() is None:
            raise RuntimeError(
                f"Recording requires {_DIR_ENV} set to a folder OUTSIDE the repo: "
                "real-device cassettes hold lab details."
            )

        async def _open(host: str, port: int, **kwargs: Any) -> tuple[Any, Any]:
            reader, writer = await real_open(host, port, **kwargs)
            recorder = _Recorder(cassette)
            return _RecordingReader(reader, recorder), _RecordingWriter(writer, recorder)

    else:
        try:
            cassette.load()
        except FileNotFoundError:
            import pytest

            pytest.skip(
                f"no AMI cassette '{name}': set {_DIR_ENV} to your recordings folder, "
                f"or record with {_RECORD_ENV}=1 (in your lab)."
            )

        async def _open(host: str, port: int, **kwargs: Any) -> tuple[Any, Any]:
            if players:
                raise AssertionError(f"AMI cassette '{name}' holds one connection")
            player = _Player(cassette)
            players.append(player)
            return player, player

    ami_client.open_checked_connection = _open  # type: ignore[assignment]
    try:
        yield cassette
    finally:
        ami_client.open_checked_connection = real_open
        if record:
            cassette.save()
    for player in players:
        assert not player.errors, player.errors[0]
        unsent = player.unsent()
        assert not unsent, (
            f"AMI cassette '{name}': the recording has actions the scenario no longer "
            f"sends: {unsent}"
        )
