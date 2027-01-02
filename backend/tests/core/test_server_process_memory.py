# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1739: with one server process nobody answers while it is replaced, so it is replaced for
the memory it holds and not after a number of requests. E1897: with more than one, they leave
one after the other. Real gunicorn, as the image starts it."""

import asyncio
import contextlib
import errno
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from app.server_worker import Turn, UvicornWorker

APP = """
import asyncio, gc, os
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
import app.server_worker as worker

worker.MEMORY_LIMIT = Path(__file__).with_name("memory.max")
worker.MEMORY_PER_PROCESS = min(worker.MEMORY_PER_PROCESS, int(os.environ["SHARE"]))
worker.REPLACED_AFTER_SECONDS = float(os.environ["REPLACED_AFTER"])
@asynccontextmanager
async def lifespan(_app):
    await asyncio.sleep(float(os.environ["START_SECONDS"]))
    yield


app = FastAPI(lifespan=lifespan)
held = []

@app.get("/pid")
async def pid():
    return os.getpid()

@app.get("/set-aside")
async def set_aside():
    return [gc.get_freeze_count(), len(gc.get_objects())]

@app.get("/grow")
async def grow(mb: int, seconds: float = 0):
    if not held:
        held.append(bytearray(os.urandom(1024)) * 1024 * mb)
    await asyncio.sleep(seconds)
    return os.getpid()
"""
MIB = 1024**2

Get = Callable[[str], httpx.Response]
Start = Callable[..., Get]


@pytest.fixture
def start(tmp_path: Path) -> Iterator[Start]:
    """An API of one process that looks at its memory every 3 seconds. As shipped, gunicorn's
    timeout is longer than a stop may take: it would end the process in the middle of it."""
    servers: list[subprocess.Popen[bytes]] = []

    def _start(
        *more: str,
        replaced_after: float = 0,
        processes: int = 1,
        start_seconds: float = 0,
        share: int = 618,
    ) -> Get:
        (tmp_path / "one_process.py").write_text(APP, encoding="utf-8")
        limit = (150 + share * processes) * MIB
        (tmp_path / "memory.max").write_text(f"{limit}\n", encoding="utf-8")
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{free.getsockname()[1]}"
        path = os.pathsep.join([str(tmp_path), str(Path(__file__).resolve().parents[2])])
        servers.append(
            subprocess.Popen(
                [sys.executable, "-m", "gunicorn", "one_process:app"]
                + ["--workers", str(processes), "-b", address, "--timeout", "6"]
                + ["-k", "app.server_worker.UvicornWorker"]
                + ["--graceful-timeout", "20", "--no-control-socket", *more],
                env={
                    **os.environ,
                    "PYTHONPATH": path,
                    "REPLACED_AFTER": str(replaced_after),
                    "START_SECONDS": str(start_seconds),
                    "SHARE": str(share * MIB),
                },
            )
        )
        return lambda route: httpx.get(f"http://{address}{route}", timeout=20)

    yield _start
    for server in servers:
        server.terminate()
        server.wait(30)


def _pid(get: Get, but: int | None = None, within: float = 60) -> int | None:
    """The process that answers, as soon as it is another one than ``but``."""
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        try:
            found = int(get("/pid").json())
            if found != but:
                return found
        except httpx.TransportError:  # not up yet
            pass
        time.sleep(0.2)
    return None


def _both(get: Get) -> set[int | None]:
    """The two processes, once both answer: on a busy machine one starts seconds later."""
    found = {_pid(get)}
    deadline = time.monotonic() + 30
    while len(found) < 2 and time.monotonic() < deadline:
        time.sleep(0.05)
        found.add(_pid(get))
    return found


def test_a_process_near_the_limit_is_replaced_and_answers_what_it_has(start: Start) -> None:
    get = start()
    first = _pid(get)
    with ThreadPoolExecutor(1) as pool:
        slow = pool.submit(get, "/grow?mb=640&seconds=4")
        second = _pid(get, but=first)
        answered = slow.result()
    assert (answered.status_code, answered.json()) == (200, first)
    assert second is not None


def test_what_a_process_consists_of_is_not_searched_for_garbage(start: Start) -> None:
    """E1898: over a million objects, half a second each time without an answer."""
    get = start()
    _pid(get)
    aside, searched = get("/set-aside").json()
    assert aside > 20_000
    assert searched < aside / 4


def test_a_process_with_room_goes_on(start: Start) -> None:
    get = start()
    first = _pid(get)
    assert get("/grow?mb=300").json() == first
    assert _pid(get, but=first, within=8) is None


def test_one_that_was_just_started_is_not_replaced_again(start: Start) -> None:
    """What needs that much from the start on would be replaced every minute."""
    get = start(replaced_after=3600)
    first = _pid(get)
    assert get("/grow?mb=640").json() == first
    assert _pid(get, but=first, within=8) is None


def test_with_a_number_of_requests_the_number_counts(start: Start) -> None:
    get = start("--max-requests", "1000")
    first = _pid(get)
    assert get("/grow?mb=640").json() == first
    assert _pid(get, but=first, within=8) is None
def test_two_processes_are_replaced_one_after_the_other(start: Start) -> None:
    """E1897: they share the requests evenly, so both came to their number at the same time,
    and nobody answered until a new one had started. Here that takes 4 seconds."""
    get = start("--max-requests", "150", processes=2, start_seconds=4)
    first = _both(get)
    longest, seen, deadline = 0.0, set(first), time.monotonic() + 45

    def ask() -> None:
        nonlocal longest
        while time.monotonic() < deadline and len(seen - first) < 2:
            began = time.monotonic()
            seen.add(int(get("/pid").json()))
            longest = max(longest, time.monotonic() - began)

    with ThreadPoolExecutor(4) as pool:
        for asked in [pool.submit(ask) for _ in range(4)]:
            asked.result()
    assert len(first) == 2
    assert len(seen - first) >= 2  # both were replaced
    assert longest < 2


@pytest.mark.parametrize("before", [0, 2])
async def test_a_request_that_was_not_read_yet_is_answered_by_the_process_that_leaves(
    before: int,
) -> None:
    """The connection was accepted, and the process left before it read the request: it was
    closed with the request in it (E1938). A web server uses its connections again, and lost
    the request of one that had been answered before too (E1942)."""

    async def app(_scope: Any, _receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"here"})

    listening = socket.create_server(("127.0.0.1", 0))
    config = uvicorn.Config(app, lifespan="off", log_config=None, **UvicornWorker.CONFIG_KWARGS)
    server = uvicorn.Server(config)
    server.capture_signals = contextlib.nullcontext  # type: ignore[method-assign]
    async with asyncio.timeout(20):
        running = asyncio.create_task(server.serve(sockets=[listening]))
        while not server.started:
            await asyncio.sleep(0.02)
        address = listening.getsockname()
        reader, writer = await asyncio.open_connection(*address)
        unused, silent = await asyncio.open_connection(*address)
        while len(server.server_state.connections) < 2:
            await asyncio.sleep(0.02)
        for _again in range(before):
            for ask, answer in ((writer, reader), (silent, unused)):
                ask.write(b"GET / HTTP/1.1\r\nhost: here\r\n\r\n")
                assert b"close" not in await answer.readuntil(b"here\r\n0\r\n\r\n")
        server.should_exit = True
        while server.servers[0].is_serving():
            await asyncio.sleep(0)
        writer.write(b"GET / HTTP/1.1\r\nhost: here\r\n\r\n")
        last = await reader.read()
        assert b"connection: close" in last and last.endswith(b"here\r\n0\r\n\r\n")
        assert await unused.read() == b""  # one that asks for nothing is not waited for
        await running
        for end in (writer, silent):
            end.close()


def test_two_processes_near_the_limit_do_not_leave_together(start: Start) -> None:
    get = start(processes=2, start_seconds=4, share=300)
    first = _both(get)
    grown: set[int] = set()
    deadline = time.monotonic() + 45
    while grown != first and time.monotonic() < deadline:
        grown.add(int(get("/grow?mb=300").json()))
    longest, last = 0.0, set(first)
    while not last.isdisjoint(first) and time.monotonic() < deadline:
        began = time.monotonic()
        last = {_pid(get) for _ in range(10)}
        longest = max(longest, time.monotonic() - began)
    assert last.isdisjoint(first)  # both were replaced
    assert longest < 3

@pytest.mark.parametrize("why", [errno.EACCES, errno.EMFILE])
def test_a_process_leaves_where_there_are_no_addresses_for_the_turn(
    monkeypatch: pytest.MonkeyPatch, why: int
) -> None:
    """A strict security profile, or no file left to open. Every error was "somebody has it"
    before, so no process was ever replaced."""

    def refused(*_args: object) -> socket.socket:
        raise OSError(why, os.strerror(why))

    turn = Turn(2)
    monkeypatch.setattr("app.server_worker.socket.socket", refused)

    turn.serve()

    assert turn.take() is True


def test_the_turn_of_another_process_is_waited_for() -> None:
    first, second = Turn(2), Turn(2)
    first._leaving = first._hold("leaves")
    try:
        assert first._leaving is not None
        assert second.take() is False
    finally:
        first._leaving.close()  # type: ignore[union-attr]
