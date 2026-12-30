# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1739: with one server process nobody answers while it is replaced, so it is replaced for
the memory it holds and not after a number of requests. Real gunicorn, as the image starts it."""

import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

APP = """
import asyncio, os
from pathlib import Path
from fastapi import FastAPI
import app.server_worker as worker

worker.MEMORY_LIMIT = Path(__file__).with_name("memory.max")
worker.REPLACED_AFTER_SECONDS = float(os.environ["REPLACED_AFTER"])
app = FastAPI()
held = []

@app.get("/pid")
async def pid():
    return os.getpid()

@app.get("/grow")
async def grow(mb: int, seconds: float = 0):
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

    def _start(*more: str, replaced_after: float = 0) -> Get:
        (tmp_path / "one_process.py").write_text(APP, encoding="utf-8")
        (tmp_path / "memory.max").write_text(f"{768 * MIB}\n", encoding="utf-8")
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{free.getsockname()[1]}"
        path = os.pathsep.join([str(tmp_path), str(Path(__file__).resolve().parents[2])])
        servers.append(
            subprocess.Popen(
                [sys.executable, "-m", "gunicorn", "one_process:app", "--workers", "1"]
                + ["-b", address, "-k", "app.server_worker.UvicornWorker", "--timeout", "6"]
                + ["--graceful-timeout", "20", "--no-control-socket", *more],
                env={**os.environ, "PYTHONPATH": path, "REPLACED_AFTER": str(replaced_after)},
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


def test_a_process_near_the_limit_is_replaced_and_answers_what_it_has(start: Start) -> None:
    get = start()
    first = _pid(get)
    with ThreadPoolExecutor(1) as pool:
        slow = pool.submit(get, "/grow?mb=640&seconds=4")
        second = _pid(get, but=first)
        answered = slow.result()
    assert (answered.status_code, answered.json()) == (200, first)
    assert second is not None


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
