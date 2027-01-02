# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The API's gunicorn worker: uvicorn's, with a bound on how long a stop waits for the
requests in flight, and on the memory of a process that is not replaced by its number of
requests.

Gunicorn's graceful timeout (``GUNICORN_GRACEFUL_TIMEOUT``) counts from when it asks a
worker to stop; uvicorn's worker waited for every request in flight before it ran the
application's teardown, without a bound, so a slow request left the teardown (and the
automation engine's last steps, an action's result among them) too little of it.
The requests get ``REQUEST_DRAIN_SECONDS``, the 30 s
gunicorn gave them before 27.01 (5 s cut short a manual automation run inline in its
request, whose results are written when its chain ends); uvicorn
then cancels what is left of them and runs the teardown.

gunicorn replaces a process after a number of requests, so that one that grows does not reach
the container's limit. With one process nobody answers for about 15 s then, every 1,000
requests: the pages of a Lite installation stood still (E1739). The entrypoint turns the
number off there, and such a process is replaced when its memory comes near the limit.

With more than one the others answer, if they are there: they share the requests evenly, so
they came to their number within seconds of each other, and nobody answered for up to 13 s
(E1897). One leaves at a time now, and only while all others serve.

What the application consists of (over a million objects) is set aside after the start:
Python's search for garbage went through all of it each time, and nobody got an answer for
half a second, more on a busy machine (E1898).

A WebSocket takes little of somebody who has not signed in, and nothing compressed: that
would be unpacked before anybody could look at its size (E1934). The limits of the web
server, and those per minute, are for requests only. The headers of a request have a limit
too (E1936).
"""

from __future__ import annotations

import contextlib
import errno
import gc
import logging
import os
import signal
import socket
import sys
import time
from pathlib import Path
from typing import Any

from gunicorn.arbiter import Arbiter
from uvicorn.server import Server as _Server
from uvicorn.workers import UvicornWorker as _UvicornWorker

#: How long a stop waits for the requests in flight before the application's teardown.
REQUEST_DRAIN_SECONDS = 30

MIB = 1024**2
MEMORY_LIMIT = Path("/sys/fs/cgroup/memory.max")
#: What the container needs beside its server processes, and each process: the sizes that
#: docker-entrypoint.sh warns about.
MEMORY_BESIDE = 150 * MIB
MEMORY_PER_PROCESS = 550 * MIB
#: A process that needs this much from its start on is not replaced again and again.
REPLACED_AFTER_SECONDS = 3600


def memory_share(limit: str, processes: int) -> int | None:
    """What one of ``processes`` may hold under the container's ``limit`` in bytes. ``None``
    without a limit, or with one too small for them: a share below what a process needs
    would replace it all the time."""
    if not limit.strip().isdigit():
        return None
    share = (int(limit) - MEMORY_BESIDE) // max(processes, 1)
    return share if share >= MEMORY_PER_PROCESS else None


def memory_held() -> int:
    """What this process holds now, in bytes."""
    resident = Path("/proc/self/statm").read_text(encoding="ascii").split()[1]
    return int(resident) * os.sysconf("SC_PAGE_SIZE")


class Turn:
    """Which of a container's server processes may leave to be replaced: one at a time, and
    only while all others serve. Said with addresses in the kernel (abstract sockets), which
    end with the process, however that ends."""

    def __init__(self, processes: int) -> None:
        self._others = processes - 1
        # By gunicorn's own process: two servers on one machine do not count each other.
        self._names = f"freesdn-server-{os.getppid()}-"
        self._serving: socket.socket | None = None
        self._leaving: socket.socket | None = None

    def _hold(self, name: str) -> socket.socket | None:
        """``None`` when somebody has the address; ``OSError`` when none is to be had."""
        held = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            held.bind(f"\0{self._names}{name}")
        except OSError as error:
            held.close()
            if error.errno == errno.EADDRINUSE:
                return None
            raise
        return held

    def serve(self) -> None:
        """This process answers requests from now on."""
        if self._serving is None:
            with contextlib.suppress(OSError):  # tried again at the next sign of life
                self._serving = self._hold(f"serves-{os.getpid()}")

    def take(self) -> bool:
        """Whether this process may leave now. It keeps the turn until it has ended; the next
        one gets it when the new process serves."""
        if self._leaving is None and self._others:
            try:
                self._leaving = self._hold("leaves")
            except OSError:  # no addresses here: better at once than never
                return True
            if self._leaving is None:
                return False
            try:
                known = Path("/proc/net/unix").read_text(encoding="utf-8", errors="replace")
            except OSError:  # a kernel that does not tell: without looking at the others
                return True
            mine = 1 if self._serving else 0
            if known.count(f"@{self._names}serves-") - mine < self._others:
                self._leaving.close()
                self._leaving = None
                return False
        return True


class Server(_Server):
    """uvicorn's server, which goes on after its number of requests until it is its turn."""

    turn: Turn
    #: uvicorn's own number, which ends the process at once. The one below counts.
    limit_max_requests = None

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets)
        gc.collect()
        gc.freeze()

    async def on_tick(self, counter: int) -> bool:
        if await super().on_tick(counter):
            return True
        number = self.config.limit_max_requests
        if number is None or self.server_state.total_requests < number or not self.turn.take():
            return False
        logging.getLogger("uvicorn.error").info(
            "This process is replaced after %d requests", number
        )
        return True


class UvicornWorker(_UvicornWorker):
    """uvicorn's gunicorn worker, its request drain bounded."""

    CONFIG_KWARGS: dict[str, Any] = {
        **_UvicornWorker.CONFIG_KWARGS,
        "timeout_graceful_shutdown": REQUEST_DRAIN_SECONDS,
        # By name: they are loaded in the server process, as the application is.
        "http": "app.core.server_protocols:HttpProtocol",
        "ws": "app.core.server_protocols:WebSocketProtocol",
        # What is counted is what is read. The messages are small, and the pictures of a
        # camera are compressed already.
        "ws_per_message_deflate": False,
    }

    _since = 0.0

    def init_process(self) -> None:
        # In the worker's own process; the parent's call loads the application and serves.
        from app.core.metrics_workers import join_workers

        join_workers()
        self._since = time.monotonic()
        self._turn = Turn(self.cfg.workers)
        super().init_process()

    async def _serve(self) -> None:
        # uvicorn's own, with the server above.
        self.config.app = self.wsgi
        server = Server(config=self.config)
        server.turn = self._turn
        self._install_sigquit_handler()
        await server.serve(sockets=self.sockets)
        if not server.started:
            sys.exit(Arbiter.WORKER_BOOT_ERROR)

    async def callback_notify(self) -> None:
        """uvicorn calls it when the server has started, and every ``GUNICORN_TIMEOUT`` / 2
        seconds after that."""
        await super().callback_notify()
        self._turn.serve()
        self.end_when_too_large()

    def end_when_too_large(self) -> None:
        """Ask for the stop that gunicorn asks for: the requests in flight are answered,
        and gunicorn starts the next process."""
        if self.cfg.max_requests or time.monotonic() - self._since < REPLACED_AFTER_SECONDS:
            return
        try:
            share = memory_share(MEMORY_LIMIT.read_text(encoding="ascii"), self.cfg.workers)
            held = memory_held()
        except OSError:
            return
        if share is None or held <= share or not self._turn.take():
            return
        self.log.warning(
            "This server process holds %d MB of the %d MB it may use, and is replaced. If this "
            "comes back every hour, raise API_MEM_LIMIT in your env file.",
            held // MIB,
            share // MIB,
        )
        os.kill(os.getpid(), signal.SIGTERM)
