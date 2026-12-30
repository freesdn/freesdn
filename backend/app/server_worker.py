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
"""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path
from typing import Any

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


class UvicornWorker(_UvicornWorker):
    """uvicorn's gunicorn worker, its request drain bounded."""

    CONFIG_KWARGS: dict[str, Any] = {
        **_UvicornWorker.CONFIG_KWARGS,
        "timeout_graceful_shutdown": REQUEST_DRAIN_SECONDS,
    }

    _since = 0.0

    def init_process(self) -> None:
        # In the worker's own process; the parent's call loads the application and serves.
        from app.core.metrics_workers import join_workers

        join_workers()
        self._since = time.monotonic()
        super().init_process()

    async def callback_notify(self) -> None:
        """uvicorn calls it every ``GUNICORN_TIMEOUT`` / 2 seconds."""
        await super().callback_notify()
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
        if share is None or held <= share:
            return
        self.log.warning(
            "This server process holds %d MB of the %d MB it may use, and is replaced. If this "
            "comes back every hour, raise API_MEM_LIMIT in your env file.",
            held // MIB,
            share // MIB,
        )
        os.kill(os.getpid(), signal.SIGTERM)
