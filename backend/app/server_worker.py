# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The API's gunicorn worker: uvicorn's, with a bound on how long a stop waits for the
requests in flight.

Gunicorn's graceful timeout (``GUNICORN_GRACEFUL_TIMEOUT``) counts from when it asks a
worker to stop; uvicorn's worker waited for every request in flight before it ran the
application's teardown, without a bound, so a slow request left the teardown (and the
automation engine's last steps, an action's result among them) too little of it.
The requests get ``REQUEST_DRAIN_SECONDS``, the 30 s
gunicorn gave them before 27.01 (5 s cut short a manual automation run inline in its
request, whose results are written when its chain ends); uvicorn
then cancels what is left of them and runs the teardown.
"""

from __future__ import annotations

from typing import Any

from uvicorn.workers import UvicornWorker as _UvicornWorker

#: How long a stop waits for the requests in flight before the application's teardown.
REQUEST_DRAIN_SECONDS = 30


class UvicornWorker(_UvicornWorker):
    """uvicorn's gunicorn worker, its request drain bounded."""

    CONFIG_KWARGS: dict[str, Any] = {
        **_UvicornWorker.CONFIG_KWARGS,
        "timeout_graceful_shutdown": REQUEST_DRAIN_SECONDS,
    }

    def init_process(self) -> None:
        # In the worker's own process; the parent's call loads the application and serves.
        from app.core.metrics_workers import join_workers

        join_workers()
        super().init_process()
