# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The broker never hands out a task that is still running (E159, layer 1).

Tasks are acknowledged when they end. The broker hands a message that is not acknowledged
within its visibility timeout to another worker; nothing set that timeout, so it was
Celery's default of one hour, and a legal hold of up to four hours was exported a second
time over the file the first run was still writing.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

from app.core.celery_app import celery_app
from app.tasks.notification_retry import MAX_BACKOFF_MINUTES

#: The longest wait a task is sent with (countdown or eta): the worker holds the message
#: for that time too. A webhook replay staggers its messages further apart, but those run
#: for seconds.
LONGEST_COUNTDOWN = MAX_BACKOFF_MINUTES * 60


def _broker_timeout() -> float:
    """What the broker is told; Celery's own default when it is told nothing."""
    return (celery_app.conf.broker_transport_options or {}).get("visibility_timeout", 3600)


def _hard_limits() -> dict[str, float]:
    """Every registered task's hard time limit, the application's default included."""
    celery_app.loader.import_default_modules()
    celery_app.finalize()
    default = celery_app.conf.task_time_limit
    return {
        name: task.time_limit or default
        for name, task in celery_app.tasks.items()
        if not name.startswith("celery.")
    }


def test_the_broker_waits_longer_than_any_task_may_run() -> None:
    """Fails on the old configuration (no broker timeout at all: 3600 s), and when a task
    is given a time limit the timeout does not cover."""
    configured = _broker_timeout()
    limits = _hard_limits()

    assert limits["cameras.archive_evidence"] > 4 * 3600  # the premise
    too_long = {name: limit for name, limit in limits.items() if limit >= configured}
    assert not too_long, (
        f"These tasks may run longer than the broker's visibility timeout ({configured} s), "
        f"so they would be started a second time while they run: {too_long}. Raise "
        "BROKER_VISIBILITY_TIMEOUT_SECONDS."
    )


def test_a_delayed_task_fits_as_well() -> None:
    limits = _hard_limits()
    limits.pop("cameras.archive_evidence")  # never sent with a delay

    assert LONGEST_COUNTDOWN + max(limits.values()) < _broker_timeout()


def test_the_ha_broker_waits_as_long() -> None:
    """The Sentinel branch adds its own transport options: the timeout stays in them."""
    program = (
        "import json\n"
        "from app.core.celery_app import celery_app\n"
        "print(json.dumps([celery_app.conf.broker_transport_options.get(key) for key in "
        "('visibility_timeout', 'master_name')]))\n"
    )
    url = "sentinel://192.0.2.1:26379/1"
    answer = subprocess.run(  # noqa: S603 - this interpreter, a fixed program
        [sys.executable, "-c", program],
        env={**os.environ, "CELERY_BROKER_URL": url, "CELERY_RESULT_BACKEND": url},
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    timeout, master = json.loads(answer.stdout.strip().splitlines()[-1])
    assert master  # the premise: the Sentinel branch ran
    assert timeout and timeout > max(_hard_limits().values())
