# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""One scrape of /metrics shows every API worker.

Each gunicorn worker counts for itself and a scrape reaches any one of them, so every
counter jumped between the workers' values, and Prometheus takes each step down for a
restart. The worker that is scraped now asks the others, over sockets inside the container.

``worker`` tells their series apart: the lowest number no living worker has, not a process
id, so the worker that gunicorn starts for one that ended goes on in the same series. They
are not added up here: a new worker starts at zero, which would be a step down of the sum.
"""

import json
import logging
import os
import socket
import struct
import threading
import time
from collections.abc import Iterable
from typing import Any

from prometheus_client import REGISTRY, CollectorRegistry, generate_latest
from prometheus_client.core import Metric, Sample
from prometheus_client.registry import Collector

logger = logging.getLogger(__name__)

#: More than a reload has at once, when the old workers and the new ones run together.
MAX_WORKERS = 32
_ANSWER_SECONDS = 1.0

#: Read for each scrape, or the same everywhere: shown once, without ``worker``.
SAME_IN_EVERY_WORKER = frozenset(
    {
        "freesdn",
        "freesdn_celery_queue_depth",
        "freesdn_celery_queue_heartbeat_age_seconds",
        "freesdn_celery_queue_stalled",
        "freesdn_celery_queue_consumers",
    }
)

_number: int | None = None  # none: not a gunicorn worker, or it answers for itself only


def _address(number: int) -> str:
    # Abstract (the leading NUL): the kernel frees it with the process, however that ends.
    return f"\0freesdn-metrics-{number}"


def _is_a_worker(connection: socket.socket) -> bool:
    """Whether the other end runs as this worker's user. An abstract address has no file
    rights, the containers of the VPN overlay share one network, and /metrics itself asks
    for a token."""
    asked = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, user, _ = struct.unpack("3i", asked)
    return bool(user == os.geteuid())


def _own() -> list[Any]:
    """This worker's metrics, in a form that JSON carries."""
    own = []
    for m in REGISTRY.collect():
        worker = {} if m.name in SAME_IN_EVERY_WORKER else {"worker": str(_number or 0)}
        samples = [[s.name, {**s.labels, **worker}, s.value] for s in m.samples]
        own.append([m.name, m.documentation, m.type, m.unit, samples])
    return own


def _answer(listener: socket.socket) -> None:
    while True:
        try:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(_ANSWER_SECONDS)
                if _is_a_worker(connection):
                    connection.sendall(json.dumps(_own()).encode())
        except Exception:  # noqa: BLE001 - one answer is lost, not all that follow
            logger.debug("Another worker did not get this one's metrics", exc_info=True)
            time.sleep(1)


def _ask(number: int) -> list[Any]:
    """The metrics of the worker with this number; none without one, or when it hangs."""
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(_ANSWER_SECONDS)
        try:
            connection.connect(_address(number))
            if not _is_a_worker(connection):
                return []
            with connection.makefile("rb") as answer:
                return list(json.load(answer))
        except (OSError, ValueError):
            return []


def join_workers() -> None:
    """For a new gunicorn worker: take a number, and answer the others from now on."""
    global _number
    for number in range(MAX_WORKERS):
        listener = socket.socket(socket.AF_UNIX)
        try:
            listener.bind(_address(number))
        except OSError:  # a living worker has it
            listener.close()
            continue
        listener.listen()
        _number = number
        threading.Thread(target=_answer, args=(listener,), name="metrics", daemon=True).start()
        return
    logger.warning("This worker's /metrics shows it alone: no number is free")


class _AllWorkers(Collector):
    def collect(self) -> Iterable[Metric]:
        others = [n for n in range(MAX_WORKERS) if n != _number] if _number is not None else []
        families: dict[str, Metric] = {}
        for answer in (_own(), *map(_ask, others)):
            for name, documentation, kind, unit, samples in answer:
                if name in families and name in SAME_IN_EVERY_WORKER:
                    continue
                family = families.setdefault(name, Metric(name, documentation, kind, unit))
                family.samples.extend(Sample(*sample) for sample in samples)
        return families.values()


def exposition() -> bytes:
    """What a scrape gets. It waits for the other workers: not for the event loop."""
    registry = CollectorRegistry()
    registry.register(_AllWorkers())
    return generate_latest(registry)
