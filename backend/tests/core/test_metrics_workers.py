# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1116: on Pro and Max a scrape reached one of several API workers, which showed its own
counters alone. Prometheus took each step down between two workers for a restart, and the
adapter error alert could fire without an error. Real gunicorn, as the image starts it."""

import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest
from prometheus_client.parser import text_string_to_metric_families

APP = """
import os
from fastapi import FastAPI
from app.core.metrics import adapter_errors_total, setup_metrics

app = FastAPI()
setup_metrics(app)

@app.get("/fail")
async def fail():
    adapter_errors_total.labels(adapter="omada", error_type="timeout").inc()
    return os.getpid()
"""
TOKEN = "a-scrape-token-for-this-test-only"  # noqa: S105

Get = Callable[[str], httpx.Response]


@pytest.fixture
def get(tmp_path: Path) -> Iterator[Get]:
    """A request to an API of two workers, each on a connection of its own."""
    (tmp_path / "two_workers.py").write_text(APP, encoding="utf-8")
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{free.getsockname()[1]}"
    path = os.pathsep.join([str(tmp_path), str(Path(__file__).resolve().parents[2])])
    server = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "two_workers:app", "--workers", "2", "-b", address]
        + ["-k", "app.server_worker.UvicornWorker", "--no-control-socket"],
        env={**os.environ, "PYTHONPATH": path, "METRICS_AUTH_TOKEN": TOKEN},
    )
    headers = {"Authorization": f"Bearer {TOKEN}"}
    try:
        yield lambda route: httpx.get(f"http://{address}{route}", headers=headers, timeout=20)
    finally:
        server.terminate()
        server.wait(30)


def _fail_in_two(get: Get, gone: int | None = None) -> Counter[int]:
    """Errors in both workers that live, by process id."""
    counted: Counter[int] = Counter()
    deadline = time.monotonic() + 60
    while len(counted) < 2 and time.monotonic() < deadline:
        try:
            counted[get("/fail").json()] += 1
        except httpx.TransportError:  # not up yet
            time.sleep(0.2)
    assert len(counted) == 2 and gone not in counted
    return counted


def _errors(scrape: str) -> dict[str | None, float]:
    return {
        sample.labels.get("worker"): sample.value
        for family in text_string_to_metric_families(scrape)
        for sample in family.samples
        if sample.name == "freesdn_adapter_errors_total"
    }


def test_every_scrape_shows_what_each_worker_counted(get: Get) -> None:
    counted = _fail_in_two(get)
    for _ in range(12):  # they reach either worker
        scrape = get("/metrics").text
        assert sorted(_errors(scrape)) == ["0", "1"]
        assert sorted(_errors(scrape).values()) == sorted(counted.values())
        # What is the same in both is there once: rules on it need not change.
        (info,) = [line for line in scrape.splitlines() if line.startswith("freesdn_info{")]
        assert "worker=" not in info


def test_a_replaced_worker_goes_on_in_the_same_series(get: Get) -> None:
    """gunicorn replaces a worker every 1000 requests: that must not add series for good."""
    before = _fail_in_two(get)
    gone, stays = before
    os.kill(gone, signal.SIGKILL)
    after = _fail_in_two(get, gone)
    (new,) = set(after) - {stays}

    errors = _errors(get("/metrics").text)

    assert sorted(errors) == ["0", "1"]
    assert sorted(errors.values()) == sorted([after[new], before[stays] + after[stays]])


@pytest.mark.parametrize("asks", [True, False], ids=["asks", "answers"])
def test_another_user_in_the_same_network_gets_and_gives_nothing(
    monkeypatch: pytest.MonkeyPatch, asks: bool
) -> None:
    """The containers of the VPN overlay share one network, and with it these addresses."""
    from app.core import metrics_workers

    number = metrics_workers.MAX_WORKERS + os.getpid()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(metrics_workers._address(number))
        listener.listen()
        answering = threading.Thread(target=metrics_workers._answer, args=(listener,), daemon=True)
        answering.start()
        assert metrics_workers._ask(number)  # the same user does

        me, mine = os.geteuid(), threading.get_ident()
        monkeypatch.setattr(
            "app.core.metrics_workers.os.geteuid",
            lambda: me + 1 if (threading.get_ident() == mine) is asks else me,
        )
        assert metrics_workers._ask(number) == []


def test_a_process_without_other_workers_is_worker_0() -> None:
    from app.core.metrics import adapter_errors_total
    from app.core.metrics_workers import exposition

    adapter_errors_total.labels(adapter="alone", error_type="timeout").inc()
    assert (
        b'freesdn_adapter_errors_total{adapter="alone",error_type="timeout",worker="0"} 1.0'
        in exposition()
    )
