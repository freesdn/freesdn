# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E510: the state and the log of a replication job come from the node its guest is on.

``/cluster/replication`` is only the configuration, so a job that failed for days had no
error to show, and the log was asked at a path Proxmox does not have. The field names are
those of Proxmox's API documentation: no recording has a replication job.
"""

import asyncio
import time

import httpx
import pytest

from app.adapters.proxmox import adapter as proxmox
from tests.adapters.test_proxmox_write_outcomes import connected


def _job(guest, source="pve1", target="pve2"):
    return {
        "id": f"{guest}-0",
        "type": "local",
        "guest": guest,
        "jobnum": 0,
        "source": source,
        "target": target,
        "schedule": "*/15",
    }


# 102 was migrated from pve1 to pve2 and the job still names pve1; pve3 is offline.
JOBS = [_job(101), _job(102, target="pve3"), _job(103, source="pve3")]
RESOURCES = [
    {"type": "node", "node": "pve1", "status": "online"},
    {"type": "node", "node": "pve2", "status": "online"},
    {"type": "node", "node": "pve3", "status": "offline"},
    {"type": "qemu", "vmid": 101, "node": "pve1", "status": "running"},
    {"type": "lxc", "vmid": 102, "node": "pve2", "status": "running"},
    {"type": "qemu", "vmid": 103, "node": "pve3", "status": "unknown"},
]
FAILING = {
    **_job(101),
    "vmtype": "qemu",
    "last_sync": 1766300000,
    "last_try": 1766390000,
    "next_sync": 1766391800,
    "duration": 4.2,
    "fail_count": 7,
    "error": "command 'zfs send' failed: exit code 255",
}
FINE = {
    **_job(102, source="pve2", target="pve3"),
    "vmtype": "lxc",
    "last_sync": 1766390000,
    "last_try": 1766390000,
    "next_sync": 1766390900,
    "duration": 2.5,
    "fail_count": 0,
}
STATE = ("last_sync", "last_try", "next_sync", "duration", "fail_count", "error")


@pytest.fixture
async def cluster():
    """An adapter over a cluster whose answers are ``answers``: a path's rows or its status.
    One in ``slow`` answers after 3 s."""
    answers = {
        "/cluster/replication": JOBS,
        "/cluster/resources": RESOURCES,
        "/nodes/pve1/replication": [FAILING],
        "/nodes/pve2/replication": [FINE],
        "/nodes/pve2/replication/102-0/log": [{"n": 1, "t": "102-0: end replication job"}],
    }
    asked, slow = [], set()

    async def dispatch(request):
        asked.append(request.url.path)
        if request.url.path in slow:
            await asyncio.sleep(3)
        answer = answers.get(request.url.path, 501)
        if isinstance(answer, int):
            return httpx.Response(answer, json={"data": None})
        return httpx.Response(200, json={"data": answer})

    adapter, _ = connected(dispatch)
    adapter.answers, adapter.asked, adapter.slow = answers, asked, slow
    yield adapter
    await adapter.disconnect()


def _state(rows):
    return {row["id"]: tuple(row[name] for name in STATE) for row in rows}


@pytest.mark.parametrize("read", ["get_cluster_replication", "get_replication_jobs"])
async def test_a_failing_job_says_so(cluster, read):
    result = await getattr(cluster, read)()
    assert result.success
    assert [(row["id"], row["target"], row["schedule"]) for row in result.data] == [
        ("101-0", "pve2", "*/15"),
        ("102-0", "pve3", "*/15"),
        ("103-0", "pve2", "*/15"),
    ]
    state = _state(result.data)
    assert state["101-0"] == tuple(FAILING[name] for name in STATE)
    # Read where the guest is now, not where the job says it was.
    assert state["102-0"] == (1766390000, 1766390000, 1766390900, 2.5, 0, None)
    # Its node is offline: not asked, and unknown rather than fine.
    assert state["103-0"] == (None,) * len(STATE)
    assert "/nodes/pve3/replication" not in cluster.asked


async def test_a_node_that_does_not_answer_leaves_its_jobs_unknown(cluster):
    cluster.answers["/nodes/pve1/replication"] = 595
    result = await cluster.get_cluster_replication()
    assert result.success and len(result.data) == 3
    state = _state(result.data)
    assert state["101-0"] == (None,) * len(STATE)
    assert state["102-0"][4] == 0


@pytest.mark.parametrize(
    "slow,known",
    [("/nodes/pve1/replication", {"102-0"}), ("/cluster/resources", set())],
)
async def test_the_whole_read_has_one_time_limit(cluster, monkeypatch, slow, known):
    """Three waits in a row of up to 30 s each, with one of the cluster's two read slots
    held: what did not come in time is unknown, and what did is shown."""
    monkeypatch.setattr(proxmox, "REPLICATION_READ_SECONDS", 0.5, raising=False)
    cluster.slow.add(slow)
    started = time.monotonic()
    result = await cluster.get_cluster_replication()
    assert time.monotonic() - started < 2
    assert result.success and len(result.data) == 3
    unknown = (None,) * len(STATE)
    assert {job for job, state in _state(result.data).items() if state != unknown} == known


async def test_a_job_list_that_does_not_come_in_time_is_an_error(cluster, monkeypatch):
    monkeypatch.setattr(proxmox, "REPLICATION_READ_SECONDS", 0.5, raising=False)
    cluster.slow.add("/cluster/replication")
    result = await cluster.get_cluster_replication()
    assert not result.success and "in time" in result.error


async def test_without_the_guest_list_the_jobs_own_source_is_asked(cluster):
    cluster.answers["/cluster/resources"] = 403
    state = _state((await cluster.get_cluster_replication()).data)
    assert state["101-0"][4] == 7
    assert state["102-0"] == (None,) * len(STATE)  # pve1 no longer runs it


async def test_a_cluster_without_jobs_is_asked_nothing_more(cluster):
    cluster.answers["/cluster/replication"] = []
    assert (await cluster.get_cluster_replication()).data == []
    assert cluster.asked == ["/cluster/replication"]


async def test_the_log_is_read_from_the_guests_node(cluster):
    result = await cluster.get_replication_log("102-0")
    assert result.success and result.data == [{"n": 1, "t": "102-0: end replication job"}]
    assert cluster.asked == ["/cluster/resources", "/nodes/pve2/replication/102-0/log"]


async def test_the_log_of_a_job_whose_node_is_offline_is_an_error(cluster):
    result = await cluster.get_replication_log("103-0")
    assert not result.success and "guest 103" in result.error
    assert cluster.asked == ["/cluster/resources"]
