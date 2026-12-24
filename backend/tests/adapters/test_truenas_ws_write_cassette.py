# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""TrueNAS staged writes against REAL recorded JSON-RPC (WebSocket) traffic.

Recorded on the lab TrueNAS (VM 1055, Community Edition 25.10.8, four empty 16 GB
data disks with serials ``FSDN-DATA1`` to ``4``) inside ``apply_window()``, as the
staged applier runs them. Each test starts from the VM's ``freesdn_user`` snapshot
(no pool) and leaves its pool behind: FreeSDN does not delete pools, so the VM is
rolled back after a recording. Record with the variables of
``test_truenas_ws_cassette.py`` plus ``FREESDN_RECORD_WRITES`` set to the same host.
Writes go only to the lab VM, never to a real TrueNAS. Absent cassettes skip.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.exceptions import AdapterError
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette
from tests.fixtures_harness.ws_cassette import use_ws_cassette

POOL = "fsdn-tank"
DATASET = f"{POOL}/fsdn-data"
SNAPSHOT = "fsdn-snap1"
BACKUPS = f"{POOL}/fsdn-backups"
# Every byte value, so a round trip that mangles binary (text decoding, a lost
# trailing newline) shows.
BLOB = bytes(range(256)) * 8 + b"fsdn backup end\n"
BLOB_AGAIN = b"fsdn second run of the same backup id\n" * 4
IMAGE = b"\xff\xd8\xff\xe0fsdn camera snapshot" + bytes(64) + b"\xff\xd9"


async def _adapter():
    return await cassette_adapter(
        "truenas",
        host="truenas.invalid",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )


def _vdevs(pool) -> list[tuple[str, list[str]]]:
    """(type, [disk serial or name ...]) per data vdev of a pool as read back."""
    out = []
    for vdev in pool.topology.get("data") or []:
        leaves = vdev.get("children") or [vdev]
        out.append(
            (
                str(vdev.get("type")),
                sorted(str(leaf.get("disk") or leaf.get("name") or "") for leaf in leaves),
            )
        )
    return out


async def test_a_mirror_pool_and_its_dataset_snapshot_and_scrub() -> None:
    require_lab_write_target()
    with use_ws_cassette("truenas/ws_write_mirror_lifecycle"):
        adapter = await _adapter()
        await adapter.connect()
        try:
            assert [p.name for p in await adapter.get_pools()] == [], (
                "the lab TrueNAS already has a pool: roll VM 1055 back to freesdn_user"
            )
            with apply_window():
                made = await adapter.create_pool(
                    name=POOL, layout="MIRROR", disks=["FSDN-DATA1", "FSDN-DATA2"], force=True
                )
                pools = await adapter.get_pools()
                # a disk now in the pool is refused before anything is sent
                with pytest.raises(AdapterError, match="not one of the unused disks"):
                    await adapter.create_pool(
                        name="fsdn-other",
                        layout="MIRROR",
                        disks=["FSDN-DATA2", "FSDN-DATA3"],
                        force=True,
                    )
                dataset = await adapter.create_dataset(name=DATASET, force=True)
                datasets = await adapter.get_datasets()
                snap = await adapter.create_snapshot(dataset=DATASET, name=SNAPSHOT, force=True)
                snaps_after_create = await adapter.get_snapshots()
                gone = await adapter.delete_snapshot(
                    snapshot_id=f"{DATASET}@{SNAPSHOT}", force=True
                )
                snaps_after_delete = await adapter.get_snapshots()
                # The start looks at its job for a refusal, and an empty pool scrubs in
                # a second: the job's end is in that look.
                looks: list[dict[str, Any]] = []
                look = adapter._api.job_wait

                async def job_wait(job_id: int, **_wait: Any) -> dict[str, Any]:
                    looks.append(await look(job_id))  # to its end, not for a moment
                    return looks[-1]

                adapter._api.job_wait = job_wait
                scrub = await adapter.start_scrub(pool_name=POOL, force=True)
                [scrub_job] = looks
                pools_after = await adapter.get_pools()
        finally:
            await adapter.disconnect()

    assert made["created"] and made["pool"] == POOL and made["status"] == "ONLINE"
    assert sorted(d["serial"] for d in made["disks"]) == ["FSDN-DATA1", "FSDN-DATA2"]
    [pool] = [p for p in pools if p.name == POOL]
    assert pool.status == "ONLINE" and pool.healthy
    [(kind, leaves)] = _vdevs(pool)
    assert kind == "MIRROR" and len(leaves) == 2
    assert [p.name for p in pools] == [POOL], "the refused second pool was created"

    assert dataset == {"dataset": DATASET, "created": True}
    assert DATASET in {d.id for d in datasets}
    assert snap["snapshot"] == f"{DATASET}@{SNAPSHOT}"
    assert f"{DATASET}@{SNAPSHOT}" in {s.id for s in snaps_after_create}
    assert gone == {"snapshot": f"{DATASET}@{SNAPSHOT}", "deleted": True}
    assert f"{DATASET}@{SNAPSHOT}" not in {s.id for s in snaps_after_delete}
    assert scrub["scrub_started"] and scrub["pool"] == POOL and scrub["job_id"] > 0
    assert scrub_job["state"] == "SUCCESS", scrub_job.get("error")
    [after] = [p for p in pools_after if p.name == POOL]
    assert (after.scan.get("function"), after.scan.get("state")) == ("SCRUB", "FINISHED")
    assert after.scan.get("errors") == 0


async def test_a_raidz1_pool_of_three_disks() -> None:
    require_lab_write_target()
    with use_ws_cassette("truenas/ws_write_raidz1_pool"):
        adapter = await _adapter()
        await adapter.connect()
        try:
            assert [p.name for p in await adapter.get_pools()] == [], (
                "the lab TrueNAS already has a pool: roll VM 1055 back to freesdn_user"
            )
            with apply_window():
                made = await adapter.create_pool(
                    name=POOL,
                    layout="RAIDZ1",
                    disks=["FSDN-DATA2", "FSDN-DATA3", "FSDN-DATA4"],
                    force=True,
                )
                pools = await adapter.get_pools()
        finally:
            await adapter.disconnect()

    assert made["created"] and made["status"] == "ONLINE"
    [pool] = [p for p in pools if p.name == POOL]
    [(kind, leaves)] = _vdevs(pool)
    assert kind == "RAIDZ1" and len(leaves) == 3


async def test_a_backup_destination_and_the_fabric_upload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The backup destination as the backup service drives it (save, exists, size,
    load, a second save under the same id, prune) and the Fabric staged blob upload:
    the file bytes go over HTTPS (``/_upload``, ``/_download``), the rest over the
    WebSocket, so both cassettes record at once."""
    from app.services.backup import TrueNASStorageBackend

    require_lab_write_target()
    with (
        use_ws_cassette("truenas/ws_backup_destination"),
        use_cassette("truenas/http_backup_destination"),
    ):
        setup = await _adapter()
        await setup.connect()
        try:
            assert [p.name for p in await setup.get_pools()] == [], (
                "the lab TrueNAS already has a pool: roll VM 1055 back to freesdn_user"
            )
            with apply_window():
                await setup.create_pool(
                    name=POOL, layout="MIRROR", disks=["FSDN-DATA1", "FSDN-DATA2"], force=True
                )
                await setup.create_dataset(name=BACKUPS, force=True)
        finally:
            await setup.disconnect()

        backend = TrueNASStorageBackend(
            {"controller_id": str(uuid4()), "dataset_path": BACKUPS, "_organization_id": uuid4()}
        )

        async def _connected():
            adapter = await _adapter()
            await adapter.connect()
            return adapter

        monkeypatch.setattr(backend, "_adapter", _connected)
        key = await backend.save("fsdn-b1", BLOB, "fsdn-b1.tar.gz.enc")
        exists = await backend.exists(key)
        size = await backend.get_size(key)
        loaded = await backend.load(key)
        key_again = await backend.save("fsdn-b1", BLOB_AGAIN, "fsdn-b1.tar.gz.enc")
        loaded_again = await backend.load(key_again)
        pruned = await backend.delete(key)
        exists_after = await backend.exists(key)

        adapter = await _connected()
        try:
            with apply_window():
                uploaded = await adapter.upload_file(
                    dataset_path=f"/mnt/{BACKUPS}", filename="fsdn-cam.jpg", blob=IMAGE, force=True
                )
            image_stat = await adapter.stat_data_file(
                dataset_path=f"/mnt/{BACKUPS}", filename="fsdn-cam.jpg"
            )
            image = await adapter.get_data_file(
                dataset_path=f"/mnt/{BACKUPS}", filename="fsdn-cam.jpg"
            )
            left = await adapter.backup_datasets(base_dataset_path=BACKUPS)
        finally:
            await adapter.disconnect()

    assert key == "fsdn-b1/fsdn-b1.tar.gz.enc" and key_again == key
    assert exists and size == len(BLOB)
    assert loaded == BLOB, "the backup came back changed"
    assert loaded_again == BLOB_AGAIN, "a second save under the same id did not replace it"
    assert pruned and not exists_after
    assert left == {}, "the pruned backup is gone, and its base dataset is there to say so"
    assert uploaded["state"] == "SUCCESS" and uploaded["size"] == len(IMAGE)
    assert image_stat and image_stat.get("size") == len(IMAGE)
    assert image == IMAGE
