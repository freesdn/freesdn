# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a guest's configuration and a backup's compression are sent to Proxmox as."""

from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from app.adapters.apply_context import apply_window
from tests.adapters.test_proxmox_write_outcomes import UPID, connected

WRITES = [("update_vm_config", "qemu"), ("update_container_config", "lxc")]


async def _sent(method: str, *args: Any, **kwargs: Any) -> tuple[str, dict[str, str]]:
    """The path and the form of the one request ``method`` makes."""
    seen: list[tuple[str, dict[str, str]]] = []

    def proxmox(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode(), keep_blank_values=True)
        seen.append((request.url.path, {k: v[0] for k, v in form.items()}))
        return httpx.Response(200, json={"data": UPID})

    adapter, client = connected(proxmox)
    try:
        # As the staged apply calls it; outside its window the read-only gate refuses.
        with apply_window():
            result = await getattr(adapter, method)(*args, force=True, **kwargs)
        assert result.success, result.error
    finally:
        await client.close()
    (request,) = seen
    return request


@pytest.mark.parametrize(("method", "kind"), WRITES)
@pytest.mark.parametrize(
    ("config", "form"),
    [
        ({"tags": "", "cores": 4}, {"cores": "4", "delete": "tags"}),
        ({"tags": "", "description": ""}, {"delete": "tags,description"}),
        ({"description": "", "delete": "startup"}, {"delete": "description,startup"}),
        ({"tags": "", "delete": "tags"}, {"delete": "tags"}),
        ({"tags": "web", "digest": "a" * 40}, {"tags": "web", "digest": "a" * 40}),
        ({"cores": 4, "delete": "startup"}, {"cores": "4", "delete": "startup"}),
    ],
    ids=["tags", "two", "with-a-delete", "no-repeat", "none-emptied", "delete-alone"],
)
async def test_an_emptied_setting_is_removed(
    method: str, kind: str, config: dict[str, Any], form: dict[str, str]
) -> None:
    """E912: ``tags=`` left the guest's tags as they were."""
    assert await _sent(method, "pve1", 101, config) == (f"/nodes/pve1/{kind}/101/config", form)


@pytest.mark.parametrize(("method", "kind"), WRITES)
@pytest.mark.parametrize("device", ["scsi0", "unused0", "mp0", "net0", "rootfs", "efidisk0"])
async def test_an_empty_device_is_never_turned_into_its_removal(
    method: str, kind: str, device: str
) -> None:
    """E912: ``delete`` takes a disk or a card away; only a text setting is cleared so."""
    _, form = await _sent(method, "pve1", 101, {device: "", "tags": ""})
    assert form == {device: "", "delete": "tags"}


@pytest.mark.parametrize(
    ("compress", "sent"), [("none", "0"), ("zstd", "zstd"), ("gzip", "gzip"), ("lzo", "lzo")]
)
async def test_a_backup_without_compression_is_asked_for_as_proxmox_names_it(
    compress: str, sent: str
) -> None:
    """E913: Proxmox has no compression called "none" and refused the backup."""
    path, form = await _sent("run_backup", "pve1", 101, storage="local", compress=compress)
    assert (path, form["compress"]) == ("/nodes/pve1/vzdump", sent)
