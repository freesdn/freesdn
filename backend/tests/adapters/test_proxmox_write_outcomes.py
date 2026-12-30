# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Exercise real client → adapter boundaries, including swallowed exceptions."""

import io
import re

import httpx
import pytest

from app.adapters.apply_context import apply_window
from app.adapters.exceptions import AdapterOutcomeUnknownError
from app.adapters.proxmox.adapter import CHANGED_SINCE_READ, ProxmoxAdapter
from app.adapters.proxmox.client import ProxmoxApiError, ProxmoxClient, ProxmoxClientConfig
from app.adapters.validation import validate_upid
from app.services.adapter_staging import outcome_is_unknown

UPID = "UPID:pve1:00001234:00ABCDEF:00000000:qmstart:101:root@pam!audit:"


@pytest.fixture(autouse=True)
def _inside_staged_apply():
    """These tests exercise what happens after a write is dispatched. In
    production that only runs inside an approved staged apply (apply_change
    opens the window, then the applier passes force=True). Read-only mode is
    the code default under test, and since 26.12.0 force alone does not lift
    it, so the tests run inside the same window the real path uses."""
    with apply_window():
        yield


def connected(handler):
    client = ProxmoxClient(ProxmoxClientConfig(host="192.0.2.1"))
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://pve.invalid"
    )
    client._authenticated = True
    adapter = ProxmoxAdapter(host="192.0.2.1", username="root", password="fixture")
    adapter._client = client
    adapter._connected = True
    return adapter, client


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        httpx.ReadTimeout,
        httpx.WriteTimeout,
        httpx.ReadError,
        httpx.WriteError,
        httpx.RemoteProtocolError,
        httpx.DecodingError,
    ],
)
async def test_write_uncertainty_survives_adapter_and_is_never_retried(error):
    calls = []

    def dispatch(request):
        calls.append(request.method)
        raise error("sensitive upstream response", request=request)

    adapter, client = connected(dispatch)
    try:
        with pytest.raises(AdapterOutcomeUnknownError) as caught:
            await adapter.start_vm("pve1", 101, force=True)
        assert outcome_is_unknown(caught.value)
        assert "sensitive" not in str(caught.value)
        assert calls == ["POST"]
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [httpx.ConnectTimeout, httpx.PoolTimeout, httpx.ConnectError])
async def test_pre_dispatch_failure_remains_definite(error):
    calls = []

    def dispatch(request):
        calls.append(request.method)
        raise error("not connected", request=request)

    adapter, client = connected(dispatch)
    try:
        result = await adapter.start_vm("pve1", 101, force=True)
        assert not result.success
        assert calls == ["POST"]
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status,body",
    [
        (500, b'{"errors":{"reason":"failed"}}'),
        (502, b"gateway error"),
        (503, b"unavailable"),
        (504, b"timeout"),
        (200, b"<html>login</html>"),
        (200, b"{}"),
        (200, b"[]"),
        (204, b""),
        (302, b'{"data":null}'),
    ],
)
async def test_ambiguous_write_response_is_not_false_success_or_rejection(status, body):
    calls = []

    def dispatch(request):
        calls.append(request.method)
        return httpx.Response(status, content=body)

    adapter, client = connected(dispatch)
    try:
        with pytest.raises(AdapterOutcomeUnknownError):
            await adapter.start_vm("pve1", 101, force=True)
        assert calls == ["POST"]
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 401, 403, 404, 409])
async def test_explicit_rejection_remains_failure_without_replay(status):
    calls = []

    def dispatch(request):
        calls.append(request.method)
        return httpx.Response(status, json={"errors": {"field": "rejected"}})

    adapter, client = connected(dispatch)
    try:
        assert not (await adapter.start_vm("pve1", 101, force=True)).success
        assert calls == ["POST"]
    finally:
        await client._http.aclose()


# What Proxmox answers a write whose digest is stale: a firewall rule (lab PVE 9.3.1,
# 2026-12-08) and, by its public source, a container's configuration and disk resize.
DIGEST_REFUSAL = "detected modified configuration - file changed by other user? Try again.\n"
# A VM's configuration, by the public source; the second is Proxmox VE 7's, which answers a
# disk resize with it too (from VE 8 on the resize's task checks the digest, and fails).
VM_DIGEST_REFUSALS = [
    "checksum mismatch (file change by other user?)\n",
    "checksum missmatch (file change by other user?)\n",
]


@pytest.mark.asyncio
@pytest.mark.parametrize("vm_text", VM_DIGEST_REFUSALS, ids=["ve-8-and-9", "ve-7"])
async def test_a_stale_digest_is_a_definite_refusal_without_replay(vm_text):
    """Proxmox checks a write's digest under the configuration lock and refuses before
    writing, with HTTP 500: FreeSDN reports it as refused, not as an unknown outcome."""
    calls = []

    def dispatch(request):
        calls.append(request.method)
        of_a_vm = request.url.path.endswith(("/qemu/101/config", "/qemu/101/resize"))
        text = vm_text if of_a_vm else DIGEST_REFUSAL
        return httpx.Response(500, json={"data": None, "message": text})

    adapter, client = connected(dispatch)
    guest = {"scope": "guest", "node": "pve1", "vm_type": "qemu", "vmid": 101}
    try:
        result = await adapter.apply_firewall_operation(
            guest, "delete", {"digest": "a" * 40}, 0, force=True
        )
        assert not result.success and result.error == CHANGED_SINCE_READ
        result = await adapter.resize_vm_disk(
            "pve1", 101, "scsi0", "+1G", digest="a" * 40, force=True
        )
        assert not result.success and result.error == CHANGED_SINCE_READ
        with pytest.raises(ProxmoxApiError) as caught:
            await client.put("/nodes/pve1/qemu/101/config", data={"digest": "a" * 40}, force=True)
        assert caught.value.digest_mismatch and caught.value.status_code == 500
        result = await adapter.resize_container_disk(
            "pve1", 102, "rootfs", "+1G", digest="a" * 40, force=True
        )
        assert not result.success and result.error == CHANGED_SINCE_READ
        result = await adapter.update_container_config(
            "pve1", 102, {"cores": 2, "digest": "a" * 40}, force=True
        )
        assert not result.success and result.error == CHANGED_SINCE_READ
        assert calls == ["DELETE", "PUT", "PUT", "PUT", "PUT"]
        assert client._circuit._failure_count == 0  # Proxmox answered: not a server fault
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status,message",
    [
        (500, "got timeout\n"),
        (500, "detected modified configuration\n"),
        (500, "proxy: " + DIGEST_REFUSAL),
        (502, DIGEST_REFUSAL),
        (503, DIGEST_REFUSAL),
        (500, "checksum mismatch\n"),
        (500, "proxy: " + VM_DIGEST_REFUSALS[0]),
        (502, VM_DIGEST_REFUSALS[0]),
    ],
)
async def test_other_server_errors_after_a_write_stay_unknown(status, message):
    """Only Proxmox's own digest sentences on a 500 are a refusal; anything else after a
    write may have been applied."""
    calls = []

    def dispatch(request):
        calls.append(request.method)
        return httpx.Response(status, json={"data": None, "message": message})

    adapter, client = connected(dispatch)
    try:
        with pytest.raises(AdapterOutcomeUnknownError):
            await adapter.start_vm("pve1", 101, force=True)
        assert calls == ["POST"]
    finally:
        await client._http.aclose()


HA_REFUSAL = "unable to remove VM 101 - used in HA resources and purge parameter not set.\n"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind,message,why",
    [
        ("qemu", HA_REFUSAL, "in high availability"),
        ("lxc", HA_REFUSAL.replace("VM", "CT"), "in high availability"),
        (
            "qemu",
            "There is a replication job '101-0' for guest '101' - Please remove that first.\n",
            "a replication job",
        ),
        ("lxc", "can't remove CT 101 - protection mode enabled\n", "protected against removal"),
        ("qemu", "VM 101 is running - destroy failed\n", "is running"),
        ("qemu", "VM is locked (backup)\n", "locked"),
    ],
)
async def test_a_guest_proxmox_does_not_delete_is_refused_with_the_reason(kind, message, why):
    """E1659: Proxmox checks this before it starts the deletion (the first two are its words on
    the lab, PVE 9.3.1). FreeSDN said the outcome was unknown and held the guest."""
    calls = []

    def dispatch(request):
        calls.append(request.method)
        return httpx.Response(500, json={"data": None, "message": message})

    adapter, client = connected(dispatch)
    try:
        result = await adapter.delete_vm("pve1", 101, kind, confirmed=True, force=True)
        assert not result.success
        assert why in result.error and result.error.endswith("Nothing was deleted")
        assert calls == ["DELETE"]
        assert client._circuit._failure_count == 0
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status,message",
    [
        (502, HA_REFUSAL),
        (500, "proxy: " + HA_REFUSAL),
        (500, "got timeout\n"),
        (500, "VM 101 is running\n"),
    ],
)
async def test_another_error_after_a_deletion_stays_unknown(status, message):
    adapter, client = connected(
        lambda _request: httpx.Response(status, json={"data": None, "message": message})
    )
    try:
        with pytest.raises(AdapterOutcomeUnknownError):
            await adapter.delete_vm("pve1", 101, "qemu", confirmed=True, force=True)
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
async def test_null_data_is_a_valid_synchronous_acknowledgement():
    _, client = connected(lambda _request: httpx.Response(200, json={"data": None}))
    try:
        assert (
            await client.put("/nodes/pve1/qemu/101/config", data={"name": "test"}, force=True)
            is None
        )
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["timeout", "bad_body", "server_error"])
async def test_upload_does_not_swallow_unknown_outcome(tmp_path, failure):
    path = tmp_path / "fixture.iso"
    path.write_bytes(b"fixture only")
    calls = []

    def dispatch(request):
        calls.append(request.method)
        if failure == "timeout":
            raise httpx.ReadTimeout("lost acknowledgement", request=request)
        return httpx.Response(200 if failure == "bad_body" else 502, content=b"invalid")

    adapter, client = connected(dispatch)
    try:
        with pytest.raises(AdapterOutcomeUnknownError):
            await adapter.upload_to_storage(
                "pve1", "local", "fixture.iso", "application/x-iso9660-image", str(path), force=True
            )
        assert calls == ["POST"]
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
async def test_task_status_rejects_wrong_provider_identity():
    adapter, client = connected(
        lambda _request: httpx.Response(
            200,
            json={
                "data": {
                    "upid": UPID.replace("101:", "102:"),
                    "node": "pve1",
                    "status": "stopped",
                    "exitstatus": "OK",
                }
            },
        )
    )
    try:
        assert not (await adapter.get_task_status("pve1", UPID)).success
    finally:
        await client._http.aclose()


@pytest.mark.asyncio
async def test_verified_upload_sends_its_fields_in_pveproxys_order():
    """pveproxy parses an upload's fields in a fixed order (content, checksum-algorithm,
    checksum, then the file); with checksum first it answered a bare 400 and no verified
    upload reached a real Proxmox (lab PVE 9.3.1)."""
    sent = []

    def dispatch(request):
        sent.append(request)
        return httpx.Response(200, json={"data": UPID.replace("qmstart:101", "imgcopy:")})

    adapter, client = connected(dispatch)
    try:
        result = await adapter.upload_verified_storage_file(
            "pve1", "local", "x.iso", "iso", io.BytesIO(b"iso"), "a" * 64, force=True
        )
        assert result.success
        body = sent[0].read()
        names = re.findall(rb'Content-Disposition: form-data; name="([^"]+)"', body)
        assert names == [b"content", b"checksum-algorithm", b"checksum", b"filename"]
    finally:
        await client._http.aclose()


def test_api_token_task_id_is_accepted_but_url_injection_is_not():
    from fastapi import HTTPException

    assert validate_upid(UPID) == UPID
    for suffix in ["\n", "/status", "?x=1", "#fragment", "%2f", "..", "\\path"]:
        with pytest.raises(HTTPException):
            validate_upid(UPID + suffix)
