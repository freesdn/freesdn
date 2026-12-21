"""The FreePBX gateway's single-row reads say what happened.

Lab sweep 2026-12-10 (fsdn-lab, the lab PBX added with the API application only): a
missing extension answered 200 with no data, and a queue or trunk read that could not
run (FreePBX shows them only on its admin web pages, which need the web login) answered
404 "not found" with the web-login reason. Now a row the PBX does not have is 404, a
read that failed is 502 with the adapter's reason (as the list beside it answers), and a
row it has comes back in the detail envelope.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.freepbx.rest_client import WEB_LOGIN_NEEDED
from app.services.adapter_freepbx_extensions import FreePBXExtensionsService
from app.services.adapter_freepbx_queues import FreePBXQueuesService
from app.services.adapter_freepbx_ring_groups import FreePBXRingGroupsService
from app.services.adapter_freepbx_trunks import FreePBXTrunksService

# service, its read, the adapter call it makes, an id
READS = [
    (FreePBXExtensionsService, "get_extension", "get_extension", "7901"),
    (FreePBXQueuesService, "get_queue", "get_queue", "7931"),
    (FreePBXRingGroupsService, "get_ring_group", "get_ring_group", "7951"),
    (FreePBXTrunksService, "get_trunk", "get_trunk", "3"),
]
IDS = [r[1] for r in READS]


class FakeClient:
    def __init__(self, method: str, answer: Any) -> None:
        self.calls: list[str] = []

        async def read(row_id: str) -> Any:
            self.calls.append(row_id)
            return answer

        setattr(self, method, read)


async def _read(service_cls: Any, read: str, method: str, row_id: str, answer: Any) -> Any:
    svc = service_cls(MagicMock())
    client = FakeClient(method, answer)

    async def get_controller(*_: Any) -> Any:
        return MagicMock()

    async def get_client(*_: Any) -> Any:
        return client

    svc._get_controller = get_controller
    svc._get_client = get_client
    result = await getattr(svc, read)(uuid4(), uuid4(), row_id)
    assert client.calls == [row_id]
    return result


@pytest.mark.parametrize(("service_cls", "read", "method", "row_id"), READS, ids=IDS)
async def test_a_row_the_pbx_has_comes_back(
    service_cls: Any, read: str, method: str, row_id: str
) -> None:
    row = {"id": row_id, "name": "lab row", "secret": "s3cret-value"}
    got = await _read(service_cls, read, method, row_id, AdapterResult.ok(data=row))
    assert got["item"]["name"] == "lab row"
    assert got["item"]["secret"] != "s3cret-value"


@pytest.mark.parametrize(("service_cls", "read", "method", "row_id"), READS, ids=IDS)
async def test_a_row_the_pbx_does_not_have_is_404(
    service_cls: Any, read: str, method: str, row_id: str
) -> None:
    gone = AdapterResult.fail(error=f"{row_id!r} not found", error_code="NOT_FOUND")
    for answer in (gone, AdapterResult.ok(data=None), AdapterResult.ok(data={}), None):
        with pytest.raises(HTTPException) as exc:
            await _read(service_cls, read, method, row_id, answer)
        assert exc.value.status_code == 404
        assert "not found" in str(exc.value.detail)


@pytest.mark.parametrize(("service_cls", "read", "method", "row_id"), READS, ids=IDS)
async def test_a_read_that_failed_is_502_with_its_reason(
    service_cls: Any, read: str, method: str, row_id: str
) -> None:
    for reason in (WEB_LOGIN_NEEDED, "Cannot connect to FreePBX at 10.0.0.9"):
        with pytest.raises(HTTPException) as exc:
            await _read(service_cls, read, method, row_id, AdapterResult.fail(error=reason))
        assert exc.value.status_code == 502
        assert exc.value.detail == reason


class FakeRest:
    api_available = True

    async def get_extension(self, ext_number: str) -> None:
        return None

    async def get_trunk(self, trunk_id: str) -> None:
        return None


@pytest.mark.parametrize("method", ["get_extension", "get_trunk"])
async def test_the_adapter_names_a_missing_row(method: str) -> None:
    adapter = FreePBXAdapter.__new__(FreePBXAdapter)
    adapter._rest = FakeRest()
    got = await getattr(adapter, method)("79999")
    assert not got.success
    assert got.error_code == "NOT_FOUND"
    assert "'79999' not found" in (got.error or "")
