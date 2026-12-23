# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every download of a device's whole configuration leaves a record, or is refused (E506).
So does every raw Omada call (E654), which reads any setting of the controller.

The gateway's own download and the comparison only wrote a log line, the MikroTik backup
nothing at all. OPNsense and Omada recorded theirs, but a record that could not be
written stopped nothing, and one of a download that then failed went with the request.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import (
    adapter_mikrotik_system,
    adapter_omada_raw,
    adapter_omada_system,
    adapter_opnsense_system,
)
from app.core.crypto import encrypt_dict
from app.core.dependencies import CurrentUser, get_current_active_user
from app.db.session import get_session
from app.models.security_audit import AuditLogRecord
from app.modules.firewall.gateway_api import router as gateway_router
from app.modules.firewall.gateway_service import adapter_registry
from app.modules.firewall.models import GatewayConnection
from app.services.audit import AuditService
from tests.account_helpers import account, organization

CONFIG = '<?xml version="1.0"?>\n<opnsense><name>edge</name></opnsense>\n'

#: The route, and the service call behind it (None: the gateway's own adapter).
ROUTES = {
    "gateway": ("/gateways/{id}/config/download", None),
    "gateway-diff": ("/gateways/{id}/config/diff", None),
    "opnsense": (
        "/gateway-opnsense-system/{id}/config-download",
        "app.services.adapter_opnsense_system.GatewayOpnsenseSystemService.download_config_xml",
    ),
    "omada": (
        "/gateway-system/{id}/backups/665f00000000000000000001/download",
        "app.services.adapter_omada_system.GatewaySystemService.download_backup",
    ),
    "mikrotik": (
        "/gateway-mikrotik-system/{id}/backup/download/nightly.rsc",
        "app.services.adapter_mikrotik_system.GatewayMikrotikSystemService.stream_backup_content",
    ),
    "omada-raw": ("/gateway-raw/{id}/call", None),
}


@pytest.fixture(params=list(ROUTES))
async def download(request, db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = await organization(db_session)
    gateway = GatewayConnection(
        id=uuid4(),
        org_id=org.id,
        name="Edge",
        vendor="opnsense",
        host="192.168.77.77",
        port=443,
        verify_ssl=True,
        credentials=encrypt_dict({"api_key": "owned", "api_secret": "owned"}),
        settings={},
        sync_enabled=False,
    )
    db_session.add(gateway)
    await db_session.flush()
    path, service = ROUTES[request.param]
    user = await account(db_session, org, "super_admin")
    f = SimpleNamespace(asked=0, down=False, id=gateway.id, user_id=user.id)

    def answer() -> None:
        f.asked += 1
        if f.down:
            raise HTTPException(502, detail="the device did not answer")

    if service:

        async def from_service(*_args: Any, **_kwargs: Any) -> Any:
            answer()
            return ("nightly.rsc", CONFIG) if request.param == "mikrotik" else CONFIG

        monkeypatch.setattr(service, from_service)
    elif request.param == "omada-raw":

        class Client:
            async def raw_call(self, *_args: Any, **_kwargs: Any) -> Any:
                answer()
                return {"result": CONFIG}

        async def found(*_args: Any) -> Any:
            return Client()

        monkeypatch.setattr(adapter_omada_raw._RawService, "_get_controller", found)
        monkeypatch.setattr(adapter_omada_raw._RawService, "_get_client", found)
    else:

        class Adapter:
            async def connect(self) -> bool:
                answer()
                return True

            async def disconnect(self) -> None:
                pass

            async def download_config(self) -> AdapterResult:
                return AdapterResult.ok({"config_xml": CONFIG})

            async def get_backup_list(self) -> AdapterResult:
                return AdapterResult.ok({"backups": [{"id": "1", "config_xml": CONFIG}]})

        monkeypatch.setattr(adapter_registry, "create_adapter", lambda **_kwargs: Adapter())

    app = FastAPI()
    for router in (
        gateway_router,
        adapter_mikrotik_system.router,
        adapter_omada_raw.router,
        adapter_omada_system.router,
        adapter_opnsense_system.router,
    ):
        app.include_router(router)

    async def session() -> Any:
        yield db_session

    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_current_active_user] = lambda: CurrentUser(
        user, ["controller:write"]
    )

    async def get() -> Any:
        transport = ASGITransport(app=app, raise_app_exceptions=False)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            if request.param == "omada-raw":
                body = {"method": "GET", "path": "/sites/abc/setting/exotic"}
                return await client.post(path.format(id=gateway.id), json=body)
            return await client.get(path.format(id=gateway.id))

    f.get = get
    return f


async def _records(db_session, download) -> list[AuditLogRecord]:
    rows = await db_session.scalars(
        select(AuditLogRecord).where(
            AuditLogRecord.resource_id == str(download.id),
            AuditLogRecord.resource_type.in_(["backup", "controller"]),
        )
    )
    return list(rows)


async def test_the_download_is_recorded_before_the_device_is_asked(db_session, download) -> None:
    """E506: a download the device then fails is recorded as well."""
    download.down = True
    answer = await download.get()
    assert answer.status_code >= 500 and download.asked == 1, answer.text
    await db_session.rollback()  # what the request had not saved goes, as it does live

    (row,) = await _records(db_session, download)
    assert row.actor_id == str(download.user_id)
    assert "opnsense>" not in str(row.extra_metadata)


async def test_a_download_that_works_is_recorded_once(db_session, download) -> None:
    """E506, E654: refusing what cannot be recorded does not record the rest twice."""
    answer = await download.get()
    assert answer.status_code == 200, answer.text
    assert download.asked == 1
    assert len(await _records(db_session, download)) == 1


async def test_without_its_record_nothing_is_downloaded(
    db_session, download, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E506, E654: a secret never leaves unrecorded."""

    async def _lost(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("the audit log is not writable")

    monkeypatch.setattr(AuditService, "persist_record", _lost)
    answer = await download.get()
    assert answer.status_code == 503, answer.text
    assert "audit log unavailable" in answer.text
    assert "edge" not in answer.text
    assert download.asked == 0
