"""The UniFi module's routes answer an error by what went wrong.

They turned every error into a 400 with its text (lab read pass, 2026-12-15): a console
that timed out, refused the stored login or does not have a path read as the caller's
mistake. Now only what the caller sent is a 400; the controller's failures reach the
adapter error handlers (502, 504, 501, or the controller's own 4xx), and a FreeSDN bug
is a 500.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.adapters.exceptions import (
    AdapterConnectionError,
    AdapterTimeoutError,
    CapabilityNotSupportedError,
)
from app.adapters.unifi.exceptions import UniFiAPIError, UniFiAuthError, UniFiInputError
from app.adapters.unifi.validators import validate_object_id, validate_site
from app.api.v1.endpoints import unifi_devices, unifi_system
from app.api.v1.endpoints.unifi_deps import get_adapter_for_controller
from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.middleware import setup_exception_handlers
from app.models.core import User

CTRL = uuid4()


class _Console:
    """Stands in for the pooled adapter: raises what the test gives it."""

    def __init__(self, error: BaseException | None) -> None:
        self.error = error

    async def get_controller_info(self) -> dict[str, str]:
        if self.error is not None:
            raise self.error
        return {"version": "11.1.61"}

    async def get_sysinfo(self, site: str) -> dict[str, str]:
        validate_site(site)
        if self.error is not None:
            raise self.error
        return {"version": "11.1.61"}

    async def get_device(self, site: str, mac: str) -> None:
        return None

    async def disconnect(self) -> None:
        return None


def _client(error: BaseException | None) -> AsyncClient:
    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(unifi_system.router)
    app.include_router(unifi_devices.router)
    user = User(
        id=uuid4(),
        organization_id=uuid4(),
        email="routes@example.test",
        hashed_password="synthetic",
        role="super_admin",
        is_active=True,
    )
    app.dependency_overrides[get_current_active_user] = lambda: CurrentUser(user, ["*"])
    app.dependency_overrides[get_adapter_for_controller] = lambda: _Console(error)
    return AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://ui.test"
    )


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (None, 200),
        (AdapterConnectionError("console unreachable", adapter_id="unifi"), 502),
        (UniFiAuthError("login refused", adapter_id="unifi"), 502),
        (AdapterTimeoutError("console timed out", adapter_id="unifi"), 504),
        (CapabilityNotSupportedError("no such path on this console", adapter_id="unifi"), 501),
        (UniFiAPIError("api.err.ServerError", status_code=500), 502),
        (UniFiAPIError("api.err.InvalidPayload", status_code=400), 400),
        (RuntimeError("a FreeSDN bug"), 500),
    ],
    ids=["ok", "unreachable", "login", "timeout", "unsupported", "5xx", "4xx", "bug"],
)
async def test_a_controller_failure_is_not_the_callers_mistake(
    error: BaseException | None, status: int
) -> None:
    async with _client(error) as client:
        answer = await client.get(f"/unifi/{CTRL}/system/info")
    assert answer.status_code == status, answer.text


async def test_what_the_caller_sent_is_a_400() -> None:
    async with _client(None) as client:
        answer = await client.get(f"/unifi/{CTRL}/system/sites/not!a-site/sysinfo")
    assert answer.status_code == 400, answer.text
    assert "invalid UniFi site name" in answer.text


async def test_an_unknown_device_is_still_a_404() -> None:
    async with _client(None) as client:
        answer = await client.get(
            f"/unifi/{CTRL}/sites/default/devices/aa:bb:cc:dd:ee:ff/port-overrides"
        )
    assert answer.status_code == 404, answer.text


def test_the_validators_refuse_with_the_callers_error() -> None:
    for bad in (lambda: validate_site("not!a-site"), lambda: validate_object_id("../x")):
        with pytest.raises(UniFiInputError) as refused:
            bad()
        assert refused.value.status_code == 400
