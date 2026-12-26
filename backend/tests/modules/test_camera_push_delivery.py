# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Where a camera alert's browser push goes (E1466, E1473).

The address of a push subscription is what the signed-in browser sent. FreeSDN posted to
whatever it said, http and private addresses included, followed redirects and waited
without a time limit. And an account that was disabled or deleted kept its subscription,
so its phone kept getting the alerts. Real PostgreSQL and the real push library; nothing
leaves the machine.
"""

from __future__ import annotations

import base64
import socket
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError
from sqlalchemy import delete, select

from app.db.session import CelerySessionLocal
from app.models.core import Organization, User
from app.modules.cameras import push_service
from app.modules.cameras.models import PushSubscription

PUBLIC = "https://push.example.com/send/token-1"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _point(key: ec.EllipticCurvePrivateKey) -> str:
    return _b64(
        key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
    )


@pytest_asyncio.fixture
async def org(monkeypatch: pytest.MonkeyPatch):
    server = ec.generate_private_key(ec.SECP256R1())
    private = _b64(server.private_numbers().private_value.to_bytes(32, "big"))
    monkeypatch.setattr(push_service.settings, "VAPID_PRIVATE_KEY", private)
    monkeypatch.setattr(push_service.settings, "VAPID_PUBLIC_KEY", _point(server))
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="push", slug=f"push-{org_id.hex}"))
        await db.commit()
    try:
        yield org_id
    finally:
        async with CelerySessionLocal() as db:
            for model in (PushSubscription, User):
                await db.execute(delete(model).where(model.organization_id == org_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


@pytest.fixture
def posted(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every address the push library itself posts to."""
    import requests

    urls: list[str] = []

    def request(_self: Any, method: str, url: str, **_kw: Any) -> Any:
        urls.append(url)
        return SimpleNamespace(status_code=201, reason="", text="", headers={})

    monkeypatch.setattr(requests.Session, "request", request)
    return urls


async def _subscribed(org_id: UUID, endpoint: str, **account: Any) -> None:
    async with CelerySessionLocal() as db:
        user = User(
            id=uuid4(),
            organization_id=org_id,
            email=f"{uuid4().hex}@example.com",
            username=uuid4().hex,
            hashed_password="x",
            role="org_admin",
            **account,
        )
        db.add(user)
        await db.flush()
        db.add(
            PushSubscription(
                user_id=user.id,
                organization_id=org_id,
                endpoint=endpoint,
                p256dh=_point(ec.generate_private_key(ec.SECP256R1())),
                auth=_b64(b"0123456789abcdef"),
            )
        )
        await db.commit()


async def _send(org_id: UUID, site_id: UUID | None = None) -> int:
    async with CelerySessionLocal() as db:
        return await push_service.PushService(db).send_to_org(
            org_id, {"title": "Line crossing", "body": "lobby"}, site_id=site_id
        )


async def _left(org_id: UUID) -> list[str]:
    async with CelerySessionLocal() as db:
        rows = await db.execute(
            select(PushSubscription.endpoint).where(PushSubscription.organization_id == org_id)
        )
        return sorted(rows.scalars().all())


def _answers(monkeypatch: pytest.MonkeyPatch, status: int) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []

    async def request(method: str, url: str, **kw: Any) -> Any:
        sent.append({"method": method, "url": url, **kw})
        return SimpleNamespace(status_code=status)

    monkeypatch.setattr("app.core.security_utils.safe_http_request", request)
    return sent


@pytest.mark.parametrize(
    "endpoint",
    ["http://push.example.com/send/1", "https://192.0.2.10/send/1", "https://inside.example.com/1"],
)
async def test_nothing_is_sent_to_http_or_to_a_private_address(
    endpoint: str, org: UUID, posted: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1466. The last name points to a private address. The subscription is kept: only
    the push service itself can say that one is gone."""
    lookup = socket.getaddrinfo

    def names(host: Any, *args: Any, **kw: Any) -> Any:
        if str(host).endswith("example.com"):
            return [(2, 1, 6, "", ("192.0.2.10", 0))]
        return lookup(host, *args, **kw)  # the test's own database

    monkeypatch.setattr(socket, "getaddrinfo", names)
    await _subscribed(org, endpoint)
    assert await _send(org) == 0
    assert posted == []
    assert await _left(org) == [endpoint]


@pytest.mark.parametrize(
    ("status", "delivered", "kept"), [(201, 1, True), (302, 0, True), (410, 0, False)]
)
async def test_a_push_goes_out_over_the_checked_connection(
    status: int,
    delivered: int,
    kept: bool,
    org: UUID,
    posted: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1466: encrypted and signed by the library, sent https only, with a time limit and
    without following a redirect, which counts as not delivered."""
    sent = _answers(monkeypatch, status)
    await _subscribed(org, PUBLIC)
    assert await _send(org) == delivered
    assert posted == []
    [request] = sent
    assert (request["method"], request["url"]) == ("POST", PUBLIC)
    assert request["allowed_schemes"] == frozenset({"https"})
    assert 0 < request["timeout"] <= 10 and not request.get("follow_redirects")
    headers = {name.lower(): value for name, value in request["headers"].items()}
    assert headers["ttl"] == "60" and headers["content-encoding"] == "aes128gcm"
    assert headers["authorization"].startswith("vapid ")
    assert request["content"] and b"Line crossing" not in request["content"]
    assert await _left(org) == ([PUBLIC] if kept else [])


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://push.example.com/send/1",
        "https://192.0.2.10/send/1",
        "https://[::1]/send/1",
        "https://localhost/send/1",
        "https:///send/1",
        "https://push.example.com/a\r\nb",
        "not an address",
    ],
)
def test_a_browser_cannot_subscribe_such_an_address(endpoint: str) -> None:
    """E1466."""
    from app.modules.cameras.api import PushSubscribeRequest

    keys = {"p256dh": "k", "auth": "a"}
    assert PushSubscribeRequest(endpoint=PUBLIC, keys=keys).endpoint == PUBLIC
    with pytest.raises(ValidationError):
        PushSubscribeRequest(endpoint=endpoint, keys=keys)


@pytest.mark.parametrize("site_id", [None, uuid4()])
async def test_a_disabled_or_deleted_account_gets_no_push(
    site_id: UUID | None, org: UUID, posted: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1473: also for an alert without a site, which goes to the whole organization."""
    sent = _answers(monkeypatch, 201)
    await _subscribed(org, PUBLIC)
    await _subscribed(org, PUBLIC + "-disabled", is_active=False)
    await _subscribed(org, PUBLIC + "-deleted", deleted_at=datetime.now(UTC))
    assert await _send(org, site_id) == 1
    assert [request["url"] for request in sent] + posted == [PUBLIC]
