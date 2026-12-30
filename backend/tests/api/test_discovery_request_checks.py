# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The credential test claims only what it saw (E1677), and a scan or an adoption is asked
for things that exist (E1681)."""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

import app.api.v1.endpoints.discovery as discovery
from app.models.core import Site
from app.models.devices import Device, DiscoveredHost
from app.services.discovered_hosts import upsert_batch
from app.services.scanner import ScanConfig, ScanProgress, ScanStatus
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    sign_in_as,
    use_session,
)

URL = "/api/v1/discovery"


@pytest.fixture
async def world(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Lab", slug=uuid4().hex)
    db_session.add(site)
    user = await account(db_session, org, "org_admin")
    await db_session.commit()
    use_session(db_session, monkeypatch)
    sign_in_as(user, monkeypatch, "*")
    async with client_from(fresh_address()) as client:
        # Past the token check, as a script with a key of its own.
        client.headers["X-API-Key"] = "none"
        yield SimpleNamespace(db=db_session, org=org, site=site, client=client)


# --- the credential test (E1677) ---

_LOGIN = ("admin", "made-up")


def _device(monkeypatch: pytest.MonkeyPatch, answer: Any) -> list[Any]:
    """A device that answers ``answer(scheme, login)``: a status, or one with its headers."""
    asked: list[Any] = []

    async def request(_method: str, url: str, auth: Any = None, **_kw: Any) -> Any:
        scheme = url.partition(":")[0]
        asked.append((scheme, auth))
        status = answer(scheme, auth)
        code, headers = status if isinstance(status, tuple) else (status, {})
        return SimpleNamespace(status_code=code, headers=headers)

    monkeypatch.setattr("app.core.security_utils.safe_http_request", request)
    return asked


async def _test_login(world: Any, password: str | None = _LOGIN[1]) -> dict[str, Any]:
    body = {"ip_address": "192.0.2.20", "username": _LOGIN[0], "password": password}
    answer = await world.client.post(f"{URL}/test-credentials", json=body)
    assert answer.status_code == 200, answer.text
    return answer.json()


@pytest.mark.parametrize("password", ["made-up", None])
async def test_a_page_that_is_open_to_all_says_nothing_about_a_login(
    world, monkeypatch: pytest.MonkeyPatch, password: str | None
) -> None:
    """E1677: any address with a page answered "Authentication successful"."""
    _device(monkeypatch, lambda _scheme, _auth: 200)
    result = await _test_login(world, password)
    assert result["success"] is False
    assert "did not ask for a login" in result["message"]
    assert "could not be checked" in result["message"]


async def test_a_login_counts_where_none_is_refused(
    world, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1677: it is still found right, and a wrong one wrong."""
    asked = _device(monkeypatch, lambda _scheme, auth: 200 if auth == _LOGIN else 401)
    result = await _test_login(world)
    assert (result["success"], result["message"]) == (
        True,
        "Authentication successful via HTTPS",
    )
    assert asked == [("https", _LOGIN), ("https", None)]
    result = await _test_login(world, "another")
    assert result["success"] is False and "Authentication failed" in result["message"]


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        ((401, {"www-authenticate": 'Digest realm="cam"'}), "a kind of login this test cannot"),
        (404, "answered with HTTP 404"),
    ],
)
async def test_other_answers_are_not_taken_for_a_verdict(
    world, monkeypatch: pytest.MonkeyPatch, answer: Any, said: str
) -> None:
    """E1677: a digest login was called wrong without a try, and a device that answered
    404 was one that could not be reached."""
    _device(monkeypatch, lambda _scheme, _auth: answer)
    result = await _test_login(world)
    assert result["success"] is False
    assert said in result["message"] and "could not be checked" in result["message"]


_DIGEST = (401, {"www-authenticate": 'Digest realm="cam"'})


@pytest.mark.parametrize(
    "answer", [200, 302, 404, 503, _DIGEST, "timeout", "broken off", "certificate"]
)
async def test_a_login_is_not_sent_readable_to_a_port_that_speaks_tls(
    world, monkeypatch: pytest.MonkeyPatch, answer: Any
) -> None:
    """E1733: after an answer over HTTPS that settled nothing, the same login went to the same
    port over plain HTTP."""

    def said(_scheme: str, _auth: Any) -> Any:
        if answer == "timeout":
            raise httpx.ReadTimeout("no answer")
        if answer == "broken off":
            raise httpx.ReadError("reset")
        if answer == "certificate":
            why = ssl.SSLCertVerificationError(1, "certificate verify failed")
            why.verify_code, why.verify_message = 18, "self-signed certificate"
            raise httpx.ConnectError("refused") from why
        return answer

    asked = _device(monkeypatch, said)
    result = await _test_login(world)
    assert result["success"] is False
    assert {scheme for scheme, _auth in asked} == {"https"}


async def test_a_port_without_tls_is_still_asked(world, monkeypatch: pytest.MonkeyPatch) -> None:
    """E1733: a device that has plain HTTP only is tested as before."""

    def said(scheme: str, auth: Any) -> Any:
        if scheme == "https":
            raise httpx.ConnectError("wrong version number")
        return 200 if auth == _LOGIN else 401

    _device(monkeypatch, said)
    result = await _test_login(world)
    assert result["message"] == "Authentication successful via HTTP"


@pytest.mark.parametrize("plain", [True, False])
async def test_a_port_that_is_silent_to_tls_gets_the_login_once_it_spoke_plain_http(
    world, monkeypatch: pytest.MonkeyPatch, plain: bool
) -> None:
    """E1758: a camera's port 80 lets a TLS handshake wait. That ended the test as failed and
    plain HTTP was never tried. A slow TLS port looks the same and never gets the login."""

    def said(scheme: str, auth: Any) -> Any:
        if scheme == "https":
            raise httpx.ConnectTimeout("handshake")
        if not plain:
            raise httpx.RemoteProtocolError("not HTTP")
        return 200 if auth == _LOGIN else 401

    asked = _device(monkeypatch, said)
    result = await _test_login(world)
    readable = [auth for scheme, auth in asked if scheme == "http"]
    if plain:
        assert result["message"] == "Authentication successful via HTTP"
        assert readable[0] is None
    else:
        assert result["message"] == "Could not connect to target device"
        assert readable == [None]


@pytest.mark.parametrize("answer", [400, 302, 200])
async def test_a_slow_tls_port_that_answers_plain_http_does_not_get_the_login(
    world, monkeypatch: pytest.MonkeyPatch, answer: int
) -> None:
    """Most servers answer plain HTTP on their TLS port, with "400, this port requires TLS"
    or a redirect. That counted as "it speaks plain HTTP", and the login followed, readable."""

    def said(scheme: str, _auth: Any) -> Any:
        if scheme == "https":
            raise httpx.ConnectTimeout("handshake")
        return answer

    asked = _device(monkeypatch, said)
    result = await _test_login(world)
    assert result["success"] is False
    assert "could not be checked" in result["message"]
    assert {auth for scheme, auth in asked if scheme == "http"} == {None}


# --- adoption (E1681) ---


async def _devices(world: Any) -> list[str]:
    found = select(Device.name).where(Device.site_id == world.site.id).order_by(Device.name)
    return list(await world.db.scalars(found))


@pytest.mark.parametrize(
    ("wrong", "said"),
    [
        ({"ip_address": "nonsense"}, "not an IP address"),
        ({"ip_address": "192.0.2.300"}, "not an IP address"),
        ({"mac_address": "nonsense"}, "not a MAC address"),
        ({"name": "  "}, "needs a name"),
    ],
)
async def test_only_a_device_is_adopted(world, wrong: dict[str, str], said: str) -> None:
    """E1681: "nonsense" became a device that was online. In a batch the others are still
    adopted."""
    good = {"site_id": str(world.site.id), "ip_address": "192.0.2.20", "name": "good"}
    answer = await world.client.post(f"{URL}/adopt", json={**good, **wrong})
    assert answer.status_code == 422 and said in answer.text, answer.text
    assert await _devices(world) == []

    answer = await world.client.post(
        f"{URL}/adopt/bulk", json={"devices": [{**good, "name": "bad", **wrong}, good]}
    )
    assert answer.status_code == 200, answer.text
    first, second = answer.json()["results"]
    assert first["status"] == "failed" and said in first["error"], first
    assert second["status"] == "adopted"
    assert await _devices(world) == ["good"]


@pytest.mark.parametrize("mac", ["00:1A:2b:03:04:05", "001a.2b03.0405", "0:1a:2b:3:4:5"])
async def test_every_way_to_write_a_mac_is_one(world, mac: str) -> None:
    """E1681: the last is how arp of macOS writes it. (A guard.)"""
    body = {"site_id": str(world.site.id), "ip_address": "2001:db8::20", "name": "good"}
    answer = await world.client.post(f"{URL}/adopt", json={**body, "mac_address": mac})
    assert answer.status_code == 200, answer.text


async def test_a_host_stored_with_an_odd_mac_can_still_be_adopted(world) -> None:
    """E1681: an older scan stored what it was sent. (A guard.)"""
    host = DiscoveredHost(
        organization_id=world.org.id,
        site_id=world.site.id,
        ip_address="192.0.2.21",
        mac_address="UNKNOWN",
    )
    world.db.add(host)
    await world.db.commit()
    body = {"site_id": str(world.site.id), "ip_address": "192.0.2.21", "name": "old"}
    answer = await world.client.post(f"{URL}/adopt", json={**body, "mac_address": "unknown"})
    assert answer.status_code == 200, answer.text


async def test_what_is_no_host_is_skipped_in_a_report(world) -> None:
    """E1681: one odd line does not lose the others, and is counted as skipped."""
    lines = [
        {"ip_address": "nonsense", "mac_address": "00:1a:2b:03:04:05"},
        {"ip_address": "192.0.2.22", "mac_address": "nonsense", "open_ports": [80, 70000]},
    ]
    answer = await world.client.post(
        f"{URL}/results", json={"site_id": str(world.site.id), "results": lines}
    )
    assert answer.status_code == 200, answer.text
    assert (answer.json()["created"], answer.json()["skipped"]) == (1, 1)
    found = select(DiscoveredHost).where(DiscoveredHost.site_id == world.site.id)
    [host] = list(await world.db.scalars(found))
    assert (host.ip_address, host.mac_address, host.open_ports) == ("192.0.2.22", None, [80])


@pytest.mark.parametrize("mac", ["02:00:00:00:00:10:AA:BB", "nonsense", ["02:00:00:00:00:10"]])
async def test_an_agent_s_host_is_kept_without_what_is_no_mac(world, mac: Any) -> None:
    """E1681: the way of the agent's own connection, where nothing was looked at before."""
    summary = await upsert_batch(
        world.db,
        site_id=world.site.id,
        organization_id=world.org.id,
        discovered_by_agent_id=None,
        hosts=[{"ip_address": "192.0.2.23", "mac_address": mac}, {"ip_address": "nonsense"}],
    )
    assert (summary["created"], summary["skipped"]) == (1, 1)
    found = select(DiscoveredHost).where(DiscoveredHost.site_id == world.site.id)
    [host] = list(await world.db.scalars(found))
    assert (host.ip_address, host.mac_address) == ("192.0.2.23", None)


# --- scans (E1681) ---


class _Scanner:
    """Finds nothing: ends at once, is stopped half way, or breaks."""

    how = "completed"

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.progress = ScanProgress(scan_id=uuid4().hex, started_at=datetime.now(UTC))

    def cancel(self) -> None:
        self.progress.status = ScanStatus.CANCELLED

    async def scan(self, progress_callback: Any) -> AsyncIterator[Any]:
        progress_callback(self.progress)
        if self.how == "cancelled":
            await asyncio.sleep(5)
        if self.how == "failed":
            raise RuntimeError("no route")
        self.progress.status = ScanStatus.COMPLETED
        progress_callback(self.progress)
        for host in ():
            yield host


@pytest.fixture
def scans(monkeypatch: pytest.MonkeyPatch) -> type[_Scanner]:
    async def no_store() -> None:
        return None

    monkeypatch.setattr(discovery, "_active_scans", {})
    monkeypatch.setattr(discovery, "_scan_store", no_store)
    monkeypatch.setattr(discovery, "NetworkScanner", _Scanner)
    return _Scanner


async def test_a_scan_is_asked_for_what_exists(world, scans) -> None:
    """E1681: an unknown method and an unknown site were ignored, a port tried."""
    foreign = await organization(world.db)
    other = Site(id=uuid4(), organization_id=foreign.id, name="Else", slug="else")
    world.db.add(other)
    await world.db.commit()
    body = {"targets": ["192.0.2.20"]}
    for wrong, code, said in (
        ({"scan_methods": ["tcp_connect", "nonsense"]}, 422, "unknown scan method"),
        ({"tcp_ports": [80, 0]}, 422, "must be 1-65535"),
        ({"tcp_ports": [65536]}, 422, "must be 1-65535"),
        ({"site_id": "nonsense"}, 404, "Site not found"),
        ({"site_id": str(uuid4())}, 404, "Site not found"),
        ({"site_id": str(other.id)}, 404, "Site not found"),
    ):
        answer = await world.client.post(f"{URL}/scan", json={**body, **wrong})
        assert answer.status_code == code and said in answer.text, (wrong, answer.text)
    good = {"scan_methods": ["tcp_connect", "mdns", "ssdp"], "tcp_ports": [1, 65535]}
    for site in ("", str(world.site.id)):
        answer = await world.client.post(f"{URL}/scan", json={**body, **good, "site_id": site})
        assert answer.status_code == 200, answer.text


@pytest.mark.parametrize("how", ["completed", "cancelled", "failed"])
async def test_a_scan_that_is_over_has_an_end(
    world, scans, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """E1681: completed_at was null for every scan."""
    monkeypatch.setattr(_Scanner, "how", how)
    started = await world.client.post(f"{URL}/scan", json={"targets": ["192.0.2.20"]})
    scan = f"{URL}/scan/{started.json()['scan_id']}"
    if how == "cancelled":
        assert (await world.client.get(f"{scan}/results")).json()["completed_at"] is None
        assert (await world.client.post(f"{scan}/cancel")).status_code == 200
        await asyncio.sleep(0.05)
    result = (await world.client.get(f"{scan}/results")).json()
    assert result["status"] == how
    assert result["completed_at"] >= result["started_at"]
