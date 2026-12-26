# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A blocked address cannot sign in, and an automatic block spares the operator (E282).

Blocks, an administrator's and the automatic ones after ten wrong passwords, were only
ever listed: nothing asked for them at sign-in. The real routes on PostgreSQL; the rule
itself is described on ``PersistentSecurityAuditService.is_sign_in_refused``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import jwt
import ldap3
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.api.v1.endpoints import auth as auth_routes
from app.api.v1.endpoints import sso as sso_routes
from app.core.config import settings
from app.core.user_lifecycle import (
    lock_user_lifecycle,
    try_lock_user_lifecycle,
    user_lifecycle_busy,
)
from app.db.session import create_test_engine
from app.main import app
from app.models.core import UserSession
from app.models.security_audit import (
    AuditLogRecord,
    FailedLoginRecord,
    IPBlockRecord,
    SecurityEventRecord,
)
from app.models.sso import SSOProtocol, SSOProvider, SSOProviderStatus, SSOSession
from app.services import sso
from app.services.organization import TIER_QUOTAS, OrganizationTier
from app.services.security_audit import PersistentSecurityAuditService as Svc
from tests.account_helpers import (
    PASSWORD,
    account,
    client_from,
    fresh_address,
    organization,
    request_from,
    sign_in,
    signed_in,
    use_session,
)

REFUSED = (429, "Too many login attempts. Try again later.")
DIRECTORY_FAULT = "The directory server could not check this sign-in. Try again later."


@pytest.fixture
async def org(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    return await organization(db_session)


async def _ten_failures(db_session, address: str, name: str = "nobody@example.com") -> None:
    for _ in range(10):
        await Svc.record_failed_login(db_session, username=name, ip_address=address)


def _said(answer: Any) -> tuple[int, str]:
    return answer.status_code, answer.json()["error"]["message"]


async def _signed_in_from(address: str, user: Any) -> None:
    await auth_routes._audit_auth_event(action="login", request=request_from(address), user=user)


async def test_a_blocked_address_is_refused_and_another_is_not(db_session, org) -> None:
    user = await account(db_session, org)
    blocked = fresh_address()
    await Svc.block_ip(db_session, ip_address=blocked, reason="manual")

    known = await sign_in(blocked, user.email)
    unknown = await sign_in(blocked, "nobody@example.com")

    assert _said(known) == REFUSED
    assert _said(unknown) == REFUSED, "no hint who exists"
    assert (await sign_in(fresh_address(), user.email)).status_code == 200


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/api/v1/auth/token", {"data": {"username": "someone", "password": "wrong"}}),
        ("/api/v1/auth/login/mfa", {"json": {"mfa_token": "x" * 40, "code": "123456"}}),
        ("/api/v1/auth/sso/oidc/callback", {"json": {"state": "unknown", "code": "c"}}),
        ("/api/v1/auth/sso/saml/callback", {"json": {"state": "unknown", "saml_response": "r"}}),
        (
            "/api/v1/auth/sso/ldap/authenticate",
            {"json": {"provider_slug": "none", "username": "someone", "password": "wrong"}},
        ),
    ],
)
async def test_every_way_to_sign_in_asks(db_session, org, path: str, body: dict[str, Any]) -> None:
    address = fresh_address()
    async with client_from(address) as client:
        before = await client.post(path, **body)
        await Svc.block_ip(db_session, ip_address=address, reason="manual")
        after = await client.post(path, **body)

    assert before.status_code not in (422, 429), before.text
    assert _said(after) == REFUSED


async def test_a_session_that_is_open_goes_on(db_session, org) -> None:
    user = await account(db_session, org)
    address = fresh_address()
    async with client_from(address) as client:
        token = await client.post(
            "/api/v1/auth/token", data={"username": user.email, "password": PASSWORD}
        )
        await Svc.block_ip(db_session, ip_address=address, reason="manual")
        me = await client.get(
            "/api/v1/auth/me", headers={"Authorization": "Bearer " + token.json()["access_token"]}
        )
    assert me.status_code == 200, me.text


async def test_ten_wrong_passwords_block_until_the_block_ends(db_session, org) -> None:
    user = await account(db_session, org)
    address = fresh_address()
    await _ten_failures(db_session, address)

    block = await Svc.auto_block_brute_force(db_session, address, "nobody@example.com")

    assert block is not None and block.expires_at is not None
    assert block.expires_at - block.blocked_at == timedelta(hours=1)
    assert (await sign_in(address, user.email)).status_code == 429
    # The expiry sweep has not run: the block is still marked active.
    await db_session.execute(
        update(IPBlockRecord)
        .where(IPBlockRecord.id == block.id)
        .values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
    )
    db_session.expire(block)
    assert (await sign_in(address, user.email)).status_code == 200


async def test_ten_wrong_names_do_not_lock_out_an_office(db_session, org) -> None:
    """Everybody in an office, or behind an outer load balancer, has one address. Ten wrong
    passwords for a made-up name refused all of them for a day, unless an administrator had
    signed in from there the day before."""
    office = fresh_address()
    colleague = await account(db_session, org, "viewer")
    assert (await sign_in(office, colleague.email)).status_code == 200
    await _signed_in_days_ago(db_session, office, 20)
    await _ten_failures(db_session, office, "made-up")

    assert await Svc.auto_block_brute_force(db_session, office, "made-up") is None

    another = await account(db_session, org, "operator")
    assert (await sign_in(office, another.email)).status_code == 200


async def _signed_in_days_ago(db_session, address: str, days: int) -> None:
    """Move every trace of a sign-in from this address into the past."""
    then = datetime.now(UTC) - timedelta(days=days)
    await db_session.execute(
        update(SecurityEventRecord)
        .where(SecurityEventRecord.ip_address == address)
        .values(timestamp=then)
    )
    await db_session.execute(
        update(UserSession).where(UserSession.ip_address == address).values(last_used_at=then)
    )


async def test_renewing_a_session_from_an_address_spares_it(db_session, org) -> None:
    """A browser that stays signed in for weeks only ever renews its session."""
    user = await account(db_session, org)
    office = fresh_address()
    async with client_from(fresh_address()) as home:
        tokens = (
            await home.post(
                "/api/v1/auth/token", data={"username": user.email, "password": PASSWORD}
            )
        ).json()
    async with client_from(office) as client:
        renewed = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        )
    assert renewed.status_code == 200, renewed.text
    await _ten_failures(db_session, office)

    assert await Svc.auto_block_brute_force(db_session, office, "nobody") is None


@pytest.mark.parametrize("whose", ["loopback", "proxy", "a_user"])
async def test_no_automatic_block_locks_out_the_operator(
    db_session, org, monkeypatch: pytest.MonkeyPatch, whose: str
) -> None:
    """The attempts are recorded, once per window, and nobody is blocked."""
    address = "127.0.0.1" if whose == "loopback" else fresh_address()
    if whose == "proxy":
        monkeypatch.setenv("FORWARDED_ALLOW_IPS", f"127.0.0.1, {address}/32")
    if whose == "a_user":
        await _signed_in_from(address, await account(db_session, org, "viewer"))
    await _ten_failures(db_session, address)

    for _sweep in range(2):
        assert await Svc.auto_block_brute_force(db_session, address, "nobody") is None

    assert not await Svc.is_ip_blocked(db_session, address)
    assert not await Svc.is_sign_in_refused(db_session, address)
    recorded = (
        await db_session.execute(
            select(SecurityEventRecord.event_type, SecurityEventRecord.outcome).where(
                SecurityEventRecord.ip_address == address,
                SecurityEventRecord.event_type.in_(("brute_force_attempt", "ip_blocked")),
            )
        )
    ).all()
    assert [tuple(row) for row in recorded] == [("brute_force_attempt", "not_blocked")]


@pytest.mark.parametrize("case", ["31_days_ago", "disabled", "deleted"])
async def test_only_a_recent_sign_in_of_an_active_account_spares_an_address(
    db_session, org, case: str
) -> None:
    user = await account(db_session, org, "org_admin")
    address = fresh_address()
    assert (await sign_in(address, user.email)).status_code == 200
    if case == "31_days_ago":
        await _signed_in_days_ago(db_session, address, 31)
    if case == "disabled":
        user.is_active = False
    if case == "deleted":
        user.deleted_at = datetime.now(UTC)
    await db_session.flush()
    await _ten_failures(db_session, address)

    assert await Svc.auto_block_brute_force(db_session, address, "nobody") is not None
    assert await Svc.is_sign_in_refused(db_session, address)


async def test_a_block_by_hand_counts_where_an_automatic_one_does_not(db_session, org) -> None:
    """An automatic block an older version left on the administrator's address is ignored;
    an administrator who blocks that address by hand means it."""
    admin = await account(db_session, org, "org_admin")
    address = fresh_address()
    await _signed_in_from(address, admin)
    await Svc.block_ip(
        db_session, ip_address=address, reason="brute_force", details={"auto_blocked": True}
    )
    assert (await sign_in(address, admin.email)).status_code == 200

    await Svc.block_ip(db_session, ip_address=address, reason="manual")

    assert (await sign_in(address, admin.email)).status_code == 429


@pytest.mark.parametrize("known", [True, False])
async def test_a_block_from_before_the_upgrade_spares_the_people_at_the_address(
    db_session, org, known: bool
) -> None:
    """A block set by hand refused nobody until this version. Whoever set one on the
    office's address did not learn that it was theirs."""
    user = await account(db_session, org)
    address = fresh_address()
    if known:
        await _signed_in_from(address, user)
    now = datetime.now(UTC)
    db_session.add(
        IPBlockRecord(
            ip_address=address,
            reason="manual",
            blocked_at=now - timedelta(days=3),
            expires_at=now + timedelta(days=300),
            is_active=True,
            failed_attempts=0,
            details={},
        )
    )
    await db_session.flush()

    assert (await sign_in(address, user.email)).status_code == (200 if known else 429)

    # Set again by hand, it is meant.
    await Svc.block_ip(db_session, ip_address=address, reason="manual")
    assert (await sign_in(address, user.email)).status_code == 429


async def test_the_server_itself_cannot_be_blocked_by_hand(db_session, org) -> None:
    user = await account(db_session, org, "super_admin")
    await Svc.block_ip(db_session, ip_address="127.0.0.1", reason="manual")
    assert not await Svc.is_sign_in_refused(db_session, "127.0.0.1")

    async with signed_in(user) as client:
        refused = await client.post("/api/v1/security/ip/block", json={"ip_address": "127.0.0.1"})
    assert refused.status_code == 400
    assert "refuse everybody" in refused.text


async def test_a_block_by_hand_counts_in_the_range_of_the_trusted_proxies(
    db_session, org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The documentation suggests 10.0.0.0/8 for FORWARDED_ALLOW_IPS, and then no client of
    a company network could be blocked. Only a proxy that does not name its client is
    everybody. The requests pass the middleware uvicorn puts in front of the app."""
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "127.0.0.1,10.0.0.0/8")
    trusted = ProxyHeadersMiddleware(app, trusted_hosts=["127.0.0.1", "10.0.0.0/8"])
    proxy, blocked, neighbour = [f"10.{fresh_address().split('.', 1)[1]}" for _ in range(3)]
    user = await account(db_session, org)

    async def through_the_proxy(client_address: str | None) -> int:
        headers = {"X-Forwarded-For": client_address} if client_address else {}
        transport = httpx.ASGITransport(app=trusted, client=(proxy, 41000))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            answer = await client.post(
                "/api/v1/auth/login",
                json={"login": user.email, "password": PASSWORD},
                headers=headers,
            )
        return answer.status_code

    assert await through_the_proxy(blocked) == 200
    async with signed_in(await account(db_session, org, "super_admin")) as admin:
        for address in (blocked, proxy):
            made = await admin.post(
                "/api/v1/security/ip/block",
                json={"ip_address": address, "confirm_shared": True},
            )
            assert made.status_code == 201, made.text

    assert await through_the_proxy(blocked) == 429
    assert await through_the_proxy(neighbour) == 200
    assert await through_the_proxy(None) == 200, "the proxy's own address is everybody"


async def test_a_block_of_an_outer_proxy_is_asked_about_first(
    db_session, org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The shipped edge names a client with every request. Behind another reverse proxy on
    the Docker host that client is the gateway of the network, for everybody. A super
    administrator who had signed in over the LAN could block it, and nobody else came in."""
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "172.28.0.0/16")
    trusted = ProxyHeadersMiddleware(app, trusted_hosts=["172.28.0.0/16"])
    edge, gateway = [f"172.28.{fresh_address().split('.', 2)[2]}" for _ in range(2)]
    users = [await account(db_session, org) for _ in range(2)]

    async def through_the_edge(user: Any) -> int:
        transport = httpx.ASGITransport(app=trusted, client=(edge, 41000))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            answer = await client.post(
                "/api/v1/auth/login",
                json={"login": user.email, "password": PASSWORD},
                headers={"X-Forwarded-For": gateway},
            )
        return answer.status_code

    assert [await through_the_edge(user) for user in users] == [200, 200]
    async with signed_in(await account(db_session, org, "super_admin")) as admin:
        asked = await admin.post("/api/v1/security/ip/block", json={"ip_address": gateway})
        status, text = _said(asked)
        assert status == 409, asked.text
        assert "FORWARDED_ALLOW_IPS" in text and "confirm_shared" in text
        assert all(user.username in text for user in users)
        assert await through_the_edge(users[0]) == 200

        made = await admin.post(
            "/api/v1/security/ip/block", json={"ip_address": gateway, "confirm_shared": True}
        )
        assert made.status_code == 201, made.text
    assert await through_the_edge(users[0]) == 429


@pytest.mark.parametrize(("people", "status"), [(0, 201), (1, 201), (2, 409), (7, 409)])
async def test_a_block_says_which_people_share_the_address(
    db_session, org, people: int, status: int
) -> None:
    """One person can be the one who is meant. An account counts once however often it signed
    in, and a disabled one does not."""
    address = fresh_address()
    users = [await account(db_session, org) for _ in range(people)]
    left = await account(db_session, org)
    for user in (*users, *users, left):
        await _signed_in_from(address, user)
    left.is_active = False
    await db_session.flush()

    async with signed_in(await account(db_session, org, "super_admin")) as admin:
        answer = await admin.post("/api/v1/security/ip/block", json={"ip_address": address})

    assert answer.status_code == status, answer.text
    assert await Svc.is_ip_blocked(db_session, address) is (status == 201)
    if status == 409:
        text = _said(answer)[1]
        assert f"{people} accounts signed in from this address" in text
        assert "FORWARDED_ALLOW_IPS" not in text and left.username not in text
        assert sum(user.username in text for user in users) == min(people, 5)
        assert (" and 2 more." in text) is (people == 7)


async def test_an_administrator_is_asked_before_blocking_their_own_address(db_session, org) -> None:
    """The only account there was their own, from the office last week, say, while they block
    it from home. Of the last super administrator nobody could undo it."""
    admin = await account(db_session, org, "super_admin")
    office = fresh_address()
    await _signed_in_from(office, admin)

    async with signed_in(admin) as client:
        asked = await client.post("/api/v1/security/ip/block", json={"ip_address": office})
        assert asked.status_code == 409, asked.text
        assert "You signed in from this address in the last 30 days" in _said(asked)[1]
        assert not await Svc.is_ip_blocked(db_session, office)
        made = await client.post(
            "/api/v1/security/ip/block", json={"ip_address": office, "confirm_shared": True}
        )
    assert made.status_code == 201, made.text


async def test_an_automatic_block_does_not_shorten_one_set_by_hand(db_session, org) -> None:
    address = fresh_address()
    until = datetime.now(UTC) + timedelta(days=30)
    await Svc.block_ip(db_session, ip_address=address, reason="manual", expires_at=until)
    await _ten_failures(db_session, address)

    block = await Svc.auto_block_brute_force(db_session, address, "nobody")

    assert block is not None and block.expires_at == until


async def test_after_an_unblock_only_later_failures_count(db_session, org) -> None:
    address = fresh_address()
    await _ten_failures(db_session, address)
    assert await Svc.auto_block_brute_force(db_session, address, "nobody") is not None
    await Svc.unblock_ip(db_session, address, reason="a colleague")

    assert await Svc.auto_block_brute_force(db_session, address, "nobody") is None
    assert not await Svc.is_sign_in_refused(db_session, address)

    await _ten_failures(db_session, address)
    assert await Svc.auto_block_brute_force(db_session, address, "nobody") is not None
    assert await Svc.is_sign_in_refused(db_session, address)


@pytest.mark.parametrize(
    ("typed", "client"),
    [("2001:DB8:0::5", "2001:db8::5"), ("198.51.100.77", "::ffff:198.51.100.77")],
)
async def test_a_block_counts_however_the_address_is_written(
    db_session, org, typed: str, client: str
) -> None:
    await Svc.block_ip(db_session, ip_address=typed, reason="manual")
    assert await Svc.is_sign_in_refused(db_session, client)
    assert await Svc.unblock_ip(db_session, client) is not None
    assert not await Svc.is_sign_in_refused(db_session, client)


async def test_nobody_blocks_the_address_they_are_signed_in_from(db_session, org) -> None:
    admin = await account(db_session, org, "super_admin")
    own, other = fresh_address(), fresh_address()
    async with signed_in(admin, own) as client:
        refused = await client.post("/api/v1/security/ip/block", json={"ip_address": own})
        blocked = await client.post(
            "/api/v1/security/ip/block",
            json={"ip_address": other, "details": {"auto_blocked": True}},
        )

    assert refused.status_code == 400
    assert "lock you out" in refused.text
    assert not await Svc.is_ip_blocked(db_session, own)
    assert blocked.status_code == 201, blocked.text
    # Nobody passes a block by hand off as an automatic one, which spares addresses.
    row = await db_session.scalar(select(IPBlockRecord).where(IPBlockRecord.ip_address == other))
    assert not (row.details or {}).get("auto_blocked")


async def test_an_sso_sign_in_of_an_administrator_is_recorded(db_session, org) -> None:
    """Without the event, an administrator who signs in by SSO had never signed in."""
    from types import SimpleNamespace

    from app.api.v1.endpoints.sso import _record_sign_in

    admin = await account(db_session, org, "org_admin")
    address = fresh_address()
    await _record_sign_in(request_from(address), SimpleNamespace(user=admin), method="oidc")
    await _ten_failures(db_session, address)

    assert await Svc.auto_block_brute_force(db_session, address, "nobody") is None


async def test_a_lock_that_ran_out_starts_a_new_count(db_session, org) -> None:
    """E293: the count stayed at five, so one typo after a lock locked the account again."""
    user = await account(
        db_session,
        org,
        failed_login_attempts=5,
        locked_until=datetime.now(UTC) - timedelta(minutes=1),
    )

    assert (await sign_in(fresh_address(), user.email, "a typo")).status_code == 401
    assert user.failed_login_attempts == 1
    assert (await sign_in(fresh_address(), user.email)).status_code == 200

    for _ in range(5):
        assert (await sign_in(fresh_address(), user.email, "a guess")).status_code == 401
    assert user.locked_until is not None and user.locked_until > datetime.now(UTC)


# --- the way out on the server ----------------------------------------------------


async def test_the_server_script_lists_and_lifts_blocks(
    db_session, org, capsys: pytest.CaptureFixture[str]
) -> None:
    """Nobody can sign in to lift a block that covers everybody."""
    from scripts import ip_blocks

    user = await account(db_session, org)
    blocked, other = fresh_address(), fresh_address()
    for address in (blocked, other):
        await Svc.block_ip(db_session, ip_address=address, reason="manual")
    await _ten_failures(db_session, blocked)
    assert (await sign_in(blocked, user.email)).status_code == 429

    ended = fresh_address()
    past = datetime.now(UTC) - timedelta(minutes=1)
    await Svc.block_ip(db_session, ip_address=ended, reason="manual", expires_at=past)

    listed = await ip_blocks.list_blocks(db_session)
    assert {blocked, other} <= set(listed) and ended not in listed
    assert blocked in capsys.readouterr().out
    assert await ip_blocks.lift(db_session, [blocked]) == 0

    assert (await sign_in(blocked, user.email)).status_code == 200
    assert (await sign_in(other, user.email)).status_code == 429
    assert await Svc.auto_block_brute_force(db_session, blocked, "nobody") is None
    assert await ip_blocks.lift(db_session, [blocked]) == 1, "it is not blocked any more"
    recorded = await db_session.scalar(
        select(SecurityEventRecord).where(
            SecurityEventRecord.ip_address == blocked,
            SecurityEventRecord.event_type == "ip_unblocked",
        )
    )
    assert recorded is not None


@pytest.mark.parametrize("script", ["ip_blocks.py", "manage.py"])
async def test_the_server_scripts_print_a_command_that_runs(script: str) -> None:
    """An installation by install.sh has its settings in .env.<tier>; without the option
    docker compose stops at the first setting it misses."""
    ran = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, f"scripts/{script}", "--help"],
        cwd=Path(__file__).resolve().parents[2],
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert ran.returncode == 0, ran.stderr
    command = f"docker compose --env-file .env.<tier> exec api python scripts/{script}"
    assert ran.stdout.count(command) == ran.stdout.count("docker compose ") >= 1


async def test_the_server_script_runs_on_its_own() -> None:
    """As in the container: a process of its own, started by its path."""
    backend = Path(__file__).resolve().parents[2]
    ran = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "scripts/ip_blocks.py", "list"],
        cwd=backend,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert ran.returncode == 0, ran.stderr
    assert "blocked" in ran.stdout or "until" in ran.stdout
    image = (backend / "Dockerfile").read_text(encoding="utf-8")
    assert "scripts/ip_blocks.py ./scripts/ip_blocks.py" in image, "not in the image"


# --- refused SSO and LDAP sign-ins ------------------------------------------------


async def _provider(db_session, org, protocol: SSOProtocol, **fields: Any) -> SSOProvider:
    provider = SSOProvider(
        id=uuid4(),
        organization_id=org.id,
        name="Company",
        slug="company-" + uuid4().hex[:8],
        protocol=protocol,
        status=SSOProviderStatus.ACTIVE,
        **fields,
    )
    db_session.add(provider)
    await db_session.flush()
    return provider


async def _recorded(db_session, address: str) -> list[FailedLoginRecord]:
    found = await db_session.execute(
        select(FailedLoginRecord).where(FailedLoginRecord.ip_address == address)
    )
    return list(found.scalars())


class _Directory:
    """An LDAP server that knows nobody, or does not answer."""

    entries: tuple[Any, ...] = ()
    result = {"description": "success"}
    answers = True

    def __init__(self, *_a: Any, **_k: Any) -> None:
        if not type(self).answers:
            raise OSError("no route to host")

    def open(self, **_k: Any) -> None:
        return None

    def start_tls(self, **_k: Any) -> bool:
        return True

    def bind(self, **_k: Any) -> bool:
        return True

    def search(self, *_a: Any, **_k: Any) -> bool:
        return True

    def unbind(self) -> None:
        return None


@pytest.mark.parametrize("answers", [True, False])
async def test_a_wrong_directory_password_is_a_failed_sign_in(
    db_session,
    org,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    answers: bool,
) -> None:
    """Nothing recorded them, so a directory password was guessed unseen and no address was
    ever blocked for it. A directory that is down has refused nobody."""
    monkeypatch.setattr(ldap3, "Connection", _Directory)
    monkeypatch.setattr(_Directory, "answers", answers)
    counted: list[str] = []

    async def count(name_key: str) -> None:
        counted.append(name_key)

    monkeypatch.setattr(auth_routes, "record_auth_user_failure", count)
    provider = await _provider(
        db_session, org, SSOProtocol.LDAP, ldap_url="ldap://10.20.30.40", ldap_base_dn="dc=example"
    )
    address = fresh_address()
    name = "jane-" + uuid4().hex[:8]

    async with client_from(address) as client:
        answer = await client.post(
            "/api/v1/auth/sso/ldap/authenticate",
            json={"provider_slug": provider.slug, "username": name, "password": "a-guess-9!"},
        )

    assert answer.status_code == 401, answer.text
    rows = await _recorded(db_session, address)
    assert counted == ([f"ldap:{name}"] if answers else []), "nor does it count for the person"
    said = answer.json()["error"]["message"]
    if not answers:
        assert rows == []
        # What the library says of our own server and account is for the log.
        assert said == DIRECTORY_FAULT
        assert "no route to host" in caplog.text
        return
    assert said == auth_routes.WRONG_LOGIN
    [row] = rows
    assert (row.username, row.reason) == (name, "ldap_refused")
    assert row.request_metadata == {"method": "ldap", "provider": provider.slug}
    assert "a-guess-9!" not in str({c.name: getattr(row, c.name) for c in row.__table__.columns})


@pytest.mark.parametrize(
    ("result", "refused"),
    [
        ("unwillingToPerform", True),
        ("constraintViolation", True),
        ("insufficientAccessRights", True),
        ("busy", False),
        ("other", False),
        ("confidentialityRequired", False),
    ],
)
async def test_a_directory_that_refuses_a_locked_account_is_a_failed_sign_in(
    db_session, org, monkeypatch: pytest.MonkeyPatch, result: str, refused: bool
) -> None:
    """Some directories answer so for an account they have locked, before they look at the
    password, so whoever went on guessing was seen no more. It is counted for the address,
    and does not lock the account of that name here. An answer about the directory or our
    settings is no refusal: ten of those blocked an office."""
    user = await account(db_session, org)

    class Locked(_Directory):
        entries = (SimpleNamespace(entry_dn="uid=jane,dc=example"),)

        def __init__(self, *_a: Any, **options: Any) -> None:
            self._user = options["user"]

        def bind(self, **_k: Any) -> bool:
            if self._user != self.entries[0].entry_dn:
                return True
            self.result = {"description": result}
            return False

    monkeypatch.setattr(ldap3, "Connection", Locked)
    provider = await _provider(
        db_session, org, SSOProtocol.LDAP, ldap_url="ldap://10.20.30.40", ldap_base_dn="dc=example"
    )
    address = fresh_address()
    async with client_from(address) as client:
        answer = await client.post(
            "/api/v1/auth/sso/ldap/authenticate",
            json={"provider_slug": provider.slug, "username": user.email, "password": "a-guess-9!"},
        )

    assert answer.status_code == 401, answer.text
    said = answer.json()["error"]["message"]
    assert said == (auth_routes.WRONG_LOGIN if refused else DIRECTORY_FAULT)
    recorded = [(user.email, f"ldap_{result}")] if refused else []
    assert [(r.username, r.reason) for r in await _recorded(db_session, address)] == recorded
    assert await Svc.check_brute_force(db_session, address) == (False, len(recorded))
    await db_session.refresh(user)
    assert (user.failed_login_attempts or 0, user.locked_until) == (0, None)


class _Jane:
    """Jane as the directory has her, with these attributes."""

    entry_dn = "uid=jane,dc=example"

    def __init__(self, **attributes: str) -> None:
        self._attributes = attributes
        self.entry_attributes = tuple(attributes)

    def __getitem__(self, name: str) -> Any:
        return SimpleNamespace(value=self._attributes[name])


@pytest.mark.parametrize(
    ("reason", "logged"),
    [
        ("account_inactive", "Account is unavailable"),
        ("account_locked", "Account is temporarily locked"),
        ("account_not_linked", "email address exists already and signs in another way"),
        ("account_missing", "JIT provisioning is disabled"),
        ("account_without_email", "No email claim"),
        ("account_refused", "Invalid account profile"),
        ("account_changed", "Account changed; start a new sign-in"),
        ("account_provider_changed", "Identity provider changed; start a new sign-in"),
        ("account_identity_changed", "Account identity changed; start a new sign-in"),
        ("account_over_quota", "as many users as its quota allows"),
    ],
)
async def test_the_right_directory_password_is_told_to_nobody(
    db_session,
    org,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    reason: str,
    logged: str,
) -> None:
    """What stands in the way here was the answer, and it comes only after the directory took
    the password. So whoever guessed one read that it was right. Then only the wrong ones
    counted, and the block told it: every refusal counts, for the name and the address. And
    the lock on accounts was held while the refusal was recorded, so the same guess once more
    at that moment had to wait, which no wrong one does."""
    provider = await _provider(
        db_session,
        org,
        SSOProtocol.LDAP,
        ldap_url="ldap://10.20.30.40",
        ldap_base_dn="dc=example",
        jit_provisioning=reason != "account_missing",
        attribute_mapping={"username": "uid"},
    )
    mail = f"jane-{uuid4().hex[:8]}@example.com"
    attributes = {"mail": mail, "uid": "jane-" + uuid4().hex[:8]}
    if reason in ("account_changed", "account_provider_changed"):
        # Somebody changes it while the directory answers: no two readings are the same.
        what = "account" if reason == "account_changed" else "provider"
        monkeypatch.setattr(
            sso.SSOService, f"_{what}_security_state", staticmethod(lambda _row: {"now": uuid4()})
        )
    elif reason == "account_identity_changed":
        # Only the unique index sees this one, as with two first sign-ins at one moment.
        await account(
            db_session,
            org,
            auth_provider="oidc",
            sso_provider_id=provider.id,
            external_id=_Jane.entry_dn,
        )
    elif reason == "account_over_quota":
        monkeypatch.setattr(settings, "ENFORCE_ORG_QUOTAS", True)
        for _ in range(TIER_QUOTAS[OrganizationTier.FREE].max_users):
            await account(db_session, org)
    if reason in ("account_inactive", "account_locked", "account_changed"):
        until = datetime.now(UTC) + timedelta(minutes=20)
        await account(
            db_session,
            org,
            email=mail,
            auth_provider="ldap",
            sso_provider_id=provider.id,
            external_id=_Jane.entry_dn,
            is_active=reason != "account_inactive",
            locked_until=until if reason == "account_locked" else None,
        )
    elif reason == "account_not_linked":
        await account(db_session, org, email=mail)
    elif reason == "account_without_email":
        del attributes["mail"]
    elif reason == "account_refused":
        attributes["uid"] = "x" * 101

    class Found(_Directory):
        entries = (_Jane(**attributes),)

    monkeypatch.setattr(ldap3, "Connection", Found)
    counted: list[str] = []
    locked: list[bool] = []
    free: list[bool] = []

    async def count(name_key: str) -> None:
        counted.append(name_key)

    async def lock(db: Any) -> bool:
        locked.append(await try_lock_user_lifecycle(db))
        return locked[-1]

    record = sso_routes._record_refusal

    async def recording(*args: Any, **kwargs: Any) -> None:
        async with _another_connection() as other:
            free.append(await try_lock_user_lifecycle(other))
        await record(*args, **kwargs)

    monkeypatch.setattr(auth_routes, "record_auth_user_failure", count)
    monkeypatch.setattr(sso, "try_lock_user_lifecycle", lock)
    monkeypatch.setattr(sso_routes, "_record_refusal", recording)
    await db_session.commit()
    address = fresh_address()
    with caplog.at_level(logging.WARNING, logger=sso.__name__):
        async with client_from(address) as client:
            answer = await client.post(
                "/api/v1/auth/sso/ldap/authenticate",
                json={"provider_slug": provider.slug, "username": "jane", "password": PASSWORD},
            )

    assert _said(answer) == (401, auth_routes.WRONG_LOGIN)
    [row] = await _recorded(db_session, address)
    assert (row.username, row.reason) == ("jane", f"ldap_{reason}")
    assert await Svc.check_brute_force(db_session, address) == (False, 1)
    assert counted == ["ldap:jane"]
    assert logged in caplog.text
    assert mail not in caplog.text and PASSWORD not in caplog.text
    assert free == [True], "no lock is held any more"
    # Only what nobody can know before takes the lock that keeps everybody else waiting.
    under_the_lock = {"account_provider_changed", "account_identity_changed", "account_over_quota"}
    assert bool(locked) is (reason in under_the_lock)


async def _lifecycle_taken(_db: Any) -> bool:
    return False


@asynccontextmanager
async def _another_connection() -> AsyncIterator[AsyncSession]:
    engine = create_test_engine()
    try:
        async with AsyncSession(engine) as other:
            yield other
    finally:
        await engine.dispose()


@asynccontextmanager
async def _somebody_changes_accounts() -> AsyncIterator[AsyncSession]:
    """On a connection of its own, as a restore or another first sign-in does."""
    async with _another_connection() as other:
        await lock_user_lifecycle(other)
        yield other


async def test_a_directory_sign_in_waits_for_another_one(
    db_session, org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two first sign-ins at one moment: the second was refused at once."""

    class Found(_Directory):
        entries = (_Jane(mail=f"jane-{uuid4().hex[:8]}@example.com"),)

    monkeypatch.setattr(ldap3, "Connection", Found)
    provider = await _provider(
        db_session, org, SSOProtocol.LDAP, ldap_url="ldap://10.20.30.40", ldap_base_dn="dc=example"
    )
    async with _somebody_changes_accounts() as other, client_from(fresh_address()) as client:
        waiting = asyncio.create_task(
            client.post(
                "/api/v1/auth/sso/ldap/authenticate",
                json={"provider_slug": provider.slug, "username": "jane", "password": PASSWORD},
            )
        )
        await asyncio.sleep(0.5)
        assert not waiting.done()
        await other.rollback()
        answer = await waiting

    assert answer.status_code == 200, answer.text


async def test_the_account_a_persons_other_first_sign_in_just_made_is_theirs(
    db_session, org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two first sign-ins of one person: the other one's account is there when this one looks
    whether the address is taken."""
    mail = f"jane-{uuid4().hex[:8]}@example.com"

    class Found(_Directory):
        entries = (_Jane(mail=mail),)

    monkeypatch.setattr(ldap3, "Connection", Found)
    provider = await _provider(
        db_session, org, SSOProtocol.LDAP, ldap_url="ldap://10.20.30.40", ldap_base_dn="dc=example"
    )
    look = sso.SSOService._new_account_profile

    async def made_meanwhile(self: Any, *args: Any, **kwargs: Any) -> Any:
        await account(
            db_session,
            org,
            email=mail,
            auth_provider="ldap",
            sso_provider_id=provider.id,
            external_id=_Jane.entry_dn,
        )
        return await look(self, *args, **kwargs)

    monkeypatch.setattr(sso.SSOService, "_new_account_profile", made_meanwhile)
    async with client_from(fresh_address()) as client:
        answer = await client.post(
            "/api/v1/auth/sso/ldap/authenticate",
            json={"provider_slug": provider.slug, "username": "jane", "password": PASSWORD},
        )

    assert answer.status_code == 200, answer.text


@pytest.mark.parametrize("typed", ["right", "wrong", "unknown_name"])
async def test_a_restore_tells_nobody_that_the_directory_password_was_right(
    db_session, org, monkeypatch: pytest.MonkeyPatch, typed: str
) -> None:
    """The lock on accounts is only tried after the directory took the password. So while a
    restore held it, every right password got an answer of its own. Now all of them wait the
    same time, before the password is tried, and get the same answer, which counts."""
    steps: list[str] = []

    class Found(_Directory):
        entries = () if typed == "unknown_name" else (_Jane(mail="jane@example.com"),)

        def __init__(self, *_a: Any, **options: Any) -> None:
            self._user = options["user"]

        def bind(self, **_k: Any) -> bool:
            if self._user != _Jane.entry_dn:
                return True
            steps.append("password")
            self.result = {"description": "invalidCredentials"}
            return typed == "right"

    def noted(step: str, real: Any) -> Any:
        async def call(db: Any) -> bool:
            steps.append(step)
            return bool(await real(db))

        return call

    monkeypatch.setattr(ldap3, "Connection", Found)
    monkeypatch.setattr(sso, "_ACCOUNTS_WAIT_SECONDS", 0.4, raising=False)
    monkeypatch.setattr(sso, "user_lifecycle_busy", noted("wait", user_lifecycle_busy))
    monkeypatch.setattr(sso, "try_lock_user_lifecycle", noted("lock", try_lock_user_lifecycle))
    counted: list[str] = []

    async def count(name_key: str) -> None:
        counted.append(name_key)

    monkeypatch.setattr(auth_routes, "record_auth_user_failure", count)
    provider = await _provider(
        db_session, org, SSOProtocol.LDAP, ldap_url="ldap://10.20.30.40", ldap_base_dn="dc=example"
    )
    address = fresh_address()
    async with _somebody_changes_accounts(), client_from(address) as client:
        started = time.monotonic()
        answer = await client.post(
            "/api/v1/auth/sso/ldap/authenticate",
            json={"provider_slug": provider.slug, "username": "jane", "password": PASSWORD},
        )
        waited = time.monotonic() - started

    assert _said(answer) == (401, auth_routes.WRONG_LOGIN)
    assert waited >= 0.4
    after_the_wait = {"right": ["password", "lock"], "wrong": ["password"], "unknown_name": []}
    assert [step for step in steps if step != "wait"] == after_the_wait[typed]
    assert steps[: steps.count("wait")] == ["wait"] * steps.count("wait"), "and none later"
    reason = "ldap_account_busy" if typed == "right" else "ldap_refused"
    assert [(r.username, r.reason) for r in await _recorded(db_session, address)] == [
        ("jane", reason)
    ]
    assert counted == ["ldap:jane"]
    assert await Svc.check_brute_force(db_session, address) == (False, 1)


async def test_asking_who_changes_accounts_keeps_no_lock(db_session) -> None:
    assert await user_lifecycle_busy(db_session) is False
    async with asyncio.timeout(20), _somebody_changes_accounts():
        assert await user_lifecycle_busy(db_session) is True


async def test_asking_who_changes_accounts_is_in_nobodys_way(db_session) -> None:
    """A restore tries the lock once, and gave up when somebody asked at that moment."""
    tried: list[bool] = []

    class Asking:
        """The session of the one who asks: a restore starts before the answer is there."""

        begin_nested = db_session.begin_nested

        async def scalar(self, *args: Any) -> Any:
            answer = await db_session.scalar(*args)
            async with _another_connection() as restore:
                tried.append(await try_lock_user_lifecycle(restore))
            return answer

    assert await user_lifecycle_busy(Asking()) is False  # type: ignore[arg-type]
    assert tried == [True]


@pytest.mark.parametrize(
    ("reason", "said"),
    [
        ("account_inactive", "Account is unavailable"),
        ("account_locked", "Account is temporarily locked"),
        (
            "account_not_linked",
            "An account with this email address exists already and signs in another way. "
            "An administrator has to delete it before you can sign in with this provider.",
        ),
        ("account_missing", "User does not exist and JIT provisioning is disabled"),
        ("account_without_email", "No email claim in IdP response"),
        (None, "Account lifecycle changed; start a new sign-in"),
    ],
)
async def test_whom_an_identity_provider_vouches_for_has_made_no_guess(
    db_session, org, monkeypatch: pytest.MonkeyPatch, reason: str | None, said: str
) -> None:
    """They signed in there, and the account here refuses them. Ten of those from one office
    blocked its address. The record keeps the cause, and the answer stays the same."""
    issuer = f"https://{uuid4().hex}.example.com"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    provider = await _provider(
        db_session,
        org,
        SSOProtocol.OIDC,
        oidc_client_id="freesdn",
        oidc_issuer=issuer,
        jit_provisioning=reason != "account_missing",
    )
    mail = f"jane-{uuid4().hex[:8]}@example.com"
    if reason in ("account_inactive", "account_locked"):
        until = datetime.now(UTC) + timedelta(minutes=20)
        await account(
            db_session,
            org,
            email=mail,
            auth_provider="oidc",
            sso_provider_id=provider.id,
            external_id="jane",
            is_active=reason != "account_inactive",
            locked_until=until if reason == "account_locked" else None,
        )
    elif reason == "account_not_linked":
        await account(db_session, org, email=mail)
    elif reason is None:
        monkeypatch.setattr(sso, "try_lock_user_lifecycle", _lifecycle_taken)
    now = datetime.now(UTC)
    claims = {"iss": issuer, "sub": "jane", "aud": "freesdn", "iat": now}
    claims["exp"] = now + timedelta(minutes=5)
    if reason != "account_without_email":
        claims["email"] = mail
    token = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "one"})

    async def answers(_method: str, url: str, **_kwargs: Any) -> httpx.Response:
        if url.endswith("/token"):
            return httpx.Response(200, json={"id_token": token})
        if url.endswith("/keys"):
            jwk = RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
            return httpx.Response(200, json={"keys": [{**jwk, "kid": "one"}]})
        names = ("authorization_endpoint", "token_endpoint", "jwks_uri")
        ends = (f"{issuer}/{path}" for path in ("authorize", "token", "keys"))
        return httpx.Response(200, json={"issuer": issuer, **dict(zip(names, ends, strict=True))})

    monkeypatch.setattr(sso, "safe_http_request", answers)
    state = uuid4().hex
    db_session.add(
        SSOSession(
            provider_id=provider.id,
            state=state,
            created_at=now,
            expires_at=now + timedelta(minutes=5),
        )
    )
    await db_session.flush()
    address = fresh_address()
    async with client_from(address) as client:
        answer = await client.post(
            "/api/v1/auth/sso/oidc/callback", json={"state": state, "code": "a-code"}
        )

    assert _said(answer) == (401, said)
    recorded = [(f"oidc:{provider.slug}", reason)] if reason else []
    assert [(r.username, r.reason) for r in await _recorded(db_session, address)] == recorded
    assert await Svc.check_brute_force(db_session, address) == (False, 0)


@pytest.mark.parametrize(
    ("token", "error", "keys", "recorded"),
    [
        (503, None, 200, 0),
        (429, None, 200, 0),
        (400, "temporarily_unavailable", 200, 0),
        (401, "invalid_client", 200, 0),
        (400, "unauthorized_client", 200, 0),
        (200, None, 503, 0),
        (200, None, 429, 0),
        (400, "invalid_grant", 200, 1),
        (400, {"code": 400}, 200, 1),
        (200, None, 200, 1),
    ],
)
async def test_a_fault_of_the_provider_or_the_setup_has_refused_nobody(
    db_session,
    org,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    token: int,
    error: Any,
    keys: int,
    recorded: int,
) -> None:
    """An outage was recorded as a refused sign-in of everybody who tried, and ten of those
    from one office blocked its address. So was a provider that limits its callers, and a
    wrong client secret in our own settings, which an administrator now finds in the log.
    The answer to the person stays the same."""
    issuer = f"https://{uuid4().hex}.example.com"

    async def answers(_method: str, url: str, **_kwargs: Any) -> httpx.Response:
        if url.endswith("/token"):
            body = {"id_token": "no.real.token"} if token == 200 else {"error": error}
            return httpx.Response(token, json=body)
        if url.endswith("/keys"):
            return httpx.Response(keys, json={"keys": []})
        names = ("authorization_endpoint", "token_endpoint", "jwks_uri")
        ends = (f"{issuer}/{path}" for path in ("authorize", "token", "keys"))
        return httpx.Response(200, json={"issuer": issuer, **dict(zip(names, ends, strict=True))})

    monkeypatch.setattr(sso, "safe_http_request", answers)
    provider = await _provider(
        db_session, org, SSOProtocol.OIDC, oidc_client_id="freesdn", oidc_issuer=issuer
    )
    state = uuid4().hex
    now = datetime.now(UTC)
    db_session.add(
        SSOSession(
            provider_id=provider.id,
            state=state,
            created_at=now,
            expires_at=now + timedelta(minutes=5),
        )
    )
    await db_session.flush()
    address = fresh_address()

    with caplog.at_level(logging.ERROR, logger=sso.__name__):
        async with client_from(address) as client:
            answer = await client.post(
                "/api/v1/auth/sso/oidc/callback", json={"state": state, "code": "a-code"}
            )

    assert answer.status_code == 401, answer.text
    assert len(await _recorded(db_session, address)) == recorded
    ours = error in ("invalid_client", "unauthorized_client")
    told = [r for r in caplog.records if "Check the client ID and the client secret" in r.message]
    assert len(told) == ours
    rows = await db_session.scalars(
        select(AuditLogRecord).where(AuditLogRecord.resource_id == str(provider.id))
    )
    assert [
        (row.action, row.status, row.organization_id, str(error) in str(row.error_message))
        for row in rows
    ] == ([("sso.client_refused", "failure", org.id, True)] if ours else [])


@pytest.mark.parametrize("known_state", [True, False])
async def test_a_refused_oidc_answer_is_a_failed_sign_in(
    db_session, org, known_state: bool
) -> None:
    provider = await _provider(db_session, org, SSOProtocol.OIDC, oidc_client_id="freesdn")
    state = uuid4().hex
    if known_state:
        db_session.add(
            SSOSession(
                provider_id=provider.id,
                state=state,
                created_at=datetime.now(UTC) - timedelta(hours=2),
                expires_at=datetime.now(UTC) - timedelta(hours=1),
            )
        )
        await db_session.flush()
    address = fresh_address()

    async with client_from(address) as client:
        answer = await client.post(
            "/api/v1/auth/sso/oidc/callback", json={"state": state, "code": "a-secret-code"}
        )

    assert answer.status_code == 400, answer.text
    [row] = await _recorded(db_session, address)
    slug = provider.slug if known_state else None
    assert row.request_metadata == {"method": "oidc", "provider": slug}
    assert (row.username, row.reason) == (f"oidc:{slug or 'unknown'}", "oidc_refused")
    assert state not in str(row.request_metadata) and "a-secret-code" not in str(vars(row))
