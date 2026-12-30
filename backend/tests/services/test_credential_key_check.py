# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The start-up check of the SECRET_KEY asks every kind of stored credential (E295).

It asked controllers and firewall connections only. An installation with cameras, a
phone system or a directory login and a changed key started as healthy, and new
passwords were then sealed under a key that cannot read the old ones.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from importlib import import_module
from typing import Any
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Boolean, select, update

from app import main
from app.core import crypto
from app.core.config import settings
from app.core.crypto import encrypt_credential
from app.core.security_utils import encrypt_field
from app.core.startup import SUBSYSTEM_STATUS
from app.db.base import Base
from app.models.alert_rules import AlertRule
from app.models.core import Controller, Organization, Site
from app.models.sso import SSOProtocol, SSOProvider
from app.modules.cameras.models import NVR, Camera
from app.modules.voip.models import PBX, Extension
from app.services import credential_key_check as check
from tests.account_helpers import account, organization


def _sealed_by_another_key(password: bytes = b"a camera password") -> str:
    return Fernet(Fernet.generate_key()).encrypt(password).decode()


@pytest.fixture
async def cameras(db_session, monkeypatch: pytest.MonkeyPatch):
    """Add cameras with these stored passwords; they are the only credentials there are."""
    kinds = [kind for kind in check.sealed_columns() if kind[1] in ("Camera", "NVR")]
    assert len(kinds) == 2
    monkeypatch.setattr(check, "sealed_columns", lambda: iter(kinds))
    for model in (Camera, NVR):
        await db_session.execute(update(model).values(password_encrypted=None, settings={}))
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Site", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()

    async def add(*passwords: str | None, **fields) -> None:
        for password in passwords:
            db_session.add(
                Camera(
                    organization_id=org.id,
                    site_id=site.id,
                    name="Camera",
                    ip_address="10.20.30.40",
                    password_encrypted=password,
                    **fields,
                )
            )
            await db_session.flush()

    return add


async def _recorder(db_session, password: str) -> None:
    """A credential of another kind, at the site of the first camera."""
    camera = await db_session.scalar(select(Camera).limit(1))
    db_session.add(
        NVR(
            organization_id=camera.organization_id,
            site_id=camera.site_id,
            name="Recorder",
            ip_address="10.20.30.50",
            password_encrypted=password,
        )
    )
    await db_session.flush()


@pytest.mark.parametrize(
    ("stored", "status"),
    [(1, "unreadable"), (2, "unreadable"), (3, "mismatch"), (40, "mismatch")],
)
async def test_a_changed_key_is_noticed_without_a_controller(
    db_session, cameras, stored: int, status: str
) -> None:
    """One or two can be leftovers of an earlier key. Forty cameras and nothing else were
    taken for leftovers too, and new passwords were sealed with the wrong key."""
    await cameras(*(_sealed_by_another_key() for _ in range(stored)))
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["encrypted"], result["failed"]) == (status, stored, stored)

    await cameras(encrypt_credential("a camera password"))
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["ok"]) == ("unreadable", 1)
    # With one that opens a few rows of each kind are enough, and which is up to the database.
    assert 0 < result["failed"] <= stored


async def test_rows_of_every_kind_count_together(db_session, cameras) -> None:
    await cameras(_sealed_by_another_key(), _sealed_by_another_key())
    await _recorder(db_session, _sealed_by_another_key())
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["failed"]) == ("mismatch", 3)
    assert result["kinds"] == {"Camera": 2, "NVR": 1}


@pytest.mark.parametrize(("stored", "status"), [(2, "unreadable"), (3, "mismatch")])
async def test_a_wrong_salt_is_noticed_although_an_mfa_secret_opens(
    db_session, monkeypatch: pytest.MonkeyPatch, stored: int, status: str
) -> None:
    """MFA, SSO and webhook secrets do not depend on ENCRYPTION_SALT. One that opened was
    taken as proof for the passwords of the cameras, which do."""
    site = await _only(db_session, monkeypatch, "User", "Camera")
    org = await db_session.get(Organization, site.organization_id)
    await account(db_session, org, mfa_secret=encrypt_field("JBSWY3DPEHPK3PXP"))
    for _ in range(stored):
        db_session.add(_camera(site, encrypt_credential("a camera password")))
    await db_session.flush()
    assert (await check.check_credential_key(db_session))["status"] == "ok"

    monkeypatch.setattr(settings, "ENCRYPTION_SALT", "the-salt-of-another-installation")
    monkeypatch.setattr(crypto, "_fernet", None)
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["ok"], result["failed"]) == (status, 1, stored)


@pytest.mark.parametrize("length", [1, 15, 16, 40])
async def test_a_password_of_any_length_is_asked(db_session, cameras, length: int) -> None:
    """Those of up to 15 characters, which most are, were not taken for sealed values."""
    await cameras(_sealed_by_another_key(b"p" * length))
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["failed"]) == ("unreadable", 1)


async def test_a_phone_system_alone_stops_nothing(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each of its sealed fields was counted, so a single phone system with two of them kept
    a server from starting that had started before."""
    kinds = [kind for kind in check.sealed_columns() if kind[1] == "PBX"]
    monkeypatch.setattr(check, "sealed_columns", lambda: iter(kinds))
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Site", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    db_session.add(
        PBX(
            site_id=site.id,
            name="Phones",
            ip_address="10.20.30.41",
            web_password_enc=_sealed_by_another_key(),
            ami_secret_enc=_sealed_by_another_key(),
        )
    )
    await db_session.flush()
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["encrypted"], result["failed"]) == ("unreadable", 1, 1)


async def test_mfa_leftovers_alone_stop_nothing(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two users who set up MFA under an earlier key, and nothing else that is sealed. More
    of them stop nothing either once a camera's password opens: that takes the same
    SECRET_KEY, and the salt as well."""
    site = await _only(db_session, monkeypatch, "User", "Camera")
    org = await db_session.get(Organization, site.organization_id)
    for number, status in enumerate(("unreadable", "unreadable", "mismatch"), start=1):
        await account(db_session, org, mfa_secret="fernet:" + _sealed_by_another_key())
        result = await check.check_credential_key(db_session)
        assert (result["status"], result["failed"]) == (status, number)

    db_session.add(_camera(site, encrypt_credential("a camera password")))
    await db_session.flush()
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["ok"], result["failed"]) == ("unreadable", 1, 3)


async def test_the_right_key_is_healthy(db_session, cameras) -> None:
    assert (await check.check_credential_key(db_session))["status"] == "empty"
    await cameras(encrypt_credential("a camera password"), None)
    assert (await check.check_credential_key(db_session))["status"] == "ok"


@pytest.mark.parametrize("good_one", [0, 5])
async def test_leftovers_of_an_earlier_key_do_not_stop_the_server(
    db_session, cameras, good_one: int
) -> None:
    """A mismatch keeps the server from starting, so before it says that, it asks all.
    What does not open is said all the same: those cameras do not answer."""
    passwords = [_sealed_by_another_key() for _ in range(6)]
    passwords[good_one] = encrypt_credential("a camera password")
    await cameras(*passwords)
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["ok"]) == ("unreadable", 1)


async def test_a_credential_inside_a_settings_document_counts(db_session, cameras) -> None:
    stream = {"password": _sealed_by_another_key(), "token": _sealed_by_another_key()}
    await cameras(None, settings={"stream": stream})
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["encrypted"], result["failed"]) == ("unreadable", 1, 1)


async def test_a_deleted_row_does_not_decide(db_session, cameras) -> None:
    """Its credential is used by nobody, and nobody can enter it again."""
    deleted = [_sealed_by_another_key() for _ in range(5)]
    await cameras(*deleted, deleted_at=datetime.now(UTC))
    assert (await check.check_credential_key(db_session))["status"] == "empty"
    await cameras(encrypt_credential("a camera password"))
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["encrypted"]) == ("ok", 1)


async def _only(db_session, monkeypatch: pytest.MonkeyPatch, *models: str) -> Site:
    """Ask these kinds only, of rows this test adds; a site to add them to."""
    kinds = [kind for kind in check.sealed_columns() if kind[1] in models]
    assert len(kinds) == len(models)
    monkeypatch.setattr(check, "sealed_columns", lambda: iter(kinds))
    for module, name, columns in kinds:
        blank = {c: {"config": {}, "settings": {}, "url": ""}.get(c) for c in columns}
        await db_session.execute(update(getattr(import_module(module), name)).values(blank))
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Site", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    return site


async def test_a_controller_counts_as_every_other_kind(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A single controller sealed under an earlier key kept the server from starting, where a
    full backup, by its rule, went on without that login. The third row decides, also when
    only the key of these changed: the other does not depend on ``ENCRYPTION_SALT``."""
    site = await _only(db_session, monkeypatch, "Controller", "Extension", "SSOProvider")
    pbx = PBX(site_id=site.id, name="Phones", ip_address="10.20.30.41")
    db_session.add_all([_controller(site, _sealed_by_another_key()), pbx])
    await db_session.flush()
    assert (await check.check_credential_key(db_session))["status"] == "unreadable"

    db_session.add(_sso_provider(site, encrypt_field("a client secret")))
    for number, status in (("201", "unreadable"), ("202", "mismatch")):
        db_session.add(
            Extension(
                pbx_id=pbx.id,
                extension_number=number,
                display_name=number,
                settings={"secret": _sealed_by_another_key()},
            )
        )
        await db_session.flush()
        result = await check.check_credential_key(db_session)
        assert (result["status"], result["ok"]) == (status, 1)
    assert result["kinds"] == {"Controller": 1, "Extension": 2}


def _camera(site: Site, password: str) -> Camera:
    return Camera(
        organization_id=site.organization_id,
        site_id=site.id,
        name="Camera",
        ip_address="10.20.30.40",
        password_encrypted=password,
    )


def _controller(site: Site, password: str) -> Controller:
    return Controller(
        site_id=site.id,
        name="Controller",
        controller_type="omada",
        host="10.20.30.40",
        port=8043,
        config={"password": password},
    )


def _sso_provider(site: Site, secret: str, **fields: Any) -> SSOProvider:
    return SSOProvider(
        organization_id=site.organization_id,
        name="Company",
        slug=uuid4().hex,
        protocol=SSOProtocol.OIDC,
        oidc_client_secret=secret,
        **fields,
    )


async def test_an_installation_with_only_sso_secrets_is_asked(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Values marked ``fernet:`` were skipped, so SSO, MFA and webhook secrets under a
    changed key started as healthy."""
    site = await _only(db_session, monkeypatch, "SSOProvider", "User", "Webhook")
    good = _sso_provider(site, encrypt_field("a client secret"))
    db_session.add(good)
    await db_session.flush()
    assert (await check.check_credential_key(db_session))["status"] == "ok"

    good.oidc_client_secret = "fernet:" + _sealed_by_another_key()
    org = await db_session.get(Organization, site.organization_id)
    for _ in range(2):
        await account(db_session, org, mfa_secret="fernet:" + _sealed_by_another_key())
    result = await check.check_credential_key(db_session)
    assert (result["status"], result["failed"]) == ("mismatch", 3)


class _WentOn(BaseException):
    """The start got past the check of the key."""


@pytest.mark.parametrize(
    ("status", "allowed", "starts", "health"),
    [
        ("ok", False, True, "healthy"),
        ("unreadable", False, True, "unreadable"),
        ("mismatch", False, False, "mismatch"),
        ("mismatch", True, True, "mismatch"),
    ],
)
async def test_what_the_start_makes_of_it(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    status: str,
    allowed: bool,
    starts: bool,
    health: str,
) -> None:
    """A single leftover is said loudly and shown as degraded; only a mismatch refuses."""

    async def found(_session: Any) -> dict[str, Any]:
        return {
            "encrypted": 4,
            "ok": 4 * (status == "ok"),
            "failed": 4 * (status != "ok"),
            "kinds": {"Camera": 3, "NVR": 1} if status != "ok" else {},
            "status": status,
        }

    async def went_on(*_a: Any, **_k: Any) -> None:
        raise _WentOn

    async def nothing(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr(check, "check_credential_key", found)
    monkeypatch.setattr("app.services.agent_release_startup.observe_release_startup", nothing)
    monkeypatch.setattr(main.event_bus, "connect", went_on)
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "ALLOW_CREDENTIAL_KEY_MISMATCH", allowed)
    monkeypatch.setitem(SUBSYSTEM_STATUS, "credential_key", "not asked")

    with caplog.at_level(logging.CRITICAL, logger="app.main"):
        with pytest.raises(_WentOn if starts else RuntimeError):
            async with main.lifespan(main.app):
                raise AssertionError("the start was not stopped where the test ends")

    assert SUBSYSTEM_STATUS["credential_key"] == health
    degraded = (await main.health_check()).get("degraded_subsystems", [])
    assert ("credential_key" in degraded) is (health != "healthy")
    assert bool(caplog.records) is (status != "ok")
    if status == "mismatch":
        for name in ("SECRET_KEY", "ENCRYPTION_SALT", "ALLOW_CREDENTIAL_KEY_MISMATCH=true"):
            assert name in caplog.text, "the way out, and what to look at"
        assert "(Camera: 3, NVR: 1)" in caplog.text, "whose credentials they are"


async def test_every_kind_can_be_asked(db_session, caplog: pytest.LogCaptureFixture) -> None:
    """A renamed column would only be a warning in the log, and a kind not asked."""
    with caplog.at_level(logging.WARNING, logger=check.__name__):
        await check._sealed_values(db_session, check.SAMPLE_ROWS)
    assert [record.getMessage() for record in caplog.records] == []
    missing = {
        name
        for module, name, columns in check.sealed_columns()
        for column in columns
        if not hasattr(getattr(import_module(module), name), column)
    }
    assert missing <= {"PBX"}, "a column of this kind was renamed"


def test_no_encrypted_column_is_forgotten() -> None:
    """A new column named as an encrypted one belongs into ``sealed_columns``."""
    asked = set()
    for module, name, columns in check.sealed_columns():
        table = getattr(import_module(module), name).__table__
        asked |= {(table.name, column) for column in columns}
    named_so = {
        (table.name, column.name)
        for table in Base.metadata.tables.values()
        for column in table.columns
        if re.search(r"_enc$|encrypted", column.name) and not isinstance(column.type, Boolean)
    }
    assert len(named_so) >= 10
    assert named_so - asked == set()


async def test_text_that_only_looks_sealed_does_not_stop_the_server(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1550: with no other credential stored, three alert rules with such a text in a
    channel were enough, and any administrator of a site can write them."""
    site = await _only(db_session, monkeypatch, "AlertRule")
    for number in range(4):
        db_session.add(
            AlertRule(
                organization_id=site.organization_id,
                name=f"Rule {number}",
                notification_channels={"email": {"note": _sealed_by_another_key()}},
            )
        )
    await db_session.flush()

    assert (await check.check_credential_key(db_session))["status"] == "empty"

    for rule in (await db_session.scalars(select(AlertRule))).all():
        rule.notification_channels = {"webhook": {"url": "fernet:" + _sealed_by_another_key()}}
    await db_session.flush()
    assert (await check.check_credential_key(db_session))["status"] == "mismatch"
