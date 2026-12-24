# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1248: with quotas on (``ENFORCE_ORG_QUOTAS``) the API refused what is over the limit of an
organization, and these ways in did not ask: a scan's automatic adoption, a first sign-in
through a directory or an identity provider, and the data import. The controller sync is in
``tests/tasks/test_discovery_tenant_device_authority.py``."""

from __future__ import annotations

from dataclasses import replace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import func, select

from app.core.config import settings
from app.models.core import Site, User
from app.models.devices import Device
from app.schemas.sso import SSOProviderCreate
from app.services.discovered_hosts import _maybe_auto_adopt_for_site
from app.services.import_export import DataImportExportService
from app.services.organization import TIER_QUOTAS, OrganizationTier
from app.services.sso import SSOAuthError, SSOService
from tests.account_helpers import account, organization


@pytest.fixture(params=[True, False], ids=["quotas on", "quotas off"])
def enforced(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    """Off is how FreeSDN ships: then nothing is counted."""
    monkeypatch.setattr(settings, "ENFORCE_ORG_QUOTAS", request.param)
    limits = {"max_devices": 1, "max_sites": 1, "max_controllers": 1, "max_users": 2}
    free = replace(TIER_QUOTAS[OrganizationTier.FREE], **limits, max_admins=1)
    monkeypatch.setitem(TIER_QUOTAS, OrganizationTier.FREE, free)
    return request.param


async def test_a_scan_adopts_no_more_devices_than_the_quota_allows(
    db_session: Any, enforced: bool
) -> None:
    org = await organization(db_session)
    site = Site(
        organization_id=org.id,
        name="Site",
        slug=uuid4().hex,
        settings={"auto_adopt_known_vendors": True},
    )
    db_session.add(site)
    await db_session.flush()
    hosts = [
        {
            "ip_address": f"192.0.2.{number}",
            "mac_address": "02:" + ":".join(f"{part:02X}" for part in uuid4().bytes[:5]),
            "recommended_driver": "unifi",
            "vendor_confidence": 90,
        }
        for number in (1, 2, 3)
    ]

    promoted = await _maybe_auto_adopt_for_site(
        db_session, site_id=site.id, organization_id=org.id, hosts=hosts
    )

    stored = await db_session.scalar(select(func.count(Device.id)).where(Device.site_id == site.id))
    assert promoted == stored == (1 if enforced else 3)


@pytest.mark.parametrize("role", ["viewer", "org_admin"])
async def test_a_first_sign_in_makes_no_account_over_the_quota(
    db_session: Any, enforced: bool, role: str
) -> None:
    org = await organization(db_session)
    await account(db_session, org, role)
    service = SSOService(db_session)
    body = SSOProviderCreate(
        name="Company sign-in",
        slug=uuid4().hex,
        organization_id=org.id,
        protocol="oidc",
        status="active",
        oidc_issuer="https://quota.example.invalid",
        oidc_client_id="client",
        jit_provisioning=True,
        default_role=role,
    )
    provider = await service.create_provider(body)

    async def sign_in(subject: str) -> User:
        return await service._provision_or_update_user(
            provider,
            {"email": f"{subject}@example.com", "username": subject},
            {"sub": subject, "iss": body.oidc_issuer},
            verified_provider_state=service._provider_security_state(provider),
        )

    people = [uuid4().hex for _ in range(2)]
    # Two users may be there, and one administrator.
    welcome = people if not enforced else people[:1] if role == "viewer" else []
    made = {}
    for person in people:
        if person in welcome:
            made[person] = (await sign_in(person)).id
            continue
        with pytest.raises(SSOAuthError, match="as its quota allows") as refused:
            await sign_in(person)
        assert refused.value.why == "account_over_quota"
    # Who has an account signs in to it whatever the quota says.
    for person, known in made.items():
        assert (await sign_in(person)).id == known


async def test_an_import_adds_no_more_than_the_quota_allows(
    db_session: Any, enforced: bool
) -> None:
    org = await organization(db_session)
    first, second = str(uuid4()), str(uuid4())
    rows = {
        "sites": [{"id": first, "name": "One"}, {"id": second, "name": "Two"}],
        "controllers": [
            {
                "id": str(uuid4()),
                "name": f"edge-{number}",
                "controller_type": "opnsense",
                "host": f"192.0.2.{number}",
                "port": 443,
                "site_id": first,
            }
            for number in (1, 2)
        ],
        "devices": [
            {"id": str(uuid4()), "name": name, "device_type": "switch", "site_id": first}
            for name in ("sw-1", "sw-2")
        ],
    }

    result = await DataImportExportService._import_freesdn(
        db_session, {"entities": rows}, "skip", org.id
    )

    assert (result["imported"], result["failed"]) == ((3, 3) if enforced else (6, 0))
    assert [(row["name"], row["error"]) for row in result["errors"]] == (
        [
            ("Two", "The organization has as many sites as its quota allows"),
            ("edge-2", "The organization has as many controllers as its quota allows"),
            ("sw-2", "The organization has as many devices as its quota allows"),
        ]
        if enforced
        else []
    )
