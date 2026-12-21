"""
The login page's SSO buttons (``GET /auth/sso/providers/public``).

Found walking OIDC single sign-on on the lab (2026-12-10): the endpoint answered
``[]`` whenever no ``organization_slug`` was given, and the login page never sends
one (it cannot know the organization before sign-in), so a configured, active
provider never showed a button and SSO could not be used from the UI. A one-
organization install now gets its providers; with several organizations the slug
is still required, so an anonymous caller cannot list another tenant's providers.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import update

from app.api.v1.endpoints.sso import list_public_providers
from app.models.core import Organization
from app.models.sso import SSOProtocol, SSOProvider, SSOProviderStatus


async def _org(db_session, **kw) -> Organization:
    org = Organization(id=uuid4(), name="SSO org", slug="sso-org-" + uuid4().hex[:8], **kw)
    db_session.add(org)
    await db_session.flush()
    return org


def _provider(org, status=SSOProviderStatus.ACTIVE, **kw) -> SSOProvider:
    return SSOProvider(
        id=uuid4(),
        organization_id=org.id,
        name="IdP " + uuid4().hex[:4],
        slug="idp-" + uuid4().hex[:8],
        protocol=SSOProtocol.OIDC,
        status=status,
        oidc_issuer="https://idp.example",
        oidc_client_id="freesdn",
        **kw,
    )


async def _only_these_orgs(db_session) -> None:
    # Rolled back with the test's transaction.
    await db_session.execute(update(Organization).values(is_active=False))


async def test_a_one_organization_install_shows_its_providers_without_a_slug(db_session):
    await _only_these_orgs(db_session)
    org = await _org(db_session)
    active, inactive = _provider(org), _provider(org, status=SSOProviderStatus.INACTIVE)
    removed = _provider(org, deleted_at=datetime.now(UTC))
    db_session.add_all([active, inactive, removed])
    await db_session.flush()

    listed = await list_public_providers(organization_slug=None, db=db_session)

    assert [p.slug for p in listed] == [active.slug]


async def test_several_organizations_still_need_a_slug(db_session):
    await _only_these_orgs(db_session)
    first, second = await _org(db_session), await _org(db_session)
    a, b = _provider(first), _provider(second)
    db_session.add_all([a, b])
    await db_session.flush()

    assert await list_public_providers(organization_slug=None, db=db_session) == []
    by_slug = await list_public_providers(organization_slug=second.slug, db=db_session)
    assert [p.slug for p in by_slug] == [b.slug]


async def test_an_inactive_organization_does_not_count_as_the_only_one(db_session):
    await _only_these_orgs(db_session)
    org = await _org(db_session)
    db_session.add(_provider(org))
    await _org(db_session, is_active=False)
    await db_session.flush()

    listed = await list_public_providers(organization_slug=None, db=db_session)

    assert len(listed) == 1
