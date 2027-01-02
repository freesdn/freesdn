# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - SSO Service
============================

Handles OIDC, SAML 2.0, and LDAP authentication flows, including
Just-In-Time (JIT) user provisioning and attribute/role mapping.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import time
from collections.abc import Iterator
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.organization_access import WRONG_LOGIN, organization_admits
from app.core.security import create_access_token, create_refresh_token
from app.core.security_utils import (
    decrypt_field,
    encrypt_field,
    safe_http_request,
    validate_target_host,
)
from app.core.tls_errors import OTHER_HOST_NAME, tls_verify_failure, tls_words_in
from app.core.url_secrets import reply_text
from app.core.user_lifecycle import (
    try_lock_user_lifecycle,
    try_share_user_lifecycle,
    user_lifecycle_busy,
)
from app.core.xml_utils import UnsafeXML, parse_untrusted_xml
from app.models.core import User, UserRole
from app.models.sso import SSOProtocol, SSOProvider, SSOProviderStatus, SSOSession
from app.schemas.core import directory_email
from app.schemas.sso import (
    SSOAuthorizeResponse,
    SSOCallbackResponse,
    SSOProviderCreate,
    SSOProviderUpdate,
    SSOTestConnectionResponse,
    SSOUserInfo,
)
from app.services.organization import OrganizationService
from app.services.waiting_account import announce_waiting_account

logger = logging.getLogger(__name__)

# RFC 6749 section 5.2 and OpenID Connect Core section 3.1.2.6 error codes.
_OAUTH_ERROR_CODES = frozenset(
    {
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
        "access_denied",
        "server_error",
        "temporarily_unavailable",
        "interaction_required",
        "login_required",
        "account_selection_required",
        "consent_required",
        "invalid_request_uri",
        "invalid_request_object",
        "request_not_supported",
        "request_uri_not_supported",
        "registration_not_supported",
    }
)

# How long SSO sessions (state) live before expiry
SSO_SESSION_TTL = timedelta(minutes=10)

# How far the identity provider's clock may be from ours when an id_token is checked. A
# provider one second ahead issued a token "in the future", and the sign-in failed as if
# its signature were wrong (E957). An expired token is taken this much longer, no more.
ID_TOKEN_LEEWAY_SECONDS = 30


# ---------------------------------------------------------------------------
# Timing-safe dummy hash
# ---------------------------------------------------------------------------
# LDAP SSO previously failed fast when the user was not found, leaking a
# username-enumeration side channel via response timing.  Mirror the pattern
# used in ``app.api.v1.endpoints.auth``: on the "user not found"
# branch we run a verify() against a pre-computed Argon2id hash so the
# response time matches the "user exists, wrong password" branch.
#
# Computed lazily on first use (not at import time) so we don't incur a
# ~300 ms startup tax and to avoid circular-import hazards with
# ``app.core.security``.
_DUMMY_PASSWORD_HASH: str | None = None


def _get_dummy_hash() -> str:
    """Return a cached Argon2id hash for timing-safe SSO failure branches."""
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        # Use the public helper (the pwd_context global was removed in
        # the passlib → argon2-cffi migration).
        from app.core.security import get_password_hash

        _DUMMY_PASSWORD_HASH = get_password_hash("this-is-a-dummy-password-not-a-real-credential")
    return _DUMMY_PASSWORD_HASH


def _dummy_verify(plain_password: str) -> None:
    """Waste CPU verifying against the dummy hash.

    Keeps the "user not found" timing indistinguishable from a real LDAP
    bind + Argon2id verify.  Result is intentionally discarded.
    """
    from app.core.security import verify_password

    # verify_password swallows exceptions and returns bool; discard.
    verify_password(plain_password, _get_dummy_hash())


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


def _in_organization_of(provider: SSOProvider) -> ColumnElement[bool]:
    """The users of the provider's own organization. ``tenant_filter`` goes by the person who
    asks, and at a sign-in there is none yet: the provider says whose users these are."""
    return User.organization_id == provider.organization_id


class SSOError(Exception):
    """Base SSO error."""


class SSOProviderNotFoundError(SSOError):
    """Requested SSO provider does not exist or is inactive."""


class SSOConfigError(SSOError):
    """SSO provider is misconfigured."""


class SSOCallbackError(SSOError):
    """Callback validation failure (e.g. bad state, expired session)."""


class SSOAuthError(SSOError):
    """Remote IdP denied authentication."""

    def __init__(self, message: str, *, why: str = "account_refused") -> None:
        super().__init__(message)
        #: The cause to record when the person had proved who they are.
        self.why = why


class SSOAccountRefusedError(SSOAuthError):
    """The person proved who they are, but their account may not sign in."""


class SSODirectoryRefusedError(SSOAuthError):
    """The directory refuses this person for a reason of its own: a locked account, for one."""

    def __init__(self, message: str, answer: str) -> None:
        super().__init__(message)
        #: The name of its LDAP result code.
        self.answer = answer


class SSOUnavailableError(SSOAuthError):
    """The directory or identity provider did not do its part: it has refused nobody."""


class SSOClientRefusedError(SSOUnavailableError):
    """The identity provider refuses FreeSDN itself, so nobody can sign in through it."""

    def __init__(self, message: str, provider: SSOProvider) -> None:
        super().__init__(message)
        self.provider_id = provider.id
        self.provider_name = provider.name
        self.organization_id = provider.organization_id


#: FreeSDN's own client ID or secret is wrong at the provider, or it may not sign people in.
_CLIENT_REFUSED = frozenset({"invalid_client", "unauthorized_client"})
#: The provider cannot answer now. It can say so with any HTTP status.
_PROVIDER_BUSY = frozenset({"server_error", "temporarily_unavailable"})
#: The LDAP results that are about the person who signs in, besides a wrong password. So some
#: directories answer for a locked account, before they look at the password. Every other one
#: is about the directory or our settings.
_PERSON_REFUSED = frozenset(
    {"constraintViolation", "insufficientAccessRights", "unwillingToPerform"}
)
#: Its reason is in the log and in the provider's connection test.
_NO_DISCOVERY = (
    "The identity provider cannot be used now: FreeSDN could not read its settings. Try again "
    "later. An administrator sees the reason in the connection test of this provider."
)
#: One text for all of its faults: how far it got would tell whether it knows the name.
_DIRECTORY_FAULT = "The directory server could not check this sign-in. Try again later."


#: Columns that only present a provider. Every other column decides which identities
#: it trusts and what they become: a sign-in started before a change to one of them is
#: refused, and only a caller above every account bound to the provider may change one
#: (S8, ``endpoints/sso.py``).
PRESENTATION_COLUMNS = frozenset(
    {
        "name",
        "slug",
        "description",
        "icon_url",
        "display_order",
        "created_at",
        "updated_at",
        "created_by",
        "updated_by",
    }
)


class SSOProviderInUseError(SSOError):
    """Provider retirement would orphan a remaining account binding."""


class SSOSlugTakenError(SSOError):
    """Another provider already has the short name."""


class SSONotSupportedError(SSOError):
    """A flow is intentionally disabled because its verifier is not safe to use yet."""


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


_LDAP_DEFAULT_PORTS = {"ldap": 389, "ldaps": 636}
_LDAP_USER_FILTER = "(&(objectClass=user)(sAMAccountName={username}))"
# The providers whose unchecked certificate this process has put in its log.
_UNCHECKED_LOGGED: set[UUID] = set()
# The longest wait for a directory to accept a connection, and for each of its answers.
# ldap3 waits for good without them, and its calls block, so they run in a thread: one
# silent directory server stopped a whole API worker, and everybody's requests with it.
_LDAP_TIMEOUT_SECONDS = 10
# How long a directory sign-in waits for whoever changes accounts at that moment. Another
# first sign-in or an administrator takes a moment, a restore can take minutes.
_ACCOUNTS_WAIT_SECONDS = 3.0
_ACCOUNTS_POLL_SECONDS = 0.1
# The endpoints of an OIDC discovery document the login sends a code, a client secret
# or a token to, or takes keys from.
_OIDC_ENDPOINT_KEYS = ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri")


def _plain_http_endpoints(document: Any, discovery_url: str) -> list[str]:
    """The endpoints of a discovery document fetched over HTTPS that are not HTTPS
    themselves: the code, the client secret or the token would travel in clear
    (security review 2026-12-12). An identity provider served over plain http (a lab)
    keeps its own scheme."""
    if not isinstance(document, dict) or not discovery_url.lower().startswith("https://"):
        return []
    return [
        key
        for key in _OIDC_ENDPOINT_KEYS
        if isinstance(document.get(key), str) and not document[key].lower().startswith("https://")
    ]


UNREADABLE_CA = (
    "The CA certificate of this provider cannot be read. Paste the whole PEM text, from its "
    "BEGIN CERTIFICATE line to its END CERTIFICATE line"
)


def readable_ca(pem: str) -> bool:
    """Whether the TLS library finds a certificate in ``pem``. Its own words for a text that
    has none never reached the page (E1358)."""
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cadata=pem)
    except (ssl.SSLError, ValueError, TypeError):
        return False
    return bool(context.cert_store_stats()["x509"])


async def _ldap_server(provider: Any, *, checked: bool = False) -> Any:
    """The ldap3 ``Server`` for a provider's ``ldap_url``, its host checked and pinned.

    The host was checked with one DNS answer and ldap3 connected with another, and a
    bare host (``ldap.example``, no ``ldap://``) skipped the check, since ``urlparse``
    finds no host in it (security review 2026-12-12). Now the host, bare or not, is
    resolved once, every address checked (``validate_target_host``: no loopback,
    link-local or metadata; a LAN directory is fine), and ldap3 connects to the first
    one. With TLS the certificate is still checked against the name (``valid_names``,
    and the name is sent as SNI). Raises ``SSOConfigError`` when refused.

    ``ldaps://`` with "use TLS" off is encrypted, but the certificate is not checked:
    ``checked`` checks it all the same.
    """
    import ssl
    from urllib.parse import urlsplit

    from ldap3 import ALL, Server, Tls
    from ldap3.core.exceptions import LDAPCertificateError

    from app.core.http_client import checked_addresses

    class _NamedTls(Tls):  # type: ignore[misc]
        """Puts why a certificate is not accepted in the fixed words of ``tls_errors``.

        Of an error in here ldap3 hands on nothing but its text, and it compares the name
        itself. Its own text stays behind the words, for the log.
        """

        def wrap_socket(self, *args: Any, **kwargs: Any) -> None:
            try:
                super().wrap_socket(*args, **kwargs)
            except LDAPCertificateError as e:
                raise LDAPCertificateError(f"{OTHER_HOST_NAME} {e}") from e
            except ssl.SSLCertVerificationError as e:
                raise ssl.SSLCertVerificationError(f"{tls_verify_failure(e)} {e}") from e

    url = (provider.ldap_url or "").strip()
    parts = urlsplit(url if "://" in url else f"ldap://{url}")
    scheme = parts.scheme.lower()
    if scheme not in _LDAP_DEFAULT_PORTS:
        raise SSOConfigError("LDAP URL must start with ldap:// or ldaps://")
    try:
        port = parts.port or _LDAP_DEFAULT_PORTS[scheme]
    except ValueError:
        raise SSOConfigError("LDAP URL has an invalid port") from None
    host = parts.hostname
    if not host:
        raise SSOConfigError("LDAP URL has no host")
    try:
        validate_target_host(host)
        addresses = await checked_addresses(host, port)
        for address in addresses:
            validate_target_host(address)
    except (ValueError, OSError) as e:
        raise SSOConfigError(f"LDAP host blocked (SSRF): {e}") from None

    tls_config = None
    if (provider.ldap_use_tls or checked) and provider.ldap_tls_ca_cert:
        if not readable_ca(provider.ldap_tls_ca_cert):
            raise SSOConfigError(UNREADABLE_CA)
    if provider.ldap_use_tls or checked:
        # The CA PEM goes in directly (ca_certs_data): a temporary file was left behind
        # on every login. The certificate is checked against the name, not the address.
        tls_config = _NamedTls(
            validate=ssl.CERT_REQUIRED,
            ca_certs_data=provider.ldap_tls_ca_cert or None,
            valid_names=[host],
            sni=host,
        )
    elif scheme == "ldaps" and provider.id not in _UNCHECKED_LOGGED:
        _UNCHECKED_LOGGED.add(provider.id)
        logger.warning(
            "LDAP provider %s does not check the certificate of its server: a machine in "
            "between can read the passwords. Its connection test says what to do.",
            provider.slug,
        )
    return Server(
        addresses[0],
        port=port,
        use_ssl=scheme == "ldaps",
        tls=tls_config,
        get_info=ALL,
        connect_timeout=_LDAP_TIMEOUT_SECONDS,
    )


class _LDAPAnswerError(Exception):
    """What a directory answered instead of what it was asked for.

    As text it is the name of the result, and for a referral the servers it points to: hosts
    and ports only, since such a URL can hold more.
    """

    def __init__(self, result: dict[str, Any]) -> None:
        self.answer: str = result["description"]
        self.referred_to = ""
        if self.answer == "referral":
            hosts = [_ldap_host(url) for url in result.get("referrals") or []]
            self.referred_to = ", ".join(hosts) or "a server it does not name"
        super().__init__(
            f"referral to {self.referred_to}" if self.referred_to else self.answer,
        )


def _ldap_host(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        host = port = None
    if not host:
        return "an unreadable address"
    return f"{host}:{port}" if port else host


async def _ldap_search_trouble(conn: Any, provider: Any) -> str:
    """What stops every sign-in though the directory takes the search account, or "": a base
    DN it does not have, a filter it cannot read. The test said yes to both (E1356)."""
    import ldap3
    from ldap3.core.exceptions import (
        LDAPCommunicationError,
        LDAPException,
        LDAPInvalidDnError,
    )

    if not provider.ldap_base_dn:
        return "The directory took the search account, but no base DN is set to look for people in."
    no_base = (
        "The directory took the search account, but it has no entry with the base DN of this "
        "provider, so it finds nobody. Check the base DN, for example dc=example,dc=com."
    )
    if conn.result["description"] in ("noSuchObject", "invalidDNSyntax"):
        return no_base
    for name, setting in (
        ("user", provider.ldap_user_search_filter or _LDAP_USER_FILTER),
        ("group", provider.ldap_group_search_filter),
    ):
        if not setting:
            continue
        # A name nobody has: what counts is whether the search can be made at all.
        looked_for = str(setting).replace("{{username}}", "{username}")
        for place in ("{username}", "{user_dn}", "{dn}"):
            looked_for = looked_for.replace(place, "freesdn-connection-test")
        try:
            await asyncio.to_thread(
                conn.search,
                provider.ldap_base_dn,
                looked_for,
                attributes=ldap3.NO_ATTRIBUTES,
            )
        except LDAPCommunicationError:
            raise  # no answer says nothing about the filter
        except LDAPInvalidDnError:
            return no_base
        except LDAPException as e:
            logger.warning("LDAP %s search filter refused (%s)", name, type(e).__name__)
            return (
                f"The directory took the search account, but the {name} search filter cannot be "
                "used. Check its brackets and that the directory knows every attribute and "
                "object class in it."
            )
        said = conn.result["description"]
        if name == "user" and said not in ("success", "referral"):
            return (
                "The directory took the search account, but would not let it look for a person "
                f"({said}). Check the base DN and the rights of the search account."
            )
    return ""


#: What a directory lists under "supportedFeatures" when "+" asks it for every operational
#: attribute (RFC 3673).
_ALL_OPERATIONAL = "1.3.6.1.4.1.4203.1.5.1"


def _ldap_attributes(server: Any) -> Any:
    """What to read of a person: every attribute, and the operational ones too where the
    directory says that it knows this question. The lasting id is one of those, and so are a
    person's groups in OpenLDAP."""
    import ldap3

    features = getattr(getattr(server, "info", None), "supported_features", None) or []
    if any(_ALL_OPERATIONAL in str(feature) for feature in features):
        return [ldap3.ALL_ATTRIBUTES, ldap3.ALL_OPERATIONAL_ATTRIBUTES]
    return ldap3.ALL_ATTRIBUTES


def _directory_id(entry: Any) -> str | None:
    """The id a directory gives an entry for good, or None from one that shows none.

    An account was bound to the entry's name (DN), and that changes when the person is renamed
    or moved to another department: from then on the sign-in was refused. And the name can be
    given to somebody else later, who got the account with it (E1353).
    """
    raw = getattr(entry, "entry_raw_attributes", None) or {}
    ids = {str(name).lower(): list(values or []) for name, values in raw.items()}
    # The server sets each of them itself: OpenLDAP and others, 389 Directory Server.
    for name in ("entryuuid", "nsuniqueid"):
        for value in ids.get(name, [])[:1]:
            text = value.decode("ascii", "ignore") if isinstance(value, bytes) else str(value)
            if 8 <= len(text.strip()) <= 100:
                return f"{name}={text.strip().lower()}"
    for value in ids.get("objectguid", [])[:1]:  # Active Directory
        if isinstance(value, bytes) and len(value) == 16:
            return f"objectguid={UUID(bytes_le=value)}"
    return None


def _in_directory_since(entry: Any) -> datetime | None:
    """When the directory made an entry, or None from one that does not tell."""
    raw = getattr(entry, "entry_raw_attributes", None) or {}
    times = {str(name).lower(): list(values or []) for name, values in raw.items()}
    for name in ("createtimestamp", "whencreated"):  # RFC 4512, Active Directory
        for value in times.get(name, [])[:1]:
            text = value.decode("ascii", "ignore") if isinstance(value, bytes) else str(value)
            with contextlib.suppress(ValueError):
                made = datetime.strptime(text.split(".")[0].rstrip("Z"), "%Y%m%d%H%M%S")
                if text.endswith("Z"):
                    return made.replace(tzinfo=UTC)
    return None


#: How much the clocks of a directory and of this server may differ.
_DIRECTORY_CLOCK_SLACK = timedelta(hours=1)


async def _ldap_checked_handshake(provider: Any) -> str:
    """What becomes of an ``ldaps://`` provider once its certificate is checked, in words.

    It connects and goes away again: no name and no password is sent.
    """
    from ldap3 import Connection

    def handshake(server: Any) -> None:
        conn = Connection(server, receive_timeout=_LDAP_TIMEOUT_SECONDS)
        try:
            conn.open(read_server_info=False)
        finally:
            with contextlib.suppress(Exception):
                conn.unbind()

    try:
        await asyncio.to_thread(handshake, await _ldap_server(provider, checked=True))
    except Exception as e:
        why = reply_text(tls_words_in(e) or e)
        return f'With "Use SSL/TLS" on, the connection fails at present: {why}'
    return 'The certificate passes the check, so turn on "Use SSL/TLS" for this provider.'


def _ldap_bind(
    server: Any,
    provider: Any,
    user: str | None,
    password: str | None,
    *,
    read_only: bool = False,
    fast_decoder: bool = True,
) -> Any:
    """A connection to the directory, bound as this user. It blocks: call it in a thread.

    Raises ``_LDAPAnswerError`` when the directory answers the bind with anything but success.
    """
    from ldap3 import Connection
    from ldap3.core.exceptions import LDAPStartTLSError

    # SECURITY: no referral is followed. ldap3 goes to whatever host one names, with the
    # credentials: it looks the name up itself, past the check in _ldap_server, and an
    # ldap:// URL takes them from an encrypted connection to a plain one.
    conn = Connection(
        server,
        user=user,
        password=password,
        auto_referrals=False,
        read_only=read_only,
        receive_timeout=_LDAP_TIMEOUT_SECONDS,
        fast_decoder=fast_decoder,
    )
    try:
        conn.open(read_server_info=False)
        # when TLS is requested over a plaintext ldap:// URL, do
        # StartTLS BEFORE sending any credential (fail closed if it can't
        # negotiate). ldaps:// is already TLS via use_ssl above; plain ldap://
        # with TLS not requested stays as-is.
        if provider.ldap_use_tls and not server.ssl:
            if not conn.start_tls(read_server_info=False):
                raise LDAPStartTLSError("StartTLS refused")
        if not conn.bind():
            raise _LDAPAnswerError(conn.result)
    except Exception as e:
        result = conn.result
        with contextlib.suppress(Exception):
            conn.unbind()
        if isinstance(e, KeyError) and fast_decoder:
            # So ldap3's fast decoder fails on a referral in the answer to StartTLS or a bind.
            # The other one reads it, but fails on a text that is not UTF-8, which some
            # directories add to a refusal: that must not become a fault, so it comes second.
            return _ldap_bind(
                server, provider, user, password, read_only=read_only, fast_decoder=False
            )
        if isinstance(e, LDAPStartTLSError) and result and result["description"] == "referral":
            raise _LDAPAnswerError(result) from e
        raise
    return conn


@contextlib.contextmanager
def _person_vouched_for() -> Iterator[None]:
    """The identity provider has vouched for the person: a refusal in here is their account's."""
    try:
        yield
    except SSOUnavailableError:
        raise
    except SSOAuthError as e:
        raise SSOAccountRefusedError(str(e), why=e.why) from e


def _retired_slug(provider: SSOProvider) -> str:
    """The short name a deleted provider keeps, so its own is free again.

    The unique index on the name covers deleted rows too.
    """
    return f"{provider.slug[:59]}-deleted-{provider.id.hex}"


#: Redirects the SAML reachability test follows, as a browser's sign-in would.
_SAML_PROBE_REDIRECTS = 5


class SSOService:
    """Manages SSO provider lifecycle and authentication flows."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    # =====================================================================
    # Provider CRUD
    # =====================================================================

    async def list_providers(
        self,
        organization_id: UUID | None = None,
        protocol: SSOProtocol | None = None,
        active_only: bool = False,
    ) -> list[SSOProvider]:
        """List SSO providers with optional filters."""
        stmt = select(SSOProvider).where(SSOProvider.deleted_at.is_(None))
        if organization_id:
            stmt = stmt.where(SSOProvider.organization_id == organization_id)
        if protocol:
            stmt = stmt.where(SSOProvider.protocol == protocol)
        if active_only:
            stmt = stmt.where(SSOProvider.status == SSOProviderStatus.ACTIVE)
        stmt = stmt.order_by(SSOProvider.display_order)
        result = await self.db.execute(stmt)
        return list(result.scalars().all())

    async def get_provider(self, provider_id: UUID) -> SSOProvider | None:
        """Get a single SSO provider by ID."""
        stmt = select(SSOProvider).where(
            SSOProvider.id == provider_id, SSOProvider.deleted_at.is_(None)
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def get_provider_by_slug(self, slug: str) -> SSOProvider | None:
        """Get a single SSO provider by slug."""
        stmt = select(SSOProvider).where(SSOProvider.slug == slug, SSOProvider.deleted_at.is_(None))
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def create_provider(
        self, data: SSOProviderCreate, created_by: UUID | None = None
    ) -> SSOProvider:
        """Create a new SSO provider."""
        await self._claim_slug(data.slug)
        provider = SSOProvider(
            id=uuid4(),
            organization_id=data.organization_id,
            name=data.name,
            slug=data.slug,
            description=data.description,
            protocol=SSOProtocol(data.protocol),
            status=SSOProviderStatus(data.status),
            icon_url=data.icon_url,
            display_order=data.display_order,
            # OIDC
            oidc_issuer=data.oidc_issuer,
            oidc_client_id=data.oidc_client_id,
            oidc_client_secret=encrypt_field(data.oidc_client_secret)
            if data.oidc_client_secret
            else data.oidc_client_secret,
            oidc_scopes=data.oidc_scopes,
            oidc_discovery_url=data.oidc_discovery_url,
            # SAML
            saml_entity_id=data.saml_entity_id,
            saml_sso_url=data.saml_sso_url,
            saml_slo_url=data.saml_slo_url,
            saml_certificate=data.saml_certificate,
            saml_signing_key=encrypt_field(data.saml_signing_key)
            if data.saml_signing_key
            else data.saml_signing_key,
            saml_name_id_format=data.saml_name_id_format,
            # LDAP
            ldap_url=data.ldap_url,
            ldap_bind_dn=data.ldap_bind_dn,
            ldap_bind_password=encrypt_field(data.ldap_bind_password)
            if data.ldap_bind_password
            else data.ldap_bind_password,
            ldap_base_dn=data.ldap_base_dn,
            ldap_user_search_filter=data.ldap_user_search_filter,
            ldap_group_search_filter=data.ldap_group_search_filter,
            ldap_use_tls=data.ldap_use_tls,
            ldap_tls_ca_cert=data.ldap_tls_ca_cert,
            # Mappings
            attribute_mapping=data.attribute_mapping,
            role_mapping=data.role_mapping,
            jit_provisioning=data.jit_provisioning,
            default_role=data.default_role,
            extra_settings=data.extra_settings,
            created_by=created_by,
            updated_by=created_by,
        )
        try:
            async with self.db.begin_nested():
                self.db.add(provider)
                await self.db.flush()
        except IntegrityError as exc:
            # Two at once: both found the name free, and the index let one in.
            if "slug" not in str(getattr(exc.orig, "__cause__", None) or exc.orig):
                raise
            raise SSOSlugTakenError("Another provider already uses this short name") from exc
        return provider

    async def _claim_slug(self, slug: str) -> None:
        """Free a short name held by a deleted provider; refuse one a live provider has.

        A provider deleted before the name was given up on deletion still holds it.
        """
        holder = (
            await self.db.execute(select(SSOProvider).where(SSOProvider.slug == slug))
        ).scalar_one_or_none()
        if holder is None:
            return
        if holder.deleted_at is None:
            raise SSOSlugTakenError("Another provider already uses this short name")
        holder.slug = _retired_slug(holder)
        await self.db.flush()

    async def update_provider(
        self,
        provider_id: UUID,
        data: SSOProviderUpdate,
        updated_by: UUID | None = None,
    ) -> SSOProvider | None:
        """Update an existing SSO provider."""
        provider = await self.get_provider(provider_id)
        if not provider:
            return None

        _ENCRYPTED_FIELDS = {"oidc_client_secret", "saml_signing_key", "ldap_bind_password"}
        update_data = data.model_dump(exclude_unset=True)
        for key, value in update_data.items():
            if key in _ENCRYPTED_FIELDS and value:
                value = encrypt_field(value)
            setattr(provider, key, value)
        provider.updated_by = updated_by
        await self.db.flush()
        return provider

    async def delete_provider(self, provider_id: UUID) -> bool:
        """Soft-delete an SSO provider."""
        # The management route already owns the exclusive lifecycle lock.
        # Service callers must join the same transaction order without an
        # inverse wait if they arrived holding another resource.
        if not await try_lock_user_lifecycle(self.db):
            raise SSOProviderInUseError("Account lifecycle is busy; retry provider retirement")
        provider = (
            await self.db.execute(
                select(SSOProvider)
                .where(
                    SSOProvider.id == provider_id,
                    SSOProvider.deleted_at.is_(None),
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if not provider:
            return False
        # Disabled accounts still require their provider during recovery and
        # later reactivation. A soft-deleted account is no longer a live
        # dependency. Do not silently change any account's login method here.
        dependency = await self.db.scalar(
            select(User.id)
            .where(
                User.sso_provider_id == provider_id,
                User.deleted_at.is_(None),
            )
            .limit(1)
        )
        if dependency is not None:
            raise SSOProviderInUseError(
                "Accounts still sign in with this provider. Delete them first, or turn the "
                "provider off instead of deleting it."
            )
        provider.deleted_at = datetime.now(UTC)
        provider.slug = _retired_slug(provider)
        await self.db.flush()
        return True

    # =====================================================================
    # OIDC Flow
    # =====================================================================

    async def oidc_authorize(
        self, provider: SSOProvider, redirect_uri: str | None = None
    ) -> SSOAuthorizeResponse:
        """Build the OIDC authorization URL and persist a state token."""
        if provider.protocol != SSOProtocol.OIDC:
            raise SSOConfigError("Provider is not an OIDC provider")
        if not provider.oidc_client_id:
            raise SSOConfigError("OIDC client_id is not configured")

        # Resolve endpoints via OIDC discovery. Standard providers publish a
        # discovery doc at {issuer}/.well-known/openid-configuration, so derive
        # it from the issuer when not set explicitly — this makes a provider
        # configured with just issuer + client_id + secret work out of the box
        # (Keycloak/Okta/Azure/Google/Authentik) instead of failing against the
        # non-standard {issuer}/authorize guess below.
        authorization_endpoint = None
        discovery_url = self._effective_discovery_url(provider)
        if discovery_url:
            endpoints = await self._oidc_discover(
                discovery_url,
                allow_hosts=self._trusted_idp_hosts(provider),
                expected_issuer=self._expected_issuer(provider, discovery_url),
            )
            authorization_endpoint = endpoints.get("authorization_endpoint")
        if not authorization_endpoint:
            # A made-up address sent the person to a page that does not exist, and without the
            # document no token can be checked anyway (E1355).
            raise SSOUnavailableError(_NO_DISCOVERY)

        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)

        # Persist SSO session
        sso_session = SSOSession(
            id=uuid4(),
            provider_id=provider.id,
            state=state,
            nonce=nonce,
            redirect_uri=redirect_uri,
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + SSO_SESSION_TTL,
        )
        self.db.add(sso_session)
        await self.db.flush()

        # Build authorize URL with proper URL encoding
        from urllib.parse import urlencode

        params = {
            "client_id": provider.oidc_client_id,
            "response_type": "code",
            "scope": provider.oidc_scopes or "openid profile email",
            "state": state,
            "nonce": nonce,
        }
        if redirect_uri:
            # default-deny validation of redirect_uri.
            # An empty/missing allowlist must NOT accept any URI —
            # otherwise an attacker-supplied redirect_uri can intercept
            # the authorization code and take over the account.
            self._validate_redirect_uri(provider, redirect_uri)
            params["redirect_uri"] = redirect_uri

        authorize_url = f"{authorization_endpoint}?{urlencode(params)}"

        return SSOAuthorizeResponse(authorize_url=authorize_url, state=state)

    async def oidc_callback(self, state: str, code: str) -> SSOCallbackResponse:
        """Exchange OIDC authorization code for tokens, create/update user."""
        session = await self._validate_sso_session(state)
        provider = await self.get_provider(session.provider_id)
        if not provider:
            raise SSOProviderNotFoundError("SSO provider not found")

        verified_provider_state = self._provider_security_state(provider)
        self._require_provider_active(provider)

        # Discover token endpoint (derive discovery from issuer when not set)
        token_endpoint = None
        userinfo_endpoint = None
        discovery_url = self._effective_discovery_url(provider)
        if discovery_url:
            endpoints = await self._oidc_discover(
                discovery_url,
                allow_hosts=self._trusted_idp_hosts(provider),
                expected_issuer=self._expected_issuer(provider, discovery_url),
            )
            token_endpoint = endpoints.get("token_endpoint")
            userinfo_endpoint = endpoints.get("userinfo_endpoint")
        if not token_endpoint:
            raise SSOUnavailableError(_NO_DISCOVERY)

        # DNS-rebinding-safe token exchange
        try:
            token_resp = await safe_http_request(
                "POST",
                token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": provider.oidc_client_id,
                    "client_secret": decrypt_field(provider.oidc_client_secret)
                    if provider.oidc_client_secret
                    else "",
                    "redirect_uri": session.redirect_uri or "",
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=15.0,
                allow_hosts=self._trusted_idp_hosts(provider),
            )
        except ValueError as e:
            raise SSOConfigError(f"Token endpoint blocked (SSRF): {e}")
        if token_resp.status_code != 200:
            # Only the OAuth error code goes back to the browser (and the log):
            # the provider's whole reply can repeat the client secret this
            # request sent, or carry other detail for its operator (found in
            # review of 26.11.3).
            error_code = ""
            code_value = None
            try:
                body = token_resp.json()
                code_value = body.get("error") if isinstance(body, dict) else None
                # Only a standard OAuth 2.0 / OIDC error code is shown: the
                # field is the provider's text, which could carry anything.
                if not isinstance(code_value, str) or code_value not in _OAUTH_ERROR_CODES:
                    code_value = None
                else:
                    error_code = f" ({code_value})"
            except ValueError:
                pass
            logger.warning(
                "OIDC token exchange with provider %s failed: HTTP %s%s",
                provider.id,
                token_resp.status_code,
                error_code,
            )
            refusal = f"Token exchange failed with HTTP {token_resp.status_code}{error_code}"
            if code_value in _CLIENT_REFUSED:
                logger.error(
                    "Nobody can sign in through the identity provider %r (%s): it refuses "
                    "FreeSDN's own client (%s). Check the client ID and the client secret in "
                    "the provider's settings.",
                    provider.name,
                    provider.id,
                    code_value,
                )
                raise SSOClientRefusedError(refusal, provider)
            busy = token_resp.status_code == 429 or token_resp.status_code >= 500
            if busy or code_value in _PROVIDER_BUSY:
                raise SSOUnavailableError(refusal)
            raise SSOAuthError(refusal)

        token_data = token_resp.json()
        id_token = token_data.get("id_token")
        access_token_ext = token_data.get("access_token")
        if not isinstance(id_token, str) or not id_token:
            raise SSOAuthError("OIDC authentication requires an ID token")

        claims: dict[str, Any] = {}

        # ------------------------------------------------------------------
        # Require and verify the id_token, regardless of whether we also
        # hit the userinfo endpoint. The id_token is the
        # only place that carries the nonce we minted at authorize time,
        # so skipping verification here re-opens the replay window.
        # ------------------------------------------------------------------
        id_token_claims: dict[str, Any] = {}
        if id_token:
            # Until the provider's keys are here, a failure says nothing about the token.
            keys_unavailable = True
            try:
                import jwt as pyjwt
                from jwt.api_jwk import PyJWKSet

                # Try to get JWKS from discovery for signature verification
                jwks_uri = None
                discovered_issuer = None
                discovery_url = self._effective_discovery_url(provider)
                if discovery_url:
                    endpoints = await self._oidc_discover(
                        discovery_url,
                        allow_hosts=self._trusted_idp_hosts(provider),
                        expected_issuer=self._expected_issuer(provider, discovery_url),
                    )
                    jwks_uri = endpoints.get("jwks_uri")
                    discovered_issuer = endpoints.get("issuer")

                if not jwks_uri:
                    raise ValueError(
                        "JWKS URI unavailable — refusing to accept unverified id_token"
                    )

                # DNS-rebinding-safe JWKS fetch.  We avoid
                # PyJWKClient because it performs its own unconstrained HTTP
                # request and would re-introduce the DNS-rebinding hole.
                jwks_response = await safe_http_request(
                    "GET", jwks_uri, timeout=10.0, allow_hosts=self._trusted_idp_hosts(provider)
                )
                keys_unavailable = jwks_response.status_code != 200
                if jwks_response.status_code != 200:
                    raise ValueError(f"JWKS endpoint returned HTTP {jwks_response.status_code}")
                jwk_set = PyJWKSet.from_dict(jwks_response.json())

                token_header = pyjwt.get_unverified_header(id_token)
                signing_key_obj = None
                for candidate in jwk_set.keys:
                    if candidate.key_id == token_header.get("kid"):
                        signing_key_obj = candidate
                        break
                if signing_key_obj is None:
                    raise SSOCallbackError("No matching JWKS key for id_token kid")

                # Build the required-claims set.  We always enforce the
                # standard OIDC core claims; the nonce is added when the
                # session has one.
                required_claims: list[str] = ["exp", "iat", "aud", "sub", "iss"]
                if session.nonce:
                    required_claims.append("nonce")

                decode_kwargs: dict[str, Any] = {
                    "algorithms": [
                        "RS256",
                        "RS384",
                        "RS512",
                        "ES256",
                        "ES384",
                        "ES512",
                    ],
                    "audience": provider.oidc_client_id,
                    "options": {"require": required_claims},
                    "leeway": ID_TOKEN_LEEWAY_SECONDS,
                }
                # As the discovery document writes it, which is used only when it names the
                # configured issuer: that may differ by a slash at its end, and then the
                # test said yes and every sign-in was refused (E1352).
                decode_kwargs["issuer"] = discovered_issuer

                id_token_claims = pyjwt.decode(
                    id_token,
                    signing_key_obj.key,
                    **decode_kwargs,
                )
            except Exception as e:
                logger.error("OIDC id_token verification failed: %s", e)
                # The same answer for a bad signature, a wrong issuer or audience
                # (client ID), an expired token or a missing claim: it used to say
                # "signature" for all of them, which sent an operator with a
                # mistyped client ID to the JWKS. The server log names which.
                failure = SSOUnavailableError if keys_unavailable else SSOAuthError
                raise failure(
                    "The identity provider's id_token failed verification (signature, "
                    "issuer, audience, expiry or a required claim). Check the provider's "
                    "issuer and client ID; the server log names the reason."
                )

            # nonce replay defense — bind the id_token's nonce
            # to the nonce we generated at authorize time and stored in
            # the SSO session.  The jwt.decode require-list above already
            # enforces presence; this check binds the *value* to this flow.
            if session.nonce:
                token_nonce = id_token_claims.get("nonce")
                if not token_nonce or token_nonce != session.nonce:
                    raise SSOAuthError(
                        "Invalid or missing nonce in id_token — possible replay attack"
                    )

            subject = id_token_claims.get("sub")
            if not isinstance(subject, str) or not subject:
                raise SSOAuthError("OIDC ID token requires a nonempty subject")

            claims = dict(id_token_claims)

        # UserInfo is optional enrichment, never an alternative identity.
        # Ignore the entire response unless its subject matches the verified
        # ID token, including groups that could affect role mapping.
        if userinfo_endpoint and access_token_ext:
            # DNS-rebinding-safe userinfo fetch
            try:
                ui_resp = await safe_http_request(
                    "GET",
                    userinfo_endpoint,
                    headers={"Authorization": f"Bearer {access_token_ext}"},
                    timeout=10.0,
                    allow_hosts=self._trusted_idp_hosts(provider),
                )
                if ui_resp.status_code == 200:
                    ui_claims = ui_resp.json()
                    if (
                        isinstance(ui_claims, dict)
                        and ui_claims.get("sub") == id_token_claims["sub"]
                    ):
                        # id_token claims win over userinfo for any overlap:
                        # the signed token is the authoritative source.
                        merged = dict(ui_claims)
                        merged.update(claims)
                        claims = merged
            except ValueError as e:
                logger.warning("Userinfo endpoint blocked (SSRF): %s", e)

        if not claims:
            raise SSOAuthError("Failed to obtain user claims from IdP")

        # Map claims → user attributes
        user_attrs = self._map_attributes(provider, claims)
        with _person_vouched_for():
            user = await self._provision_or_update_user(
                provider,
                user_attrs,
                claims,
                verified_provider_state=verified_provider_state,
                flow_expires_at=session.expires_at,
            )

            # Complete SSO session
            session.user_id = user.id
            session.external_id = id_token_claims["sub"]
            session.completed_at = datetime.now(UTC)
            session.idp_response = claims

            # Issue FreeSDN tokens
            return await self._issue_tokens(user, provider, flow_expires_at=session.expires_at)

    def _effective_discovery_url(self, provider: SSOProvider) -> str | None:
        """The OIDC discovery URL to use: the explicit one, else the standard
        ``{issuer}/.well-known/openid-configuration`` derived from the issuer.

        Standard OIDC providers (Keycloak, Okta, Azure AD, Google, Authentik,
        Auth0, …) all publish discovery at that well-known path, so deriving it
        from the issuer lets a provider configured with just issuer + client_id
        + secret work out of the box — instead of failing against the
        non-standard ``{issuer}/authorize`` / ``{issuer}/oauth/token`` guesses.
        Mirrors the resolution the ``test`` endpoint already uses.
        """
        if provider.oidc_discovery_url:
            return provider.oidc_discovery_url
        if provider.oidc_issuer:
            return f"{provider.oidc_issuer.rstrip('/')}/.well-known/openid-configuration"
        return None

    def _trusted_idp_hosts(self, provider: SSOProvider) -> frozenset[str]:
        """Admin-configured IdP hostnames allowed to bypass the private-IP SSRF
        block, so SSO works against an on-prem / internal IdP (Keycloak, ADFS) on
        a private address — a common enterprise topology. Only the OIDC issuer /
        discovery and SAML endpoint hosts the admin explicitly configured are
        trusted; the cloud-metadata block is NEVER bypassed, and DNS pinning + TLS
        verification still apply to every request.
        """
        from urllib.parse import urlparse

        hosts: set[str] = set()
        for raw in (
            provider.oidc_issuer,
            provider.oidc_discovery_url,
            provider.saml_sso_url,
            provider.saml_slo_url,
        ):
            if raw:
                host = urlparse(raw).hostname
                if host:
                    hosts.add(host)
        return frozenset(hosts)

    @staticmethod
    def _expected_issuer(provider: SSOProvider, discovery_url: str) -> str | None:
        """The issuer a discovery document must name: the configured one, else the
        one its own URL implies (``<issuer>/.well-known/openid-configuration``);
        None when neither is known, and then the document is not used."""
        if provider.oidc_issuer:
            return str(provider.oidc_issuer)
        suffix = "/.well-known/openid-configuration"
        if discovery_url.endswith(suffix):
            return discovery_url[: -len(suffix)]
        return None

    @staticmethod
    def _issuer_matches(document: dict[str, Any], expected_issuer: str | None) -> bool:
        named = document.get("issuer")
        return (
            expected_issuer is not None
            and isinstance(named, str)
            and named.rstrip("/") == expected_issuer.rstrip("/")
        )

    async def _oidc_discover(
        self,
        discovery_url: str,
        *,
        allow_hosts: frozenset[str] = frozenset(),
        expected_issuer: str | None = None,
    ) -> dict[str, Any]:
        """Fetch the OIDC discovery document, used only when it names the expected
        issuer (OpenID Connect Discovery 1.0, section 4.3).

        Its endpoints were used without that check: a discovery URL serving another
        party's document sent the login's code and client secret to that party's
        token endpoint, and the id_token was checked against its keys (security
        review 2026-12-12). A document naming another issuer gives no endpoints, and
        without them there is no sign-in.
        """
        try:
            # DNS-rebinding-safe discovery fetch
            resp = await safe_http_request(
                "GET", discovery_url, timeout=10.0, allow_hosts=allow_hosts
            )
            if resp.status_code == 200:
                document = dict(resp.json())
                if not self._issuer_matches(document, expected_issuer):
                    logger.warning(
                        "OIDC discovery at %s names another issuer; its endpoints are not used",
                        discovery_url,
                    )
                    return {}
                # A document fetched over HTTPS that sends the code and client secret
                # to a plain-http endpoint is not used either (same review); an
                # identity provider served over http (a lab) keeps its own scheme.
                if _plain_http_endpoints(document, discovery_url):
                    logger.warning(
                        "OIDC discovery at %s names a plain-http endpoint; its endpoints "
                        "are not used",
                        discovery_url,
                    )
                    return {}
                return document
            logger.warning(
                "OIDC discovery at %s answered with HTTP %s", discovery_url, resp.status_code
            )
        except ValueError as e:
            logger.warning("OIDC discovery URL blocked (SSRF): %s", e)
        except Exception as e:
            logger.warning("OIDC discovery failed for %s: %s", discovery_url, e)
        return {}

    # =====================================================================
    # SAML Flow
    # =====================================================================

    async def saml_login(
        self, provider: SSOProvider, redirect_uri: str | None = None
    ) -> SSOAuthorizeResponse:
        """Generate SAML AuthnRequest redirect."""
        if provider.protocol != SSOProtocol.SAML:
            raise SSOConfigError("Provider is not a SAML provider")
        if not provider.saml_sso_url:
            raise SSOConfigError("SAML SSO URL is not configured")

        # default-deny validation of redirect_uri before
        # persisting it in the SSOSession (RelayState would otherwise
        # carry an attacker-controlled URL all the way to the callback).
        if redirect_uri:
            self._validate_redirect_uri(provider, redirect_uri)

        state = secrets.token_urlsafe(32)

        sso_session = SSOSession(
            id=uuid4(),
            provider_id=provider.id,
            state=state,
            redirect_uri=redirect_uri,
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + SSO_SESSION_TTL,
        )
        self.db.add(sso_session)
        await self.db.flush()

        # Build minimal SAML AuthnRequest URL with RelayState
        # Full XML generation requires python3-saml / pysaml2 — here we provide
        # the redirect skeleton that integrators can extend.
        authorize_url = f"{provider.saml_sso_url}?RelayState={state}"

        return SSOAuthorizeResponse(authorize_url=authorize_url, state=state)

    async def saml_callback(self, state: str, saml_response_b64: str) -> SSOCallbackResponse:
        """Process SAML Response, extract assertions, provision user."""
        # SECURITY: the SAML acceptance path below verifies the
        # signature with the python3-saml LOW-LEVEL primitive
        # OneLogin_Saml2_Utils.validate_sign(raw_xml, cert) and then consumes
        # identity by INDEPENDENTLY re-parsing the same raw XML with ElementTree
        # (_parse_saml_attributes: .//NameID / .//Attribute, first match
        # anywhere). validate_sign() does not bind the signed element to the
        # consumed element, enforce a single-assertion constraint, or check
        # Conditions/Audience/Recipient/InResponseTo — the textbook XML
        # Signature Wrapping (XSW) setup: a holder of ANY one validly-signed
        # IdP assertion can wrap a forged unsigned one that ElementTree picks
        # up first while validate_sign() still returns True, escalating to
        # org_admin via SSO role mapping. Until a reference-validating verifier
        # (OneLogin_Saml2_Response.is_valid() driven from persisted SP settings
        # + a stored AuthnRequest ID) is wired in, REFUSE to issue tokens
        # through this path — mirrors the OAuth2 /token 501 posture. SAML is
        # non-functional by default (python3-saml is not a declared dependency)
        # so no working deployment regresses.
        raise SSONotSupportedError(
            "SAML SSO is temporarily disabled: the assertion verifier does not "
            "yet validate the signed-element binding (XML Signature Wrapping), "
            "assertion Conditions, AudienceRestriction, or InResponseTo. "
            "Re-enable once a reference-validating verifier is wired in."
        )
        session = await self._validate_sso_session(state)
        provider = await self.get_provider(session.provider_id)
        if not provider:
            raise SSOProviderNotFoundError("SSO provider not found")

        # Decode SAML response
        import base64

        try:
            raw_xml = base64.b64decode(saml_response_b64).decode("utf-8")
        except Exception as e:
            raise SSOCallbackError(f"Invalid SAML response: {e}")

        # MANDATORY signing-certificate check. If the provider was
        # created without a certificate, REFUSE to proceed. Previously a
        # missing cert silently skipped signature verification, allowing
        # forged assertions (NameID=super_admin@target.com).
        if not provider.saml_certificate or not provider.saml_certificate.strip():
            raise SSOConfigError(
                "SAML provider is misconfigured: signing certificate is required. "
                "Refusing to accept unsigned SAML assertions."
            )

        # Signature verification is now mandatory and always runs.
        try:
            from onelogin.saml2.utils import OneLogin_Saml2_Utils
        except ImportError:
            raise SSOCallbackError(
                "SAML signature verification requires python3-saml. "
                "Install it to enable SAML authentication."
            ) from None

        if not OneLogin_Saml2_Utils.validate_sign(raw_xml, provider.saml_certificate):
            raise SSOCallbackError("SAML response signature verification failed")
        logger.info("SAML response signature verified successfully")

        # Parse minimal attributes from assertion
        claims = self._parse_saml_attributes(raw_xml)

        user_attrs = self._map_attributes(provider, claims)
        with _person_vouched_for():
            user = await self._provision_or_update_user(provider, user_attrs, claims)

            session.user_id = user.id
            session.external_id = claims.get("NameID") or claims.get("email")
            session.completed_at = datetime.now(UTC)
            session.idp_response = {"saml_attributes": claims}

            return await self._issue_tokens(user, provider)

    @staticmethod
    def _parse_saml_attributes(xml_str: str) -> dict[str, Any]:
        """Extract attributes without weakening the separate SAML acceptance gate."""

        ns = {
            "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
            "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
        }
        attrs: dict[str, Any] = {}
        try:
            root = parse_untrusted_xml(xml_str, max_bytes=1024 * 1024)
            # NameID
            name_id = root.find(".//saml:NameID", ns)
            if name_id is not None and name_id.text:
                attrs["NameID"] = name_id.text

            # Attributes
            for attr in root.findall(".//saml:Attribute", ns):
                name = attr.get("Name", "")
                values = [v.text for v in attr.findall("saml:AttributeValue", ns) if v.text]
                if values:
                    attrs[name] = values[0] if len(values) == 1 else values
        except UnsafeXML as exc:
            raise SSOCallbackError("SAML XML is invalid or cannot be parsed safely") from exc

        return attrs

    # =====================================================================
    # LDAP Flow
    # =====================================================================

    async def ldap_authenticate(
        self, provider: SSOProvider, username: str, password: str
    ) -> SSOCallbackResponse:
        """Authenticate via LDAP bind."""
        if provider.protocol != SSOProtocol.LDAP:
            raise SSOConfigError("Provider is not an LDAP provider")
        verified_provider_state = self._provider_security_state(provider)
        self._require_provider_active(provider)
        if not provider.ldap_url or not provider.ldap_base_dn:
            raise SSOConfigError("LDAP URL or base DN not configured")

        try:
            import ldap3
            from ldap3.core.exceptions import LDAPSASLPrepError
        except ImportError:
            raise SSOConfigError("ldap3 package is not installed. Run: pip install ldap3")

        # Connect to LDAP: the host checked and pinned (see _ldap_server)
        server = await _ldap_server(provider)

        # Build search filter from template (with LDAP injection prevention)
        from app.core.security_utils import escape_ldap_filter

        safe_username = escape_ldap_filter(username)
        # The settings page wrote {{username}}, which found nobody: "{jane}" is no name.
        search_filter = (
            (provider.ldap_user_search_filter or _LDAP_USER_FILTER)
            .replace("{{username}}", "{username}")
            .replace("{username}", safe_username)
        )

        # First bind with service account to search
        bind_dn = provider.ldap_bind_dn
        bind_pw = (
            decrypt_field(provider.ldap_bind_password)
            if provider.ldap_bind_password
            else provider.ldap_bind_password
        )

        try:
            conn = await asyncio.to_thread(
                _ldap_bind, server, provider, bind_dn, bind_pw, read_only=True
            )
        except Exception as e:
            logger.warning("LDAP service bind failed (%s: %s)", type(e).__name__, e)
            raise SSOUnavailableError(_DIRECTORY_FAULT) from e

        # Search for user
        try:
            await asyncio.to_thread(
                conn.search,
                provider.ldap_base_dn,
                search_filter,
                attributes=_ldap_attributes(server),
            )
            entries, result = conn.entries, conn.result
        except Exception as e:
            # No answer in time, or a connection that is gone.
            logger.warning("LDAP user search failed (%s)", type(e).__name__)
            raise SSOUnavailableError(_DIRECTORY_FAULT) from e
        finally:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(conn.unbind)

        if not entries and result["description"] != "success":
            # A search the directory refuses raises nothing, and looked like an unknown name.
            logger.warning("LDAP user search failed (%s)", _LDAPAnswerError(result))
            raise SSOUnavailableError(_DIRECTORY_FAULT)

        # The same Argon2id work for a name the directory knows and one it does not. It was
        # done for an unknown one only, to match the bind of a known one, which takes much
        # less: so the time of the answer told them apart.
        await asyncio.to_thread(_dummy_verify, password)

        # The account's part waits for whoever changes accounts now, and it comes only after
        # the directory took the password. So everybody waits here first, whatever the name
        # and the password. A right one still waits there for a change that begins in between.
        wait_until = time.monotonic() + _ACCOUNTS_WAIT_SECONDS
        while await user_lifecycle_busy(self.db) and time.monotonic() < wait_until:
            await asyncio.sleep(_ACCOUNTS_POLL_SECONDS)

        if not entries:
            raise SSOAuthError(WRONG_LOGIN)

        if len(entries) > 1:
            # Whose password it is nobody can tell, and the first one was taken (E1357).
            logger.warning(
                "LDAP user search of provider %s found %s entries for one name; its search "
                "filter has to find one person",
                provider.slug,
                len(entries),
            )
            raise SSODirectoryRefusedError(WRONG_LOGIN, "several_entries")

        user_entry = entries[0]
        user_dn = user_entry.entry_dn

        # Bind as the user to verify password.  On failure we use the
        # same generic error message as the user-not-found path above so
        # the response is indistinguishable to the caller.
        # The same server, without reading what it says of itself: that is read after a bind
        # that worked only, so the time of the answer told that the password was right.
        person_server = ldap3.Server(
            server.host,
            port=server.port,
            use_ssl=server.ssl,
            tls=server.tls,
            get_info=ldap3.NONE,
            connect_timeout=server.connect_timeout,
        )
        try:
            user_conn = await asyncio.to_thread(
                _ldap_bind, person_server, provider, user_dn, password
            )
            await asyncio.to_thread(user_conn.unbind)
        except LDAPSASLPrepError:
            # Characters no directory password has: it was not even sent.
            raise SSOAuthError(WRONG_LOGIN) from None
        except Exception as e:
            answer = e.answer if isinstance(e, _LDAPAnswerError) else ""
            if answer == "invalidCredentials":
                raise SSOAuthError(WRONG_LOGIN) from None
            if answer in _PERSON_REFUSED:
                logger.warning("LDAP directory refused a sign-in (%s)", answer)
                raise SSODirectoryRefusedError(WRONG_LOGIN, answer) from None
            # Busy, gone, elsewhere or not set up for this: it has refused nobody. Only a name
            # the directory has gets this far, so this text tells that it is one. Accepted:
            # as a wrong password it would count, and send people looking for their own mistake.
            logger.warning(
                "LDAP directory did not check a password (%s)", e if answer else type(e).__name__
            )
            raise SSOUnavailableError(_DIRECTORY_FAULT) from e

        # Build claims from LDAP attributes
        claims: dict[str, Any] = {}
        for attr_name in user_entry.entry_attributes:
            val = user_entry[attr_name].value
            if isinstance(val, list) and len(val) == 1:
                val = val[0]
            # A list stays one: as one string, two or more groups matched no role.
            if isinstance(val, list) and val:
                claims[attr_name] = [str(v) for v in val]
            else:
                claims[attr_name] = str(val) if val else None
        claims["dn"] = user_dn
        if provider.ldap_group_search_filter and provider.role_mapping:
            groups = await self._ldap_groups(server, provider, user_dn, username)
            own = claims.get("groups") or []
            claims["groups"] = [*(own if isinstance(own, list) else [own]), *groups]

        user_attrs = self._map_attributes(provider, claims)
        try:
            user = await self._provision_or_update_user(
                provider,
                user_attrs,
                claims,
                verified_provider_state=verified_provider_state,
                wait_until=wait_until,
                lasting_subject=_directory_id(user_entry),
                in_directory_since=_in_directory_since(user_entry),
            )
            return await self._issue_tokens(user, provider)
        except SSOAuthError as e:
            # The directory took the password, and the answer must not tell that, also when
            # it is only a passing state. Why the account refuses it is for the log and the
            # record of the sign-in. The locks go before that is written: whoever tries the
            # same password at this moment would wait for them, and for no wrong one.
            await self.db.rollback()
            logger.warning("LDAP sign-in refused after the right password: %s", e)
            raise SSOAccountRefusedError(WRONG_LOGIN, why=e.why) from e

    @staticmethod
    async def _ldap_groups(
        server: Any, provider: SSOProvider, user_dn: str, username: str
    ) -> list[str]:
        """The names (DN) of the groups the provider's group filter finds for a person whose
        password the directory took, for a directory that does not list them at the person.
        The setting was stored and never used (E1362). None when it cannot be asked: the
        person then gets the default role, never more."""
        from app.core.security_utils import escape_ldap_filter

        name = escape_ldap_filter(user_dn)
        found = str(provider.ldap_group_search_filter)
        for place, value in (
            ("{user_dn}", name),
            ("{dn}", name),
            ("{username}", escape_ldap_filter(username)),
        ):
            found = found.replace(place, value)

        def search() -> list[str]:
            import ldap3

            secret = provider.ldap_bind_password
            conn = _ldap_bind(
                server,
                provider,
                provider.ldap_bind_dn,
                decrypt_field(secret) if secret else secret,
                read_only=True,
            )
            try:
                conn.search(provider.ldap_base_dn, found, attributes=ldap3.NO_ATTRIBUTES)
                return [str(entry.entry_dn) for entry in conn.entries]
            finally:
                with contextlib.suppress(Exception):
                    conn.unbind()

        try:
            return await asyncio.to_thread(search)
        except Exception as e:
            logger.warning(
                "The groups of a person could not be read with the group filter of provider "
                "%s (%s)",
                provider.slug,
                type(e).__name__,
            )
            return []

    # =====================================================================
    # Attribute & Role Mapping
    # =====================================================================

    def _map_attributes(self, provider: SSOProvider, claims: dict[str, Any]) -> dict[str, Any]:
        """Map IdP claims to FreeSDN user fields using the provider's attribute_mapping."""
        mapping = provider.attribute_mapping or {}
        attrs: dict[str, Any] = {}

        def first(value: Any) -> Any:
            # A person may have several addresses or names; the first is the main one.
            return value[0] if isinstance(value, list) and value else value

        for freesdn_field, idp_claim in mapping.items():
            value = first(claims.get(idp_claim))
            if value is not None:
                attrs[freesdn_field] = str(value)

        # Ensure email is always present
        if "email" not in attrs:
            # Try common claim names
            for key in ("email", "mail", "Email", "emailAddress", "NameID"):
                if key in claims:
                    attrs["email"] = str(first(claims[key]))
                    break

        return attrs

    def _map_role(self, provider: SSOProvider, claims: dict[str, Any]) -> str:
        """Determine FreeSDN role from IdP groups/roles via role_mapping."""
        role_mapping = provider.role_mapping or {}
        if not role_mapping:
            return provider.default_role or "viewer"

        # Check claims for group membership
        groups: list[str] = []
        for key in ("groups", "roles", "memberOf", "group"):
            val = claims.get(key)
            if isinstance(val, list):
                groups.extend(str(g) for g in val)
            elif val:
                groups.append(str(val))

        # First match wins (ordered by role hierarchy)
        # Never auto-grant super_admin via SSO — must be assigned manually
        role_priority = ["org_admin", "site_admin", "operator", "viewer"]
        for role in role_priority:
            mapped_groups = role_mapping.get(role, [])
            if isinstance(mapped_groups, str):
                mapped_groups = [mapped_groups]
            for group in mapped_groups:
                if group in groups:
                    return role

        return provider.default_role or "viewer"

    # =====================================================================
    # JIT User Provisioning
    # =====================================================================

    @staticmethod
    def _provider_security_state(provider: SSOProvider) -> dict[str, Any]:
        """Copy verified trust inputs before any network or database wait.

        Presentation and audit timestamps do not change identity authority.
        Configuration dictionaries must be copied, not retained by reference.
        Never log this snapshot: it contains encrypted provider credentials.
        """
        return {
            column.key: deepcopy(getattr(provider, column.key))
            for column in SSOProvider.__table__.columns
            if column.key not in PRESENTATION_COLUMNS
        }

    @staticmethod
    def _require_provider_active(provider: SSOProvider) -> None:
        if provider.deleted_at is not None or provider.status != SSOProviderStatus.ACTIVE:
            raise SSOAuthError("SSO provider is no longer active; start a new sign-in")

    @staticmethod
    def _account_security_state(user: User) -> tuple[Any, ...]:
        # Exclude profile/last-login timestamps so independent normal sign-ins
        # can succeed. Credential, binding and authority changes invalidate the
        # earlier account decision instead of silently adopting new authority.
        return tuple(
            getattr(user, name)
            for name in (
                "id",
                "organization_id",
                "role",
                "auth_provider",
                "sso_provider_id",
                "external_id",
                "hashed_password",
                "token_version",
                "is_active",
                "is_verified",
                "mfa_enabled",
                "mfa_secret",
                "mfa_backup_codes",
                "mfa_pending_secret",
                "mfa_pending_backup_codes",
                "mfa_last_totp_step",
                "locked_until",
                "failed_login_attempts",
                "deleted_at",
            )
        )

    @staticmethod
    def _require_flow_current(expires_at: datetime | None) -> None:
        if expires_at is not None and expires_at <= datetime.now(UTC):
            raise SSOAuthError("SSO session expired; start a new sign-in")

    @staticmethod
    def _require_account_current(user: User) -> None:
        if user.deleted_at is not None or not user.is_active or not user.is_verified:
            raise SSOAccountRefusedError("Account is unavailable", why="account_inactive")
        if user.locked_until is not None and user.locked_until > datetime.now(UTC):
            raise SSOAuthError("Account is temporarily locked", why="account_locked")
        if type(user.token_version) is not int or not 0 <= user.token_version < 2147483647:
            raise SSOAuthError("Account security counter requires recovery")

    async def _new_account_profile(
        self,
        provider: SSOProvider,
        user_attrs: dict[str, Any],
        *,
        own_subjects: tuple[str, ...] = (),
    ) -> tuple[str, str, str | None]:
        """Email, username and full name for a first sign-in; raises when it gets no account.

        ``own_subjects``: what the person is known by at this provider. An account already
        bound to one of them is theirs, and no collision.
        """
        email = user_attrs.get("email")
        if not isinstance(email, str) or not email:
            raise SSOAuthError("No email claim in IdP response", why="account_without_email")
        try:
            email = directory_email(email).lower()
        except ValueError as exc:
            raise SSOAuthError("Invalid email claim in IdP response") from exc
        username = user_attrs.get("username") or email.split("@")[0]
        # An address that is not this person's own is no username: whoever has it could get
        # no account here (E959). A directory often names people like that (a user principal
        # name), so they get the part before the @ and are not refused (E1016).
        if isinstance(username, str) and "@" in username and username.lower() != email:
            username = username.split("@")[0].strip() or email.split("@")[0]
        full_name = user_attrs.get("full_name")
        if (
            not isinstance(username, str)
            or not username.strip()
            or len(username) > 100
            or (full_name is not None and (not isinstance(full_name, str) or len(full_name) > 255))
        ):
            raise SSOAuthError("Invalid account profile in IdP response")
        # Include every organization, including a platform account with NULL
        # organization_id. A collision requires a separate authenticated link
        # operation; ordinary sign-in must never perform that transfer.
        collision = select(User.id).where(
            func.lower(User.email) == email,
            User.deleted_at.is_(None),
        )
        if own_subjects:
            collision = collision.where(
                or_(
                    User.sso_provider_id.is_distinct_from(provider.id),
                    User.external_id.is_(None),
                    User.external_id.not_in(own_subjects),
                )
            )
        if await self.db.scalar(collision.limit(1)) is not None:
            raise SSOAuthError(
                "An account with this email address exists already and signs in another way. "
                "An administrator has to delete it before you can sign in with this provider.",
                why="account_not_linked",
            )

        # JIT provisioning
        if not provider.jit_provisioning:
            raise SSOAuthError(
                "User does not exist and JIT provisioning is disabled", why="account_missing"
            )
        return email, username, full_name

    async def _provision_or_update_user(
        self,
        provider: SSOProvider,
        user_attrs: dict[str, Any],
        raw_claims: dict[str, Any],
        *,
        verified_provider_state: dict[str, Any] | None = None,
        flow_expires_at: datetime | None = None,
        wait_until: float | None = None,
        lasting_subject: str | None = None,
        in_directory_since: datetime | None = None,
    ) -> User:
        """Resolve a verified external binding or create an explicitly allowed JIT user.

        ``lasting_subject`` is the id a directory gives a person for good. It comes before the
        subject in the claims, their name in the directory; an account that is still bound to
        the name is bound to the id from this sign-in on (E1353).

        A name says little about who has it now: somebody left, and a new colleague got it.
        An entry made (``in_directory_since``) after the last sign-in of the account is
        another person's. And before the account goes over to an id, its address has to be
        the one in the directory; else an administrator decides (E1548).

        ``wait_until`` (monotonic) is for a caller that holds no row lock: a directory
        sign-in, which has no SSO state row.
        """
        subject_key = {
            SSOProtocol.OIDC: "sub",
            SSOProtocol.SAML: "NameID",
            SSOProtocol.LDAP: "dn",
        }.get(provider.protocol)
        subject = raw_claims.get(subject_key) if subject_key is not None else None
        if not isinstance(subject, str) or not subject.strip() or len(subject) > 512:
            raise SSOAuthError("Missing or invalid external subject")
        subjects = (lasting_subject, subject) if lasting_subject else (subject,)
        expected_provider = (
            deepcopy(verified_provider_state)
            if verified_provider_state is not None
            else self._provider_security_state(provider)
        )
        self._require_provider_active(provider)
        self._require_flow_current(flow_expires_at)

        # Email is mutable profile information, not authority to replace a
        # local password or a different external binding. Resolve the exact
        # verified provider/protocol/subject inside its own organization first.
        # Refuse ambiguous legacy data rather than selecting an arbitrary user.
        stmt = (
            select(User)
            .where(
                _in_organization_of(provider),
                User.auth_provider == provider.protocol.value,
                User.sso_provider_id == provider.id,
                User.external_id.in_(subjects),
                User.deleted_at.is_(None),
            )
            .limit(3)
        )

        def of_somebody_before(user: User) -> bool:
            if in_directory_since is None or user.external_id == lasting_subject:
                return False
            seen = user.last_login or user.created_at
            return in_directory_since > seen + _DIRECTORY_CLOCK_SLACK

        def of_the_person(found: Any) -> list[User]:
            """The account bound to the id, else the one bound to the name: another person can
            have had this name before."""
            rows = list(found)
            own = next((o for s in subjects if (o := [u for u in rows if u.external_id == s])), [])
            theirs = [u for u in own if not of_somebody_before(u)]
            if own and not theirs and lasting_subject is None:
                # Nothing but the name to bind a new account to, and that one has it.
                raise SSOAuthError(
                    "The account bound to this directory name is from before the person's entry "
                    "was made. An administrator has to delete it first.",
                    why="account_of_somebody_before",
                )
            if theirs and lasting_subject and theirs[0].external_id != lasting_subject:
                email = str(user_attrs.get("email") or "").strip().lower()
                known = "@" in email
                if (known and email != theirs[0].email.lower()) or not (
                    known or in_directory_since
                ):
                    raise SSOAuthError(
                        "The account bound to this directory name has another email address than "
                        "the person in the directory. If it is theirs, an administrator gives it "
                        "the address of the directory; if not, they delete it.",
                        why="account_address_differs",
                    )
            return theirs

        with self.db.no_autoflush:
            matches = of_the_person(
                (await self.db.execute(stmt.execution_options(populate_existing=True))).scalars()
            )
        if len(matches) > 1:
            raise SSOAuthError("External identity has ambiguous account bindings")
        expected_account = self._account_security_state(matches[0]) if matches else None
        original_id = matches[0].id if matches else None
        # Whom the account refuses anyway takes no lock: another sign-in would wait for it.
        # Decided again under the lock. Two first sign-ins of one person can meet: the
        # account the other one made since the search above is theirs.
        if matches:
            self._require_account_current(matches[0])
        else:
            with self.db.no_autoflush:
                # An account that somebody before had under this name is a collision too.
                await self._new_account_profile(
                    provider,
                    user_attrs,
                    own_subjects=subjects if in_directory_since is None else subjects[:1],
                )
        # Existing users share the global lifecycle gate, then lock only their
        # own account. New JIT bindings use the exclusive creation gate. Never
        # wait on lifecycle while retaining the callback's SSO state row.
        acquire = try_share_user_lifecycle if matches else try_lock_user_lifecycle
        while not await acquire(self.db):
            if wait_until is None or time.monotonic() >= wait_until:
                # Another sign-in or a change of an account holds the lock: it passes.
                raise SSOUnavailableError(
                    "Account lifecycle changed; start a new sign-in", why="account_busy"
                )
            await asyncio.sleep(_ACCOUNTS_POLL_SECONDS)
        with self.db.no_autoflush:
            current_provider = (
                await self.db.execute(
                    select(SSOProvider)
                    .where(
                        SSOProvider.id == provider.id,
                    )
                    .with_for_update(read=True)
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
        if (
            current_provider is None
            or self._provider_security_state(current_provider) != expected_provider
        ):
            raise SSOAuthError(
                "Identity provider changed; start a new sign-in", why="account_provider_changed"
            )
        self._require_provider_active(current_provider)
        if original_id is not None:
            with self.db.no_autoflush:
                locked = (
                    await self.db.execute(
                        select(User)
                        .where(
                            User.id == original_id,
                        )
                        # Not against rows that only refer to the account, such as the
                        # security event of another sign-in, which holds the audit chain.
                        .with_for_update(key_share=True)
                        .execution_options(populate_existing=True)
                    )
                ).scalar_one_or_none()
            if locked is None or self._account_security_state(locked) != expected_account:
                raise SSOAuthError("Account changed; start a new sign-in", why="account_changed")
            matches = [locked]
        else:
            # A concurrent creator may have committed between the initial
            # snapshot and our exclusive acquisition. Resolve the same stable
            # identity again; never fall back to matching it by email.
            with self.db.no_autoflush:
                matches = of_the_person(
                    (
                        await self.db.execute(
                            stmt.with_for_update(key_share=True).execution_options(
                                populate_existing=True,
                            )
                        )
                    ).scalars()
                )
            if len(matches) > 1:
                raise SSOAuthError("External identity has ambiguous account bindings")
        self._require_flow_current(flow_expires_at)
        if matches:
            user = matches[0]
            self._require_account_current(user)
            # Preserve existing security fields, grants, role and email. A
            # changed or absent email must not change which account signs in.
            user.external_id = subjects[0]
            user.last_login = datetime.now(UTC)
            # One that does not fit leaves the stored one. The person is who they were, so it
            # does not refuse the sign-in; the database did, with a server error (E1082).
            full_name = user_attrs.get("full_name")
            if isinstance(full_name, str) and 0 < len(full_name) <= 255:
                user.full_name = full_name
            await self.db.flush()
            return user

        email, username, full_name = await self._new_account_profile(provider, user_attrs)

        # Another account may have the name already: j.smith at two companies, or a local
        # account. That is no reason to refuse the person, so the name gets a suffix, as
        # at self-registration. An email is accepted at sign-in too, so it counts as well.
        # One shorter than a username may be gets it too: the list of users did not open.
        name_taken = await self.db.scalar(
            select(User.id)
            .where(
                or_(User.username == username, func.lower(User.email) == username.lower()),
                User.deleted_at.is_(None),
            )
            .limit(1)
        )
        if name_taken is not None or len(username) < 3:
            username = f"{username.split('@')[0][:93]}_{secrets.token_hex(3)}"

        role_str = self._map_role(provider, raw_claims)
        # Validate against UserRole enum
        try:
            role = UserRole(role_str)
        except ValueError:
            role = UserRole.VIEWER

        # As for an account that an administrator makes (E1248).
        kind = "admins" if role in (UserRole.ORG_ADMIN, UserRole.SUPER_ADMIN) else "users"
        if not await OrganizationService(self.db).check_quota(provider.organization_id, kind):
            raise SSOAuthError(
                f"The organization has as many {kind} as its quota allows",
                why="account_over_quota",
            )

        # A deleted account is no way to a new one with the default role: the person proves who
        # they are, and an administrator decides (project decision 2026-12-25). An account of
        # another provider counts too, one with a password here does not: deleting that is how
        # its person moves to SSO.
        returned = (
            await self.db.scalar(
                select(User.id)
                .where(
                    _in_organization_of(provider),
                    User.deleted_at.is_not(None),
                    User.sso_provider_id.is_not(None),
                    or_(
                        and_(User.sso_provider_id == provider.id, User.external_id.in_(subjects)),
                        func.lower(User.email) == email,
                    ),
                )
                .limit(1)
                # ENABLE_SOFT_DELETE_GLOBAL_FILTER would hide the very account looked for.
                .execution_options(include_deleted=True)
            )
            is not None
        )

        user = User(
            id=uuid4(),
            email=email,
            username=username,
            full_name=full_name,
            hashed_password="!SSO_MANAGED",  # SSO users don't have local passwords
            role=role,
            organization_id=provider.organization_id,
            auth_provider=provider.protocol.value,
            external_id=subjects[0],
            sso_provider_id=provider.id,
            is_active=not returned,
            is_verified=True,  # IdP-authenticated users are pre-verified
            last_login=None if returned else datetime.now(UTC),
            language="en",
            preferences={},
        )
        try:
            async with self.db.begin_nested():
                self.db.add(user)
                await self.db.flush()
        except IntegrityError as exc:
            # Only known identity collisions become a normal refusal. Other
            # SQL failures must escape and roll back the entire caller flow.
            constraint = getattr(getattr(exc.orig, "__cause__", None), "constraint_name", None)
            if constraint not in {
                "ix_users_email",
                "ix_users_username",
                "ix_users_external_binding",
            }:
                raise
            raise SSOAuthError(
                "Account identity changed; start a new sign-in", why="account_identity_changed"
            ) from exc
        # log user_id + provider, not email.
        logger.info(
            "JIT provisioned user",
            extra={
                "user_id": str(user.id),
                "sso_provider": provider.protocol.value,
                "waits_for_activation": returned,
            },
        )
        if returned:
            await announce_waiting_account(self.db, user, returned=True)
            # The refusal below ends the caller's transaction, and the account stays.
            await self.db.commit()
            raise SSOAuthError(
                "Your account was deleted. An administrator has to activate the new one "
                "before you can sign in.",
                why="account_waits",
            )
        return user

    # =====================================================================
    # Token Issuance
    # =====================================================================

    async def _issue_tokens(
        self,
        user: User,
        provider: SSOProvider | None = None,
        *,
        flow_expires_at: datetime | None = None,
    ) -> SSOCallbackResponse:
        """Issue FreeSDN JWT tokens for an authenticated SSO user.

        SECURITY: If the user has local MFA (TOTP) enabled we
        do NOT mint a full access+refresh token pair just because the
        user made it through the IdP flow. Instead we return a short
        lived ``mfa_pending`` token that the caller must exchange via
        ``POST /auth/login/mfa``. Otherwise an attacker who compromises
        an IdP password (or an LDAP password, which is the LDAP path's
        only factor) bypasses the user's second factor.

        Opt-out: an SSO provider may set ``extra_settings.trust_idp_mfa``
        to ``true`` to declare that the upstream IdP is already
        enforcing MFA, in which case we skip the local TOTP gate.
        """
        self._require_flow_current(flow_expires_at)
        # OIDC, SAML and LDAP all end here. A member of a deleted or
        # deactivated organization gets the same refusal as a disabled account.
        if not await organization_admits(self.db, user):
            raise SSOAccountRefusedError("Account is unavailable", why="account_inactive")
        token_version = getattr(user, "token_version", 0) or 0

        # ------------------------------------------------------------------
        # local MFA gate
        # ------------------------------------------------------------------
        if getattr(user, "mfa_enabled", False) and getattr(user, "mfa_secret", None):
            trust_idp_mfa = False
            if provider is not None:
                extra = getattr(provider, "extra_settings", None)
                # Old stored JSON may predate management validation. Only an
                # explicit boolean opt-in can replace the account's local MFA;
                # strings, numbers, containers and missing values cannot.
                trust_idp_mfa = isinstance(extra, dict) and extra.get("trust_idp_mfa") is True

            if not trust_idp_mfa:
                logger.info(
                    "SSO login for user %s requires local MFA; issuing mfa_pending token",
                    user.id,
                )
                mfa_token = create_access_token(
                    subject=str(user.id),
                    expires_delta=timedelta(minutes=5),
                    extra_claims={"type": "mfa_pending", "aud": "freesdn-mfa"},
                    token_version=token_version,
                )
                return SSOCallbackResponse(
                    access_token=None,
                    refresh_token=None,
                    token_type="bearer",
                    expires_in=None,
                    user=None,
                    require_mfa=True,
                    mfa_token=mfa_token,
                )

        # ------------------------------------------------------------------
        # Normal path: issue full access + refresh tokens
        # ------------------------------------------------------------------
        role = user.role if isinstance(user.role, str) else user.role.value
        access_token = create_access_token(
            subject=str(user.id),
            extra_claims={
                "role": role,
                "org_id": str(user.organization_id) if user.organization_id else None,
            },
            token_version=token_version,
        )
        refresh_token = create_refresh_token(
            subject=str(user.id),
            token_version=token_version,
        )

        # record a per-device UserSession so this initial SSO
        # session is individually revocable (DELETE /auth/sessions/{id}) — the
        # password-login path does this, but the SSO path previously didn't, so
        # an SSO refresh token wasn't tracked until its first rotation and a
        # targeted revoke couldn't kill it. Bookkeeping must never break login.
        try:
            from app.core.security import decode_token
            from app.models.core import UserSession

            _acc = await decode_token(access_token) or {}
            _ref = await decode_token(refresh_token) or {}
            _now = datetime.now(UTC)
            self.db.add(
                UserSession(
                    user_id=user.id,
                    refresh_jti=_ref.get("jti"),
                    access_jti=_acc.get("jti"),
                    created_at=_now,
                    last_used_at=_now,
                    # As ``_upsert_session`` does: without it the nightly cleanup took the
                    # row of a live session after an idle day.
                    expires_at=(
                        datetime.fromtimestamp(_ref["exp"], UTC) if _ref.get("exp") else None
                    ),
                    is_revoked=False,
                )
            )
            await self.db.flush()
        except Exception:
            logger.warning("SSO UserSession bookkeeping failed", exc_info=True)

        self._require_flow_current(flow_expires_at)

        auth_provider_name = user.auth_provider or (
            provider.protocol.value if provider is not None else "local"
        )
        from app.core.config import settings

        return SSOCallbackResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="bearer",
            # What ``create_access_token`` gives it, as after a sign-in with a password. It
            # said 1800 seconds while the token lived 3600 (E1687).
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            user=SSOUserInfo(
                id=user.id,
                email=user.email,
                username=user.username,
                full_name=user.full_name,
                role=role,
                organization_id=user.organization_id,
                auth_provider=auth_provider_name,
            ),
            require_mfa=False,
            mfa_token=None,
        )

    # =====================================================================
    # Session Helpers
    # =====================================================================

    @staticmethod
    def _validate_redirect_uri(provider: SSOProvider, redirect_uri: str) -> None:
        """Enforce default-deny on SSO redirect_uri.

        An empty or missing ``extra_settings.allowed_redirect_uris``
        MUST NOT accept arbitrary URIs — the only implicit allow is
        the application's own ``PUBLIC_BASE_URL + /auth/callback``.
        Raises ``SSOConfigError`` if ``redirect_uri`` is not allowed.
        """
        allowed_uris = list((provider.extra_settings or {}).get("allowed_redirect_uris", []) or [])

        # Always implicitly allow the application's own callback URL.
        from app.core.config import settings

        base = settings.PUBLIC_BASE_URL.rstrip("/")
        # The canonical FE route is /auth/sso/callback (SSOCallbackPage); the
        # bare /auth/callback is kept for backward-compat. Both are implicitly
        # allowed so a stock install's SSO login isn't dead-on-arrival.
        default_callback = f"{base}/auth/sso/callback"
        for implicit in (default_callback, f"{base}/auth/callback"):
            if implicit not in allowed_uris:
                allowed_uris.append(implicit)

        if redirect_uri not in allowed_uris:
            # Without the address it came with: a reply hides a text that quotes one like it.
            logger.warning("SSO sign-in refused: %r is no allowed redirect_uri", redirect_uri)
            raise SSOConfigError(
                f"Sign-in with this provider works under {base} only, and this page was opened "
                "under another address. Open FreeSDN there and sign in again. An administrator "
                "can allow more addresses in the provider's setting allowed_redirect_uris."
            )

    async def _validate_sso_session(self, state: str) -> SSOSession:
        """Validate and atomically claim an SSO session by state token.

        Two parallel callbacks with the same ``state`` used to
        both read ``completed_at = None``, both pass the check, and race
        to redeem the authorization code / SAML response twice.  We now
        acquire a row-level lock via ``SELECT ... FOR UPDATE`` and mark
        the session as completed *before* returning, so the second
        caller either sees ``completed_at is not None`` or blocks on the
        lock and then sees the same.
        """
        stmt = select(SSOSession).where(SSOSession.state == state).with_for_update()
        result = await self.db.execute(stmt)
        session = result.scalar_one_or_none()

        if not session:
            raise SSOCallbackError("Invalid SSO state token")
        if session.completed_at is not None:
            raise SSOCallbackError("SSO session already completed")
        if session.expires_at < datetime.now(UTC):
            raise SSOCallbackError("SSO session expired")

        # Claim the session now, inside the still-open transaction, so
        # any concurrent caller waiting on the row lock will observe
        # completed_at != None after we flush.  Callers (oidc_callback /
        # saml_callback) still set completed_at again on success — this
        # first write is the race-safe gate.
        session.completed_at = datetime.now(UTC)
        await self.db.flush()

        return session

    # =====================================================================
    # Test Connectivity
    # =====================================================================

    async def test_connection(self, provider: SSOProvider) -> SSOTestConnectionResponse:
        """Test connectivity to the configured IdP."""
        try:
            if provider.protocol == SSOProtocol.OIDC:
                return await self._test_oidc(provider)
            elif provider.protocol == SSOProtocol.SAML:
                return await self._test_saml(provider)
            elif provider.protocol == SSOProtocol.LDAP:
                return await self._test_ldap(provider)
            else:
                return SSOTestConnectionResponse(
                    success=False, message=f"Unknown protocol: {provider.protocol}"
                )
        except Exception as e:
            return SSOTestConnectionResponse(success=False, message=reply_text(e))

    async def _test_oidc(self, provider: SSOProvider) -> SSOTestConnectionResponse:
        url = self._effective_discovery_url(provider)
        if not url:
            return SSOTestConnectionResponse(
                success=False, message="No OIDC discovery URL or issuer configured"
            )
        try:
            # DNS-rebinding-safe fetch. Pass the admin-configured IdP
            # host(s) as allow_hosts so "Test Connection" matches the live login
            # flow — an on-prem IdP on a private IP must report reachable, not
            # falsely SSRF-blocked.
            resp = await safe_http_request(
                "GET", url, timeout=10.0, allow_hosts=self._trusted_idp_hosts(provider)
            )
        except ValueError as e:
            return SSOTestConnectionResponse(
                success=False, message=f"OIDC URL blocked (SSRF): {reply_text(e)}"
            )
        if resp.status_code == 200:
            data = resp.json()
            expected = self._expected_issuer(provider, url)
            if not self._issuer_matches(data, expected):
                return SSOTestConnectionResponse(
                    success=False,
                    message=(
                        "OIDC discovery names another issuer than the configured one; "
                        "its endpoints are not used"
                    ),
                    details={"issuer": data.get("issuer"), "expected_issuer": expected},
                )
            plain = _plain_http_endpoints(data, url)
            if plain:
                return SSOTestConnectionResponse(
                    success=False,
                    message=(
                        "OIDC discovery was fetched over HTTPS but names plain-http "
                        "endpoints; its endpoints are not used"
                    ),
                    details={"plain_http_endpoints": plain},
                )
            return SSOTestConnectionResponse(
                success=True,
                message=(
                    "OIDC discovery successful. The client ID and the client secret are checked "
                    "only when somebody signs in."
                ),
                details={
                    "issuer": data.get("issuer"),
                    "authorization_endpoint": data.get("authorization_endpoint"),
                    "token_endpoint": data.get("token_endpoint"),
                },
            )
        return SSOTestConnectionResponse(
            success=False, message=f"OIDC discovery returned {resp.status_code}"
        )

    async def _test_saml(self, provider: SSOProvider) -> SSOTestConnectionResponse:
        if not provider.saml_sso_url:
            return SSOTestConnectionResponse(success=False, message="No SAML SSO URL configured")
        # A redirect is followed as the browser's sign-in would follow it, one hop at a
        # time, each through the same check (DNS-rebinding-safe, allow_hosts mirroring
        # the login flow so an internal SAML IdP reports reachable). The answer was the
        # redirect itself: "reachable" for whatever it pointed to, never asked
        # (security review, S13, Low).
        url = provider.saml_sso_url
        hops = 0
        while True:
            try:
                resp = await safe_http_request(
                    "HEAD",
                    url,
                    timeout=10.0,
                    allow_hosts=self._trusted_idp_hosts(provider),
                )
            except ValueError as e:
                where = "SAML URL" if hops == 0 else "A redirect of the SAML URL"
                return SSOTestConnectionResponse(
                    success=False, message=f"{where} blocked (SSRF): {reply_text(e)}"
                )
            location = resp.headers.get("location") if 300 <= resp.status_code < 400 else None
            if not location:
                break
            if hops >= _SAML_PROBE_REDIRECTS:
                return SSOTestConnectionResponse(
                    success=False,
                    message=f"SAML endpoint redirects more than {_SAML_PROBE_REDIRECTS} times",
                    details={"sso_url": provider.saml_sso_url},
                )
            try:
                url = str(httpx.URL(url).join(location))
            except httpx.InvalidURL:
                return SSOTestConnectionResponse(
                    success=False,
                    message="SAML endpoint redirects to an address that cannot be read",
                    details={"sso_url": provider.saml_sso_url},
                )
            hops += 1
        # Where the redirects led, by host only: an address can carry a query with
        # anything in it.
        led = f" (redirected to {httpx.URL(url).host})" if hops else ""
        if 300 <= resp.status_code < 400:
            # A redirect that names no address leads nowhere a browser can follow: the
            # sign-in would stop there (12-17 evening logic review, Medium).
            return SSOTestConnectionResponse(
                success=False,
                message=f"SAML endpoint redirects ({resp.status_code}) without an address{led}",
                details={"sso_url": provider.saml_sso_url},
            )
        reachable = resp.status_code < 500
        return SSOTestConnectionResponse(
            success=reachable,
            message=f"SAML endpoint reachable{led}"
            if reachable
            else f"SAML endpoint returned {resp.status_code}{led}",
            details={"sso_url": provider.saml_sso_url},
        )

    async def _test_ldap(self, provider: SSOProvider) -> SSOTestConnectionResponse:
        if not provider.ldap_url:
            return SSOTestConnectionResponse(success=False, message="No LDAP URL configured")
        try:
            import ldap3
            from ldap3.core.exceptions import LDAPException
        except ImportError:
            return SSOTestConnectionResponse(
                success=False,
                message="ldap3 package not installed",
            )
        try:
            # The same checked, pinned server a login uses (its CA included).
            server = await _ldap_server(provider)
        except SSOConfigError as e:
            return SSOTestConnectionResponse(success=False, message=reply_text(e))
        try:
            conn = await asyncio.to_thread(
                _ldap_bind,
                server,
                provider,
                provider.ldap_bind_dn,
                decrypt_field(provider.ldap_bind_password)
                if provider.ldap_bind_password
                else provider.ldap_bind_password,
                read_only=True,
            )
            info = str(server.info) if server.info else "Connected"
            # A server that holds other accounts takes the bind, and says so to a search only.
            if provider.ldap_base_dn:
                with contextlib.suppress(LDAPException):
                    await asyncio.to_thread(
                        conn.search,
                        provider.ldap_base_dn,
                        "(objectClass=*)",
                        search_scope=ldap3.BASE,
                        attributes=ldap3.NO_ATTRIBUTES,
                    )
            answer = _LDAPAnswerError(conn.result)
            trouble = "" if answer.referred_to else await _ldap_search_trouble(conn, provider)
            await asyncio.to_thread(conn.unbind)
            if answer.referred_to:
                raise answer
            if trouble:
                return SSOTestConnectionResponse(
                    success=False, message=trouble, details={"server_info": info[:500]}
                )
            finds_people = "{username}" in (provider.ldap_user_search_filter or _LDAP_USER_FILTER)
            message = (
                "LDAP bind successful"
                if finds_people
                else "The directory took the search account, but the user search filter has no "
                "{username} in it, so it looks for the same entry whatever name somebody types. "
                "Put {username} where the name belongs, for example (uid={username})."
            )
            if server.ssl and not provider.ldap_use_tls:
                message = (
                    f"{message.rstrip('.')}. The certificate of this server is not checked: a "
                    "machine that puts itself in between can read the password of the search "
                    "account and of everybody who signs in. "
                    f"{await _ldap_checked_handshake(provider)}"
                )
            elif not server.ssl and not provider.ldap_use_tls:
                message = (
                    f"{message.rstrip('.')}. The connection to this server is not encrypted: a "
                    "machine that can see the traffic can read the password of the search "
                    'account and of everybody who signs in. Turn on "Use SSL/TLS" for this '
                    "provider, or use an ldaps:// address."
                )
            return SSOTestConnectionResponse(
                success=finds_people,
                message=message,
                details={"server_info": info[:500]},
            )
        except Exception as e:
            if isinstance(e, _LDAPAnswerError) and e.referred_to:
                logger.warning("LDAP connection test failed (%s)", e)
                return SSOTestConnectionResponse(
                    success=False,
                    message="This directory server refers to another one "
                    f"({reply_text(e.referred_to)}) for these accounts, and FreeSDN follows no "
                    "referral. Use the address of the server that holds the accounts, or of a "
                    "global catalog.",
                )
            return SSOTestConnectionResponse(
                success=False,
                message=f"LDAP bind failed: {reply_text(tls_words_in(e) or e)}",
            )
