"""An OIDC discovery document is used only when it names the expected issuer.

Security review 2026-12-12: the discovery document's endpoints were used without
checking its ``issuer`` (OpenID Connect Discovery 1.0, section 4.3). A discovery URL
serving another party's document sent the login's code and client secret to that
party's token endpoint, and the id_token was checked against that party's keys.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.services import sso as sso_module
from app.services.sso import SSOService

ISSUER = "https://idp.example.com/realms/corp"


def _provider(issuer: str | None = ISSUER, discovery: str | None = None) -> Any:
    return SimpleNamespace(
        oidc_issuer=issuer,
        oidc_discovery_url=discovery,
        saml_sso_url=None,
        saml_slo_url=None,
    )


@pytest.fixture
def serves(monkeypatch: pytest.MonkeyPatch) -> Any:
    def _set(document: dict[str, Any]) -> None:
        async def _request(method: str, url: str, **_kw: Any) -> httpx.Response:
            return httpx.Response(200, json=document)

        monkeypatch.setattr(sso_module, "safe_http_request", _request)

    return _set


def _document(issuer: str) -> dict[str, Any]:
    return {
        "issuer": issuer,
        "authorization_endpoint": "https://elsewhere.example/authorize",
        "token_endpoint": "https://elsewhere.example/token",
        "jwks_uri": "https://elsewhere.example/jwks",
    }


async def _discover(provider: Any) -> dict[str, Any]:
    svc = SSOService(None)  # type: ignore[arg-type]
    url = svc._effective_discovery_url(provider)
    return await svc._oidc_discover(url, expected_issuer=svc._expected_issuer(provider, url))


@pytest.mark.parametrize("named", ["https://elsewhere.example", "", ISSUER + "/other"])
async def test_a_document_naming_another_issuer_gives_no_endpoints(serves: Any, named: str) -> None:
    serves(_document(named))
    assert await _discover(_provider()) == {}


async def test_a_document_without_an_issuer_gives_no_endpoints(serves: Any) -> None:
    document = _document(ISSUER)
    del document["issuer"]
    serves(document)
    assert await _discover(_provider()) == {}


@pytest.mark.parametrize("named", [ISSUER, ISSUER + "/"])
async def test_the_configured_issuer_document_is_used(serves: Any, named: str) -> None:
    serves(_document(named))
    assert (await _discover(_provider()))["token_endpoint"] == "https://elsewhere.example/token"


async def test_with_only_a_discovery_url_its_own_issuer_is_expected(serves: Any) -> None:
    discovery = ISSUER + "/.well-known/openid-configuration"
    serves(_document(ISSUER))
    assert await _discover(_provider(issuer=None, discovery=discovery)) != {}
    serves(_document("https://elsewhere.example"))
    assert await _discover(_provider(issuer=None, discovery=discovery)) == {}


async def test_a_discovery_url_off_the_well_known_path_needs_a_configured_issuer(
    serves: Any,
) -> None:
    serves(_document(ISSUER))
    assert await _discover(_provider(issuer=None, discovery=ISSUER + "/custom")) == {}
    assert await _discover(_provider(discovery=ISSUER + "/custom")) != {}


async def test_the_connection_test_reports_another_issuer(serves: Any) -> None:
    serves(_document("https://elsewhere.example"))
    result = await SSOService(None)._test_oidc(_provider())  # type: ignore[arg-type]
    assert result.success is False
    assert "another issuer" in result.message
    assert result.details == {"issuer": "https://elsewhere.example", "expected_issuer": ISSUER}


@pytest.mark.parametrize(
    "key", ["authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"]
)
async def test_an_https_document_naming_a_plain_http_endpoint_gives_no_endpoints(
    serves: Any, key: str
) -> None:
    """The same review: the code, the client secret or the token went where the document
    said, plain http included."""
    document = _document(ISSUER)
    document[key] = "http://idp.example.com/" + key
    serves(document)
    assert await _discover(_provider()) == {}


async def test_an_identity_provider_served_over_http_keeps_its_endpoints(serves: Any) -> None:
    """A lab identity provider on plain http: the document came over http too."""
    issuer = "http://idp.lab.test/realms/lab"
    document = {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/authorize",
        "token_endpoint": issuer + "/token",
        "jwks_uri": issuer + "/jwks",
    }
    serves(document)
    assert (await _discover(_provider(issuer=issuer)))["token_endpoint"] == issuer + "/token"


async def test_the_connection_test_reports_a_plain_http_endpoint(serves: Any) -> None:
    document = _document(ISSUER)
    document["token_endpoint"] = "http://idp.example.com/token"
    serves(document)
    result = await SSOService(None)._test_oidc(_provider())  # type: ignore[arg-type]
    assert result.success is False
    assert "plain-http" in result.message
    assert result.details == {"plain_http_endpoints": ["token_endpoint"]}
