# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A generic webhook's custom headers are a credential as often as not (SORT row N9).

``Authorization: Bearer ...`` or an API key header was stored as written, so a
database dump or backup carried it, and the provider list showed it whole to every
administrator in ``config_summary``. Each header value is now sealed when the provider
is saved and opened where a notification is sent; the reply shows the header names
with every value masked; the edit form's masked echo keeps the stored value under the
same header name only; and a change of the webhook's address needs the header values
typed again, as any other stored secret (gate S4).
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.services import notification as nt

Service = nt.NotificationService
URL = "https://hooks.example.invalid/in/n9"
BEARER = "Bearer n9-header-canary"
API_KEY = "n9-api-key-canary"
MASK = "\u2022" * 8
CONFIG = {
    "url": URL,
    "headers": {"Authorization": BEARER, "X-Api-Key": API_KEY, "X-Empty": ""},
}


def _stored() -> dict:
    return Service._encrypt_sensitive_config(json.loads(json.dumps(CONFIG)))


def _service(record: SimpleNamespace, monkeypatch) -> Service:
    service = Service(db=SimpleNamespace(flush=AsyncMock(), refresh=AsyncMock()))
    monkeypatch.setattr(service, "_get_provider_for_write", AsyncMock(return_value=record))
    return service


def test_each_header_value_is_sealed_and_opened_again() -> None:
    stored = _stored()

    headers = stored["headers"]
    assert set(headers) == {"Authorization", "X-Api-Key", "X-Empty"}
    assert nt.is_encrypted(headers["Authorization"]) and nt.is_encrypted(headers["X-Api-Key"])
    assert headers["X-Empty"] == ""
    assert BEARER not in json.dumps(stored) and API_KEY not in json.dumps(stored)
    assert Service._decrypt_sensitive_config(stored) == CONFIG


def test_a_header_that_cannot_be_sealed_is_never_kept(monkeypatch, caplog) -> None:
    def _broken(_value: str) -> str:
        raise RuntimeError("no key")

    monkeypatch.setattr(nt, "encrypt_credential", _broken)
    with pytest.raises(nt.CredentialNotSealed):
        Service._encrypt_sensitive_config({"headers": {"Authorization": BEARER}})
    assert BEARER not in caplog.text


def test_the_reply_shows_header_names_and_masks_every_value() -> None:
    for config in (CONFIG, _stored()):
        summary = Service._safe_config_summary(config)

        assert summary["headers"] == {"Authorization": MASK, "X-Api-Key": MASK, "X-Empty": ""}
        assert BEARER not in json.dumps(summary) and API_KEY not in json.dumps(summary)


async def test_a_masked_echo_keeps_the_stored_header_value(monkeypatch) -> None:
    record = SimpleNamespace(config=_stored(), is_verified=True)
    service = _service(record, monkeypatch)
    echoed = Service._safe_config_summary(record.config)

    await service.update_provider(
        uuid4(), config={"url": URL, "headers": {**echoed["headers"], "X-New": "typed"}}
    )

    opened = Service._decrypt_sensitive_config(record.config)
    assert opened["headers"] == {**CONFIG["headers"], "X-New": "typed"}
    assert MASK not in json.dumps(opened)
    assert nt.is_encrypted(record.config["headers"]["Authorization"])


async def test_a_mask_under_another_header_name_is_never_given_the_value(monkeypatch) -> None:
    record = SimpleNamespace(config=_stored(), is_verified=True)
    service = _service(record, monkeypatch)

    await service.update_provider(uuid4(), config={"headers": {"X-Token": MASK}})

    opened = Service._decrypt_sensitive_config(record.config)
    assert BEARER not in json.dumps(opened) and API_KEY not in json.dumps(opened)


@pytest.mark.parametrize(
    "sent",
    [
        {"url": "https://x.attacker.test/"},
        {"url": "https://x.attacker.test/", "headers": {"Authorization": MASK}},
        {
            "url": "https://x.attacker.test/",
            "headers": {"Authorization": MASK, "X-Api-Key": "typed-again"},
        },
    ],
)
def test_an_address_move_needs_the_header_values_again(sent) -> None:
    with pytest.raises(nt.ProviderSecretWouldMove) as refused:
        Service._hold_secrets_to_their_address(dict(CONFIG), sent)

    assert refused.value.held == ["headers"]
    assert BEARER not in str(refused.value) and API_KEY not in str(refused.value)


@pytest.mark.parametrize(
    "sent",
    [
        {"url": "https://x.example.test/", "headers": {"Authorization": "typed-again"}},
        {"url": "https://x.example.test/", "headers": {}},
        {"url": "https://x.example.test/", "headers": None},
        {"headers": {"Authorization": MASK}},
    ],
)
def test_headers_typed_again_removed_or_kept_in_place_may_go(sent) -> None:
    Service._hold_secrets_to_their_address(dict(CONFIG), sent)


async def test_a_refused_move_keeps_the_stored_settings(monkeypatch) -> None:
    stored = _stored()
    record = SimpleNamespace(config=json.loads(json.dumps(stored)), is_verified=True)
    service = _service(record, monkeypatch)

    with pytest.raises(nt.ProviderSecretWouldMove):
        await service.update_provider(
            uuid4(), config={"url": "https://x.attacker.test/", "headers": {"Authorization": MASK}}
        )

    assert record.config == stored and record.is_verified is True


def test_the_webhook_sends_the_opened_header_values() -> None:
    record = SimpleNamespace(
        provider_type="generic_webhook",
        config=_stored(),
        rate_limit_per_hour=None,
        rate_limit_per_day=None,
        id=uuid4(),
        organization_id=None,
        name="n9",
    )
    service = Service(db=SimpleNamespace())

    provider = service._build_runtime_provider(record)

    assert isinstance(provider, nt.WebhookProvider)
    assert provider.headers == CONFIG["headers"]
