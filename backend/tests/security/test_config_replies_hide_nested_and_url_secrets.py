"""Config replies hide a credential wherever it sits, not only under a top-level name.

Security review 2026-12-12: configuration replies missed credentials carried in a URL
and anything nested deeper than 12 levels (the template walk returned the rest as it
was), and ``ControllerResponse`` read only top-level keys.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints.enterprise import _redact_template_config, _unredact_config
from app.core.redaction import CONFIG_MASK_DEPTH, mask_config
from app.schemas.core import ControllerResponse

MASK = "***REDACTED***"


def _nested(levels: int, leaf: Any) -> Any:
    value = leaf
    for _ in range(levels):
        value = {"next": value}
    return value


def _leaf(value: Any) -> Any:
    while isinstance(value, dict) and "next" in value:
        value = value["next"]
    return value


def test_text_holding_a_credential_is_hidden_whatever_its_key() -> None:
    shown = mask_config(
        {
            "server": "https://admin:hunter2@192.0.2.1/api",
            "callback": "https://hooks.example/x?token=abc123",
            "plain_url": "https://192.0.2.1:8443/api",
            "name": "core switch",
        },
        MASK,
    )
    assert shown["server"] == MASK
    assert shown["callback"] == MASK
    assert shown["plain_url"] == "https://192.0.2.1:8443/api"
    assert shown["name"] == "core switch"


def test_anything_below_the_depth_cap_is_hidden_whole() -> None:
    deep = _nested(CONFIG_MASK_DEPTH + 4, {"wpaPsk": "deep-secret"})
    shown = mask_config(deep, MASK)
    assert "deep-secret" not in repr(shown)
    assert _leaf(shown) == MASK


def test_empty_none_and_booleans_under_a_sensitive_key_stay() -> None:
    shown = mask_config({"password": "", "token": None, "api_key_set": True}, MASK)
    assert shown == {"password": "", "token": None, "api_key_set": True}


def _controller(config: dict[str, Any]) -> ControllerResponse:
    now = datetime.now(UTC)
    return ControllerResponse.model_validate(
        {
            "id": uuid4(),
            "site_id": uuid4(),
            "last_sync": None,
            "last_error": None,
            "name": "c",
            "controller_type": "omada",
            "host": "192.0.2.1",
            "port": 443,
            "use_ssl": True,
            "verify_ssl": False,
            "status": "connected",
            "sync_enabled": True,
            "sync_interval_seconds": 300,
            "is_active": True,
            "config": config,
            "created_at": now,
            "updated_at": now,
        }
    )


def test_the_controller_reply_hides_nested_and_url_credentials() -> None:
    shown = _controller(
        {
            "cloud": {"clientSecret": "cloud-secret", "region": "eu"},
            "proxy": "http://user:pw@192.0.2.9:3128",
            "verify_ssl": False,
            "password": "top-secret",
        }
    ).config
    assert shown["cloud"] == {"clientSecret": MASK, "region": "eu"}
    assert shown["proxy"] == MASK
    assert shown["verify_ssl"] is False
    assert shown["password"] == MASK
    assert "secret" not in repr(shown).replace("clientSecret", "")


def test_a_template_edit_puts_back_every_value_the_reply_hid() -> None:
    stored = {
        "ssid": "corp",
        "preSharedKey": "psk-secret",
        "radius": {"server": "radius://shared:key@192.0.2.5"},
        "deep": _nested(CONFIG_MASK_DEPTH + 2, {"x": 1}),
        "servers": ["https://u:p@192.0.2.7", "https://192.0.2.8"],
    }
    shown = _redact_template_config(stored)
    assert shown["preSharedKey"] == MASK
    assert shown["radius"]["server"] == MASK
    assert shown["servers"] == [MASK, "https://192.0.2.8"]
    assert _leaf(shown["deep"]) == MASK
    # An editor sends back what it opened, with one setting changed.
    sent = dict(shown, ssid="corp-2")
    restored = _unredact_config(sent, stored)
    assert restored == dict(stored, ssid="corp-2")


def test_a_bare_mask_with_nothing_stored_is_not_kept() -> None:
    restored = _unredact_config({"ssid": "x", "note": MASK, "preSharedKey": MASK}, {"ssid": "y"})
    assert restored == {"ssid": "x"}


@pytest.mark.parametrize("levels", range(0, 18))
def test_the_placeholder_is_found_wherever_the_reply_put_it(levels: int) -> None:
    """12-17 evening review (Medium): the reply hides a container one level below its
    depth cap, and the create's search for the placeholder stopped one level short of
    it, so a create cloned from a reply stored the placeholder there."""
    from app.api.v1.endpoints.enterprise import _contains_redaction_sentinel

    config: Any = {"password": "s3cret-value"}
    for _ in range(levels):
        config = {"nested": config}

    assert _contains_redaction_sentinel(_redact_template_config(config))
