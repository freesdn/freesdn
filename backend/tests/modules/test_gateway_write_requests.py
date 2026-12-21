# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Gateway write bodies refuse fields they do not know.

The gateway Push rule dialog sent ``source`` / ``destination`` /
``destination_port`` for a rule whose API fields are ``source_address`` /
``dest_address`` / ``dest_port``. Pydantic dropped the unknown names, so the rule
reached the firewall as any source, any destination, any port: a block rule
meant for one host blocked the whole interface. Every gateway write body now
refuses an unknown field (422) instead of widening what reaches the device.
"""

from __future__ import annotations

import inspect
from typing import Any, get_type_hints

import pytest
from pydantic import BaseModel, ValidationError

from app.modules.firewall import gateway_api
from app.modules.firewall.schemas import (
    DHCPStaticMappingRequest,
    GatewayRulePushRequest,
    GatewayRuleUpdateRequest,
    GatewayWriteRequest,
)

# Gateway route bodies that are not device configuration content (connection
# settings, tests, diagnostics, one-word actions). Every other body model on a
# gateway route must be a GatewayWriteRequest.
_NOT_CONTENT = {
    "BulkRuleAction",
    "DiagnosticDNSLookupRequest",
    "DiagnosticPingRequest",
    "DiagnosticTracerouteRequest",
    "GatewayConnectionCreate",
    "GatewayConnectionUpdate",
    "GatewayPreflightRequest",
    "GatewaySyncRequest",
    "GatewayTestOverride",
    "GatewayTestRequest",
    "IDSControlRequest",
    "ServiceControlRequest",
}


def _body_models() -> dict[str, type[BaseModel]]:
    models: dict[str, type[BaseModel]] = {}
    for route in gateway_api.router.routes:
        endpoint = getattr(route, "endpoint", None)
        if endpoint is None:
            continue
        hints = get_type_hints(endpoint)
        for name in inspect.signature(endpoint).parameters:
            hint = hints.get(name)
            if inspect.isclass(hint) and issubclass(hint, BaseModel):
                models[hint.__name__] = hint
    return models


def _minimal(model: type[BaseModel]) -> dict[str, Any]:
    """A valid body for ``model`` (required fields only)."""
    samples: dict[str, Any] = {
        "action": "block",
        "name": "fsdn_test",
        "hostname": "nas",
        "domain": "lab.invalid",
        "server": "192.0.2.53",
        "mac_address": "02:00:00:00:00:01",
        "ip_address": "192.0.2.40",
        "destination_port": "443",
        "target_ip": "192.0.2.50",
        "target_port": "443",
        "network": "198.51.100.0/24",
        "gateway": "192.0.2.1",
        "bandwidth": 100,
        "pipe": "p1",
        "target": "q1",
    }
    body = {}
    for field, info in model.model_fields.items():
        if info.is_required():
            if field not in samples:
                pytest.fail(f"no sample value for required field {model.__name__}.{field}")
            body[field] = samples[field]
    if model is GatewayRuleUpdateRequest:
        body["action"] = samples["action"]  # an edit must name something to change
    model.model_validate(body)  # the sample itself is valid
    return body


def test_every_gateway_content_body_refuses_unknown_fields() -> None:
    models = _body_models()
    assert "GatewayRulePushRequest" in models, sorted(models)
    loose = sorted(
        name
        for name, model in models.items()
        if name not in _NOT_CONTENT and not issubclass(model, GatewayWriteRequest)
    )
    assert loose == [], f"gateway write bodies that would drop unknown fields: {loose}"


@pytest.mark.parametrize(
    "model",
    sorted(
        (m for m in _body_models().values() if issubclass(m, GatewayWriteRequest)),
        key=lambda m: m.__name__,
    ),
    ids=lambda m: m.__name__,
)
def test_an_unknown_field_is_a_validation_error(model: type[BaseModel]) -> None:
    body = _minimal(model)
    with pytest.raises(ValidationError) as exc:
        model.model_validate({**body, "not_a_field": "x"})
    assert exc.value.errors()[0]["type"] == "extra_forbidden"


@pytest.mark.parametrize("old_name", ["source", "destination", "destination_port"])
def test_the_old_rule_dialog_names_are_refused(old_name: str) -> None:
    with pytest.raises(ValidationError):
        GatewayRulePushRequest.model_validate({"action": "block", old_name: "192.0.2.10"})


def test_a_rule_keeps_its_source_destination_and_port() -> None:
    rule = GatewayRulePushRequest.model_validate(
        {
            "action": "block",
            "source_address": "192.0.2.10",
            "dest_address": "198.51.100.20",
            "dest_port": "443",
        }
    )
    assert (rule.source_address, rule.dest_address, rule.dest_port) == (
        "192.0.2.10",
        "198.51.100.20",
        "443",
    )


def test_a_dhcp_mapping_names_its_interface() -> None:
    body = {"mac_address": "02:00:00:00:00:01", "ip_address": "192.0.2.40"}
    assert DHCPStaticMappingRequest.model_validate(body).interface is None
    assert (
        DHCPStaticMappingRequest.model_validate({**body, "interface": "opt1"}).interface == "opt1"
    )
    with pytest.raises(ValidationError):
        DHCPStaticMappingRequest.model_validate({**body, "interface": "lan; reboot"})
