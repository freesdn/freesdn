# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Adding a device with a self-signed certificate says so (E88): the controller form, the
gateway form and the credential tests answer in fixed words of their own, which hid the
one thing the operator has to know."""

from __future__ import annotations

import ssl

import httpx
import pytest

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterAuthenticationError, AdapterConnectionError
from app.adapters.omada.exceptions import OmadaAuthError
from app.adapters.onvif.adapter import ONVIFAdapter
from app.api.v1.endpoints.controllers import _build_error_hint
from app.core.controller_diagnostics import CONTROLLER_ERROR, public_controller_error
from app.core.tls_errors import tls_words_in
from app.modules.firewall.gateway_service import (
    _gateway_test_result_message,
    _sanitize_adapter_error,
)

SELF_SIGNED = "The TLS certificate was not accepted (it is self-signed)."


def _refused(kind: type[Exception], text: str = "connect to https://admin:pw@10.0.0.1 failed"):
    """An adapter's error raised because of a self-signed certificate."""
    cause = ssl.SSLCertVerificationError(1, "certificate verify failed: self-signed certificate")
    cause.verify_code = 18
    try:
        try:
            raise cause
        except ssl.SSLError as exc:
            raise httpx.ConnectError(str(exc)) from exc
    except httpx.ConnectError as exc:
        error = kind(text)
        error.__cause__ = exc
        return error


@pytest.mark.parametrize(
    "kind", [AdapterConnectionError, AdapterAuthenticationError, OmadaAuthError]
)
@pytest.mark.parametrize("mode", ["local", "cloud"])
def test_the_controller_form_names_the_certificate(kind: type[Exception], mode: str) -> None:
    """Also when the client words it as a failed login."""
    hint = _build_error_hint(_refused(kind), mode)
    assert hint == f"Connection failed. {SELF_SIGNED}"
    # The stored error and its history pass the same list of fixed texts.
    assert public_controller_error(hint) == hint


def test_other_failures_keep_their_hint() -> None:
    assert "Cannot reach the controller" in _build_error_hint(AdapterConnectionError("no route"))
    assert "Authentication failed" in _build_error_hint(AdapterAuthenticationError("401"))


def test_a_stored_text_gives_only_the_sentence() -> None:
    """An adapter's result text holds the sentence and more: only the sentence is shown."""
    text = f"AdapterConnectionError: https://admin:pw@10.0.0.1/ {SELF_SIGNED}"
    assert public_controller_error(text) == f"Connection failed. {SELF_SIGNED}"
    assert public_controller_error("https://admin:pw@10.0.0.1/ failed") == CONTROLLER_ERROR
    assert tls_words_in("certificate verify failed: self-signed certificate") is None
    assert tls_words_in(None) is None
    assert tls_words_in(ValueError(f"socket ssl wrapping error: {SELF_SIGNED}")) == SELF_SIGNED


def test_the_gateway_form_names_the_certificate() -> None:
    assert _sanitize_adapter_error(_refused(AdapterConnectionError)) == (
        f"Connection failed. {SELF_SIGNED}"
    )
    for result in (
        AdapterResult.fail(f"AdapterConnectionError: {SELF_SIGNED}", error_code="CONN_FAILED"),
        AdapterResult.fail(f"Could not connect to OPNsense. {SELF_SIGNED}"),
    ):
        assert _gateway_test_result_message(result) == f"Connection failed. {SELF_SIGNED}"
    assert _gateway_test_result_message(AdapterResult.fail("x", error_code="CONN_FAILED")) == (
        "Connection failed - check host and port"
    )


async def test_an_onvif_camera_names_it_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """The library's error for it is an OSError, which read "Connection timed out"."""
    camera = ONVIFAdapter("10.0.0.1", "admin", "not-used")

    async def _create() -> None:
        raise _refused(OSError)

    monkeypatch.setattr(camera, "_create_onvif_camera", _create)
    result = await camera.test_connection()
    assert result.error == f"Connection failed. {SELF_SIGNED}"
