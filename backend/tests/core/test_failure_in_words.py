# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a person reads when a device failed: words, not the name of an error class (E1771)."""

import aiohttp
import httpx
import pytest

from app.adapters.freepbx.exceptions import AMITimeoutError, FreePBXConnectionError
from app.adapters.grandstream.exceptions import GrandstreamAuthError, GrandstreamConnectionError
from app.core.tls_errors import failure_in_words

SILENT, UNREACHABLE = "did not answer in time", "could not be reached"


@pytest.mark.parametrize(
    ("error", "words"),
    [
        (GrandstreamConnectionError("http://admin:x@192.0.2.9 refused"), UNREACHABLE),
        (FreePBXConnectionError("no route"), UNREACHABLE),
        (httpx.ConnectError("refused"), UNREACHABLE),
        (aiohttp.ClientConnectionError("refused"), UNREACHABLE),
        (ConnectionResetError(104, "reset"), UNREACHABLE),
        (AMITimeoutError("x"), SILENT),
        (httpx.ConnectTimeout("x"), SILENT),
        (TimeoutError(), SILENT),
        (GrandstreamAuthError("x"), "did not accept the login"),
    ],
)
def test_a_failure_is_said_in_words(error: Exception, words: str) -> None:
    assert failure_in_words(error) == f"the device {words}"


def test_any_other_failure_keeps_its_name_and_none_of_its_text() -> None:
    assert failure_in_words(ValueError("password=hunter2")) == "ValueError"
