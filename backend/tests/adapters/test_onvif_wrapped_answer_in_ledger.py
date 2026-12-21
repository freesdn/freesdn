# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A camera's answer that onvif-zeep wraps is judged by what it wraps (SORT E81).

Every ONVIF service call goes through onvif-zeep's ``safe_func``, which raises its
own ``ONVIFError`` from inside the ``except`` that caught zeep's error, keeping that
error only as its context. The ledger looked at the outer class alone, so a SOAP
fault, the camera's refusal, was counted as a write that may have been made. These
tests wrap with the library's own ``safe_func``, as a real call does.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.apply_context import apply_window, counting_device_writes, write_refused


def _wrapped(raised: BaseException) -> BaseException:
    """``raised`` as onvif-zeep raises it from a service call."""
    from onvif.client import safe_func
    from onvif.exceptions import ONVIFError

    @safe_func
    def call() -> None:
        raise raised

    try:
        call()
    except ONVIFError as exc:
        return exc
    raise AssertionError("onvif-zeep did not wrap the error")


def _fault() -> BaseException:
    from zeep.exceptions import Fault

    return Fault("ter:InvalidArgVal")


def _forbidden() -> BaseException:
    from zeep.exceptions import TransportError

    return TransportError("forbidden", status_code=403)


def _bad_gateway() -> BaseException:
    from zeep.exceptions import TransportError

    return TransportError("bad gateway", status_code=502)


def _read_timeout() -> BaseException:
    import requests

    return requests.exceptions.ReadTimeout("no answer")


@pytest.mark.parametrize(
    ("raised", "refused"),
    [(_fault, True), (_forbidden, True), (_bad_gateway, False), (_read_timeout, False)],
    ids=["fault", "forbidden", "bad-gateway", "timed-out"],
)
def test_a_wrapped_answer_is_judged_by_what_it_wraps(raised: Any, refused: bool) -> None:
    error = _wrapped(raised())
    assert type(error).__module__.startswith("onvif")
    assert write_refused(error) is refused


class _Imaging:
    def __init__(self, raised: BaseException) -> None:
        self.raised = raised

    def create_type(self, name: str) -> SimpleNamespace:
        return SimpleNamespace()

    def SetImagingSettings(self, params: Any) -> None:  # noqa: N802 - ONVIF's name
        raise self.raised


def _onvif(imaging: _Imaging) -> Any:
    from app.adapters.onvif.adapter import ONVIFAdapter

    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    adapter._connected = True
    adapter._cam = SimpleNamespace()
    adapter._imaging_service = imaging
    adapter._profiles = [
        SimpleNamespace(
            token="Profile_1",
            VideoSourceConfiguration=SimpleNamespace(
                token="VideoSourceToken", SourceToken="VideoSource_1"
            ),
        )
    ]
    return adapter


async def test_an_image_save_the_camera_refused_is_counted_refused() -> None:
    adapter = _onvif(_Imaging(_wrapped(_fault())))
    with apply_window(), counting_device_writes() as ledger:
        result = await adapter.set_image_settings({"brightness": 40}, force=True)
    assert result["success"] is False
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 1, 0)
