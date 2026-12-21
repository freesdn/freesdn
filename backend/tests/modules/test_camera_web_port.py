"""The Hikvision adapter speaks to the device's web port, and every caller hands it that port.

The adapter used to ignore ``port`` and always called ``http://host`` (port 80), so an NVR
whose web port is not 80 could not be reached. It cannot simply use whatever it is given:
an NVR's ``port`` is its web port, but a standalone camera's ``port`` is its RTSP port
(default 554; the stream URL is built from it). ``camera_web_port`` is the one rule: the
NVR's port, 80 for the ISAPI of a standalone Hikvision camera, and the stored port for
other vendors as before.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urljoin

import pytest

from app.adapters.hikvision.adapter import HikvisionAdapter, _isapi_base_url
from app.core.crypto import encrypt_credential
from app.modules.cameras import api as cameras_api
from app.modules.cameras.service import NVRDiscoveryService, StreamService, camera_web_port

_APP = Path(__file__).resolve().parents[2] / "app"


# ── the adapter ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("port", "base_url"),
    [
        (80, "http://192.0.2.1"),
        (None, "http://192.0.2.1"),
        (0, "http://192.0.2.1"),
        (8080, "http://192.0.2.1:8080"),
        (65535, "http://192.0.2.1:65535"),
    ],
)
def test_the_adapter_calls_the_port_it_is_given(port: Any, base_url: str) -> None:
    adapter = HikvisionAdapter(host="192.0.2.1", username="viewer", password="x", port=port)
    assert adapter.base_url == base_url
    assert urljoin(adapter.base_url, "/ISAPI/System/deviceInfo") == (
        f"{base_url}/ISAPI/System/deviceInfo"
    )


def test_an_adapter_built_without_a_port_stays_on_80() -> None:
    # An adapter built with no port talks to port 80.
    adapter = HikvisionAdapter(host="192.0.2.1", username="viewer", password="x")
    assert adapter.base_url == "http://192.0.2.1"


def test_an_ipv6_address_gets_its_brackets() -> None:
    assert _isapi_base_url("2001:db8::7", 8080) == "http://[2001:db8::7]:8080"
    assert _isapi_base_url("2001:db8::7", 80) == "http://[2001:db8::7]"


def test_a_full_url_names_its_own_port() -> None:
    assert _isapi_base_url("http://192.0.2.1:81", 8080) == "http://192.0.2.1:81"


@pytest.mark.parametrize("port", [65536, -1, True, "8080", 80.0])
def test_a_port_that_is_not_one_is_refused(port: Any) -> None:
    with pytest.raises(ValueError, match="Invalid web port"):
        _isapi_base_url("192.0.2.1", port)


# ── the rule ────────────────────────────────────────────────────────────────


def _camera(vendor: str | None, port: int | None = 554) -> SimpleNamespace:
    return SimpleNamespace(
        nvr_id=None,
        ip_address="10.1.2.9",
        port=port,
        vendor=vendor,
        username="admin",
        password_encrypted=encrypt_credential("pw"),
        organization_id=None,
    )


def test_an_nvr_is_called_on_its_own_port() -> None:
    nvr = SimpleNamespace(port=8080)
    assert camera_web_port(_camera("hikvision"), nvr) == 8080
    assert camera_web_port(_camera(None), nvr, "hikvision") == 8080
    assert camera_web_port(_camera("hikvision"), SimpleNamespace(port=None)) == 80


@pytest.mark.parametrize("vendor", ["hikvision", "Hikvision", " hikvision "])
def test_a_standalone_hikvision_camera_is_not_called_on_its_rtsp_port(vendor: str) -> None:
    assert camera_web_port(_camera(vendor, 554), None) == 80
    assert camera_web_port(_camera(vendor, 8554), None) == 80


def test_the_caller_s_vendor_decides() -> None:
    # The timeline and recorded playback build a Hikvision adapter for a camera with
    # no vendor: its ISAPI is on 80, not on the stored RTSP port.
    assert camera_web_port(_camera(None), None, "hikvision") == 80
    assert camera_web_port(_camera("hikvision"), None, "onvif") == 554


def test_other_vendors_keep_the_stored_port() -> None:
    assert camera_web_port(_camera("onvif", 8899), None) == 8899
    assert camera_web_port(_camera(None, 554), None) == 554
    assert camera_web_port(_camera("dahua", None), None) == 80


# ── the callers ─────────────────────────────────────────────────────────────


class _OneRow:
    def __init__(self, row: Any) -> None:
        self._row = row

    def scalar_one_or_none(self) -> Any:
        return self._row


class _Session:
    def __init__(self, row: Any) -> None:
        self._row = row

    async def execute(self, _statement: Any) -> _OneRow:
        return _OneRow(self._row)


async def test_the_api_resolver_gives_a_standalone_hikvision_camera_port_80() -> None:
    camera = _camera(None, 554)
    host, port, *_ = await cameras_api._resolve_credentials(
        camera,
        None,  # type: ignore[arg-type]
        vendor="hikvision",
    )
    assert (host, port) == ("10.1.2.9", 80)
    # Without a vendor the camera's own decides (none here: the stored port, as before).
    assert (await cameras_api._resolve_credentials(camera, None))[1] == 554  # type: ignore[arg-type]


async def test_the_api_resolver_gives_an_nvr_camera_its_nvr_port() -> None:
    nvr = SimpleNamespace(
        ip_address="10.1.2.10",
        port=8080,
        username="admin",
        password_encrypted=encrypt_credential("pw"),
    )
    camera = _camera("hikvision")
    camera.nvr_id = "nvr-1"
    host, port, *_ = await cameras_api._resolve_credentials(
        camera,
        _Session(nvr),  # type: ignore[arg-type]
        vendor="hikvision",
    )
    assert (host, port) == ("10.1.2.10", 8080)


def test_the_camera_adapter_factory_passes_the_port_on() -> None:
    adapter = StreamService._create_camera_adapter(
        host="10.1.2.3", port=8080, username="admin", password="pw", vendor="hikvision"
    )
    assert isinstance(adapter, HikvisionAdapter)
    assert adapter.base_url == "http://10.1.2.3:8080"


def test_the_nvr_discovery_factory_passes_the_port_on() -> None:
    # Add / test / import an NVR: the port is the one typed for the NVR (its web port).
    adapter = NVRDiscoveryService._create_adapter(
        "10.1.2.3", 8000, "admin", "pw", vendor="hikvision"
    )
    assert adapter.base_url == "http://10.1.2.3:8000"


def _calls(tree: ast.AST, name: str) -> list[ast.Call]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (getattr(node.func, "id", None) == name or getattr(node.func, "attr", None) == name)
    ]


def test_every_api_caller_that_uses_the_port_names_its_vendor() -> None:
    """A caller that builds an adapter from the resolved port says which one it builds,
    so a standalone camera's RTSP port never reaches the ISAPI client."""
    tree = ast.parse((_APP / "modules/cameras/api.py").read_text(encoding="utf-8"))
    seen = 0
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Await)):
            continue
        call = node.value.value
        if not (
            isinstance(call, ast.Call) and getattr(call.func, "id", "") == "_resolve_credentials"
        ):
            continue
        seen += 1
        target = node.targets[0]
        assert isinstance(target, ast.Tuple)
        port_name = getattr(target.elts[1], "id", "")
        if port_name.startswith("_"):
            continue  # the port is not used
        assert any(kw.arg == "vendor" for kw in call.keywords), (
            f"api.py:{node.lineno} uses the resolved port without naming the vendor"
        )
    assert seen >= 10


def test_no_caller_works_out_the_port_on_its_own() -> None:
    """The rule lives in ``camera_web_port``; the old inline form sent a standalone
    camera's RTSP port to the web API."""
    offenders = []
    for path in sorted((_APP / "modules/cameras").glob("*.py")) + [_APP / "tasks/cameras.py"]:
        text = path.read_text(encoding="utf-8")
        if "camera.port or 80" in text:
            offenders.append(path.name)
    assert offenders == []


def test_every_hikvision_adapter_is_given_a_web_port() -> None:
    """Each construction passes an NVR's port, a resolved web port, or none (80)."""
    allowed = {"nvr.port", "nvr.port or 80", "port"}
    for rel in (
        "modules/cameras/api.py",
        "modules/cameras/service.py",
        "tasks/cameras.py",
    ):
        tree = ast.parse((_APP / rel).read_text(encoding="utf-8"))
        for call in _calls(tree, "HikvisionAdapter"):
            ports = [kw.value for kw in call.keywords if kw.arg == "port"]
            assert ports, f"{rel}:{call.lineno} passes no port"
            assert ast.unparse(ports[0]) in allowed, f"{rel}:{call.lineno}"
