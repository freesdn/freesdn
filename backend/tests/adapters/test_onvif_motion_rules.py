# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""ONVIF motion detection as both lab Hikvision cameras answer it (2026-12-09).

``get_motion_detection`` asked the analytics engine for ``GetRules``, which is an
operation of the rule engine binding (onvif-zeep builds only the analytics engine), with
the profile token where ONVIF wants the analytics configuration token, and swallowed the
error: every ONVIF camera read "not supported", and the cameras API showed motion off
with no level. The cameras hold a ``tt:CellMotionDetector`` rule (MinCount 5, alarm
delays 1000 ms) and a ``tt:CellMotionEngine`` module whose sensitivity follows the
camera's own level (60, 40 when set to 40 over ISAPI) and reads 0 when motion detection
is switched off, while the rule stays.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.onvif.adapter import ONVIFAdapter

VAC = "VideoAnalyticsToken"


def _config(name: str, kind: str, **items: str) -> SimpleNamespace:
    simple = [SimpleNamespace(Name=k, Value=v) for k, v in items.items()]
    return SimpleNamespace(Name=name, Type=kind, Parameters=SimpleNamespace(SimpleItem=simple))


class _RuleEngine:
    def __init__(self, rules: list[Any]) -> None:
        self.rules = rules
        self.asked: list[str] = []

    def GetRules(self, token: str) -> list[Any]:  # noqa: N802 - ONVIF's name
        self.asked.append(token)
        return self.rules


class _Analytics:
    def __init__(self, modules: list[Any]) -> None:
        self.modules = modules
        self.asked: list[str] = []

    def GetAnalyticsModules(self, token: str) -> list[Any]:  # noqa: N802 - ONVIF's name
        self.asked.append(token)
        return self.modules

    def GetRules(self, token: str) -> list[Any]:  # noqa: N802 - not on this binding
        raise AttributeError("Service has no operation 'GetRules'")


MOTION_RULE = _config(
    "MyMotionDetectorRule",
    "tt:CellMotionDetector",
    MinCount="5",
    AlarmOnDelay="1000",
    AlarmOffDelay="1000",
    ActiveCells="zwA=",
)
TAMPER_RULE = _config("MyTamperDetectorRule", "hikxsd:TamperDetector")


def _engine(sensitivity: str) -> SimpleNamespace:
    return _config("MyCellMotionModule", "tt:CellMotionEngine", Sensitivity=sensitivity)


def _adapter(rules: _RuleEngine, analytics: _Analytics) -> ONVIFAdapter:
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    adapter._connected = True
    adapter._cam = SimpleNamespace()
    adapter._onvif_caps.has_analytics = True
    adapter._rule_engine_service = rules
    adapter._analytics_service = analytics
    adapter._profiles = [
        SimpleNamespace(token="Profile_1", VideoAnalyticsConfiguration=SimpleNamespace(token=VAC))
    ]
    return adapter


async def test_motion_reads_from_the_rule_engine_with_the_analytics_token() -> None:
    rules, analytics = _RuleEngine([MOTION_RULE, TAMPER_RULE]), _Analytics([_engine("60")])
    got = await _adapter(rules, analytics).get_motion_detection()
    assert (got["enabled"], got["sensitivity_level"], got["grid_map"]) == (True, 60, None)
    assert (got["rule_name"], got["rule_type"]) == ("MyMotionDetectorRule", "tt:CellMotionDetector")
    assert (got["param_MinCount"], got["param_AlarmOnDelay"]) == ("5", "1000")
    assert rules.asked == [VAC] and analytics.asked == [VAC]  # never the profile token


async def test_motion_switched_off_reads_off_with_the_level_the_camera_reports() -> None:
    # The lab cameras keep the rule and report sensitivity 0 while motion is off.
    got = await _adapter(
        _RuleEngine([MOTION_RULE]), _Analytics([_engine("0")])
    ).get_motion_detection()
    assert (got["enabled"], got["sensitivity_level"]) == (False, 0)


async def test_the_cameras_api_gets_what_the_camera_holds() -> None:
    from app.modules.cameras.schemas import MotionDetectionResponse

    got = await _adapter(
        _RuleEngine([MOTION_RULE]), _Analytics([_engine("40")])
    ).get_motion_detection()
    shown = MotionDetectionResponse(**got)
    assert (shown.enabled, shown.sensitivity_level, shown.grid_map) == (True, 40, None)


@pytest.mark.parametrize(
    ("has_analytics", "rules", "modules", "reason"),
    [
        (False, [MOTION_RULE], [_engine("60")], "no ONVIF analytics service"),
        (True, [TAMPER_RULE], [], "no cell motion rule"),
    ],
)
async def test_a_camera_without_motion_rules_says_so(
    has_analytics: bool, rules: list[Any], modules: list[Any], reason: str
) -> None:
    adapter = _adapter(_RuleEngine(rules), _Analytics(modules))
    adapter._onvif_caps.has_analytics = has_analytics
    got = await adapter.get_motion_detection()
    assert got["unsupported"] == reason and "error" in got  # the cameras API answers 501


async def test_a_failed_read_is_an_error_not_motion_off() -> None:
    class _Broken(_RuleEngine):
        def GetRules(self, token: str) -> list[Any]:  # noqa: N802
            raise OSError("connection reset")

    got = await _adapter(_Broken([]), _Analytics([])).get_motion_detection()
    assert "error" in got and "unsupported" not in got  # the cameras API answers 502


async def test_the_rule_engine_is_built_from_the_analytics_definition(monkeypatch) -> None:
    built: dict[str, Any] = {}

    class _Service:
        def __init__(self, xaddr: str, user: str, passwd: str, wsdl: str, *args: Any, **kw: Any):
            built.update(xaddr=xaddr, wsdl=wsdl, **kw)

    monkeypatch.setattr("onvif.client.ONVIFService", _Service)
    ns = "http://www.onvif.org/ver20/analytics/wsdl"
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    transport = object()

    def get_definition(name: str) -> tuple[str, str, str]:
        assert name == "analytics"
        return (
            "http://192.0.2.30/onvif/Analytics",
            "/wsdl/analytics.wsdl",
            f"{{{ns}}}AnalyticsEngineBinding",
        )

    adapter._cam = SimpleNamespace(
        get_definition=get_definition,
        user="u",
        passwd="p",
        encrypt=True,
        daemon=False,
        no_cache=False,
        dt_diff=None,
        transport=transport,
    )
    service = await adapter._rule_engine()
    assert isinstance(service, _Service) and await adapter._rule_engine() is service  # cached
    assert built["binding_name"] == f"{{{ns}}}RuleEngineBinding"
    assert built["xaddr"].endswith("/onvif/Analytics") and built["transport"] is transport


async def test_disconnect_drops_the_analytics_and_rule_engine_services() -> None:
    adapter = _adapter(_RuleEngine([]), _Analytics([]))
    await adapter.disconnect()
    assert adapter._rule_engine_service is None and adapter._analytics_service is None


# ---- the write: the module's sensitivity, read back ---------------------------------


class _SteppedAnalytics(_Analytics):
    """Keeps the level in its own steps of 20, as the newer lab camera did (50 -> 40)."""

    def __init__(self, level: str) -> None:
        super().__init__([_engine(level)])
        self.sent: list[Any] = []

    def GetAnalyticsModules(self, token: str) -> list[Any]:  # noqa: N802 - ONVIF's name
        self.asked.append(token)
        return [_engine(self.modules[0].Parameters.SimpleItem[0].Value)]

    def ModifyAnalyticsModules(self, request: dict[str, Any]) -> None:  # noqa: N802
        self.sent.append(request)
        level = int(request["AnalyticsModule"][0].Parameters.SimpleItem[0].Value)
        self.modules = [_engine(str(level - level % 20))]


async def test_a_sensitivity_change_reaches_the_camera_and_reports_what_it_kept() -> None:
    analytics = _SteppedAnalytics("60")
    adapter = _adapter(_RuleEngine([MOTION_RULE]), analytics)
    with apply_window():
        done = await adapter.set_motion_detection(
            {"enabled": True, "sensitivity_level": 50}, force=True
        )
    assert done == {"success": True, "sensitivity_level": 40}
    (request,) = analytics.sent
    assert request["ConfigurationToken"] == VAC
    module = request["AnalyticsModule"][0]
    assert (module.Name, module.Type) == ("MyCellMotionModule", "tt:CellMotionEngine")
    assert [(i.Name, i.Value) for i in module.Parameters.SimpleItem] == [("Sensitivity", "50")]


@pytest.mark.parametrize(
    ("level", "config", "refused"),
    [
        ("60", {"enabled": False, "sensitivity_level": 60}, "no motion detection switch"),
        ("0", {"enabled": False, "sensitivity_level": 40}, "off on the camera"),
        ("60", {"enabled": True, "sensitivity_level": 101}, "0 to 100"),
    ],
)
async def test_what_onvif_cannot_do_is_refused_and_nothing_is_sent(
    level: str, config: dict[str, Any], refused: str
) -> None:
    analytics = _SteppedAnalytics(level)
    adapter = _adapter(_RuleEngine([MOTION_RULE]), analytics)
    with apply_window():
        done = await adapter.set_motion_detection(config, force=True)
    assert done["success"] is False and refused in done["error"]
    assert analytics.sent == []


async def test_a_save_without_a_change_sends_nothing() -> None:
    # The UI's save, and the cameras API's rollback, send what the camera already has.
    analytics = _SteppedAnalytics("60")
    with apply_window():
        done = await _adapter(_RuleEngine([MOTION_RULE]), analytics).set_motion_detection(
            {"enabled": True, "sensitivity_level": 60, "grid_map": None}, force=True
        )
    assert done == {"success": True, "sensitivity_level": 60} and analytics.sent == []
