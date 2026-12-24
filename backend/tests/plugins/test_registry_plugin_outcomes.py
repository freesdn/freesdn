# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the registry's plugins say about their last run, and how a failed run ends.

E927: a scheduled run happens in one API worker and kept its outcome in that worker's
memory; the status route, answered by any of them, said there had been none. E923:
librenms-sync took an empty or hour-old device list for the real one and added every
device again. E931: netbox-sync never ended its own failure alert. The outcome that is kept
is of all sites, for a user of the organization who may not see them all: what such a user is
told of it, that no run of theirs replaces it, and that no login or token is in it, is
E927 too.

The plugins run as the loader runs them (sandbox and SDK alias); a "worker" is one plugin
instance, and the workers share the stored settings and the alerts. No vendor is contacted.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import traceback
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpcore
import httpx
import pytest
import yaml
from fastapi import HTTPException

from app.core.site_access import current_user_var
from app.plugins.sandbox import plugin_import_guard, restrict_plugin_builtins
from app.plugins.sdk import DeviceSDK, SiteSDK, bind_request_caller, reset_request_caller
from app.plugins.sdk_alias import install_freesdn_sdk_alias
from app.plugins.supervision import PluginNotReady


def _registry() -> Path | None:
    for parent in Path(__file__).resolve().parents:
        if (parent / "registry" / "plugins").is_dir():
            return parent / "registry" / "plugins"
    return None


pytestmark = pytest.mark.skipif(
    _registry() is None, reason="registry plugins are not present in this checkout"
)

URL = "https://vendor.invalid"
TOKEN = "k9Xmade-up4471QzvLpW2"
#: What each sync needs before it calls its vendor, and its schedule's method.
SYNCS = {
    "librenms-sync": ("scheduled_sync", {"librenms_url": URL, "librenms_token": TOKEN}),
    "netbox-sync": ("scheduled_sync", {"netbox_url": URL, "netbox_token": TOKEN}),
    "zabbix-sync": (
        "scheduled_sync",
        {"zabbix_url": URL, "zabbix_token": TOKEN, "host_group_id": "2"},
    ),
    "snipe-it-sync": (
        "scheduled_sync",
        {"snipe_url": URL, "snipe_token": TOKEN, "default_model_id": 1, "default_status_id": 1},
    ),
    "home-assistant-bridge": ("scheduled_push", {"ha_url": URL, "ha_token": TOKEN}),
}


class Appliance:
    """What the workers share: settings, alerts, inventory and the vendor's answers."""

    def __init__(self, plugin_id: str, **settings: Any) -> None:
        self.plugin_id = plugin_id
        self.settings: dict[str, Any] = dict(settings)
        self.alerts: list[dict[str, Any]] = []
        self.site = {"id": str(uuid4()), "name": "HQ"}
        self.sites = [self.site]
        #: The sites that the caller of a route is limited to, if any.
        self.caller: set[str] | None = None
        self.may_read_sites = True
        self.devices = [self.device(1), self.device(2)]
        self.ports: list[dict[str, Any]] = []
        #: The devices whose ports cannot be read.
        self.unreadable: set[str] = set()
        self.staged: list[dict[str, Any]] = []
        self.requests: list[tuple[str, str, Any]] = []
        #: The query of the request that the vendor is answering.
        self.params: dict[str, Any] = {}
        #: The vendor: ``(method, url, json) -> (status, body)``; ``HTML`` is a body that is
        #: no JSON. Refuses at first.
        self.vendor: Any = lambda _method, _url, _json: (401, {"detail": "refused"})

    def two_sites(self) -> None:
        """One device at HQ, two at the branch."""
        self.sites.append({"id": str(uuid4()), "name": "Branch"})
        self.devices.append(self.device(7))
        for device in self.devices[1:]:
            device["site_id"] = self.sites[1]["id"]

    def _sees(self, site_id: Any) -> bool:
        return self.caller is None or str(site_id) in self.caller

    def device(self, number: int, status: str = "online") -> dict[str, Any]:
        return {
            "id": str(uuid4()),
            "name": f"switch-{number}",
            "ip": f"10.0.{number // 250}.{number % 250 + 1}",
            "status": status,
            "type": "switch",
            "serial": f"SN{number}",
            "site_id": self.site["id"],
            "controller_id": str(uuid4()),
        }

    def worker(self) -> Any:
        """The plugin as one API worker runs it, with nothing in its memory."""
        root = _registry()
        assert root is not None
        manifest = yaml.safe_load((root / self.plugin_id / "plugin.yaml").read_bytes())
        install_freesdn_sdk_alias()
        spec = importlib.util.spec_from_file_location(
            "outcome_probe_" + self.plugin_id.replace("-", "_"),
            root / self.plugin_id / "plugin.py",
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        restrict_plugin_builtins(module, self.plugin_id)
        with plugin_import_guard(self.plugin_id):
            spec.loader.exec_module(module)
        module.RETRY_BASE_SECONDS = 0  # type: ignore[attr-defined]
        plugin = getattr(module, manifest["class_name"])()
        plugin.ctx = SimpleNamespace(
            settings=SimpleNamespace(get=self._get, set=self._set, delete=self._forget),
            alerts=SimpleNamespace(
                list=self._list_alerts, create=self._create_alert, resolve=self._resolve_alert
            ),
            devices=SimpleNamespace(
                iter_all=lambda: self._each([d for d in self.devices if self._sees(d["site_id"])]),
                get=self._get_device,
                list=self._list_devices,
                get_ports=self._get_ports,
                stage_change=self._stage_change,
            ),
            sites=SimpleNamespace(iter_all=self._each_site, get=self._get_site),
            http=SimpleNamespace(
                **{m: self._request(m) for m in ("get", "post", "put", "patch", "delete")}
            ),
            logger=logging.getLogger("outcome-probe"),
        )
        return plugin

    async def _get(self, key: str, default: Any = None) -> Any:
        return self.settings.get(key, default)

    async def _set(self, key: str, value: Any) -> None:
        self.settings[key] = json.loads(json.dumps(value))  # the column is JSON

    async def _list_alerts(self, status: str | None = None, limit: int = 100) -> list[Any]:
        return [a for a in self.alerts if status is None or a["status"] == status][:limit]

    async def _forget(self, key: str) -> bool:
        return self.settings.pop(key, None) is not None

    async def _create_alert(
        self, title: str, message: str, severity: str, **_kw: Any
    ) -> dict[str, Any]:
        """As the SDK does, one alert of a title while it is open."""
        for alert in self.alerts:
            if alert["title"] == title and alert["status"] == "firing":
                return {"id": alert["id"], "title": title, "deduplicated": True}
        self.alerts.append(
            {"id": str(uuid4()), "title": title, "message": message, "status": "firing"}
        )
        return {"id": self.alerts[-1]["id"], "title": title, "deduplicated": False}

    async def _resolve_alert(self, alert_id: Any, resolution: str = "") -> bool:
        for alert in self.alerts:
            if alert["id"] == str(alert_id):
                alert["status"] = "resolved"
        return True

    async def _list_devices(self, site_id: Any, limit: int = 100) -> list[Any]:
        if not self._sees(site_id):  # as the SDK does: see the test with the real one
            raise HTTPException(404, "Site not found")
        return [d for d in self.devices if d["site_id"] == str(site_id)][:limit]

    async def _get_device(self, device_id: Any) -> dict[str, Any] | None:
        return next((d for d in self.devices if d["id"] == str(device_id)), None)

    async def _get_site(self, site_id: Any) -> dict[str, Any] | None:
        return next((s for s in self.sites if s["id"] == str(site_id)), None)

    async def _get_ports(self, device_id: Any) -> list[Any]:
        if str(device_id) in self.unreadable:
            raise RuntimeError("database gone")
        return self.ports

    async def _stage_change(self, **change: Any) -> dict[str, Any]:
        self.staged.append(change)
        return {"id": str(uuid4())}

    @staticmethod
    async def _each(rows: list[Any]) -> Any:
        for row in rows:
            yield row

    async def _each_site(self) -> Any:
        if not self.may_read_sites:  # as the SDK does: see the test with the real one
            raise PermissionError("Caller lacks the site:read permission")
        for site in self.sites:
            if self._sees(site["id"]):
                yield site

    def _request(self, method: str) -> Any:
        async def call(url: str, **kwargs: Any) -> Any:
            await _sent_by_the_library(kwargs["headers"])
            self.requests.append((method, url, kwargs.get("json")))
            self.params = kwargs.get("params") or {}
            status, body = self.vendor(method, url, kwargs.get("json"))
            return SimpleNamespace(status_code=status, json=lambda: _read(body))

        return call

    def firing(self) -> list[str]:
        return [a["message"] for a in self.alerts if a["status"] == "firing"]


#: The login page of a proxy.
HTML = object()


def _read(body: Any) -> Any:
    if body is HTML:
        raise ValueError("Expecting value: line 1 column 1 (char 0)")
    return body


async def _sent_by_the_library(headers: dict[str, str]) -> None:
    """The real HTTP library, on a connection that is none: it refuses what it refuses."""
    transport = httpx.AsyncHTTPTransport()
    transport._pool = httpcore.AsyncConnectionPool(
        network_backend=httpcore.AsyncMockBackend(
            [b"HTTP/1.1 200 OK\r\n", b"Content-Length: 2\r\n\r\n", b"{}"]
        )
    )
    async with httpx.AsyncClient(transport=transport) as client:
        await client.get("http://vendor.invalid/", headers=headers)


async def _route(plugin: Any, path: str, method: str = "GET", **kwargs: Any) -> Any:
    for route in plugin.get_router().routes:
        if route.path == path and method in route.methods:
            return await route.endpoint(**kwargs)
    raise AssertionError(f"no route {method} {path}")


# ── E927: the outcome of a scheduled run ────────────────────────


@pytest.mark.parametrize("plugin_id", SYNCS)
async def test_any_worker_tells_the_outcome_of_a_scheduled_run(plugin_id: str) -> None:
    """E927: the run is worker one's; worker two answers the status route."""
    method, settings = SYNCS[plugin_id]
    box = Appliance(plugin_id, **settings)
    one, two = box.worker(), box.worker()
    field = "last_push" if plugin_id == "home-assistant-bridge" else "last_result"
    before = await _route(two, "/")
    assert before[field] is None

    try:
        await getattr(one, method)()
    except PluginNotReady:
        pass  # the vendor refused; the scheduler records it

    after = await _route(two, "/")
    assert after[field]["ok"] is False
    if "last_run" in after:
        assert after["last_run"]
    assert set(after) == set(before)
    own = {key: value for key, value in box.settings.items() if not key.startswith("__")}
    assert own == settings, "a run changed the operator's settings"


async def test_the_reason_of_a_failed_sync_is_told() -> None:
    """E927: the run raised before it could note anything."""
    box = Appliance("zabbix-sync", **SYNCS["zabbix-sync"][1])
    with pytest.raises(PluginNotReady):
        await box.worker().scheduled_sync()
    result = (await _route(box.worker(), "/"))["last_result"]
    assert "401" in result["error"] or "refused" in result["error"]


async def test_a_status_that_cannot_be_stored_does_not_fail_the_run() -> None:
    box = Appliance("netbox-sync", **SYNCS["netbox-sync"][1])
    box.vendor = lambda *_: (200, {"results": []})
    plugin = box.worker()

    async def broken(_key: str, _value: Any) -> None:
        raise RuntimeError("database gone")

    plugin.ctx.settings.set = broken
    assert (await plugin._run(dry_run=True))["ok"] is True


async def test_a_large_netbox_outcome_is_stored_short() -> None:
    box = Appliance("netbox-sync", **SYNCS["netbox-sync"][1])
    box.vendor = lambda *_: (200, {"results": []})
    box.devices = [box.device(n) for n in range(300)]
    plugin = box.worker()
    answer = await _route(plugin, "/sync", "POST", apply=False)
    assert len(answer["would_create"]) == 300, "the answer of the run itself is complete"

    await plugin.scheduled_sync()
    stored = (await _route(box.worker(), "/"))["last_result"]
    assert len(stored["would_create"]) == 50
    assert stored["would_create_total"] == 300


async def test_any_worker_shows_the_findings_of_a_scheduled_port_scan() -> None:
    box = Appliance("port-hygiene")
    box.ports = [
        {"id": str(n), "port_number": n, "status": "up", "is_enabled": True, "duplex": "half"}
        for n in range(1, 81)
    ]
    one, two = box.worker(), box.worker()
    await one.scheduled_scan()

    status = await _route(two, "/")
    assert status["last_scan"]
    assert status["findings"] == 160
    listed = await _route(two, "/findings")
    assert len(listed["findings"]) == 100
    assert any("first 100 of 160" in note for note in listed["notes"])


async def test_any_worker_shows_and_stages_the_findings_of_a_drift_scan() -> None:
    """The findings were worker one's memory: worker two staged nothing for them."""
    box = Appliance("config-drift-guard", stage_corrections=True, stage_feature_prefix="opnsense.")
    box.devices = [box.device(n, "offline") for n in range(150)]
    one, two = box.worker(), box.worker()
    await one.scheduled_scan()

    assert (await _route(two, "/"))["open_findings"] == 150
    listed = await _route(two, "/findings")
    assert (listed["total"], len(listed["findings"])) == (150, 100)
    answer = await _route(two, "/stage", "POST", check="offline", feature="x", operation="update")
    assert answer["staged"] == len(box.staged) == 150


# ── E927: who may read the outcome, and whose run is kept ───────


def _half_duplex(count: int) -> list[dict[str, Any]]:
    return [
        {"id": str(n), "port_number": n, "status": "up", "is_enabled": True, "duplex": "half"}
        for n in range(1, count + 1)
    ]


@pytest.mark.parametrize("plugin_id", ["port-hygiene", "config-drift-guard"])
async def test_a_user_of_one_site_reads_the_findings_of_that_site(plugin_id: str) -> None:
    """E927: the findings of a scheduled scan name the devices of every site."""
    box = Appliance(plugin_id)
    box.two_sites()
    box.ports = _half_duplex(1)
    for device in box.devices:
        device["status"] = "offline"
    plugin = box.worker()
    await plugin.scheduled_scan()
    count = "findings" if plugin_id == "port-hygiene" else "open_findings"
    assert (await _route(plugin, "/"))[count] == 3
    assert len((await _route(plugin, "/findings"))["findings"]) == 3

    box.caller = {box.site["id"]}
    status, listed = await _route(plugin, "/"), await _route(plugin, "/findings")
    assert status[count] == len(listed["findings"]) == 1
    assert listed.get("total", 1) == 1
    assert "switch-1" in json.dumps(listed)
    for hidden in ("switch-2", "switch-7", "Branch", box.sites[1]["id"]):
        assert hidden not in json.dumps([status, listed])


async def test_a_user_of_one_site_is_told_how_many_of_its_findings_are_kept() -> None:
    """E927: the note counted the findings of every site."""
    box = Appliance("port-hygiene")
    box.two_sites()
    box.ports = _half_duplex(60)
    plugin = box.worker()
    await plugin.scheduled_scan()
    box.caller = {box.sites[1]["id"]}  # 60 findings of HQ come first, then 120 of the branch
    listed = await _route(plugin, "/findings")
    assert (await _route(plugin, "/"))["findings"] == 120
    assert len(listed["findings"]) == 40
    assert "Only the first 40 of 120 findings are kept." in listed["notes"]


async def test_a_setting_that_is_wrong_is_told_to_everybody() -> None:
    """It is a finding of no site."""
    box = Appliance("config-drift-guard", check_naming=True, naming_pattern="(")
    box.two_sites()
    plugin = box.worker()
    await plugin.scheduled_scan()
    box.caller = {box.site["id"]}
    listed = await _route(plugin, "/findings")
    assert listed["total"] == 1 and "not a valid regular" in listed["findings"][0]["detail"]


def _working(plugin_id: str) -> Any:
    """A vendor that has nothing yet, answers every read, and refuses every write."""

    def vendor(method: str, _url: str, payload: Any) -> tuple[int, Any]:
        if plugin_id == "zabbix-sync":
            reads = payload["method"] == "host.get"
            return 200, {"result": []} if reads else {"error": {"message": "refused"}}
        if method == "post":
            return 400, {}
        return 200, {"devices": [], "results": [], "rows": [], "total": 0}

    return vendor


def _healthy(method: str, url: str, payload: Any) -> tuple[int, Any]:
    """A vendor that has nothing yet and does what it is asked, each in its own words."""
    if (payload or {}).get("method") == "host.create":
        return 200, {"result": {"hostids": ["10084"]}}
    if method == "post" and "method" not in (payload or {}):
        said = "ok" if "/api/v0/" in url else "success"  # LibreNMS, Snipe-IT
        return 201, {"status": said, "id": 1, "entity_id": url.rsplit("/", 1)[-1]}
    return 200, {"result": [], "devices": [], "results": [], "rows": [], "total": 0}


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("plugin_id", SYNCS)
async def test_a_user_of_one_site_reads_the_counts_of_a_sync(plugin_id: str, dry_run: bool) -> None:
    """E927: its lists name devices of every site, and do not say of which."""
    method, settings = SYNCS[plugin_id]
    box = Appliance(plugin_id, dry_run=dry_run, **settings)
    box.two_sites()
    for device in box.devices[:2]:
        device["serial"] = device["status"] = ""  # something to skip
    box.vendor = _working(plugin_id)
    plugin = box.worker()
    await getattr(plugin, method)()
    field = "last_push" if plugin_id == "home-assistant-bridge" else "last_result"
    whole = (await _route(plugin, "/"))[field]
    assert any(isinstance(value, list) and value for value in whole.values())

    box.caller = {box.site["id"]}
    status = await _route(plugin, "/")
    told = status[field]
    assert told["ok"] is whole["ok"]
    assert all(isinstance(value, int) for value in told.values())
    assert sum(told.values()) > 1, "the counts are left"
    assert told.items() >= {k: v for k, v in whole.items() if isinstance(v, int)}.items()
    if plugin_id == "netbox-sync":  # it has no counts of its own
        listed = "would_create" if dry_run else "failures"
        assert told[f"{listed}_total"] == len(whole[listed])
    for hidden in ("switch-", "Branch", "branch"):
        assert hidden not in json.dumps(status)


async def test_without_a_run_there_is_nothing_to_tell_such_a_user() -> None:
    box = Appliance("zabbix-sync", **SYNCS["zabbix-sync"][1])
    box.caller = {box.site["id"]}
    assert (await _route(box.worker(), "/"))["last_result"] is None


@pytest.mark.parametrize(
    ("plugin_id", "path", "options"),
    [
        *(
            (name, "/push" if name == "home-assistant-bridge" else "/sync", {"apply": False})
            for name in SYNCS
        ),
        ("port-hygiene", "/scan", {"alert": False}),
        ("config-drift-guard", "/scan", {"alert": False}),
        (
            "config-drift-guard",
            "/stage",
            {"check": "offline", "feature": "x", "operation": "update"},
        ),
    ],
)
async def test_a_run_of_a_route_does_not_replace_the_kept_outcome(
    plugin_id: str, path: str, options: dict[str, Any]
) -> None:
    """E927: it covers what its caller may see, and everybody read it as the last run."""
    method, settings = SYNCS.get(plugin_id, ("scheduled_scan", {}))
    box = Appliance(plugin_id, stage_corrections=True, stage_feature_prefix="opnsense.", **settings)
    box.two_sites()
    box.ports = _half_duplex(1)
    box.vendor = _working(plugin_id)
    plugin = box.worker()
    await getattr(plugin, method)()
    kept = {key: value for key, value in box.settings.items() if key.startswith("__last")}
    assert len(kept) == 1

    box.caller = {box.site["id"]}
    answer = await _route(plugin, path, "POST", **({} if path == "/push" else options))
    assert answer, "the caller gets the outcome of the run"
    assert {k: v for k, v in box.settings.items() if k.startswith("__last")} == kept

    box.caller = None
    box.vendor = lambda *_: (401, {})
    if path == "/sync":  # nor does one that fails
        try:
            await _route(plugin, path, "POST", **options)
        except PluginNotReady:
            pass
        assert {k: v for k, v in box.settings.items() if k.startswith("__last")} == kept


@pytest.mark.parametrize("plugin_id", SYNCS)
async def test_the_status_says_which_run_it_tells_of(plugin_id: str) -> None:
    """E927: an old failure was still told after a manual sync that worked, and nothing said
    that it was of the schedule."""
    method, settings = SYNCS[plugin_id]
    box = Appliance(plugin_id, sync_on_event=True, push_on_event=True, **settings)
    plugin = box.worker()
    status = await _route(plugin, "/")
    assert status["last_run"] is status["last_run_by"] is None

    try:
        await getattr(plugin, method)()
    except PluginNotReady:
        pass
    failed = await _route(plugin, "/")
    assert failed["last_run"] and failed["last_run_by"] == "schedule"

    box.vendor = _healthy
    push = plugin_id == "home-assistant-bridge"
    manual = await _route(
        plugin, "/push" if push else "/sync", "POST", **({} if push else {"apply": True})
    )
    assert manual["ok"] is True
    told = await _route(plugin, "/")
    assert [told[key] for key in told if key.startswith("last_")] == [
        failed[key] for key in failed if key.startswith("last_")
    ]

    await plugin.on_event(SimpleNamespace(event_type="device.created"))
    after = await _route(plugin, "/")
    assert after["last_run_by"] == "event" and after["last_run"] > failed["last_run"]


@pytest.mark.parametrize("plugin_id", ["port-hygiene", "config-drift-guard"])
async def test_a_user_who_may_not_read_sites_sees_the_findings_of_none(plugin_id: str) -> None:
    """E927: the refusal was a 500, and five of them paused the plugin for everybody."""
    box = Appliance(plugin_id, check_naming=True, naming_pattern="(")
    box.ports = _half_duplex(1)
    for device in box.devices:
        device["status"] = "offline"
    plugin = box.worker()
    await plugin.scheduled_scan()

    box.may_read_sites = False
    status, listed = await _route(plugin, "/"), await _route(plugin, "/findings")
    assert "switch-" not in json.dumps([status, listed])
    settings = plugin_id == "config-drift-guard"  # its finding about a setting is of no site
    assert len(listed["findings"]) == int(settings)
    assert status["open_findings" if settings else "findings"] == int(settings)


async def test_the_sdk_refuses_the_sites_to_a_caller_without_the_permission() -> None:
    """How the two know such a caller: with the SDK itself, not the stand-in."""
    sites = SiteSDK("probe", ["sites.read"], uuid4(), None)  # type: ignore[arg-type]
    token = bind_request_caller(SimpleNamespace(has_permission=lambda _permission: False))
    try:
        with pytest.raises(PermissionError):
            [site async for site in sites.iter_all()]
    finally:
        reset_request_caller(token)


async def test_the_sdk_refuses_an_unknown_site_only_to_a_user_limited_to_sites(
    db_session: Any,
) -> None:
    """How the sync plugins know such a caller: with the SDK itself, not the stand-in."""
    devices = DeviceSDK("probe", ["devices.read"], uuid4(), db_session)
    assert await devices.list(site_id=uuid4(), limit=1) == []

    granted = uuid4()
    limited = SimpleNamespace(
        is_site_limited=True,
        accessible_site_ids={granted},
        can_access_site=lambda site_id: site_id == granted,
        site_level_allows=lambda _permission, _site: True,
    )
    token = current_user_var.set(limited)
    try:
        with pytest.raises(HTTPException):
            await devices.list(site_id=uuid4(), limit=1)
    finally:
        current_user_var.reset(token)


# ── E923: a vendor that answers something else ──────────────────


@pytest.mark.parametrize("body", [{}, [], {"message": "Please sign in"}, {"devices": {}}])
@pytest.mark.parametrize(
    "plugin_id", ["librenms-sync", "netbox-sync", "snipe-it-sync", "zabbix-sync"]
)
async def test_an_answer_without_a_list_is_not_an_empty_list(plugin_id: str, body: Any) -> None:
    """E923: the login page of a proxy, or a wrong address: every device was added."""
    box = Appliance(plugin_id, dry_run=False, **SYNCS[plugin_id][1])
    box.vendor = lambda *_: (200, body)
    plugin = box.worker()
    with pytest.raises(PluginNotReady):
        await plugin.scheduled_sync()
    writes = [
        payload
        for method, _url, payload in box.requests
        if method == "post" and (payload or {}).get("method") != "host.get"
    ]
    assert writes == []
    kept = (await _route(plugin, "/"))["last_result"]
    assert kept["ok"] is False and "answered without a" in kept["error"]


# ── E927: the address of the vendor ─────────────────────────────


@pytest.mark.parametrize("fails", ["refused", "transport"])
@pytest.mark.parametrize("login", ["", "sync:hunter2@"])
@pytest.mark.parametrize("plugin_id", SYNCS)
async def test_the_address_of_the_vendor_is_not_in_what_is_kept(
    plugin_id: str, login: str, fails: str
) -> None:
    """E927: some type a login into it, and every user of the organization reads the outcome
    and the alerts."""
    method, settings = SYNCS[plugin_id]
    url = f"https://{login}vendor.invalid"
    box = Appliance(
        plugin_id,
        dry_run=False,
        **{key: url if value == URL else value for key, value in settings.items()},
    )

    def vendor(_method: str, asked: str, _json: Any) -> tuple[int, Any]:
        if fails == "transport":
            raise ValueError(f"URL has no hostname: {asked!r}, or cannot be read: 'hunter2'")
        return 401, {}

    box.vendor = vendor
    plugin = box.worker()
    try:
        await getattr(plugin, method)()
    except PluginNotReady as exc:
        assert "vendor.invalid" not in str(exc)
    status = await _route(plugin, "/")
    kept = box.settings["__last_run"]["result"]
    assert kept["ok"] is False
    assert "vendor.invalid" not in json.dumps([kept, box.alerts])
    if login:
        assert "hunter2" not in json.dumps([status, box.alerts])
    if plugin_id == "netbox-sync":
        assert status["netbox_url"] == (None if login else url)
        box.vendor = _working(plugin_id)
        assert (await plugin._run(dry_run=True))["netbox_url"] == (None if login else url)


# ── E927: the token ─────────────────────────────────────────────


def _with_token(plugin_id: str, token: str) -> dict[str, Any]:
    return {key: token if value == TOKEN else value for key, value in SYNCS[plugin_id][1].items()}


@pytest.mark.parametrize("pasted", [TOKEN + " ", TOKEN + "\n", "\t" + TOKEN + "\r\n"])
@pytest.mark.parametrize("plugin_id", SYNCS)
async def test_a_token_pasted_with_blanks_around_it_works(plugin_id: str, pasted: str) -> None:
    """E927: the HTTP library refused the header, and quoted the token in its error."""
    box = Appliance(plugin_id, **_with_token(plugin_id, pasted))
    box.vendor = _healthy
    plugin = box.worker()
    await getattr(plugin, SYNCS[plugin_id][0])()
    assert box.settings["__last_run"]["result"]["ok"] is True
    assert box.requests and box.alerts == []


@pytest.mark.parametrize("inside", ["\n", "\r\n", "\\\n", "'\n", "'\"\n"])
@pytest.mark.parametrize("plugin_id", SYNCS)
async def test_a_token_that_the_library_refuses_is_not_in_what_is_told(
    plugin_id: str, inside: str, caplog: pytest.LogCaptureFixture
) -> None:
    """E927: one with a line break in it. The error was kept, raised as an alert, sent on as a
    ticket, answered to the settings page, and logged."""
    caplog.set_level(logging.DEBUG)
    box = Appliance(plugin_id, **_with_token(plugin_id, TOKEN[:9] + inside + TOKEN[9:]))
    plugin = box.worker()
    told: list[Any] = []
    try:
        await getattr(plugin, SYNCS[plugin_id][0])()
    except PluginNotReady as exc:
        told += traceback.format_exception(exc)
    if plugin_id != "home-assistant-bridge":  # it does not check its settings
        told.append(await plugin.async_validate_config())
        assert "the token" in told[-1], "the rest of the error is told"
    told += [await _route(plugin, "/"), box.settings["__last_run"], box.alerts]
    told += [record.getMessage() for record in caplog.records]

    assert box.requests == [], "the library sends no such header"
    kept = json.dumps(box.settings["__last_run"]["result"])
    assert "Illegal header value" in kept and "the token" in kept
    assert box.firing() or plugin_id == "librenms-sync"  # it raises none for a failed read
    for part in (TOKEN[:9], TOKEN[9:]):
        assert part not in str(told)


# ── E923: librenms-sync and the device list ─────────────────────


def _librenms(box: Appliance) -> list[dict[str, Any]]:
    """A LibreNMS that lists what was added to it."""
    known: list[dict[str, Any]] = []

    def vendor(method: str, _url: str, payload: Any) -> tuple[int, Any]:
        if method == "post":
            known.append({"hostname": payload["hostname"], "ip": payload["hostname"]})
            return 200, {"status": "ok"}
        return 200, {"devices": list(known)}

    box.vendor = vendor
    return known


def _added(box: Appliance) -> int:
    return sum(method == "post" for method, _url, _json in box.requests)


async def test_without_a_device_list_librenms_sync_adds_nothing() -> None:
    """E923: the second run came while the list's fetch was held back after the failure
    of the first, took the missing list for an empty one and added every device."""
    box = Appliance("librenms-sync", dry_run=False, **SYNCS["librenms-sync"][1])

    def vendor(method: str, _url: str, _json: Any) -> tuple[int, Any]:
        return (200, {}) if method == "post" else (401, {})

    box.vendor = vendor
    plugin = box.worker()
    for _ in range(2):
        with pytest.raises(PluginNotReady):
            await plugin.scheduled_sync()
    assert _added(box) == 0
    assert (await _route(plugin, "/"))["last_result"]["ok"] is False

    box.settings["dry_run"] = True
    with pytest.raises(PluginNotReady):
        await plugin.scheduled_sync()

    # Back again: the next writing run does not wait for the held-back fetch.
    _librenms(box)
    box.settings["dry_run"] = False
    await plugin.scheduled_sync()
    assert _added(box) == 2


async def test_a_second_sync_within_the_hour_does_not_add_the_devices_again() -> None:
    """E923: the list was up to an hour old, from before the first run added to it."""
    box = Appliance("librenms-sync", dry_run=False, **SYNCS["librenms-sync"][1])
    known = _librenms(box)
    plugin = box.worker()
    await plugin.scheduled_sync()
    await plugin.scheduled_sync()
    assert _added(box) == 2

    # Added in LibreNMS itself, or by another worker's run, a minute ago.
    box.devices.append(box.device(3))
    known.append({"hostname": "switch-3", "ip": box.devices[-1]["ip"]})
    await plugin.scheduled_sync()
    assert _added(box) == 2


async def test_a_preview_after_a_sync_does_not_offer_the_added_devices() -> None:
    box = Appliance("librenms-sync", dry_run=False, **SYNCS["librenms-sync"][1])
    _librenms(box)
    plugin = box.worker()
    await plugin.scheduled_sync()
    assert (await plugin._run(dry_run=True))["would_add"] == 0


# ── E931: netbox-sync ends its alert ────────────────────────────


async def test_netbox_sync_ends_its_alert_when_netbox_answers_again() -> None:
    """E931: it stayed open for ever, and the next outage raised none."""
    box = Appliance("netbox-sync", **SYNCS["netbox-sync"][1])
    plugin = box.worker()
    with pytest.raises(PluginNotReady):
        await plugin.scheduled_sync()
    assert len(box.firing()) == 1

    box.vendor = lambda *_: (200, {"results": []})
    await plugin.scheduled_sync()
    assert box.firing() == []

    box.vendor = lambda *_: (401, {})
    with pytest.raises(PluginNotReady):
        await plugin.scheduled_sync()
    assert len(box.firing()) == 1


async def test_a_dry_run_does_not_end_an_alert_about_refused_writes() -> None:
    """E931: a dry run writes nothing, so it cannot tell that the writes work again."""
    box = Appliance("netbox-sync", dry_run=False, **SYNCS["netbox-sync"][1])
    box.alerts.append(
        {"id": str(uuid4()), "title": "Something else", "message": "", "status": "firing"}
    )
    box.vendor = lambda method, *_: (400, {}) if method == "post" else (200, {"results": []})
    plugin = box.worker()
    await plugin.scheduled_sync()
    assert len(box.firing()) == 2

    await _route(plugin, "/sync", "POST", apply=False)
    assert len(box.firing()) == 2

    box.vendor = _healthy
    await plugin.scheduled_sync()
    assert box.firing() == [""], "its own alert, and no other"
