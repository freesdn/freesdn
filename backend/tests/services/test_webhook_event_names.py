# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A webhook is only saved for events that FreeSDN sends (E1682).

"device.offline" was accepted like any other text: the webhook looked fine and never fired.
What is refused is measured against a list, so the list has to be complete: these tests read
the code and find every name it publishes.
"""

from __future__ import annotations

import ast
import pathlib
import re
from collections.abc import Iterator
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.core.config import settings
from app.core.events import EventType
from app.models.enterprise import LifecycleState
from app.services.webhook_events import webhook_wants
from app.services.webhooks import PersistentWebhookService
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    sign_in_as,
    use_session,
)

APP = pathlib.Path(__file__).resolve().parents[2] / "app"
URL = "https://198.51.100.7/x"  # on the deploy owner's list (no DNS)
_FUNCTION = ast.FunctionDef | ast.AsyncFunctionDef

#: Where the code publishes a name it makes at run time, and what comes out of it.
MADE_AT_RUN_TIME: dict[tuple[str, str], list[str]] = {
    ("api/v1/endpoints/correlation.py", "event_type"): [
        f"incident.{end}"
        for end in ("acknowledged", "mitigating", "resolved", "closed", "reopened", "updated")
    ],
    ("api/v1/endpoints/enterprise.py", "payload.to_state"): [
        f"device.lifecycle.{state}" for state in LifecycleState
    ],
    ("modules/access_control/service.py", "bus_type"): [
        f"access.door.{end}"
        for end in ("granted", "denied", "forced", "held_open", "unlocked", "locked", "alarm")
    ],
    ("modules/cameras/events.py", "f'camera.{action}.{outcome}'"): ["camera.ptz.ok"],
    ("modules/cameras/events.py", "f'nvr.{action}.{outcome}'"): ["nvr.reboot.failed"],
    ("modules/cameras/service.py", "f'camera.snapshot.{outcome}'"): ["camera.snapshot.captured"],
    ("modules/collector/services/events.py", "event_type"): [
        "collector.syslog.received",
        "collector.trap.received",
    ],
    ("modules/voip/events.py", "f'pbx.{action}.{outcome}'"): ["pbx.originate_call.ok"],
    ("modules/voip/events.py", "f'phone.{action}.{outcome}'"): ["phone.reboot.failed"],
    ("plugins/sdk.py", "prefixed"): ["plugin.hello-world.startup_complete"],
    # Published before, and now once more.
    ("core/events.py", "self.event_type"): [],
    ("services/event_service.py", "record.event_type"): [],
    ("tasks/agents.py", "f\"agent.health.{alert['type']}\""): ["agent.health.high_cpu"],
    ("tasks/cameras.py", "f\"camera.alert.{str(a['event_type']).lower()}\""): [
        "camera.alert.motion"
    ],
    ("tasks/discovery.py", "event_type"): ["device.discovered", "device.updated"],
    ("tasks/omada_monitor.py", "event_type_for(canonical)"): ["omada.event.rogue_ap"],
    ("tasks/sync.py", "event_type"): ["controller.unreachable", "controller.recovered"],
    ("tasks/vpn.py", "new_status"): ["vpn.tunnel.active", "vpn.tunnel.error"],
}


class _Published:
    """The names given to ``Event(...)``, directly or through functions that pass one on."""

    def __init__(self) -> None:
        self.names: set[str] = set()
        self.made: set[tuple[str, str]] = set()
        self._calls: list[tuple[str, _FUNCTION | None, ast.Call]] = []
        self._alias: dict[tuple[str, str], str] = {}
        for path in APP.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            if "event" in text.lower():
                self._walk(path.relative_to(APP).as_posix(), ast.parse(text), None)
        # publisher -> (position, keyword, what it puts before the name)
        self._takes: dict[str, set[tuple[int, str, str]]] = {"Event": {(0, "event_type", "")}}
        while self._find_publishers():
            pass
        self._read()

    def _walk(self, file: str, node: ast.AST, inside: _FUNCTION | None) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Call):
                self._calls.append((file, inside, child))
            elif isinstance(child, ast.ImportFrom):
                for name in child.names:
                    if name.asname:
                        self._alias[file, name.asname] = name.name
            self._walk(file, child, child if isinstance(child, _FUNCTION) else inside)

    def _key(self, file: str, name: str) -> str:
        """A private function is known in its own file only."""
        name = self._alias.get((file, name), name)
        return f"{file}:{name}" if name.startswith("_") else name

    def _names_given(self) -> Iterator[tuple[str, _FUNCTION | None, str, ast.expr]]:
        for file, inside, call in self._calls:
            name = getattr(call.func, "id", None) or getattr(call.func, "attr", "")
            if inside is not None and name == inside.name:
                continue
            for position, keyword, before in list(self._takes.get(self._key(file, name), ())):
                given = next((k.value for k in call.keywords if k.arg == keyword), None)
                if given is None and len(call.args) > position:
                    given = call.args[position]
                if given is not None:
                    yield file, inside, before, given

    @staticmethod
    def _passed_on(inside: _FUNCTION | None, given: ast.expr) -> tuple[int, str, str] | None:
        """The parameter of ``inside`` that ``given`` is, with the fixed text before it."""
        before = ""
        if isinstance(given, ast.JoinedStr) and len(given.values) == 2:
            first, second = given.values
            if isinstance(first, ast.Constant) and isinstance(second, ast.FormattedValue):
                before, given = str(first.value), second.value
        if inside is None or not isinstance(given, ast.Name):
            return None
        names = [a.arg for a in (*inside.args.posonlyargs, *inside.args.args)]
        if given.id in names:
            method = names[0] in ("self", "cls")
            return names.index(given.id) - method, given.id, before
        if given.id in [a.arg for a in inside.args.kwonlyargs]:
            return 99, given.id, before
        return None

    def _find_publishers(self) -> bool:
        found = False
        for file, inside, before, given in self._names_given():
            passed = self._passed_on(inside, given)
            if passed and inside:
                takes = self._takes.setdefault(self._key(file, inside.name), set())
                entry = (passed[0], passed[1], before + passed[2])
                found = found or entry not in takes
                takes.add(entry)
        return found

    def _read(self) -> None:
        for file, inside, before, given in self._names_given():
            values = [given.body, given.orelse] if isinstance(given, ast.IfExp) else [given]
            for value in values:
                if isinstance(value, ast.Constant):
                    self.names.add(before + str(value.value))
                elif isinstance(value, ast.Attribute) and value.attr in EventType.__members__:
                    self.names.add(EventType[value.attr].value)
                elif self._passed_on(inside, value) is None:
                    self.made.add((file, ast.unparse(value)))


@pytest.fixture(autouse=True)
def _allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "WEBHOOK_ALLOWED_HOSTS", "198.51.100.7")


@pytest.fixture(scope="module")
def published() -> _Published:
    return _Published()


async def _save(*event_types: str) -> None:
    """The check of a new webhook; the database behind it is not asked."""
    await PersistentWebhookService.create_webhook(
        AsyncMock(add=lambda _row: None),
        {
            "name": "hook",
            "url": URL,
            "event_types": list(event_types),
            "organization_id": uuid4(),
        },
    )


def test_every_place_that_makes_a_name_is_known(published: _Published) -> None:
    """E1682: a new one belongs in the table above, and what it publishes in the list of
    app/services/webhook_events.py. (A guard: it says nothing about the old code.)"""
    assert len(published.names) > 90
    assert published.made == set(MADE_AT_RUN_TIME)


async def test_every_event_that_is_sent_can_be_named_and_no_other(published: _Published) -> None:
    """E1682."""
    sent = {n for n in published.names if webhook_wants(["*"], n)} | set(EventType)
    sent |= {name for names in MADE_AT_RUN_TIME.values() for name in names}
    sent |= {"pbx.sync.started", "pbx.sync.progress"}
    for name in sorted(sent):
        await _save(name)
        await _save(name.rsplit(".", 1)[0] + ".#")
    await _save("webhook.test", "integration.test")  # the Test buttons
    for wrong in (
        "device.offline",
        "alert.created",
        "camera.motion",
        "nonsense",
        "nonsense.*",
        "device.*.changed",
        "Device.Status.Changed",
        "notification.created",
        "",
    ):
        with pytest.raises(ValueError, match="sends no event named"):
            await _save("alert.fired", wrong)


async def test_what_our_own_clients_offer_is_accepted() -> None:
    """E1682: the n8n node's list, the integrations' and the templates'. (A guard.)"""
    from app.api.v1.endpoints.integrations import EVENT_CATEGORIES, INTEGRATION_TYPES
    from app.api.v1.endpoints.webhook_templates import WEBHOOK_TEMPLATES

    offered = {name for names in EVENT_CATEGORIES.values() for name in names}
    offered |= {name for kind in INTEGRATION_TYPES.values() for name in kind["default_events"]}
    offered |= {name for template in WEBHOOK_TEMPLATES for name in template["events"]}
    node = APP.parents[1] / "integrations/n8n-nodes-freesdn/nodes/FreeSDN/FreeSdnTrigger.node.ts"
    if node.is_file():
        options = node.read_text(encoding="utf-8").split("EVENT_TYPE_OPTIONS = [")[1]
        offered |= set(re.findall(r"value: '([^']+)'", options.split("];")[0]))
    await _save(*offered, "*", "#", " device.* ", "camera.alert.*", "plugin.*", "vpn.#")


@pytest.mark.parametrize(
    ("offered", "sent"),
    [
        ("vpn.connected", "vpn.connection.restored"),
        ("vpn.disconnected", "vpn.connection.down"),
        ("vpn.health_degraded", "vpn.connection.degraded"),
    ],
)
def test_the_vpn_events_of_the_n8n_node_arrive(offered: str, sent: str) -> None:
    """E1682: the node offers the names of the VPN history, and none was ever published."""
    assert webhook_wants([offered], sent)
    assert not webhook_wants([offered], "vpn.connection.reconnect_started")


async def test_the_page_is_told_and_an_older_webhook_stays_editable(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1682: 422 with the name; one saved before keeps its odd name through other edits."""
    from app.models.webhooks import Webhook

    db = db_session
    org = await organization(db)
    user = await account(db, org, "org_admin")
    await db.commit()
    use_session(db, monkeypatch)
    sign_in_as(user, monkeypatch, "*")
    hook = {"name": "hook", "url": URL}
    async with client_from(fresh_address()) as client:
        client.headers["X-API-Key"] = "none"
        url = "/api/v1/webhooks/"
        refused = await client.post(url, json={**hook, "event_types": ["device.offline"]})
        assert refused.status_code == 422 and "device.offline" in refused.text, refused.text
        refused = await client.post(
            "/api/v1/integrations/",
            json={**hook, "integration_type": "webhook", "event_subscriptions": ["nonsense"]},
        )
        assert refused.status_code == 422 and "nonsense" in refused.text, refused.text

        made = await client.post(url, json={**hook, "event_types": ["device.*"]})
        assert made.status_code == 201, made.text
        one = url + made.json()["id"]
        row = await db.get(Webhook, SimpleNamespace(**made.json()).id)
        row.event_types = ["device.offline"]
        await db.commit()
        both = {"name": "renamed", "event_types": ["device.offline", "alert.fired"]}
        kept = await client.patch(one, json=both)
        assert (kept.status_code, kept.json()["event_types"]) == (200, both["event_types"])
        refused = await client.patch(one, json={"event_types": ["device.offline", "alert.created"]})
        assert refused.status_code == 422 and "alert.created" in refused.text, refused.text
