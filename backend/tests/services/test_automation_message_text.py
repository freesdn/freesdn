# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An automation message without a text of its own says which rule ran, on what (E964).

The Automation page makes its notify actions without a title or a text, so every message
of such a rule was "Automation Notification" with nothing under it, and Slack refused it
whole. Real PostgreSQL for the rule, the device and the bell.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.models.core import Organization, Site, User
from app.models.devices import Device, DeviceStatus
from app.models.notification import InAppNotification
from app.services import notification as nt
from app.services.automation import ActionType, AutomationEngine
from tests.services.test_automation_durable_runs import world

__all__ = ["world"]


@pytest_asyncio.fixture
async def place(db_session, world, monkeypatch):  # noqa: F811
    """The rule's organization with a user, a site and a device, and another's device."""

    @asynccontextmanager
    async def _same():
        yield db_session

    monkeypatch.setattr("app.db.async_session_factory", _same)
    made = SimpleNamespace(org=world.org, user=uuid4(), devices={})
    db_session.add(
        User(
            id=made.user,
            username=uuid4().hex,
            email=uuid4().hex + "@automation.example.test",
            hashed_password="synthetic",
            role="org_admin",
            organization_id=world.org.id,
            is_active=True,
        )
    )
    stranger = Organization(name="stranger", slug=uuid4().hex, is_active=True)
    db_session.add(stranger)
    await db_session.flush()
    for key, org in (("own", world.org.id), ("other", stranger.id)):
        site = Site(id=uuid4(), name=f"{key} office", slug=uuid4().hex, organization_id=org)
        db_session.add(site)
        await db_session.flush()
        device = Device(
            id=uuid4(),
            site_id=site.id,
            name=f"{key}-sw1",
            device_type="switch",
            status=DeviceStatus.ONLINE,
        )
        db_session.add(device)
        await db_session.flush()
        made.devices[key] = (device.id, site.id)
    return made


async def test_a_page_made_rule_says_what_it_ran_on(db_session, world, place) -> None:  # noqa: F811
    """E964: the bell got "Automation notification" and an empty body. The payload never
    goes in: it can hold private fields."""
    record = await world.rule(
        {
            "action_type": "notify.in_app",
            "params": {"user_id": str(place.user)},
            "delay_seconds": 0,
            "continue_on_error": False,
        }
    )
    world.runtime.register_action_handler(
        ActionType.NOTIFY_IN_APP, AutomationEngine()._action_handlers[ActionType.NOTIFY_IN_APP]
    )
    device_id, site_id = place.devices["own"]
    await world.runtime.process_event(
        "device.up",
        {"device_id": str(device_id), "site_id": str(site_id), "note": "private-text"},
        event_id="event-1",
        event_org_id=str(world.org.id),
    )
    await world.drain()

    (row,) = (
        await db_session.scalars(
            select(InAppNotification).where(InAppNotification.user_id == place.user)
        )
    ).all()
    assert row.title == record.name
    assert row.body == (
        f'Automation rule "{record.name}" ran on device.up (device own-sw1, site own office).'
    )


async def test_the_actions_get_the_event_as_it_was_sent(db_session, world) -> None:  # noqa: F811
    """E964: the event's type travels with the run, beside the payload and not in it."""
    await world.rule(
        {
            "action_type": "notify.in_app",
            "params": {},
            "delay_seconds": 0,
            "continue_on_error": False,
        }
    )
    seen: list[dict[str, Any]] = []

    async def _capture(params: dict[str, Any]) -> dict[str, Any]:
        seen.append(params["__context__"])
        return {"success": True}

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _capture)
    await world.deliver()
    await world.drain()

    (context,) = seen
    assert context["trigger_data"] == {"device": "sw1"}
    assert context.get("event_type") == "device.up"


@pytest.fixture
def sent(monkeypatch) -> list[dict[str, Any]]:
    """What the notification service was asked to send."""
    out: list[dict[str, Any]] = []

    async def _send(_self: Any, **message: Any) -> Any:
        out.append(message)
        return SimpleNamespace(success=True, final_error=None)

    async def _loaded(_self: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(nt.NotificationService, "send", _send)
    monkeypatch.setattr(nt.NotificationService, "load_providers_from_db", _loaded)
    return out


KINDS = [ActionType.NOTIFY_EMAIL, ActionType.NOTIFY_SLACK, ActionType.NOTIFY_WEBHOOK]


def _params(place: Any, whose: str, **own: Any) -> dict[str, Any]:
    device_id, site_id = place.devices[whose]
    return {
        "recipient": "ops@example.com",
        **own,
        "__context__": {
            "organization_id": str(place.org.id),
            "rule_id": str(uuid4()),
            "rule_name": "Link watch",
            "event_type": "device.status.changed",
            "trigger_data": {"device_id": str(device_id), "site_id": str(site_id)},
        },
    }


@pytest.mark.parametrize("kind", KINDS)
async def test_every_channel_gets_a_text(place, sent, kind) -> None:
    """E964: mail, Slack and webhook went out with an empty body too."""
    await AutomationEngine()._action_handlers[kind](_params(place, "own"))

    (message,) = sent
    assert (message["title"], message["body"]) == (
        "Link watch",
        'Automation rule "Link watch" ran on device.status.changed '
        "(device own-sw1, site own office).",
    )


@pytest.mark.parametrize("kind", KINDS)
async def test_an_actions_own_text_stays_as_it_is(place, sent, kind) -> None:
    await AutomationEngine()._action_handlers[kind](
        _params(place, "own", title="Look here", body="The uplink moved.")
    )

    (message,) = sent
    assert (message["title"], message["body"]) == ("Look here", "The uplink moved.")


async def test_another_organizations_device_is_not_named(place, sent) -> None:
    """E964: the payload is no proof of whose device it names."""
    await AutomationEngine()._action_handlers[ActionType.NOTIFY_EMAIL](_params(place, "other"))

    (message,) = sent
    assert message["body"] == 'Automation rule "Link watch" ran on device.status.changed.'


async def test_a_deleted_device_is_not_named(db_session, place, sent) -> None:
    """E964: a device deleted since its event ran the rule; its site still is named."""
    device = await db_session.get(Device, place.devices["own"][0])
    device.deleted_at = datetime.now(UTC)
    await db_session.flush()

    await AutomationEngine()._action_handlers[ActionType.NOTIFY_EMAIL](_params(place, "own"))

    (message,) = sent
    assert message["body"] == (
        'Automation rule "Link watch" ran on device.status.changed (site own office).'
    )


# ── Slack's own limits (E964, E967) ─────────────────────────────────────────


@pytest.fixture
def posted(monkeypatch) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    async def _request(_method: str, _url: str, **kwargs: Any) -> Any:
        out.append(kwargs["json"])
        return SimpleNamespace(status_code=200, raise_for_status=lambda: None)

    monkeypatch.setattr(nt, "safe_http_request", _request)
    return out


async def _slack(title: str, body: str) -> Any:
    provider = nt.SlackProvider({"webhook_url": "https://hooks.example.com/x"})
    return await provider.send("#ops", nt.NotificationPayload(title=title, body=body))


async def test_slack_gets_no_section_without_a_text(posted) -> None:
    """E964: Slack refuses the whole message for an empty section."""
    assert (await _slack("Link watch", "")).success is True

    header, section = posted[0]["blocks"]
    assert header["text"]["text"] == section["text"]["text"] == "Link watch"


async def test_slack_gets_a_long_message_cut_to_its_limits(posted) -> None:
    """E967: a header over 150 characters or a section over 3,000 is refused whole, and a
    long alert reached nobody."""
    assert (await _slack("t" * 255, "b" * 5000)).success is True

    header, section = posted[0]["blocks"]
    assert header["text"]["text"] == "t" * 149 + "\u2026"
    assert section["text"]["text"] == "b" * 2999 + "\u2026"


# ── names in Slack's and Teams' own markup ──────────────────────────────────

CALLS_EVERYONE = "<!channel> R&D"
A_LINK = "<https://evil.example|router>"


async def test_a_name_calls_nobody_and_links_nowhere_in_slack(posted) -> None:
    """E963: the alert names its device. Slack reads <!channel> as a call to the whole
    channel and <address|text> as a link, from a device or a rule named so."""
    await _slack("Alert", f"{CALLS_EVERYONE} / {A_LINK}: high")
    await _slack(CALLS_EVERYONE, "")

    said = [message["blocks"][1]["text"]["text"] for message in posted]
    assert said == [
        "&lt;!channel&gt; R&amp;D / &lt;https://evil.example|router&gt;: high",
        "&lt;!channel&gt; R&amp;D",
    ]


@pytest.mark.parametrize("before", range(2990, 3001))
async def test_slack_gets_no_half_of_an_escape(posted, before) -> None:
    """The text is cut to Slack's limit as it is sent, escaped, and not inside one."""
    await _slack("Alert", "b" * before + "<<<<")

    text = posted[0]["blocks"][1]["text"]["text"]
    assert len(text) <= 3000
    assert text.endswith("\u2026")
    assert text.count("&") == text.count("&lt;")


async def _teams(title: str, body: str, body_html: str | None = None) -> Any:
    provider = nt.TeamsProvider({"webhook_url": "https://teams.example.com/x"})
    return await provider.send(
        "", nt.NotificationPayload(title=title, body=body, body_html=body_html)
    )


async def test_a_name_is_plain_text_in_a_teams_card(posted) -> None:
    """E963: a card reads markdown and HTML; a device or a rule named so made a link."""
    link = "[router](https://evil.example)"
    await _teams(link, f"<a href='https://evil.example'>sw_1</a> {link} **R&D**")

    (section,) = posted[0]["sections"]
    assert section["activityTitle"] == "&#91;router&#93;(https://evil.example)"
    assert section["text"] == (
        "&lt;a href='https://evil.example'&gt;sw&#95;1&lt;/a&gt; "
        "&#91;router&#93;(https://evil.example) &#42;&#42;R&amp;D&#42;&#42;"
    )


def _of_a_template(name: str, html: str | None = "<p>{{ name }} is offline</p>") -> Any:
    return nt.TemplateRenderer().render_notification(
        "{{ name }} is offline", "Device: {{ name }}", html, {"name": name}
    )


async def test_a_templates_names_are_escaped_once(posted) -> None:
    """E967: a message made of a template had its values escaped for HTML and then for
    the chat, so a device "R&D" read "R&amp;D" in Slack and in a Teams title."""
    slack = nt.SlackProvider({"webhook_url": "https://hooks.example.com/x"})
    teams = nt.TeamsProvider({"webhook_url": "https://hooks.example.com/x"})
    await slack.send("#ops", _of_a_template("R&D"))
    await teams.send("", _of_a_template("R&D"))
    await teams.send("", _of_a_template("R&D", html=None))

    header, section = posted[0]["blocks"]
    assert header["text"]["text"] == "R&D is offline"
    assert section["text"]["text"] == "Device: R&amp;D"
    with_html, without = (card["sections"][0] for card in posted[1:])
    assert with_html["activityTitle"] == without["activityTitle"] == "R&amp;D is offline"
    assert with_html["text"] == "<p>R&amp;D is offline</p>"
    assert without["text"] == "Device: R&amp;D"


def test_a_templates_html_keeps_its_escape() -> None:
    """E967: only the plain parts lose it; a name is no markup in the HTML part of a mail."""
    payload = _of_a_template("<img src=x>")

    assert payload.title == "<img src=x> is offline"
    assert payload.body == "Device: <img src=x>"
    assert payload.body_html == "<p>&lt;img src=x&gt; is offline</p>"


async def test_a_teams_card_keeps_the_tags_of_an_html_text(posted) -> None:
    """Its values were escaped as HTML when it was made, and not as markdown."""
    await _teams("Alert", "x", "<p><strong>[sw](https://evil.example)</strong> it&#39;s off</p>")

    (section,) = posted[0]["sections"]
    assert section["text"] == (
        "<p><strong>&#91;sw&#93;(https://evil.example)</strong> it&#39;s off</p>"
    )
