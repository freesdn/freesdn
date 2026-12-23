# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Where each type of provider sends what an alert rule or an automation dispatches (E579).

Discord, ntfy and Gotify took the place of the generic webhook in its channel, whose
"recipient" is the address in the rule, or the words "notification provider". Discord
posted to that in place of its own address and ntfy named its topic so: nothing arrived,
and with an address in the rule the message went there, to whoever had typed it. The
address of a Discord webhook in the rule is the exception: it is what the rule is for.

The real dispatch, order and providers, on PostgreSQL; the requests are recorded.
"""

from __future__ import annotations

import socket
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.core import Organization
from app.models.notification import NotificationDelivery, NotificationProviderRecord
from app.services import notification as nt
from app.services.notification import NotificationService
from app.services.notification_helpers import _CHANNEL_MAP, dispatch_notifications
from app.tasks import notification_retry as retry
from tests.services.test_notification_providers import _CONFIGS, _Response

MAIL = "ops@example.com"
PHONE = "+15559876543"
SES = "https://email.eu-west-1.amazonaws.com/v2/email/outbound-emails"
TWILIO = "https://api.twilio.com/2010-04-01/Accounts/ACxxx/Messages.json"
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
#: An address somebody typed into the rule or the automation action.
RULE_URL = "https://typed-into-the-rule.example.test/in"

#: Provider type: its channel, its configuration, the address it must send to and whom
#: the message must name there.
CASES: dict[str, tuple[str, dict[str, Any], str, str | None]] = {
    "smtp": (
        "email",
        {"host": "mail.example.test", "port": 587, "from_email": "a@example.com"},
        "mail.example.test:587",
        MAIL,
    ),
    "gmail_smtp": (
        "email",
        {"email": "a@example.com", "app_password": "x"},
        "smtp.gmail.com:587",
        MAIL,
    ),
    "google_gmail": (
        "email",
        {
            "client_id": "c",
            "client_secret": "s",
            "refresh_token": "r",
            "from_email": "a@example.com",
        },
        GMAIL,
        None,  # inside the encoded message
    ),
    "mailgun": (
        "email",
        _CONFIGS["mailgun"][1],
        "https://api.mailgun.net/v3/mg.example.com/messages",
        MAIL,
    ),
    "sendgrid": (
        "email",
        _CONFIGS["sendgrid"][1],
        "https://api.sendgrid.com/v3/mail/send",
        MAIL,
    ),
    "brevo": ("email", _CONFIGS["brevo"][1], "https://api.brevo.com/v3/smtp/email", MAIL),
    "postmark": ("email", _CONFIGS["postmark"][1], "https://api.postmarkapp.com/email", MAIL),
    "resend": ("email", _CONFIGS["resend"][1], "https://api.resend.com/emails", MAIL),
    "amazon_ses": ("email", _CONFIGS["amazon_ses"][1], SES, MAIL),
    "twilio_sms": ("sms", _CONFIGS["twilio_sms"][1], TWILIO, PHONE),
    "slack_webhook": (
        "slack",
        {"webhook_url": "https://hooks.slack.example.test/own", "channel": "#default"},
        "https://hooks.slack.example.test/own",
        "#noc",
    ),
    "teams_webhook": (
        "teams",
        {"webhook_url": "https://teams.example.test/own"},
        "https://teams.example.test/own",
        None,
    ),
    "generic_webhook": (
        "webhook",
        {"url": "https://hooks.example.test/own"},
        "https://hooks.example.test/own",
        None,
    ),
    "discord_webhook": (
        "webhook",
        {"webhook_url": "https://discord.example.test/own"},
        "https://discord.example.test/own",
        None,
    ),
    "ntfy": (
        "webhook",
        {"server": "https://ntfy.example.test", "topic": "own"},
        "https://ntfy.example.test",
        "own",
    ),
    "gotify": (
        "webhook",
        {"server": "https://gotify.example.test", "token": "t"},
        "https://gotify.example.test/message",
        None,
    ),
}
#: What the rule or the action holds for each channel.
RULE: dict[str, dict[str, Any]] = {
    "email": {"to": [MAIL]},
    "sms": {"to": [PHONE]},
    "slack": {"channel": "#noc"},
    "teams": {"enabled": True},
    "webhook": {"enabled": True},
}


def test_every_type_the_dispatch_can_reach_is_here() -> None:
    """WhatsApp is no channel of a rule: only the providers page's own test uses it."""
    offered = {kind["type"]: kind["channel"] for kind in NotificationService.PROVIDER_TYPES}
    reachable = {kind for kind, channel in offered.items() if channel in _CHANNEL_MAP}
    assert set(CASES) == reachable
    assert {kind: case[0] for kind, case in CASES.items()} == {
        kind: offered[kind] for kind in reachable
    }


@pytest.fixture
def wire(monkeypatch) -> list[tuple[str, str]]:
    """Each message that would go out: the address, and everything it says."""
    sent: list[tuple[str, str]] = []

    async def _request(_method: str, url: str, **kwargs: Any) -> _Response:
        if "oauth2" in url:
            return _Response(200, {"access_token": "t", "expires_in": 3600})
        sent.append((url, repr(kwargs)))
        return _Response(200, {"id": "1", "sid": "1", "MessageId": "1"})

    class _Relay:
        def __init__(self, server: str) -> None:
            self.server = server

        def __enter__(self) -> _Relay:
            return self

        def __exit__(self, *_exc: Any) -> bool:
            return False

        def starttls(self, context: Any) -> None:
            pass

        def login(self, _user: str, _secret: str) -> None:
            pass

        def send_message(self, _msg: Any, from_addr: str, to_addrs: list[str]) -> None:
            sent.append((self.server, repr(to_addrs)))

    async def _resolved(_host: str, _port: int) -> tuple[str, ...]:
        return ("192.0.2.25",)

    monkeypatch.setattr(nt, "safe_http_request", _request)
    monkeypatch.setattr(nt, "_smtp_address", _resolved)
    monkeypatch.setattr(nt, "_open_smtp", lambda host, _a, port, _t: _Relay(f"{host}:{port}"))
    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", lambda **_kw: None)
    return sent


async def _dispatch(db: Any, kind: str, rule: dict[str, Any]) -> list[str]:
    channel, config, _address, _named = CASES[kind]
    org = uuid4()
    db.add(Organization(id=org, name="Addresses", slug="adr-" + org.hex))
    await db.flush()
    db.add(
        NotificationProviderRecord(
            organization_id=org,
            name=kind,
            channel=channel,
            provider_type=kind,
            config=config,
            is_default=True,
        )
    )
    await db.flush()
    outcomes: dict[str, str] = {}
    await dispatch_notifications(
        db, {channel: rule}, "Disk full", "nas-1", organization_id=org, outcomes=outcomes
    )
    return list(outcomes.values())


@pytest.mark.parametrize("kind", sorted(CASES))
async def test_a_message_goes_to_the_providers_own_address(db_session, wire, kind) -> None:
    channel, _config, address, named = CASES[kind]

    assert await _dispatch(db_session, kind, RULE[channel]) == ["made"]

    ((posted, said),) = wire
    assert posted == address
    assert "Disk full" in said or channel == "email"
    assert "notification provider" not in said
    if named is not None:
        assert named in said


@pytest.mark.parametrize("kind", sorted(k for k, c in CASES.items() if c[0] in RULE and c[2]))
async def test_an_address_in_the_rule_changes_nothing(db_session, wire, kind) -> None:
    """A provider carries its own headers and secrets: they never follow an address
    somebody typed into a rule."""
    channel, _config, address, _named = CASES[kind]
    typed = {"url": RULE_URL, "webhook_url": RULE_URL}

    assert await _dispatch(db_session, kind, {**RULE[channel], **typed}) == ["made"]

    ((posted, said),) = wire
    assert posted == address and RULE_URL not in said


@pytest.mark.parametrize(
    ("typed", "used"),
    [
        ("https://discord.com/api/webhooks/7/rule", True),
        ("https://canary.discord.com/api/webhooks/7/rule", True),
        ("https://discordapp.com:443/api/webhooks/7/rule", True),
        ("http://discord.com/api/webhooks/7/rule", False),
        ("https://discord.com:8443/api/webhooks/7/rule", False),
        ("https://discord.com@evil.example.test/api/webhooks/7/rule", False),
        ("https://user@discord.com/api/webhooks/7/rule", False),
        ("https://discord.com.evil.example.test/api/webhooks/7/rule", False),
        ("https://evildiscord.com/api/webhooks/7/rule", False),
        ("https://discord.com/api/webhooks/", False),
        ("https://discord.com/api/users/7", False),
        ("https://discord.com:port/api/webhooks/7/rule", False),
    ],
)
async def test_a_rule_may_name_its_own_discord_webhook(db_session, wire, typed, used) -> None:
    """The release posted there; every rule's messages landed in the provider's channel
    after it. Any other address is not taken for one."""
    rule = {"enabled": True, "url": typed}

    assert await _dispatch(db_session, "discord_webhook", rule) == ["made"]

    ((posted, _said),) = wire
    assert posted == (typed if used else CASES["discord_webhook"][2])


@pytest.mark.parametrize(
    ("typed", "topic"), [("storage", "storage"), ("a topic", "own"), ("x" * 65, "own")]
)
async def test_a_rule_may_name_a_topic_of_the_ntfy_server(db_session, wire, typed, topic) -> None:
    """The release published to the topic a rule or a caller named, on the provider's own
    server. What cannot be a topic's name means the provider's own."""
    assert await _dispatch(db_session, "ntfy", {"enabled": True, "url": typed}) == ["made"]

    ((posted, said),) = wire
    assert posted == "https://ntfy.example.test" and f'"topic": "{topic}"' in said


@pytest.mark.parametrize("asked", ["the-provider", "the-channel"])
@pytest.mark.parametrize(
    ("kind", "typed", "says"),
    [("ntfy", "ops", '"topic": "own"'), ("ntfy", MAIL, '"topic": "own"'), ("postmark", MAIL, MAIL)],
    ids=["a-word", "an-address", "mail"],
)
async def test_the_test_of_a_provider(db_session, wire, asked, kind, typed, says) -> None:
    """The word somebody typed into the test of an ntfy provider was taken for a topic: on
    the public server the test went to a stranger's, and not to the provider's own. A mail
    provider's test goes to the address that is typed."""
    channel, config, address, _named = CASES[kind]
    org = uuid4()
    db_session.add(Organization(id=org, name="Tests", slug="tst-" + org.hex))
    await db_session.flush()
    record = NotificationProviderRecord(
        organization_id=org, name=kind, channel=channel, provider_type=kind, config=config
    )
    db_session.add(record)
    await db_session.flush()
    service = NotificationService(db_session)

    if asked == "the-provider":
        result = await service.test_stored_provider(record.id, typed, organization_id=org)
    else:
        await service.load_providers_from_db(organization_id=org)
        result = await service.test_provider(nt.NotificationChannel(channel), typed)

    assert result.success is True
    ((posted, said),) = wire
    assert posted == address and says in said


def _names(monkeypatch, kind: str, answer: Any) -> None:
    """The provider's own host name is looked up with ``answer``."""
    own = {urlsplit(CASES[kind][2]).hostname, "oauth2.googleapis.com"}
    real = socket.getaddrinfo

    def _look_up(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host not in own:
            return real(host, *args, **kwargs)
        if isinstance(answer, Exception):
            raise answer
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (answer, 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _look_up)


@pytest.mark.parametrize("kind", sorted(k for k, c in CASES.items() if "://" in c[2]))
async def test_a_name_that_is_not_found_is_tried_again(db_session, monkeypatch, kind) -> None:
    """A short DNS failure was recorded as "blocked (SSRF)", which is for good: every
    message sent meanwhile was lost."""
    queued: list[Any] = []
    monkeypatch.setattr(
        retry.retry_notification_delivery, "apply_async", lambda **kw: queued.append(kw)
    )
    _names(monkeypatch, kind, socket.gaierror(-3, "Temporary failure in name resolution"))

    assert await _dispatch(db_session, kind, RULE[CASES[kind][0]]) == ["handed"]

    row = (await db_session.scalars(select(NotificationDelivery))).one()
    assert "unreachable" in row.error_message and "SSRF" not in row.error_message
    assert len(queued) == 1 and row.retry_due_at is not None


@pytest.mark.parametrize("kind", ["generic_webhook", "ntfy", "postmark", "twilio_sms"])
async def test_an_address_that_is_refused_is_refused_for_good(
    db_session, monkeypatch, kind
) -> None:
    _names(monkeypatch, kind, "127.0.0.1")

    assert await _dispatch(db_session, kind, RULE[CASES[kind][0]]) == ["refused"]

    row = (await db_session.scalars(select(NotificationDelivery))).one()
    assert "blocked (SSRF)" in row.error_message and row.retry_due_at is None


async def test_slack_without_a_channel_name_reaches_nobody_and_says_so(db_session, wire) -> None:
    """The words that stand for "its own address" never become a Slack channel."""
    assert await _dispatch(db_session, "slack_webhook", {"enabled": True}) == ["no_destination"]
    assert wire == []
