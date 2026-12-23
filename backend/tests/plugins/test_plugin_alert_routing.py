# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
A plugin alert has to behave like every other alert.

Until 2026-08-22 it did not, and the gap was total. ``AlertSDK.create`` wrote
the row and stopped: no notification dispatched, no event published. An alert
raised by a plugin reached the alert LIST and nothing else -- no email, no
Slack, no webhook, even on an instance with all three configured. The only way
an operator learned that a plugin had found something was to go looking.

Two consequences, both verified on the live instance before this was fixed:

  * ``new-device-watch`` raising 40 unrecognised-device alerts notified nobody.
  * ``notify-hub``, the plugin whose entire job is forwarding alerts to chat,
    subscribes to ``alert.fired`` -- which only ``AlertRuleService`` published.
    So the forwarding plugin could not forward an alert raised by a plugin. The
    codebase already documents the near-miss version of this in
    ``core/events.py``: notify-hub originally subscribed to ``alert.created``,
    which nothing has ever published.

The fix routes plugin alerts through the machinery that already existed, rather
than inventing a parallel one: the plugin's own system AlertRule is a real,
operator-editable row, and its ``notification_channels`` is the same control an
operator already uses for every other rule.
"""

from __future__ import annotations

import inspect

import pytest


def _create_src() -> str:
    from app.plugins.sdk import AlertSDK

    return inspect.getsource(AlertSDK.create)


# ── delivery ────────────────────────────────────────────────────


def test_creating_an_alert_dispatches_notifications():
    """
    The defect itself. Without this an alert is a row in a table that nobody is
    told about, which for a monitoring plugin is indistinguishable from not
    having found anything.
    """
    from app.plugins.sdk import AlertSDK

    assert "self._notify(" in _create_src(), "plugin alerts do not notify again"
    assert "dispatch_notifications" in inspect.getsource(AlertSDK._notify)


def test_delivery_uses_the_operators_own_channel_config():
    """
    The channels live on the plugin's system AlertRule -- a real row an operator
    can open in Alert Rules and edit. Deliberately the same control used for
    every other rule, rather than a second notification concept that applies
    only to plugins.
    """
    from app.plugins.sdk import AlertSDK

    src = inspect.getsource(AlertSDK._notify)
    assert "notification_channels" in src


def test_no_configured_channels_means_no_delivery():
    """
    The right default for something installed at runtime: a freshly installed
    plugin does not start paging anyone until an operator says where. Silence
    here is a decision, not an oversight.
    """
    from app.plugins.sdk import AlertSDK

    src = inspect.getsource(AlertSDK._notify)
    assert "if not channels:" in src and "return" in src


def test_a_delivery_failure_does_not_undo_the_alert():
    """
    Best-effort, like the native path. An alert that is already recorded must
    not disappear because an SMTP server was down.
    """
    from app.plugins.sdk import AlertSDK

    src = inspect.getsource(AlertSDK._notify)
    assert "except Exception" in src
    assert src.index("dispatch_notifications") < src.index("except Exception")


# ── the event bus ───────────────────────────────────────────────


def test_creating_an_alert_publishes_alert_fired():
    """
    Without it, plugins cannot hear each other: the one plugin whose job is
    forwarding alerts subscribes to this event.
    """
    from app.plugins.sdk import AlertSDK

    assert "self._publish_fired(" in _create_src()
    assert '"alert.fired"' in inspect.getsource(AlertSDK._publish_fired)


def test_the_event_matches_the_native_payload_exactly():
    """
    Same event type and same keys on purpose. A subscriber must not have to
    care whether an alert came from a rule evaluation or from a plugin, and a
    separate event type would mean every existing subscriber silently ignores
    half the alerts on the system.
    """
    from app.plugins.sdk import AlertSDK
    from app.services.alert_rules import AlertRuleService

    plugin_src = inspect.getsource(AlertSDK._publish_fired)
    native_src = inspect.getsource(AlertRuleService)
    native_block = native_src.split('event_type="alert.fired"', 1)[1].split("except", 1)[0]

    for key in (
        "alert_id",
        "rule_id",
        "rule_name",
        "severity",
        "title",
        "message",
        "device_id",
        "site_id",
    ):
        assert f'"{key}"' in native_block, f"native no longer publishes {key}; update this test"
        assert f'"{key}"' in plugin_src, f"the plugin event is missing {key}"


def test_the_event_names_the_plugin_that_raised_it():
    """
    The one addition over the native payload. A subscriber forwarding to chat
    wants to say which plugin found the problem, and without it the rule name is
    the only clue.
    """
    from app.plugins.sdk import AlertSDK

    assert '"plugin_id"' in inspect.getsource(AlertSDK._publish_fired)


def test_a_publish_failure_does_not_undo_the_alert():
    from app.plugins.sdk import AlertSDK

    assert "except Exception" in inspect.getsource(AlertSDK._publish_fired)


# ── the rule an operator actually edits ─────────────────────────


def test_the_rule_is_named_for_a_human():
    """
    It used to be ``__plugin_alerts_new-device-watch``. Fine while nothing
    pointed at it; now that it IS the control for "where do this plugin's alerts
    go", it has to look like something a person is meant to open.
    """
    from app.plugins.sdk import AlertSDK

    sdk = AlertSDK.__new__(AlertSDK)
    sdk._plugin_id = "new-device-watch"
    assert sdk._rule_names()[0] == "Plugin alerts: new-device-watch"
    assert "self._rule_names()" in inspect.getsource(AlertSDK._get_or_create_plugin_rule)


def test_an_existing_rule_is_renamed_rather_than_replaced():
    """
    An operator who already configured channels against the old row keeps them.
    Creating a fresh rule instead would silently drop their configuration and
    leave an orphan behind.
    """
    from app.plugins.sdk import AlertSDK

    src = inspect.getsource(AlertSDK._get_or_create_plugin_rule)
    assert "legacy_name" in src
    assert "AlertRule.name.in_([rule_name, legacy_name])" in src


def test_the_rule_tells_the_operator_what_it_is_for():
    from app.plugins.sdk import AlertSDK

    src = inspect.getsource(AlertSDK._get_or_create_plugin_rule)
    assert "Set notification" in src, "the rule does not say what an operator should do with it"


def test_the_rule_lookup_returns_the_row_not_an_id():
    """
    ``create`` needs ``notification_channels`` off it. Returning just the id was
    what made the delivery step impossible to write without a second query.
    """
    from app.plugins.sdk import AlertSDK

    sig = inspect.signature(AlertSDK._get_or_create_plugin_rule)
    assert sig.return_annotation is not None
    src = inspect.getsource(AlertSDK._get_or_create_plugin_rule)
    assert "select(AlertRule)" in src, "the lookup selects a column, not the row"


@pytest.mark.parametrize("guard", ["AlertRule.alive()", "is_system == True"])
def test_the_rule_lookup_keeps_its_existing_guards(guard: str):
    """The rewrite must not drop what was already there."""
    from app.plugins.sdk import AlertSDK

    assert guard in inspect.getsource(AlertSDK._get_or_create_plugin_rule)


# ── deduplication ────────────────────────────────────────────────
#
# ``create`` computed a dedup fingerprint and stored it on the row, but never
# QUERIED it, so every call wrote a new alert. A plugin on a schedule therefore
# raised one fresh alert per finding per run -- port-hygiene, enabled by default
# on a daily schedule, produces four per half-duplex port per day forever -- and
# each one dispatched its own notification. Six plugins had hand-rolled an
# "is there already an open alert with this title" scan to compensate;
# hello-world, the copy-paste template every plugin author starts from, had not.
#
# These are behavioural on purpose. The tests above this line assert on the
# SOURCE of create(), which cannot tell whether the query actually dedupes.


class _DedupSession:
    """A session that answers the dedup lookup from what has been added."""

    def __init__(self) -> None:
        self.added: list = []
        self.flushed = 0

    async def execute(self, _stmt):
        from unittest.mock import MagicMock

        from sqlalchemy.sql.dml import Update

        res = MagicMock()
        if isinstance(_stmt, Update):
            # A repeat is counted by the database (R1): the UPDATE adds one to the row.
            self.added[0].occurrence_count = (self.added[0].occurrence_count or 1) + 1
            return res
        # The dedup lookup is the only query create() issues once the rule
        # lookup is stubbed out. Answer it from the rows already added.
        res.scalar_one_or_none.return_value = self.added[0] if self.added else None
        return res

    def add(self, obj) -> None:
        self.added.append(obj)

    async def flush(self) -> None:
        self.flushed += 1

    async def commit(self) -> None:  # pragma: no cover - not reached in these tests
        pass

    async def rollback(self) -> None:  # pragma: no cover
        pass


@pytest.fixture()
def dedup_sdk(monkeypatch):
    """An AlertSDK whose rule lookup, notify and publish are stubbed out."""
    from types import SimpleNamespace
    from uuid import uuid4

    from app.plugins import sdk as sdk_mod

    rule = SimpleNamespace(id=uuid4(), notification_channels=[], name="plugin:acme")

    async def _rule(self):
        return rule

    async def _noop(self, *a, **k):
        return None

    monkeypatch.setattr(sdk_mod.AlertSDK, "_get_or_create_plugin_rule", _rule)
    monkeypatch.setattr(sdk_mod.AlertSDK, "_notify", _noop)
    monkeypatch.setattr(sdk_mod.AlertSDK, "_publish_fired", _noop)

    db = _DedupSession()
    return sdk_mod.AlertSDK("acme", ["alerts.read", "alerts.write"], uuid4(), db), db


@pytest.mark.asyncio
async def test_the_same_finding_twice_is_one_alert(dedup_sdk) -> None:
    """The core regression.

    Fails before the fix with two rows added and occurrence_count still 1 --
    which is what a daily-scheduled plugin does to an operator's inbox.
    """
    sdk, db = dedup_sdk

    first = await sdk.create(title="Port 3 is half-duplex", message="m", severity="warning")
    second = await sdk.create(title="Port 3 is half-duplex", message="m", severity="warning")

    assert len(db.added) == 1, (
        f"the same finding raised twice must not create two alerts; "
        f"{len(db.added)} rows were added"
    )
    assert db.added[0].occurrence_count == 2, (
        "the repeat must bump occurrence_count so the operator can see how "
        f"often it recurred; got {db.added[0].occurrence_count}"
    )
    assert first["deduplicated"] is False
    assert second["deduplicated"] is True
    assert second["id"] == first["id"], "the caller must get the original alert back"


@pytest.mark.asyncio
async def test_a_different_finding_is_a_separate_alert(dedup_sdk) -> None:
    """Dedup must not collapse genuinely different findings.

    The fingerprint covers plugin id, title and severity, so a different title
    is a different alert.
    """
    sdk, db = dedup_sdk

    await sdk.create(title="Port 3 is half-duplex", message="m", severity="warning")
    db.added.clear()  # the fake answers from added[0]; clear to model "no match"
    await sdk.create(title="Port 9 is errored", message="m", severity="warning")

    assert len(db.added) == 1, "a distinct finding must raise its own alert"


@pytest.mark.asyncio
async def test_a_repeat_does_not_re_notify(dedup_sdk, monkeypatch) -> None:
    """The operator has already been told, and it is not resolved.

    Re-notifying on every scheduled run is the spam this fix exists to stop.
    """
    from app.plugins import sdk as sdk_mod

    sdk, db = dedup_sdk
    calls = {"n": 0}

    async def _count(self, *a, **k):
        calls["n"] += 1

    monkeypatch.setattr(sdk_mod.AlertSDK, "_notify", _count)

    await sdk.create(title="same", message="m", severity="warning")
    await sdk.create(title="same", message="m", severity="warning")

    assert calls["n"] == 1, f"a deduplicated alert must not re-notify; notified {calls['n']}x"


async def test_a_plugin_alert_names_its_plugin_as_source(dedup_sdk) -> None:
    """Lab, 2026-12-10: hello-world raised an alert whose source was empty."""
    sdk, db = dedup_sdk

    await sdk.create(title="Device offline: fw", message="m", severity="warning")

    assert db.added[0].source == "plugin:acme"
