# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A staged write's outcome is what the device answered, not the adapter's word.

The clients count each write a staged apply sends (``app/adapters/apply_context.py``,
OpenWrt's in this piece). ``apply_change`` records a write the device took part of,
or whose answer was lost, as ``reconciliation_required``, never as a refusal: an
adapter that reported a plain failure after its first write landed, a failed result
with an unsettled code, a success after a write went unanswered, an HTTPException
that wraps an unknown outcome. What the device answered is kept with the change in a
form PostgreSQL stores, and a commit of that outcome that fails is made once more.

Gate 10 rounds 5, 9, 25 and 31-35, from tests/services/test_change_groups.py, here
through ``apply_now``: one write, no change group.
"""

from __future__ import annotations

import contextlib
import json
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError

import app.core.runtime_flags as rf
from app.adapters.apply_context import count_device_write
from app.adapters.base import OUTCOME_UNKNOWN, OUTCOME_UNKNOWN_ANSWER, AdapterResult
from app.adapters.exceptions import (
    AdapterError,
    AdapterOutcomeUnknownError,
    leaves_outcome_unknown,
)
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_staging import AdapterStagingService

#: What PostgreSQL does not store, and what it is stored as.
NUL = chr(0)
LONE_HIGH = chr(0xD800)  # a lone surrogate: UTF-8 has no form for one
LONE_LOW = chr(0xDFFF)
REPLACED = chr(0xFFFD)


@pytest.fixture
def writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)


@pytest_asyncio.fixture
async def scope(db_session):
    org = Organization(name="outcome-unknown", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="unifi", host="127.0.0.1", port=443
    )
    db_session.add(ctrl)
    await db_session.commit()
    return SimpleNamespace(org=org, site=site, ctrl=ctrl)


async def _write(db_session, scope, perform: Any) -> Any:
    """One staged write made in this request; a refusal's failed result is returned, not
    raised, and an unknown outcome is raised (12-18 recheck of row 109)."""
    return await AdapterStagingService(db_session).apply_now(
        organization_id=scope.org.id,
        controller_id=scope.ctrl.id,
        site_id=scope.site.id,
        feature="test.write",
        operation="update",
        target_id="t1",
        payload={"key": "a"},
        perform=perform,
        force=True,
        actor_id=None,
        return_failed_result=True,
    )


async def _row(db_session, org_id: Any) -> AdapterPendingChange:
    return (
        await db_session.execute(
            select(AdapterPendingChange)
            .where(AdapterPendingChange.organization_id == org_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


def _fail_commits(monkeypatch: pytest.MonkeyPatch, session, armed: dict[str, int]) -> None:
    """The next ``armed["n"]`` commits on ``session`` fail, once ``armed`` is set."""
    real = session.commit

    async def _commit() -> None:
        if armed.get("n"):
            armed["n"] -= 1
            raise OperationalError("COMMIT", {}, ConnectionResetError("database went away"))
        await real()

    monkeypatch.setattr(session, "commit", _commit)


# ── the chokepoint believes what the device answered ──────────────


async def _device_took_a_write() -> None:
    async def _saved() -> dict[str, str]:
        return {"result": "saved"}

    await count_device_write(_saved())


@pytest.mark.parametrize("how", ["answered", "raised"])
async def test_a_write_the_device_took_part_of_is_never_recorded_as_refused(
    db_session, scope, writable, how
) -> None:
    """The adapter made its first write, then its second was refused and it said
    "failed": the device has part of the change, so the row is unresolved."""
    org_id = scope.org.id

    async def _two_steps() -> AdapterResult:
        await _device_took_a_write()
        if how == "raised":
            raise AdapterError("the apply step said no", adapter_id="test")
        return AdapterResult.fail("the apply step said no")

    if how == "raised":
        with pytest.raises(AdapterError):
            await _write(db_session, scope, _two_steps)
    else:
        with pytest.raises(AdapterOutcomeUnknownError, match="the apply step said no"):
            await _write(db_session, scope, _two_steps)

    assert (await _row(db_session, org_id)).status == "reconciliation_required"


async def test_a_write_the_device_took_nothing_of_is_refused(db_session, scope, writable) -> None:
    org_id = scope.org.id

    async def _refused() -> AdapterResult:
        return AdapterResult.fail("the device said no")

    assert (await _write(db_session, scope, _refused)).success is False

    row = await _row(db_session, org_id)
    assert row.status == "failed"
    assert row.failure_reason == "the device said no"


async def test_a_firewall_saved_and_not_loaded_is_unresolved(db_session, scope, writable) -> None:
    """An unsettled code is no refusal, and the answer is kept with the change under
    its own key, apart from an applied answer."""
    org_id = scope.org.id

    async def _saved_not_loaded() -> AdapterResult:
        return AdapterResult.fail("saved; fw4 did not load it", error_code="FIREWALL_NOT_LOADED")

    with pytest.raises(AdapterOutcomeUnknownError, match="fw4 did not load it"):
        await _write(db_session, scope, _saved_not_loaded)

    row = await _row(db_session, org_id)
    assert row.status == "reconciliation_required"
    kept = row.applied_response[OUTCOME_UNKNOWN_ANSWER]
    assert (kept["success"], kept["error_code"], kept["data"]) == (
        False,
        "FIREWALL_NOT_LOADED",
        None,
    )
    assert "error" not in kept and "message" not in kept


#: A WireGuard public key with a segment a credential check reads as a login:
#: kept, as the live-read cache keeps it.
PUBLIC_KEY = "ab/pw/CDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklm="


async def test_a_kept_answer_hides_what_may_be_a_secret(db_session, scope, writable) -> None:
    """the failed answer kept with an unresolved change was
    stored as it came, and a device's answer can quote its own text (a MikroTik error
    per item, an OPNsense body). The ids stay; a secret's value, and a text that may
    hold a credential, are hidden."""
    org_id = scope.org.id

    async def _partly() -> AdapterResult:
        return AdapterResult(
            success=False,
            error="saved; fw4 did not load it",
            error_code="FIREWALL_NOT_LOADED",
            data={
                "uuid": "u1",
                "section": "fsdn_dhcp_vlan40",
                "public_key": PUBLIC_KEY,
                "private_key": "kZ1secret",
                "detail": "GET https://admin:hunter2@192.0.2.1/api failed",
                "items": {"*1A": "refused: Authorization: Bearer tok3n was rejected"},
                "url": "https://admin:hunter2@192.0.2.1/api",
                "note": "input does not match any value of interface",
                "rows": ["*1A", "*1B"],
            },
        )

    with pytest.raises(AdapterOutcomeUnknownError):
        await _write(db_session, scope, _partly)

    kept = (await _row(db_session, org_id)).applied_response[OUTCOME_UNKNOWN_ANSWER]
    assert kept["data"] == {
        "uuid": "u1",
        "section": "fsdn_dhcp_vlan40",
        "public_key": PUBLIC_KEY,
        "private_key": "***",
        "detail": "***",
        "items": {"*1A": "***"},
        "url": "***",
        "note": "***",  # a device's text, no id: not kept
        "rows": ["*1A", "*1B"],  # RouterOS row ids
    }
    assert "error" not in kept and "message" not in kept
    for secret in ("hunter2", "kZ1secret", "tok3n"):
        assert secret not in json.dumps(kept)


# ── a client failure after the write left is not a refusal ─────────


async def test_an_openwrt_write_whose_reply_broke_the_decoder_is_unresolved(
    db_session, scope, writable
) -> None:
    """The write left; its reply broke the decoder, and the adapter reports a plain
    failure. The ledger counted the write as lost: the change is unresolved."""
    from unittest.mock import AsyncMock

    from app.adapters.openwrt.client import OpenWRTClient

    org_id = scope.org.id
    owrt = OpenWRTClient(host="192.0.2.1", username="root", password="x", port=80)
    owrt._ensure_session = AsyncMock()  # type: ignore[method-assign]
    deep = "[" * 100_000 + "]" * 100_000  # deeper than the JSON decoder goes
    owrt._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, text=deep)),
    )

    async def _push() -> AdapterResult:
        try:
            await owrt.call("uci", "set", {"config": "network"})
        except Exception as exc:  # an adapter's catch-all
            return AdapterResult.fail(f"push failed ({type(exc).__name__})")
        return AdapterResult.ok()

    try:
        with pytest.raises(AdapterOutcomeUnknownError):
            await _write(db_session, scope, _push)
    finally:
        await owrt._client.aclose()

    assert (await _row(db_session, org_id)).status == "reconciliation_required"


async def test_an_applier_that_wraps_an_unknown_outcome_is_unresolved(
    db_session, scope, writable
) -> None:
    """The applier turned an outcome it could not tell (an OPNsense load whose answer
    was lost) into an HTTPException: that is no refusal."""
    org_id = scope.org.id

    async def _wrapped() -> AdapterResult:
        try:
            raise AdapterOutcomeUnknownError("the load's answer was lost")
        except AdapterOutcomeUnknownError as exc:
            raise HTTPException(502, detail="the load's outcome is unknown") from exc

    with pytest.raises(HTTPException):
        await _write(db_session, scope, _wrapped)

    row = await _row(db_session, org_id)
    assert row.status == "reconciliation_required"
    assert row.failure_reason.startswith("the load's outcome is unknown The outcome is UNKNOWN")


async def test_a_success_after_a_write_went_unanswered_is_an_unknown_outcome(
    db_session, scope, writable
) -> None:
    """an adapter that lost a write's answer and carried on
    (OpenWrt's network reload that timed out returns "skipped") reported success, and it
    was recorded applied. The ledger counted the lost write: the outcome is unknown."""
    org_id = scope.org.id

    async def _no_answer() -> None:
        raise httpx.ReadTimeout("no answer")

    async def _reload_lost() -> AdapterResult:
        try:
            await count_device_write(_no_answer())
        except httpx.ReadTimeout:
            pass  # carried on, as the reload helper does
        return AdapterResult.ok({"id": "obj"})

    with pytest.raises(HTTPException):
        await _write(db_session, scope, _reload_lost)

    row = await _row(db_session, org_id)
    assert row.status == "reconciliation_required"
    # The answer is kept: the id it names is on the device.
    assert row.applied_response[OUTCOME_UNKNOWN_ANSWER]["data"] == {"id": "obj"}


async def test_an_appliers_own_answer_keeps_its_results_per_rule(
    db_session, scope, writable
) -> None:
    """a bulk firewall change answers with its own dict
    (per-rule results under ``details``); after a lost write only success, error_code and
    data were kept, so nothing said which rules were made. Its fields are kept, its
    words are not."""
    org_id = scope.org.id

    async def _no_answer() -> None:
        raise httpx.ReadTimeout("no answer")

    async def _bulk_with_a_lost_write() -> dict[str, Any]:
        with contextlib.suppress(httpx.ReadTimeout):
            await count_device_write(_no_answer())
        return {
            "gateway_id": "gw-1",
            "action": "enable",
            "total": 2,
            "succeeded": 1,
            "failed": 1,
            "details": {
                "success": ["r-1"],
                "failed": [{"rule_id": "r-2", "error": "rule r-2 is locked by admin"}],
            },
            "applied": False,
            "apply_error": "apply_failed",
            "message": "1 of 2 rules changed on 192.0.2.1",
        }

    with pytest.raises(HTTPException):
        await _write(db_session, scope, _bulk_with_a_lost_write)

    row = await _row(db_session, org_id)
    assert row.status == "reconciliation_required"
    assert row.applied_response[OUTCOME_UNKNOWN_ANSWER] == {
        "gateway_id": "gw-1",
        "action": "enable",
        "total": 2,
        "succeeded": 1,
        "failed": 1,
        "details": {"success": ["r-1"], "failed": [{"rule_id": "r-2", "error": "***"}]},
        "applied": False,
        "apply_error": "apply_failed",
    }


async def test_a_turn_not_given_back_after_an_acknowledged_write_keeps_it_applied(
    db_session, scope, writable, monkeypatch
) -> None:
    """The write was acknowledged; then giving the device's turn back failed. That
    bookkeeping says nothing about the device: the change is applied."""
    import app.core.device_slot as device_slot

    org_id = scope.org.id
    real_turn = device_slot.acquire_write_turn

    async def _turn(*args: Any, **kwargs: Any) -> Any:
        turn = await real_turn(*args, **kwargs)
        real_release = turn.release

        async def _release() -> None:
            await real_release()
            raise RuntimeError("the slot store went away")

        turn.release = _release
        return turn

    monkeypatch.setattr(device_slot, "acquire_write_turn", _turn)

    async def _accepted() -> AdapterResult:
        return AdapterResult.ok({"id": "obj"})

    assert (await _write(db_session, scope, _accepted)).success is True
    assert (await _row(db_session, org_id)).status == "applied"


# ── what the device answered is kept (rounds 31-35) ──────────────────────────


async def test_an_unknown_outcome_whose_commit_failed_is_recorded_with_its_answer(
    db_session, scope, writable, monkeypatch
) -> None:
    """the commit recording an unknown outcome failed
    once; the row was left ``applying``, without the answer that names what the device
    made. A second commit records the outcome with its answer, and the first error is
    raised."""
    org_id = scope.org.id
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)

    async def _saved_not_applied() -> AdapterResult:
        armed["n"] = 1  # the commit after the device's answer fails
        failed = AdapterResult.fail("saved, then applying it failed", error_code=OUTCOME_UNKNOWN)
        failed.data = {"result": "saved", "uuid": "inst-a"}
        return failed

    with pytest.raises(OperationalError):
        await _write(db_session, scope, _saved_not_applied)
    assert armed["n"] == 0, "the commit after the answer was the one that failed"

    row = await _row(db_session, org_id)
    assert row.status == "reconciliation_required"
    assert row.applied_response[OUTCOME_UNKNOWN_ANSWER]["data"]["uuid"] == "inst-a"


async def test_a_wrapped_unknown_outcome_whose_commit_failed_is_recorded(
    db_session, scope, writable, monkeypatch
) -> None:
    """Gate 10, tracked Medium: an applier's HTTPException wrapping an unknown outcome
    had no second commit; the row stayed ``applying`` when its commit failed. It is
    recorded as any other unknown outcome, and the commit's error is raised."""
    org_id = scope.org.id
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)

    async def _wrapped() -> AdapterResult:
        armed["n"] = 1  # the commit recording the outcome fails
        try:
            raise AdapterOutcomeUnknownError("the load's answer was lost")
        except AdapterOutcomeUnknownError as exc:
            raise HTTPException(502, detail="the load's outcome is unknown") from exc

    with pytest.raises(OperationalError):
        await _write(db_session, scope, _wrapped)
    assert armed["n"] == 0, "the commit recording the outcome was the one that failed"

    row = await _row(db_session, org_id)
    assert row.status == "reconciliation_required"
    assert row.failure_reason.startswith("the load's outcome is unknown The outcome is UNKNOWN")


@pytest.mark.parametrize("wrapped", [False, True], ids=["raw", "applier"])
async def test_a_lost_answer_whose_commit_failed_is_still_answered_as_one(
    db_session, scope, writable, monkeypatch, wrapped
) -> None:
    """12-18 a write timeout (raw, or under an applier's HTTPException) was
    marked only once its outcome was committed. When that commit failed, the database
    error was raised over an unmarked timeout and the API answered a plain 500. It is
    marked first, and the second commit still records it."""
    org_id = scope.org.id
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)

    async def _no_answer() -> None:
        raise httpx.ReadTimeout("no answer")

    async def _lost() -> AdapterResult:
        armed["n"] = 1  # the commit recording the outcome fails
        if not wrapped:
            await count_device_write(_no_answer())
        try:
            await count_device_write(_no_answer())
        except httpx.ReadTimeout as exc:
            raise HTTPException(502, detail="the push got no answer") from exc
        raise AssertionError("the write above raises")

    with pytest.raises(OperationalError) as raised:
        await _write(db_session, scope, _lost)
    assert armed["n"] == 0, "the commit recording the outcome was the one that failed"

    assert leaves_outcome_unknown(raised.value)
    assert (await _row(db_session, org_id)).status == "reconciliation_required"


@pytest.mark.parametrize("moved_to", ["reconciliation_required", "discarded"])
async def test_an_unknown_outcome_keeps_its_answer_when_the_row_moved_before_the_retry(
    db_session, scope, writable, monkeypatch, moved_to
) -> None:
    """the commit recording an unknown outcome failed,
    and before its retry the sweep marked the row unresolved (or an operator discarded
    it). The row's decision stands, and the answer is kept with it."""
    org_id = scope.org.id
    armed: dict[str, int] = {}
    _fail_commits(monkeypatch, db_session, armed)
    real_rollback = db_session.rollback

    async def _rollback() -> None:
        await real_rollback()
        if armed.pop("move", 0):
            # Between the failed commit and its retry, the row is settled elsewhere.
            await db_session.execute(
                update(AdapterPendingChange)
                .where(
                    AdapterPendingChange.organization_id == org_id,
                    AdapterPendingChange.status == "applying",
                )
                .values(status=moved_to, failure_reason="settled before the retry")
                .execution_options(synchronize_session=False)
            )
            await db_session.commit()

    monkeypatch.setattr(db_session, "rollback", _rollback)

    async def _saved_not_applied() -> AdapterResult:
        armed["n"] = 1  # the commit after the device's answer fails
        armed["move"] = 1  # and the row moves on before the retry
        failed = AdapterResult.fail("saved, then applying it failed", error_code=OUTCOME_UNKNOWN)
        failed.data = {"result": "saved", "uuid": "inst-a"}
        return failed

    with pytest.raises(OperationalError):
        await _write(db_session, scope, _saved_not_applied)
    assert armed == {"n": 0}, "the commit after the answer failed, and the row moved"

    row = await _row(db_session, org_id)
    assert (row.status, row.failure_reason) == (moved_to, "settled before the retry")
    assert row.applied_response[OUTCOME_UNKNOWN_ANSWER]["data"]["uuid"] == "inst-a"


async def test_an_answer_postgresql_refuses_is_kept_as_it_can_be_stored(
    db_session, scope, writable
) -> None:
    """an answer carrying a NUL was taken by JSON and
    refused by JSONB, so the commit failed and the id was lost. What PostgreSQL refuses
    is replaced; the id is kept."""
    org_id = scope.org.id

    async def _saved_with_an_unstorable_answer() -> AdapterResult:
        failed = AdapterResult.fail(
            "saved, then applying it failed" + NUL, error_code=OUTCOME_UNKNOWN
        )
        failed.data = {
            "result": "saved",
            "uuid": "inst-a",
            "message": NUL + " " + LONE_HIGH,
            "ratio": float("nan"),
            "key" + NUL: [float("inf"), LONE_LOW],
        }
        return failed

    with pytest.raises(AdapterOutcomeUnknownError):
        await _write(db_session, scope, _saved_with_an_unstorable_answer)

    row = await _row(db_session, org_id)
    assert row.status == "reconciliation_required"
    kept = row.applied_response[OUTCOME_UNKNOWN_ANSWER]
    assert kept["data"]["uuid"] == "inst-a"
    # Text that is no id is not kept; what is kept, PostgreSQL stores.
    assert kept["data"]["message"] == "***"
    assert kept["data"]["ratio"] == "nan"
    assert kept["data"]["key" + REPLACED] == ["inf", "***"]
    assert "error" not in kept


async def test_a_refusal_postgresql_could_not_store_is_recorded(
    db_session, scope, writable
) -> None:
    """The device's reason for a refusal is kept as it says it, without what PostgreSQL's
    text refuses: the refusal is recorded, not lost with its commit."""
    org_id = scope.org.id

    async def _refusing_with_a_nul() -> AdapterResult:
        return AdapterResult.fail("Alias" + NUL + " in use " + LONE_HIGH)

    assert (await _write(db_session, scope, _refusing_with_a_nul)).success is False

    row = await _row(db_session, org_id)
    assert row.status == "failed"
    assert "Alias" + REPLACED + " in use " + REPLACED in row.failure_reason


@pytest.mark.parametrize(
    ("value", "stored"),
    [
        pytest.param(
            {"a" + NUL: "b" + NUL}, {"a" + REPLACED: "b" + REPLACED}, id="NUL in a key and a value"
        ),
        pytest.param(
            {"s": LONE_HIGH + "x" + LONE_LOW},
            {"s": REPLACED + "x" + REPLACED},
            id="lone surrogates",
        ),
        pytest.param({"n": [float("nan"), float("-inf")]}, {"n": ["nan", "-inf"]}, id="NaN"),
        pytest.param(
            {"ok": "caf" + chr(0xE9) + " " + chr(0x1F600), "n": 1.5}, None, id="nothing to replace"
        ),
    ],
)
def test_a_kept_answer_is_what_postgresql_stores(value, stored) -> None:
    from app.services.adapter_staging import _jsonable_applied_response

    kept = _jsonable_applied_response(value)
    assert kept == (value if stored is None else stored)
    json.dumps(kept, allow_nan=False).encode("utf-8")  # what JSONB takes


def test_a_member_s_reason_is_what_postgresql_stores() -> None:
    """a member's reason carries the device's text, and
    the tunnel, reconciliation and distribution records store it past the staging row."""
    from app.services.adapter_staging import MemberOutcome

    member = MemberOutcome("gw", None, "failed", reason="Alias" + NUL + " in use " + LONE_HIGH)

    assert member.reason == "Alias" + REPLACED + " in use " + REPLACED
    assert MemberOutcome("gw", None, "applied").reason is None


# ── SORT row 109: the API answers an unresolved write as one ────────────────


async def _raised_by(db_session, scope, perform: Any) -> BaseException:
    with pytest.raises(BaseException) as raised:
        await AdapterStagingService(db_session).apply_now(
            organization_id=scope.org.id,
            controller_id=scope.ctrl.id,
            site_id=scope.site.id,
            feature="test.write",
            operation="update",
            target_id="t1",
            payload={"key": "a"},
            perform=perform,
            force=True,
            actor_id=None,
        )
    return raised.value


@pytest.mark.parametrize("how", ["answered", "raised", "timed out"])
async def test_the_api_is_told_a_write_it_may_have_made(db_session, scope, writable, how) -> None:
    """Recorded reconciliation_required, the write was answered as its plain error (502,
    or 504 for a timeout); it now carries the unknown outcome to the API's answer."""

    async def _part_then_stop() -> AdapterResult:
        await _device_took_a_write()
        if how == "raised":
            raise AdapterError("the apply step said no", adapter_id="test")
        if how == "timed out":
            raise httpx.ReadTimeout("the answer never came")
        return AdapterResult.fail("the apply step said no")

    exc = await _raised_by(db_session, scope, _part_then_stop)

    assert (await _row(db_session, scope.org.id)).status == "reconciliation_required"
    assert leaves_outcome_unknown(exc)
    if how == "answered":
        assert isinstance(exc, AdapterOutcomeUnknownError)
        assert str(exc) == "the apply step said no"


async def test_a_refused_write_is_not_answered_as_one_it_may_have_made(
    db_session, scope, writable
) -> None:
    async def _refused() -> AdapterResult:
        return AdapterResult.fail("the device said no")

    exc = await _raised_by(db_session, scope, _refused)

    assert (await _row(db_session, scope.org.id)).status == "failed"
    assert isinstance(exc, AdapterError) and not leaves_outcome_unknown(exc)


async def test_a_caller_that_takes_failed_results_back_is_told_of_an_unknown_one(
    db_session, scope, writable
) -> None:
    """12-18 recheck: with return_failed_result the unknown outcome came back as a failed
    result, which the VLAN route reported as "not created" and the gateway as a plain
    failure. A refusal still comes back."""

    async def _part_then_no() -> AdapterResult:
        await _device_took_a_write()
        return AdapterResult.fail("the apply step said no")

    with pytest.raises(AdapterOutcomeUnknownError, match="the apply step said no"):
        await _write(db_session, scope, _part_then_no)

    assert (await _row(db_session, scope.org.id)).status == "reconciliation_required"


@pytest.mark.parametrize("how", ["lost", "refused"])
async def test_a_staged_change_applied_from_its_page_is_answered_as_unknown(
    db_session, scope, writable, how
) -> None:
    """12-18 recheck: the pending-changes page applies a staged change through
    apply_change, which recorded a lost answer as unresolved and raised a plain 502."""
    svc = AdapterStagingService(db_session)
    staged = await svc.stage_change(
        organization_id=scope.org.id,
        controller_id=scope.ctrl.id,
        site_id=scope.site.id,
        feature="test.write",
        operation="update",
        payload={"key": "a"},
    )

    async def _no_answer() -> None:
        raise httpx.ReadTimeout("no answer")

    async def _applier(change: Any) -> dict[str, Any]:
        if how == "refused":
            raise AdapterError("the device said no", adapter_id="test")
        await count_device_write(_no_answer())
        return {}

    with pytest.raises(HTTPException) as raised:
        await svc.apply_change(staged.id, force=True, applier=_applier)

    row = await _row(db_session, scope.org.id)
    if how == "lost":
        assert row.status == "reconciliation_required"
        assert leaves_outcome_unknown(raised.value)
    else:
        assert row.status == "failed"
        assert not leaves_outcome_unknown(raised.value)
