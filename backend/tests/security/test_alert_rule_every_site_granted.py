"""S10 (gate 05): a rule over sites A and B was listed,
counted in the stats and run by a manual evaluation for a caller granted A alone, while
reading or editing it needs a grant on every site it names. Each now needs every named
site, at the request's level: a manual run fires alerts and notifies, so it needs
write grants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from app.core.site_access import request_need_var
from app.db.session import CelerySessionLocal
from app.models.alert_rules import AlertRule, AlertRuleStatus
from app.schemas.alert_rules import AlertRuleListResponse, named_target
from app.services.alert_rules import AlertRuleService
from tests.services.test_threshold_rules_read_metrics import fleet  # noqa: F401

A, B = uuid4(), uuid4()
#: A site whose id begins with two zeros, so an older rule could name it as 0x and 30
#: digits, which UUID() reads through int().
C = UUID("00" + uuid4().hex[2:])


def _caller(org: UUID, levels: dict[UUID, str]):
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org,
        role="site_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(
        user=user,
        permissions=["alert:read", "alert:update"],
        accessible_site_ids=set(levels),
        site_access_levels=dict(levels),
    )


async def _rules(org: UUID) -> dict[str, UUID]:
    # An older rule spelled a site in capitals: the same site. An
    # entry that is no UUID names nothing, as the worker and the read check take it.
    # A rule without sites stores JSON null. A rule naming no site at all is reached by
    # no site-limited caller; an entry that is no text names nothing,
    # and the reply leaves it out (b5).
    named: dict[str, tuple[str, list[str | None] | None]] = {
        "A": ("site", [str(A)]),
        "A+B": ("site", [str(A), str(B).upper()]),
        "B": ("site", [str(B).upper()]),
        "A+junk": ("site", [str(A), "not-a-site"]),
        "junk": ("site", ["not-a-site"]),
        "A+null": ("site", [str(A), None]),
        "urnA": ("site", ["urn:uuid:" + str(A)]),
        "quirkC": ("site", ["0x" + C.hex[2:]]),
        "org": ("organization", None),
    }
    ids = {}
    async with CelerySessionLocal() as db:
        for name, (scope, sites) in named.items():
            rule = AlertRule(
                organization_id=org,
                name=f"s10-{name}-{uuid4().hex[:6]}",
                rule_type="threshold",
                severity="warning",
                status=AlertRuleStatus.ACTIVE,
                scope=scope,
                scope_ids=sites,
                conditions={"metric": "device.cpu_usage", "operator": ">", "value": 1000},
                created_at=datetime.now(UTC) - timedelta(days=1),
            )
            db.add(rule)
            await db.flush()
            ids[name] = rule.id
        await db.commit()
    return ids


def _names(rules, ids: dict[str, UUID]) -> set[str]:
    by_id = {v: k for k, v in ids.items()}
    return {by_id[r.id] for r in rules if r.id in by_id}


@pytest.mark.parametrize(
    ("levels", "listed"),
    [
        pytest.param({A: "read"}, {"A", "A+junk", "A+null", "urnA"}, id="granted A"),
        pytest.param(
            {A: "read", B: "write"},
            {"A", "A+B", "B", "A+junk", "A+null", "urnA"},
            id="granted A and B",
        ),
        pytest.param({B: "admin"}, {"B"}, id="granted B"),
        pytest.param({C: "read"}, {"quirkC"}, id="granted C"),
    ],
)
async def test_a_rule_is_listed_and_counted_only_with_every_site_it_names(
    fleet,  # noqa: F811
    levels,
    listed,
) -> None:
    org = fleet["org"]
    ids = await _rules(org)
    caller = _caller(org, levels)
    async with CelerySessionLocal() as db:
        rules, total = await AlertRuleService(db).list_rules(org, current_user=caller)
        stats = await AlertRuleService(db).get_stats(org, current_user=caller)
    assert _names(rules, ids) == listed
    assert total == len(rules)
    assert stats["total_rules"] == len(rules)
    # What the list endpoint answers with, every rule in it.
    AlertRuleListResponse(rules=rules, total=total)


async def test_a_site_filter_reads_the_site_however_it_is_spelled(
    fleet,  # noqa: F811
) -> None:
    """the list's and the stats' site filter still compared the
    stored strings: a rule naming B in capitals was listed, then dropped once B was
    picked as the filter."""
    org = fleet["org"]
    ids = await _rules(org)
    caller = _caller(org, {A: "read", B: "read"})
    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        rules, total = await service.list_rules(org, site_id=B, current_user=caller)
        stats = await service.get_stats(org, site_id=B, current_user=caller)
        everyone, _ = await service.list_rules(org, site_id=B)
    assert _names(rules, ids) == {"A+B", "B"}
    assert total == len(rules)
    assert stats["total_rules"] == len(rules)
    assert _names(everyone, ids) == {"A+B", "B", "org"}


async def test_every_list_reply_holds_only_text_sites(fleet) -> None:  # noqa: F811
    """an unrestricted caller's list, filtered by a
    site or not, carried an older rule's JSON null, and the reply's list[str] refused
    the whole page over it."""
    org = fleet["org"]
    ids = await _rules(org)
    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        for site_id in (None, A):
            rules, total = await service.list_rules(org, site_id=site_id)
            assert {"A+null", "urnA"} <= _names(rules, ids)
            reply = AlertRuleListResponse(rules=rules, total=total)
            (shown,) = [r for r in reply.rules if r.id == ids["A+null"]]
            assert shown.scope_ids == [str(A)]


def test_a_reply_shows_every_target_the_worker_reads() -> None:
    """a dict's keys and a number that reads as a UUID name targets
    the worker checks, and the reply showed none of them: a rule acting on sites looked
    like one with none. A null or a number that names nothing is still left out."""
    from app.schemas.alert_rules import shown_scope_ids

    number = int("1" * 32)  # UUID(str(number)) is 11111111-1111-...
    assert named_target(number) == UUID("1" * 32)
    assert shown_scope_ids([str(A), number, 7, None, True]) == [str(A), "1" * 32]
    assert shown_scope_ids({str(A): True, str(B).upper(): 1}) == [str(A), str(B).upper()]
    assert shown_scope_ids(None) is None
    assert shown_scope_ids(5) is None


_HEX = str(A).replace("-", "")

#: Spellings Python's UUID() reads (and some it does not): through its int(), a sign,
#: a space, an underscore or 0x around the digits too.
_SPELLINGS = [
    str(A),
    str(A).upper(),
    _HEX,
    "{" + str(A) + "}",
    "urn:uuid:" + str(A),
    "uuid:" + str(A),
    "URN:UUID:" + str(A),
    "{{" + str(A) + "}}",
    "-" + str(A),
    " " + str(A),
    str(A)[:-1],
    "not-a-site",
    "",
    "+" + _HEX[1:],
    " " + _HEX[1:],
    "0x" + _HEX[2:],
    _HEX[:4] + "_" + _HEX[5:],
    None,
    12,
]


@pytest.mark.parametrize("spelled", _SPELLINGS)
def test_every_reader_reads_an_entry_as_the_worker_always_has(spelled) -> None:
    """the list filters read an entry in SQL, the worker with Python's
    UUID(), and they took different entries. Rounds 6 and 7: each SQL reading dropped
    some entry the worker had watched. Now every check reads with the worker's own
    UUID(str(entry)), the list filters in Python too."""
    try:
        worker: UUID | None = UUID(str(spelled))
    except ValueError:
        worker = None
    assert named_target(spelled) == worker


async def test_a_rule_read_by_its_id_needs_a_site_it_names(fleet) -> None:  # noqa: F811
    """the single-rule check let a site-limited
    caller read or delete a rule whose entries name nothing, which the lists, the stats
    and a manual run hide."""
    from fastapi import HTTPException

    from app.api.v1.endpoints.alert_rules import _assert_rule_site_grant

    org = fleet["org"]
    ids = await _rules(org)
    for levels, expected in (
        ({A: "write"}, {"A", "A+junk", "A+null", "urnA"}),
        ({C: "write"}, {"quirkC"}),
    ):
        caller = _caller(org, levels)
        reached = set()
        async with CelerySessionLocal() as db:
            for name, rule_id in ids.items():
                rule = await db.get(AlertRule, rule_id)
                try:
                    await _assert_rule_site_grant(db, rule, caller)
                except HTTPException as exc:
                    assert exc.status_code == 404
                    continue
                reached.add(name)
        assert reached == expected, levels


async def test_a_manual_run_takes_only_rules_whose_every_site_is_granted_for_writing(
    fleet,  # noqa: F811
    monkeypatch,
) -> None:
    org = fleet["org"]
    await _rules(org)
    taken: list[str] = []
    real_take = AlertRuleService._take_rule

    async def _take(self, rule, **kwargs):
        taken.append(rule.name.split("-")[1])
        return await real_take(self, rule, **kwargs)

    monkeypatch.setattr(AlertRuleService, "_take_rule", _take)
    token = request_need_var.set("write")
    try:
        for levels, expected in (
            ({A: "write"}, ["A", "A+junk", "A+null", "urnA"]),
            ({A: "write", B: "read"}, ["A", "A+junk", "A+null", "urnA"]),
            ({A: "write", B: "write"}, ["A", "A+B", "A+junk", "A+null", "B", "urnA"]),
            ({A: "read", B: "read"}, []),
            ({C: "write"}, ["quirkC"]),
        ):
            taken.clear()
            async with CelerySessionLocal() as db:
                await AlertRuleService(db).evaluate_all_rules(
                    org, current_user=_caller(org, levels)
                )
                await db.rollback()
            assert sorted(taken) == expected, levels
    finally:
        request_need_var.reset(token)


async def test_a_rule_retargeted_while_a_manual_run_waits_is_not_run(
    fleet,  # noqa: F811
    monkeypatch,
) -> None:
    """the manual run decided on rule ids read
    before any rule's turn; a rule moved meanwhile to a site the caller may not reach
    was still run, on its new targets. Its sites are checked again as read under its
    lock."""
    org = fleet["org"]
    ids = await _rules(org)
    evaluated: list[str] = []
    real_take = AlertRuleService._take_rule

    async def _take(self, rule, **kwargs):
        if rule.id == ids["A"]:
            async with CelerySessionLocal() as other:
                moved = await other.get(AlertRule, ids["A"])
                moved.scope_ids = [str(B)]
                await other.commit()
        return await real_take(self, rule, **kwargs)

    async def _evaluate(self, rule):
        evaluated.append(rule.name.split("-")[1])
        return []

    async def _there(_self, _rule):  # these sites have no row, as deleted ones (E1436)
        return True

    monkeypatch.setattr(AlertRuleService, "_take_rule", _take)
    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _evaluate)
    monkeypatch.setattr(AlertRuleService, "_has_a_target", _there)
    token = request_need_var.set("write")
    try:
        async with CelerySessionLocal() as db:
            await AlertRuleService(db).evaluate_all_rules(
                org, current_user=_caller(org, {A: "write"})
            )
            await db.rollback()
    finally:
        request_need_var.reset(token)
    assert sorted(evaluated) == ["A+junk", "A+null", "urnA"]


async def test_a_rule_the_session_already_held_is_judged_on_its_sites_as_read(
    fleet,  # noqa: F811
) -> None:
    """the list kept a rule by the sites of the copy the session
    already held, not by the row the query read: a rule moved meanwhile from A to B was
    still listed to a caller granted A alone."""
    org = fleet["org"]
    ids = await _rules(org)
    caller = _caller(org, {A: "read"})
    async with CelerySessionLocal() as db:
        held = await db.get(AlertRule, ids["A"])
        assert held is not None and held.scope_ids == [str(A)]
        async with CelerySessionLocal() as other:
            moved = await other.get(AlertRule, ids["A"])
            moved.scope_ids = [str(B)]
            await other.commit()
        rules, total = await AlertRuleService(db).list_rules(org, site_id=A, current_user=caller)
        listed = sorted(rule.name.split("-")[1] for rule in rules)
        await db.rollback()
    assert listed == ["A+junk", "A+null", "urnA"]
    assert total == 3


async def test_a_check_binds_as_many_parameters_however_many_rules(
    fleet,  # noqa: F811
    monkeypatch,
) -> None:
    """the site checks bound one parameter per
    rule (lists of rule ids), and past the driver's 32,767 a list, the stats or a
    manual run failed outright. Each query now binds a fixed number, however many rules
    there are (the manual run's too)."""
    from sqlalchemy.dialects import postgresql

    org = fleet["org"]
    await _rules(org)
    caller = _caller(org, {A: "read", B: "read"})
    runner = _caller(org, {A: "write", B: "write"})

    async def _evaluate(self, rule):
        return []

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _evaluate)

    async def _bound() -> tuple[list[int], int]:
        counts: list[int] = []
        async with CelerySessionLocal() as db:
            real_execute, real_scalar = db.execute, db.scalar

            def _count(stmt) -> None:
                compiled = stmt.compile(
                    dialect=postgresql.dialect(), compile_kwargs={"render_postcompile": True}
                )
                counts.append(len(compiled.params))

            async def _execute(stmt, *args, **kwargs):
                _count(stmt)
                return await real_execute(stmt, *args, **kwargs)

            # The rule read again under its lock goes through scalar.
            async def _scalar(stmt, *args, **kwargs):
                _count(stmt)
                return await real_scalar(stmt, *args, **kwargs)

            db.execute = _execute  # type: ignore[method-assign]
            db.scalar = _scalar  # type: ignore[method-assign]
            service = AlertRuleService(db)
            rules, _total = await service.list_rules(org, site_id=A, current_user=caller)
            assert rules
            await service.get_stats(org, site_id=A, current_user=caller)
            await db.rollback()
            listed = len(counts)
            token = request_need_var.set("write")
            try:
                await service.evaluate_all_rules(org, current_user=runner)
            finally:
                request_need_var.reset(token)
            await db.rollback()
        # The list and the stats as a whole; the manual run's queries one by one.
        return counts[:listed], max(counts[listed:])

    before = await _bound()
    await _rules(org)
    await _rules(org)
    assert await _bound() == before
