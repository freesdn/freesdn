"""Omada 6.3's URL filter rules (lab 6.3.0.111, 2026-12-16, a site with no gateway).

6.3 keeps gateway and AP rules at ``setting/firewall/urlfilterings``, each list read paged
by its ``type`` (``gateway`` or ``ap``; without it -1001), and reads no rule by id (-1600).
A rule is made by POST there in the web UI's form (``name``, ``status``, ``policy``,
``sourceType``, ``sourceIds``, ``type``, and ``mode`` 0 with ``urls`` or 1 with
``keywords``); 6.3 answers the new id, -33006 for a name the site has, -33603 for a source
it does not hold and "Success" to another key, which it drops. It changes a rule only
whole, by PUT (PATCH -1600, a partial PUT -1001) and answers -33605 for a rule it does not
hold. FreeSDN read and wrote ``setting/firewall/urlFilter``, which 6.3 answers with -1600;
the site's own setting moved to ``setting/firewall/globalUrlFilter``."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError, OmadaNotFoundError
from app.services.adapter_staging import outcome_is_unknown
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_profile_reads_on_6_3 import SETTING, FakeProfilesController
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

HOME = f"{SETTING}/firewall/urlfilterings"
OLDER = f"{SETTING}/firewall/urlFilter"
GLOBAL = f"{SETTING}/firewall/globalUrlFilter"
LAN = "6b1cd5f99f800665adfcb9f0"
KEYS = (
    "name",
    "status",
    "policy",
    "sourceType",
    "sourceIds",
    "mode",
    "urls",
    "keywords",
    "filterMode",
    "scenarioMode",
    "categories",
    "timeRangeEnable",
    "timeRangeId",
    "type",
)


class FakeUrlFilterController(FakeProfilesController):
    """A 6.3 controller's URL filter rules, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.rules: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True
        self.keeps_other_list = False  # a PUT keeps the list it swapped away
        self.drops_delete = False  # a DELETE answered but not done
        self.vanish: str | None = None  # a rule gone between the read and the DELETE
        self.unreadable_after_delete = False
        self.no_ap_list = False
        self.deleted = 0

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if self.older and path.startswith(OLDER + "/"):
            return _ok({"id": path.rsplit("/", 1)[1], "name": "older one"})
        if self.older and path == OLDER:
            return _ok({"data": [{"id": "old-1", "name": "older"}]})
        if not self.older and path == GLOBAL:
            return _ok({"resource": 1})
        if not self.older and path == HOME:
            kind = params.get("type")
            if (kind == "ap" and self.no_ap_list) or (
                self.unreadable_after_delete and self.deleted
            ):
                return _err(*UNSUPPORTED)
            if kind not in ("gateway", "ap"):
                return _err(-1001, "Invalid request parameters.")
            rows = [copy.deepcopy(r) for r in self.rules.values() if r["type"] == kind]
            return _ok(_page(rows, params))
        if not self.older and path.startswith(HOME + "/"):
            return _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        if self.older:
            older_path = path == OLDER or path.startswith(OLDER + "/")
            return _ok(None) if older_path else _err(*UNSUPPORTED)
        if not path.startswith(HOME):
            return super().write(method, path, body)
        if method == "PATCH":
            return _err(*UNSUPPORTED)
        rid = path.rsplit("/", 1)[1] if method in ("PUT", "DELETE") else None
        if self.vanish is not None:
            self.rules.pop(self.vanish, None)
        if rid is not None and rid not in self.rules:
            return _err(-33605, "This URL Filtering rule does not exist.")
        if method == "DELETE":
            self.deleted += 1
            if not self.drops_delete:
                del self.rules[rid]  # type: ignore[arg-type]
            return _ok(None)
        if any(key not in body for key in ("name", "policy", "sourceType", "sourceIds")):
            return _err(-1001, "must not be null\nSource can not be null.\n")
        if body["sourceIds"] != [LAN]:
            return _err(-33603, "Source or Destination entry does not exist.")
        if any(r["name"] == body["name"] and r["id"] != rid for r in self.rules.values()):
            return _err(-33006, "This name already exists in this site.")
        rid = rid or f"uf-{len(self.rules) + 1}"
        row = {k: v for k, v in body.items() if k in KEYS}
        if not self.keeps:
            row["urls"] = ["example.org"]
        if self.keeps_other_list and rid in self.rules:
            for key in ("urls", "keywords"):
                if key not in row and key in self.rules[rid]:
                    row[key] = self.rules[rid][key]
        self.rules[rid] = {
            "id": rid,
            "index": len(self.rules) + 1,
            "siteId": SITE,
            "entryId": 1506353818,
            "filterMode": 0,
            "scenarioMode": 0,
            "resource": 0,
            "existKeyword": False,
            "existCategory": False,
            "existTimeSchedule": False,
            **row,
        }
        return _ok(rid if method == "POST" else None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeUrlFilterController:
    ctrl = FakeUrlFilterController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeUrlFilterController:
    ctrl = FakeUrlFilterController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _rule(**extra: Any) -> dict[str, Any]:
    return {
        "name": "no-example",
        "type": "gateway",
        "policy": 0,
        "sourceType": 0,
        "sourceIds": [LAN],
        "urls": ["example.com"],
        **extra,
    }


def _posts(fake: FakeUrlFilterController) -> list[tuple[str, str, Any]]:
    return [s for s in fake.sent if s[0] != "GET"]


async def test_a_rule_is_made_in_6_3_form_and_read_back(fake: FakeUrlFilterController) -> None:
    client = (await _adapter())._client

    made = await client.create_url_filter_rule(SITE, _rule())

    assert made == {"id": "uf-1"}
    assert fake.sent == [
        (
            "POST",
            HOME,
            {
                "status": True,
                "name": "no-example",
                "type": "gateway",
                "policy": 0,
                "sourceType": 0,
                "sourceIds": [LAN],
                "urls": ["example.com"],
                "mode": 0,
            },
        )
    ]


async def test_both_lists_are_read_each_by_its_type(fake: FakeUrlFilterController) -> None:
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.rules["ap-1"] = {"id": "ap-1", "type": "ap", "name": "ap-rule", "sourceIds": ["s1"]}

    rows = await client.list_url_filter_rules(SITE)

    assert sorted(r["id"] for r in rows) == ["ap-1", "uf-1"]
    assert (await client.get_url_filter_rule(SITE, "ap-1"))["name"] == "ap-rule"
    with pytest.raises(OmadaNotFoundError):
        await client.get_url_filter_rule(SITE, "uf-9")


@pytest.mark.parametrize("answer", ["404", "-1600"])
async def test_older_rules_are_read_whatever_the_6_3_path_answers(
    older: FakeUrlFilterController, monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    """A 404 at the new path is not remembered, so the list for access points was asked for
    there as well, and its refusal took the rules of the older path away."""
    route = older.route

    def at(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == HOME:
            return httpx.Response(404) if answer == "404" else _err(*UNSUPPORTED)
        return route(path, params)

    monkeypatch.setattr(older, "route", at)
    client = (await _adapter())._client

    assert [rule["id"] for rule in await client.list_url_filter_rules(SITE)] == ["old-1"]


async def test_keywords_are_made_with_mode_1(fake: FakeUrlFilterController) -> None:
    client = (await _adapter())._client
    rule = _rule(keywords=["casino"])
    del rule["urls"]

    await client.create_url_filter_rule(SITE, rule)

    assert fake.sent[0][2]["mode"] == 1
    assert fake.rules["uf-1"]["keywords"] == ["casino"]


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"bogus": 1}, "takes only name, .*; it named bogus"),
        ({"type": "lan"}, "names its type, gateway or ap"),
        ({"keywords": ["casino"]}, "either urls .* or keywords"),
        ({"mode": 1}, "with urls has mode 0"),
        ({"urls": []}, "urls names at least one"),
        ({"sourceIds": []}, "needs sourceIds"),
        ({"sourceIds": [LAN, 7]}, "sourceIds is a list of text"),
        ({"policy": True}, "policy is not a int"),
        ({"status": "on"}, "status is not a bool"),
        ({"name": ""}, "needs name"),
        ({"categories": {"ids": [1]}}, "takes only name, .*; it named categories"),
    ],
)
async def test_a_rule_6_3_would_refuse_or_change_is_not_sent(
    fake: FakeUrlFilterController, change: dict[str, Any], why: str
) -> None:
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_url_filter_rule(SITE, _rule(**change))

    assert _posts(fake) == []


async def test_a_rule_made_but_not_kept_is_a_failure(fake: FakeUrlFilterController) -> None:
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="made URL filter rule uf-1 but did not keep: urls"):
        await client.create_url_filter_rule(SITE, _rule())


async def test_a_change_is_sent_whole_onto_the_rule_read_fresh(
    fake: FakeUrlFilterController,
) -> None:
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.rules["uf-1"]["status"] = False
    fake.sent.clear()

    await client.update_url_filter_rule(SITE, "uf-1", {"keywords": ["casino"]})

    (method, path, body) = _posts(fake)[0]
    assert (method, path) == ("PUT", f"{HOME}/uf-1")
    assert body["status"] is False
    assert body["keywords"] == ["casino"] and body["mode"] == 1 and "urls" not in body
    assert "id" not in body and body["type"] == "gateway"
    assert fake.rules["uf-1"]["keywords"] == ["casino"]


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"type": "ap"}, "takes only name, .*; it named type"),
        ({}, "names what to change"),
        ({"mode": 1}, "with urls has mode 0"),
    ],
)
async def test_a_change_6_3_would_refuse_is_not_sent(
    fake: FakeUrlFilterController, change: dict[str, Any], why: str
) -> None:
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.sent.clear()

    with pytest.raises(OmadaApiError, match=why):
        await client.update_url_filter_rule(SITE, "uf-1", change)

    assert _posts(fake) == []


async def test_a_change_not_kept_is_a_failure(fake: FakeUrlFilterController) -> None:
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: urls"):
        await client.update_url_filter_rule(SITE, "uf-1", {"urls": ["example.net"]})


async def test_a_rule_the_controller_does_not_hold_is_not_written(
    fake: FakeUrlFilterController,
) -> None:
    client = (await _adapter())._client

    with pytest.raises(OmadaNotFoundError):
        await client.update_url_filter_rule(SITE, "uf-9", {"status": False})
    with pytest.raises(OmadaNotFoundError):
        await client.delete_url_filter_rule(SITE, "uf-9")

    assert _posts(fake) == []


async def test_a_gateway_or_ap_rule_is_deleted_at_its_6_3_home(
    fake: FakeUrlFilterController,
) -> None:
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.rules["ap-1"] = {"id": "ap-1", "type": "ap", "name": "ap-rule", "sourceIds": ["s1"]}

    await client.delete_url_filter_rule(SITE, "uf-1")
    await client.delete_url_filter_rule(SITE, "ap-1")

    assert [p for m, p, _ in _posts(fake) if m == "DELETE"] == [f"{HOME}/uf-1", f"{HOME}/ap-1"]
    assert fake.rules == {}


@pytest.mark.parametrize(("code", "name"), [(-33006, "no-example"), (-33603, None)])
async def test_a_6_3_refusal_is_a_refusal(
    fake: FakeUrlFilterController, code: int, name: str | None
) -> None:
    """A name the site has, or a source it does not hold, is refused before anything is
    made: never an unknown outcome."""
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())

    with pytest.raises(OmadaApiError) as exc:
        await client.create_url_filter_rule(
            SITE, _rule(name=name or "other", sourceIds=[LAN] if name else ["gone"])
        )

    assert exc.value.omada_error_code == code
    assert type(exc.value) is OmadaApiError


async def test_the_site_setting_is_read_at_its_6_3_home(fake: FakeUrlFilterController) -> None:
    client = (await _adapter())._client

    assert await client.get_url_filter(SITE) == {"resource": 1}


async def test_older_firmware_keeps_its_paths(older: FakeUrlFilterController) -> None:
    client = (await _adapter())._client

    assert [r["id"] for r in await client.list_url_filter_rules(SITE)] == ["old-1"]
    assert await client.get_url_filter_rule(SITE, "old-1") == {"id": "old-1", "name": "older one"}
    await client.create_url_filter_rule(SITE, {"name": "x", "policy": "block"})
    await client.update_url_filter_rule(SITE, "old-1", {"enabled": False})
    await client.delete_url_filter_rule(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, {"name": "x", "policy": "block"}),
        ("PATCH", f"{OLDER}/old-1", {"enabled": False}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]


async def test_a_delete_answered_but_not_done_is_a_failure(
    fake: FakeUrlFilterController,
) -> None:
    """6.3 answers success before a rule is gone as readily as after."""
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.drops_delete = True

    with pytest.raises(OmadaApiError, match="delete of URL filter rule uf-1 but still holds it"):
        await client.delete_url_filter_rule(SITE, "uf-1")


async def test_a_delete_whose_list_cannot_be_read_again_is_not_a_success(
    fake: FakeUrlFilterController,
) -> None:
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.unreadable_after_delete = True

    with pytest.raises(OmadaApiError, match="its list could not be read again") as raised:
        await client.delete_url_filter_rule(SITE, "uf-1")
    assert outcome_is_unknown(raised.value)  # may have been made (12-19 review)


async def test_a_rule_gone_before_its_delete_is_the_controller_s_refusal(
    fake: FakeUrlFilterController,
) -> None:
    """Held when read, gone when the DELETE reaches 6.3: its -33605 is a refusal."""
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.vanish = "uf-1"

    with pytest.raises(OmadaApiError) as exc:
        await client.delete_url_filter_rule(SITE, "uf-1")

    assert exc.value.omada_error_code == -33605
    assert [m for m, _, _ in _posts(fake)] == ["POST", "DELETE"]


async def test_a_list_swapped_away_but_kept_is_a_failure(fake: FakeUrlFilterController) -> None:
    """Keywords in place of urls: urls still held next to them is not the change asked."""
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.keeps_other_list = True

    with pytest.raises(OmadaApiError, match="did not keep: urls"):
        await client.update_url_filter_rule(SITE, "uf-1", {"keywords": ["casino"]})


@pytest.mark.parametrize(
    "stored",
    [
        {"categories": {"ids": [1]}, "mode": 2},
        {"categories": {}, "urls": ["a.example"], "keywords": ["b"]},
        {"mode": 2},
    ],
)
@pytest.mark.parametrize(
    "change", [{"status": False}, {"keywords": ["casino"]}, {"urls": ["x.example"]}]
)
async def test_a_category_rule_is_not_changed(
    fake: FakeUrlFilterController, stored: dict[str, Any], change: dict[str, Any]
) -> None:
    """No real controller has shown how 6.3 keeps a category rule; a change to its lists
    must not rewrite its mode and pass as a urls or keywords rule."""
    client = (await _adapter())._client
    await client.create_url_filter_rule(SITE, _rule())
    fake.rules["uf-1"].update(stored)
    if "urls" not in stored and "mode" in stored:
        fake.rules["uf-1"].pop("urls")
    fake.sent.clear()

    with pytest.raises(OmadaApiError, match="urls or keywords only; this one filters by category"):
        await client.update_url_filter_rule(SITE, "uf-1", change)

    assert _posts(fake) == []


async def test_an_ap_rule_needs_the_ap_list(fake: FakeUrlFilterController) -> None:
    """A rule made where it cannot be read back would be an unknown outcome."""
    client = (await _adapter())._client
    fake.no_ap_list = True

    with pytest.raises(OmadaApiError, match="serves no AP URL filter list"):
        await client.create_url_filter_rule(SITE, _rule(type="ap"))

    assert _posts(fake) == []
    await client.create_url_filter_rule(SITE, _rule())
    assert [m for m, _, _ in _posts(fake)] == ["POST"]


async def test_a_full_list_stops_only_a_rule_of_its_own_type(
    fake: FakeUrlFilterController, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.adapters.omada.client._WHOLE_LIST_ROWS", 100)
    for n in range(100):
        fake.rules[f"g{n}"] = {"id": f"g{n}", "type": "gateway", "name": f"g{n}"}
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="list holds 100 rows"):
        await client.create_url_filter_rule(SITE, _rule())
    assert _posts(fake) == []

    made = await client.create_url_filter_rule(SITE, _rule(type="ap"))
    assert fake.rules[made["id"]]["type"] == "ap"


async def test_two_rules_with_one_id_are_not_picked(fake: FakeUrlFilterController) -> None:
    client = (await _adapter())._client
    fake.rules["a"] = {"id": "x1", "type": "gateway", "name": "one"}
    fake.rules["b"] = {"id": "x1", "type": "ap", "name": "two"}

    with pytest.raises(OmadaApiError, match="holds 2 URL filter rules with id x1"):
        await client.get_url_filter_rule(SITE, "x1")
    with pytest.raises(OmadaApiError, match="holds 2 URL filter rules with id x1"):
        await client.update_url_filter_rule(SITE, "x1", {"status": False})
    with pytest.raises(OmadaApiError, match="holds 2 URL filter rules with id x1"):
        await client.delete_url_filter_rule(SITE, "x1")

    assert _posts(fake) == []
