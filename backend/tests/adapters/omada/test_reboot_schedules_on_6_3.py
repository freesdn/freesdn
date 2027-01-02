"""Omada 6.3's reboot schedules (lab 6.3.0.111, 2026-12-15, a schedule turned off with no
devices, deleted after).

6.3 serves them at ``setting/service/rebootSchedules`` and answers -1600 at
``setting/rebootSchedule``, where FreeSDN wrote. Its web UI's form is ``name``, ``status``,
``type`` (0 once, 1 repeating), ``occurrence`` and ``deviceMacs``: without ``type`` -1
"General error"; a name the site has, -33006. The create answers no id. An edit is a whole
PUT (a partial PUT -1001, a PATCH -1600). ``type`` is never read back. 6.3 answers
"Success" to ``type`` 2, to an unknown ``occurrence`` key and to a malformed MAC (both
dropped), and keeps a well-formed MAC the site does not have."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError, OmadaNotFoundError
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

SCHEDULES = f"/sites/{SITE}/setting/service/rebootSchedules"
OLDER = f"/sites/{SITE}/setting/rebootSchedule"
FORM = ("name", "status", "occurrence", "deviceMacs")
DAILY = {"timingType": 1, "hour": 3, "minute": 0, "dayOfWeek": 0, "dayOfMonth": 1}
DAILY |= {"monthOfYear": 1}
#: The one device the fake site has (``test_real_controller_semantics``).
SITE_DEVICE = "02-00-00-00-02-00"


class FakeRebootController(FakeLanController):
    """A 6.3 controller's reboot schedules, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__()
        self.older = older
        self.schedules: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True
        self.drops_devices_on_put = False
        self.works_out_next = False
        self.devices = [{"mac": SITE_DEVICE, "type": "switch"}]

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == f"/sites/{SITE}/devices":
            return _ok(copy.deepcopy(self.devices))
        if path == SCHEDULES:
            if self.older:
                return _err(*UNSUPPORTED)
            return _ok(_page([copy.deepcopy(s) for s in self.schedules.values()], params))
        return super().route(path, params)

    def _keep(self, row: dict[str, Any], body: dict[str, Any]) -> None:
        for key in FORM:
            if key == "status" and not self.keeps:
                continue
            row[key] = copy.deepcopy(body[key])

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path.startswith(OLDER):
            self.sent.append((method, path, copy.deepcopy(body)))
            return _ok(None) if self.older else _err(*UNSUPPORTED)
        if not path.startswith(SCHEDULES):
            return super().write(method, path, body)
        self.sent.append((method, path, copy.deepcopy(body)))
        if method == "PATCH":
            return _err(*UNSUPPORTED)
        if method == "DELETE":
            self.schedules.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        if "type" not in body:
            return _err(-1, "General error.")
        if any(body.get(key) is None for key in FORM):
            return _err(-1001, "must not be null\n")
        if method == "POST":
            if any(s["name"] == body["name"] for s in self.schedules.values()):
                return _err(-33006, "This name already exists in this site.")
            sid = f"rs-fake-{len(self.schedules) + 1}"
            row: dict[str, Any] = {"id": sid, "nextExecute": 0, "notInDst": True}
            row["status"] = True
            self._keep(row, body)
            self.schedules[sid] = row
            return _ok(None)
        row = self.schedules[path.rsplit("/", 1)[1]]
        self._keep(row, body)
        if self.works_out_next:
            row["nextExecute"] += 3_600_000
        if self.drops_devices_on_put:
            row["deviceMacs"] = []
        return _ok(None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeRebootController:
    ctrl = FakeRebootController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeRebootController:
    ctrl = FakeRebootController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _daily(**extra: Any) -> dict[str, Any]:
    return {"name": "nightly", "status": False, "type": 1, "occurrence": dict(DAILY), **extra}


async def test_a_create_sends_the_6_3_form_and_finds_the_schedule_by_name(fake):
    client = (await _adapter())._client

    made = await client.create_reboot_schedule(SITE, _daily())

    method, path, body = fake.sent[-1]
    assert (method, path) == ("POST", SCHEDULES)
    assert body == {**_daily(), "deviceMacs": []}
    assert made["id"] == "rs-fake-1"
    assert fake.schedules["rs-fake-1"]["status"] is False


async def test_a_key_6_3_does_not_have_is_refused_before_anything_is_sent(fake):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="it named cron, timezone"):
        await client.create_reboot_schedule(
            SITE, {"name": "n", "cron": "0 3 * * *", "timezone": "UTC"}
        )
    assert fake.sent == []


async def test_a_schedule_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: status"):
        await client.create_reboot_schedule(SITE, _daily())


async def test_an_update_sends_the_whole_schedule_by_put(fake):
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[SITE_DEVICE]))

    await client.update_reboot_schedule(
        SITE, "rs-fake-1", {"type": 1, "occurrence": {**DAILY, "hour": 4}}
    )

    method, path, body = fake.sent[-1]
    assert (method, path) == ("PUT", f"{SCHEDULES}/rs-fake-1")
    assert body["type"] == 1 and body["occurrence"]["hour"] == 4
    assert (body["name"], body["status"]) == ("nightly", False)
    assert body["deviceMacs"] == [SITE_DEVICE]
    assert fake.schedules["rs-fake-1"]["occurrence"]["hour"] == 4


async def test_an_update_without_type_is_refused_before_anything_is_sent(fake):
    """6.3 never reads ``type`` back, so FreeSDN cannot keep it for the caller."""
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily())
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match="must name type"):
        await client.update_reboot_schedule(SITE, "rs-fake-1", {"name": "renamed"})
    assert len(fake.sent) == sent


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({"name": "n", "status": False, "occurrence": DAILY}, "must name type"),
        (_daily(type=2), "not 2"),
        (_daily(type=True), "not True"),
        (_daily(status=1), "true or false"),
        (_daily(occurrence={**DAILY, "minuet": 5}), "it named minuet"),
        (_daily(occurrence={**DAILY, "hour": "3"}), "whole numbers; hour"),
        (_daily(deviceMacs=["not-a-mac"]), "AA-BB-CC-DD-EE-FF"),
        (_daily(deviceMacs=["02:00:00:00:02:00"]), "AA-BB-CC-DD-EE-FF"),
        (_daily(deviceMacs=["AA-BB-CC-00-00-01"]), "does not have: AA-BB-CC-00-00-01"),
    ],
)
async def test_a_schedule_6_3_would_take_for_something_else_is_refused_first(fake, config, why):
    """The lab answered "Success" to each of these, or kept a schedule rebooting nothing."""
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_reboot_schedule(SITE, config)
    assert fake.sent == []


async def test_a_next_run_the_controller_does_not_take_is_refused_first(fake):
    """E1815: 6.3 made the schedule by its occurrence, and FreeSDN called it a failure."""
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="Leave it out. Nothing was sent"):
        await client.create_reboot_schedule(SITE, _daily(nextExecute=1798750800000))
    assert fake.sent == []

    await client.create_reboot_schedule(SITE, _daily())
    sent = len(fake.sent)
    with pytest.raises(OmadaApiError, match="Leave it out. Nothing was sent"):
        await client.update_reboot_schedule(
            SITE, "rs-fake-1", {"type": 1, "nextExecute": 1798750800000}
        )
    assert len(fake.sent) == sent


async def test_a_next_run_sent_back_as_it_was_read_is_no_change(fake):
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily())
    read = fake.schedules["rs-fake-1"]
    fake.works_out_next = True  # another occurrence is another next run

    await client.update_reboot_schedule(
        SITE,
        "rs-fake-1",
        {"type": 1, "nextExecute": read["nextExecute"], "occurrence": {**DAILY, "hour": 4}},
    )
    assert fake.schedules["rs-fake-1"]["occurrence"]["hour"] == 4


async def test_an_update_6_3_would_take_for_something_else_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily())
    sent = len(fake.sent)

    for change, why in (
        ({"type": 2, "name": "m"}, "not 2"),
        ({"type": 1, "deviceMacs": ["AA-BB-CC-00-00-01"]}, "does not have"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_reboot_schedule(SITE, "rs-fake-1", change)
    assert len(fake.sent) == sent


async def test_a_change_of_type_alone_is_refused_as_it_cannot_be_confirmed(fake):
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily())
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match="could not be confirmed"):
        await client.update_reboot_schedule(SITE, "rs-fake-1", {"type": 0})
    assert len(fake.sent) == sent


async def test_an_update_that_lost_the_schedules_devices_is_a_failure(fake):
    """The whole schedule is compared, not only the key the change named."""
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[SITE_DEVICE]))
    fake.drops_devices_on_put = True

    with pytest.raises(OmadaApiError, match="did not keep: deviceMacs"):
        await client.update_reboot_schedule(SITE, "rs-fake-1", {"type": 1, "name": "renamed"})


async def test_turning_on_a_schedule_whose_device_left_the_site_is_refused(fake):
    """It would reboot nothing; turning it off is still taken."""
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[SITE_DEVICE]))
    fake.devices = []
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match=f"does not have: {SITE_DEVICE}"):
        await client.update_reboot_schedule(SITE, "rs-fake-1", {"type": 1, "status": True})
    assert len(fake.sent) == sent

    await client.update_reboot_schedule(SITE, "rs-fake-1", {"type": 1, "name": "off"})
    assert fake.schedules["rs-fake-1"]["name"] == "off"


async def test_a_schedule_changed_during_the_device_check_is_not_sent_back(fake, monkeypatch):
    """12-18 review (High): the schedule read before the device check was sent whole after
    it, so another operator's change made meanwhile (turning it off) was reversed."""
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[SITE_DEVICE], status=True))
    checked = client._refuse_devices_not_in_site

    async def _changed_meanwhile(site_id, macs):
        await checked(site_id, macs)
        fake.schedules["rs-fake-1"]["status"] = False  # another operator turned it off

    monkeypatch.setattr(client, "_refuse_devices_not_in_site", _changed_meanwhile)
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match="changed on the controller"):
        await client.update_reboot_schedule(SITE, "rs-fake-1", {"type": 1, "name": "renamed"})
    assert len(fake.sent) == sent
    assert fake.schedules["rs-fake-1"]["status"] is False


async def test_a_device_check_that_outlasts_its_time_sends_nothing(fake, monkeypatch):
    """12-18 review (High): a slow controller's device pages outlasted the device's write
    turn; the check now ends within half of it, and nothing is sent."""
    import asyncio

    from app.adapters.omada import client as omada_client

    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[SITE_DEVICE]))
    monkeypatch.setattr(omada_client, "_DEVICE_CHECK_SECONDS", 0.05)
    read = client._paginated_request

    async def _slow(*args, **kwargs):
        await asyncio.sleep(1)
        return await read(*args, **kwargs)

    monkeypatch.setattr(client, "_paginated_request", _slow)
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match="could not be read within"):
        await client.update_reboot_schedule(
            SITE, "rs-fake-1", {"type": 1, "name": "renamed", "status": True}
        )
    assert len(fake.sent) == sent


async def test_a_delete_goes_to_the_6_3_path(fake):
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily())

    await client.delete_reboot_schedule(SITE, "rs-fake-1")

    assert fake.sent[-1][:2] == ("DELETE", f"{SCHEDULES}/rs-fake-1")
    assert fake.schedules == {}


async def test_a_schedule_that_the_controller_does_not_have_is_not_deleted(fake):
    """E1729: 6.3 answers -1001 for it, and the page said the values were wrong."""
    client = (await _adapter())._client

    with pytest.raises(OmadaNotFoundError):
        await client.delete_reboot_schedule(SITE, "rs-fake-9")

    assert fake.sent == []


async def test_the_next_read_sees_the_change(fake):
    client = (await _adapter())._client
    assert await client.list_reboot_schedules(SITE) == []

    await client.create_reboot_schedule(SITE, _daily())

    assert [s["name"] for s in await client.list_reboot_schedules(SITE)] == ["nightly"]


async def test_a_firmware_without_the_6_3_path_gets_the_callers_body(older):
    client = (await _adapter())._client
    body = {"name": "n", "cron": "0 3 * * *"}

    await client.create_reboot_schedule(SITE, body)
    await client.update_reboot_schedule(SITE, "rs-1", {"name": "m"})
    await client.delete_reboot_schedule(SITE, "rs-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/rs-1", {"name": "m"}),
        ("DELETE", f"{OLDER}/rs-1", None),
    ]


class _PagedDevices(FakeRebootController):
    """A firmware that pages the device list (6.3 answers it in one piece)."""

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == f"/sites/{SITE}/devices":
            return _ok(copy.deepcopy(_page(self.devices, params)))
        return super().route(path, params)


def _many(count: int) -> list[dict[str, Any]]:
    return [
        {"mac": f"02-00-00-{i >> 16:02X}-{(i >> 8) & 255:02X}-{i & 255:02X}"} for i in range(count)
    ]


@pytest.fixture()
def paged(monkeypatch: pytest.MonkeyPatch) -> _PagedDevices:
    ctrl = _PagedDevices()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_a_device_past_the_4000th_of_a_paged_list_is_found(paged):
    """SORT row 116: the check read 20 pages of 200 and refused a device past them as not
    in the site."""
    paged.devices = _many(4500)
    last = paged.devices[-1]["mac"]
    client = (await _adapter())._client

    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[last]))

    assert paged.sent[-1][2]["deviceMacs"] == [last]


async def test_a_site_past_the_checks_bound_is_refused_as_such(paged):
    """A device past what the check reads is not called absent from the site."""
    from app.adapters.omada import client as omada_client

    paged.devices = _many(omada_client._DEVICE_CHECK_ROWS + 200)
    beyond = paged.devices[-1]["mac"]
    client = (await _adapter())._client

    with pytest.raises(
        OmadaApiError, match="has 10200 devices and FreeSDN read 10000 of them"
    ) as refused:
        await client.create_reboot_schedule(SITE, _daily(deviceMacs=[beyond]))
    assert "does not have" not in str(refused.value)
    assert paged.sent == []


async def test_a_site_read_whole_at_the_bound_names_the_absent_device(paged):
    """12-18 review (Medium): a site of exactly the bound, read whole, was said to have
    more devices than FreeSDN reads for a MAC it does not have."""
    from app.adapters.omada import client as omada_client

    paged.devices = _many(omada_client._DEVICE_CHECK_ROWS)
    absent = "02-FF-FF-FF-FF-FF"
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="does not have") as refused:
        await client.create_reboot_schedule(SITE, _daily(deviceMacs=[absent]))
    assert "at least" not in str(refused.value)
    assert paged.sent == []


async def test_a_schedule_read_that_outlasts_the_checks_time_sends_nothing(fake, monkeypatch):
    """12-18 recheck (High): only the device read was bounded; the schedule read again
    after it could take the PUT past the device's write turn."""
    import asyncio

    from app.adapters.omada import client as omada_client

    client = (await _adapter())._client
    # On, so its devices are read and the schedule read again after them.
    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[SITE_DEVICE], status=True))
    rows = await client._reboot_schedules_now(SITE)
    reads: list[int] = []

    async def _second_read_never_ends(site_id):
        reads.append(1)
        if len(reads) == 2:
            await asyncio.Event().wait()
        return copy.deepcopy(rows)

    async def _devices_checked(site_id, macs):
        return None

    # Only the schedule read again after the device check is slow: the reads before it
    # answer at once, so the bound runs out in that read alone.
    monkeypatch.setattr(omada_client, "_DEVICE_CHECK_SECONDS", 0.2)
    monkeypatch.setattr(client, "_reboot_schedules_now", _second_read_never_ends)
    monkeypatch.setattr(client, "_refuse_devices_not_in_site", _devices_checked)
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match="could not be read within"):
        await client.update_reboot_schedule(SITE, "rs-fake-1", {"type": 1, "name": "renamed"})
    assert len(reads) == 2
    assert len(fake.sent) == sent
    assert fake.schedules["rs-fake-1"]["name"] == "nightly"


async def test_a_schedule_with_no_device_to_read_is_read_once(fake, monkeypatch):
    """Nothing slow stands between the read and the write when no device is read, so
    the schedule is not read again (the lab recording of this write has one read)."""
    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily())
    real = client._reboot_schedules_now
    reads: list[int] = []

    async def _counted(site_id):
        reads.append(len(fake.sent))  # what was sent by then
        return await real(site_id)

    monkeypatch.setattr(client, "_reboot_schedules_now", _counted)
    sent = len(fake.sent)

    await client.update_reboot_schedule(SITE, "rs-fake-1", {"type": 1, "name": "renamed"})

    assert fake.schedules["rs-fake-1"]["name"] == "renamed"
    # One read before the PUT; the read back after it is the write's own check.
    assert [n for n in reads if n == sent] == [sent]


async def test_a_check_out_of_time_is_not_left_unknown_to_the_apply(fake, monkeypatch):
    """12-18 recheck (Medium): the refusal kept the bound's TimeoutError as its context,
    and the staged apply read that as a write whose answer was lost."""
    import asyncio

    from app.adapters.apply_context import counting_device_writes
    from app.adapters.omada import client as omada_client
    from app.services.adapter_staging import outcome_is_unknown

    client = (await _adapter())._client
    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[SITE_DEVICE]))
    monkeypatch.setattr(omada_client, "_DEVICE_CHECK_SECONDS", 0.05)
    read = client._paginated_request

    async def _slow(*args, **kwargs):
        await asyncio.sleep(1)
        return await read(*args, **kwargs)

    monkeypatch.setattr(client, "_paginated_request", _slow)

    with counting_device_writes() as ledger:
        with pytest.raises(OmadaApiError, match="could not be read within") as refused:
            await client.update_reboot_schedule(
                SITE, "rs-fake-1", {"type": 1, "name": "renamed", "status": True}
            )
    assert not ledger.took_any()
    assert not outcome_is_unknown(refused.value)


class _TenAPage(FakeRebootController):
    """A firmware that pages the device list ten rows a page, whatever it is asked for."""

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == f"/sites/{SITE}/devices":
            ten = httpx.QueryParams({"currentPage": params["currentPage"], "currentPageSize": 10})
            return _ok(copy.deepcopy(_page(self.devices, ten)))
        return super().route(path, params)


@pytest.fixture()
def ten_a_page(monkeypatch: pytest.MonkeyPatch) -> _TenAPage:
    ctrl = _TenAPage()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_a_device_past_ten_row_pages_is_found(ten_a_page, monkeypatch):
    """12-18 recheck (Medium): the page bound (the row bound over 20) ended a read of ten
    rows a page at half the row bound, and refused a device the site has past it."""
    from app.adapters.omada import client as omada_client

    monkeypatch.setattr(omada_client, "_DEVICE_CHECK_ROWS", 100)
    ten_a_page.devices = _many(80)
    later = ten_a_page.devices[60]["mac"]
    client = (await _adapter())._client

    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[later]))

    assert ten_a_page.sent[-1][2]["deviceMacs"] == [later]


class _TenAPageAlone(_TenAPage):
    """Ten rows a page, and one device read by its MAC. No lab recording of that read
    exists: an absent MAC answers an error here, and any error leaves it unconfirmed."""

    def __init__(self) -> None:
        super().__init__()
        self.answer_for: dict[str, Any] | None = None  # one answer for every MAC

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        prefix = f"/sites/{SITE}/devices/"
        if path.startswith(prefix):
            if self.answer_for is not None:
                return _ok(copy.deepcopy(self.answer_for))
            mac = path[len(prefix) :]
            for device in self.devices:
                if device["mac"] == mac:
                    return _ok(copy.deepcopy(device))
            return _err(-1, "General error.")
        return super().route(path, params)


@pytest.fixture()
def ten_alone(monkeypatch: pytest.MonkeyPatch) -> _TenAPageAlone:
    ctrl = _TenAPageAlone()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _default_budget() -> int:
    """The requests the default rate serves in the check's time: the burst, then 60 a
    minute (``OmadaApiClient``'s token bucket)."""
    from app.adapters.omada import client as omada_client

    cfg = omada_client.OmadaClientConfig(host="omada.invalid", username="u", password="p")
    burst = cfg.rate_limit_concurrent * 2
    return burst + int(cfg.rate_limit_rpm / 60 * omada_client._DEVICE_CHECK_SECONDS)


def _device_reads(ctrl: FakeRebootController) -> list[httpx.Request]:
    return [r for r in ctrl.requests if f"/sites/{SITE}/devices" in r.url.path]


async def test_the_5001st_device_of_ten_row_pages_is_reached_within_the_default_rate(
    ten_alone,
):
    """(F19)the ten-row test ran at 6,000 requests a minute. At the default 60
    (about 100 in the check's 90 s) a read bounded by rows alone needed 501 pages to
    reach device 5,001; the device past the pages read is asked for alone."""
    ten_alone.devices = _many(5_001)
    target = ten_alone.devices[5_000]["mac"]
    client = (await _adapter())._client
    before = len(ten_alone.requests)

    await client.create_reboot_schedule(SITE, _daily(deviceMacs=[target]))

    assert ten_alone.sent[-1][2]["deviceMacs"] == [target]
    assert len(ten_alone.requests) - before <= _default_budget()


async def test_a_device_neither_read_nor_confirmed_alone_is_refused_within_the_rate(
    ten_alone,
):
    ten_alone.devices = _many(5_001)
    absent = "02-FF-FF-FF-FF-FF"
    client = (await _adapter())._client
    before = len(ten_alone.requests)

    with pytest.raises(OmadaApiError, match="nor confirmed when asked for alone") as refused:
        await client.create_reboot_schedule(SITE, _daily(deviceMacs=[absent]))
    assert "has 5001 devices and FreeSDN read 500 of them" in str(refused.value)
    assert ten_alone.sent == []
    assert len(ten_alone.requests) - before <= _default_budget()


async def test_more_devices_past_the_read_than_the_lookup_bound_are_not_asked_for(
    ten_alone, monkeypatch
):
    from app.adapters.omada import client as omada_client

    monkeypatch.setattr(omada_client, "_DEVICE_CHECK_LOOKUPS", 2)
    ten_alone.devices = _many(600)
    beyond = [d["mac"] for d in ten_alone.devices[-3:]]
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="has 600 devices and FreeSDN read 500 of them"):
        await client.create_reboot_schedule(SITE, _daily(deviceMacs=beyond))
    assert not [r for r in _device_reads(ten_alone) if r.url.path.count("/devices/")]
    assert ten_alone.sent == []


async def test_an_answer_naming_another_device_confirms_nothing(ten_alone):
    ten_alone.devices = _many(600)
    ten_alone.answer_for = {"mac": ten_alone.devices[0]["mac"], "type": "switch"}
    beyond = ten_alone.devices[-1]["mac"]
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="nor confirmed when asked for alone"):
        await client.create_reboot_schedule(SITE, _daily(deviceMacs=[beyond]))
    assert ten_alone.sent == []


async def test_a_device_past_the_bound_of_ten_row_pages_is_refused_with_the_count(
    ten_a_page, monkeypatch
):
    """12-18 recheck (Medium): the refusal claimed at least the row bound when the read
    had stopped short of it; it says how many it read of how many."""
    from app.adapters.omada import client as omada_client

    monkeypatch.setattr(omada_client, "_DEVICE_CHECK_ROWS", 100)
    ten_a_page.devices = _many(120)
    beyond = ten_a_page.devices[110]["mac"]
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="has 120 devices and FreeSDN read 100 of them"):
        await client.create_reboot_schedule(SITE, _daily(deviceMacs=[beyond]))
    assert ten_a_page.sent == []
