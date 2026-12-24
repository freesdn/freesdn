# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A privacy mask, line or intrusion area the camera does not have is refused (E166).

A Hikvision camera has a fixed set of each. One it did not list was skipped, the rest was
written back and success answered: the operator drew a new privacy mask, saw it saved and
the area stayed in view. The write is refused whole now, before anything is sent, and the
answer names the id.

E1066: new points of an area without any were written beside its empty list.
E1073: points could not be cleared, a mask with three was left out of the write, a schedule
day the recorder does not list was skipped, and a field nobody named got the API's default.
E1087: a line with one point and an area with two were left out of the write as well.
E1091: the API described defaults for what a save leaves out, where the camera keeps it.
E1095: a line's direction that is not sent was left out of the write, too.
E1097: the undo of a save was refused when the camera had held too few points.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4
from xml.etree import ElementTree as ET

import httpx
import pytest
import pytest_asyncio
from fastapi import HTTPException

import app.core.runtime_flags as rf
from app.adapters.hikvision.adapter import HikvisionAdapter
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Organization, Site, User
from app.modules.cameras import api, schemas
from app.modules.cameras.models import Camera

NS = 'version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema"'
MASKS = (
    f"<PrivacyMask {NS}><id>1</id><enabled>false</enabled><PrivacyMaskRegionList>"
    "<PrivacyMaskRegion><id>1</id><enabled>false</enabled><RegionCoordinatesList/>"
    "</PrivacyMaskRegion><PrivacyMaskRegion><id>2</id><enabled>false</enabled>"
    "<RegionCoordinatesList/></PrivacyMaskRegion></PrivacyMaskRegionList></PrivacyMask>"
)
LINES = (
    f"<LineDetection {NS}><id>1</id><enabled>false</enabled><LineItemList><LineItem>"
    "<id>1</id><enabled>false</enabled><sensitivityLevel>50</sensitivityLevel>"
    "<directionSensitivity>both</directionSensitivity><CoordinatesList/></LineItem>"
    "</LineItemList></LineDetection>"
)
AREAS = (
    f"<FieldDetection {NS}><id>1</id><enabled>false</enabled><FieldDetectionRegionList>"
    "<FieldDetectionRegion><id>1</id><enabled>false</enabled>"
    "<sensitivityLevel>50</sensitivityLevel><timeThreshold>0</timeThreshold>"
    "<RegionCoordinatesList/></FieldDetectionRegion></FieldDetectionRegionList>"
    "</FieldDetection>"
)
SQUARE = [{"x": 0, "y": 0}, {"x": 500, "y": 0}, {"x": 500, "y": 500}, {"x": 0, "y": 500}]
CASES = [
    pytest.param(
        MASKS, "set_privacy_masks", schemas.PrivacyMaskUpdateRequest, "regions", id="mask"
    ),
    pytest.param(LINES, "set_line_crossing", schemas.LineCrossingUpdateRequest, "rules", id="line"),
    pytest.param(
        AREAS,
        "set_intrusion_detection",
        schemas.IntrusionDetectionUpdateRequest,
        "rules",
        id="area",
    ),
]


class _Page:
    """Saves through the endpoint, to a camera that answers every read with one document.

    With ``loses_an_answer`` the camera takes the first write, and its answer is lost."""

    def __init__(self, db: Any, camera: Any, user: CurrentUser, patch: Any) -> None:
        self.db, self.camera, self.user, self.patch = db, camera, user, patch
        self.sent: list[str] = []
        self.loses_an_answer = False

    async def save(self, document: str, endpoint: str, body: Any) -> None:
        def answer(request: httpx.Request) -> httpx.Response:
            if request.method == "PUT":
                self.sent.append(request.content.decode())
                if self.loses_an_answer and len(self.sent) == 1:
                    raise httpx.ReadTimeout("no answer", request=request)
                return httpx.Response(200, text="")
            taken = self.loses_an_answer and self.sent
            return httpx.Response(200, text=self.sent[0] if taken else document)

        adapter = HikvisionAdapter(host="192.0.2.66", username="u", password="p", port=80)
        adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
        adapter._connected = True
        self.patch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
        service = SimpleNamespace(get_camera=AsyncMock(return_value=self.camera))
        await getattr(api, endpoint)(self.camera.id, body, self.user, service, self.db)


@pytest_asyncio.fixture
async def page(db_session, monkeypatch: pytest.MonkeyPatch) -> _Page:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    org = Organization(name="masks", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    # A stored row as well: the routes look up the camera's grant by it.
    row = Camera(
        organization_id=org.id, site_id=site.id, name="gate", ip_address="192.0.2.66", port=554
    )
    db_session.add(row)
    await db_session.commit()
    camera = SimpleNamespace(
        id=row.id,
        organization_id=org.id,
        site_id=site.id,
        name="gate",
        ip_address="192.0.2.66",
        nvr_id=None,
    )
    user = User(
        id=uuid4(),
        email="admin@example.com",
        username="admin",
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    principal = CurrentUser(user=user, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"]))
    return _Page(db_session, camera, principal, monkeypatch)


@pytest.mark.parametrize(("document", "endpoint", "model", "field"), CASES)
async def test_an_id_the_camera_does_not_have_is_refused_before_anything_is_sent(
    page: _Page, document: str, endpoint: str, model: Any, field: str
) -> None:
    """Fails on the old write: the document went out without the new mask, and the page
    said it was saved."""
    entries = [
        {"id": 1, "enabled": True, "coordinates": SQUARE},
        {"id": 7, "enabled": True, "coordinates": SQUARE},
    ]

    with pytest.raises(HTTPException) as refused:
        await page.save(document, endpoint, model(enabled=True, **{field: entries}))

    assert refused.value.status_code == 400
    assert " 7 " in refused.value.detail and "Nothing was changed" in refused.value.detail
    assert page.sent == []  # nor a rollback write


@pytest.mark.parametrize(("document", "endpoint", "model", "field"), CASES)
async def test_the_ones_it_has_are_written(
    page: _Page, document: str, endpoint: str, model: Any, field: str
) -> None:
    entries = [{"id": 1, "enabled": True, "coordinates": SQUARE}]

    await page.save(document, endpoint, model(enabled=True, **{field: entries}))

    (written,) = page.sent
    assert written.count("<enabled>true</enabled>") == 2  # the feature and its first entry
    assert "positionX" in written


# -- E1066, E1073 -------------------------------------------------------------------------

POINTS = "".join(
    f"<{{tag}}><positionX>{x}</positionX><positionY>{y}</positionY></{{tag}}>"
    for x, y in ((100, 100), (200, 100), (200, 200), (100, 200))
)
AREA_POINTS = POINTS.format(tag="RegionCoordinates")
LINE_POINTS = AREA_POINTS.replace("RegionCoordinates", "Coordinates")


def _drawn(document: str) -> str:
    """The document of a camera whose entries have points, and no setting at a default."""
    for empty, points in (
        ("<RegionCoordinatesList/>", AREA_POINTS),
        ("<CoordinatesList/>", LINE_POINTS),
    ):
        tag = empty.strip("</>")
        document = document.replace(empty, f"<{tag}>{points}</{tag}>")
    return (
        document.replace(">50</sensitivityLevel>", ">80</sensitivityLevel>")
        .replace(">0</timeThreshold>", ">5</timeThreshold>")
        .replace(">both</directionSensitivity>", ">A-B</directionSensitivity>")
    )


def _entry(document: str) -> ET.Element:
    """The first mask, line or area of a document."""
    kinds = ("PrivacyMaskRegion", "LineItem", "FieldDetectionRegion")
    return next(e for e in ET.fromstring(document).iter() if e.tag.split("}")[-1] in kinds)


def _shape(entry: ET.Element) -> tuple[list[str], list[tuple[str, ...]]]:
    """The names directly under an entry, and the points inside its list."""
    names = [child.tag.split("}")[-1] for child in entry]
    (held,) = [child for child in entry if child.tag.endswith("CoordinatesList")]
    return names, [tuple(e.text or "" for e in point) for point in held]


@pytest.mark.parametrize("empty", ["<{0}/>", "<{0}>\n</{0}>"], ids=["closed", "as-recorded"])
@pytest.mark.parametrize(("document", "endpoint", "model", "field"), CASES)
async def test_the_first_points_go_into_the_empty_list(
    page: _Page, document: str, endpoint: str, model: Any, field: str, empty: str
) -> None:
    """E1066: the old write left the list empty and put the points beside it."""
    for name in ("RegionCoordinatesList", "CoordinatesList"):
        document = document.replace(f"<{name}/>", empty.format(name))
    entries = [{"id": 1, "enabled": True, "coordinates": SQUARE}]

    await page.save(document, endpoint, model(enabled=True, **{field: entries}))

    names, points = _shape(_entry(page.sent[0]))
    assert names == _shape(_entry(document))[0]
    assert len(points) == (2 if endpoint == "set_line_crossing" else 4)


@pytest.mark.parametrize(("document", "endpoint", "model", "field"), CASES)
async def test_points_named_empty_are_cleared(
    page: _Page, document: str, endpoint: str, model: Any, field: str
) -> None:
    """E1073: the old write sent the points back, and the page said it was saved."""
    entries = [{"id": 1, "coordinates": []}]

    await page.save(_drawn(document), endpoint, model(enabled=True, **{field: entries}))

    assert _shape(_entry(page.sent[0]))[1] == []


@pytest.mark.parametrize(("document", "endpoint", "model", "field"), CASES)
async def test_what_a_save_does_not_name_stays(
    page: _Page, document: str, endpoint: str, model: Any, field: str
) -> None:
    """E1073: the old route filled in the API's defaults, so an entry named by its id was
    switched on, with sensitivity 50, direction both and no delay."""
    before = _drawn(document)

    await page.save(before, endpoint, model(enabled=False, **{field: [{"id": 1}]}))

    (sent,) = page.sent
    assert [e.text for e in _entry(sent).iter()] == [e.text for e in _entry(before).iter()]


async def test_a_mask_with_three_points_is_refused_before_anything_is_sent(page: _Page) -> None:
    """E1073: the page draws one; it was left out of the write and answered as saved."""
    masks = [
        {"id": 1, "enabled": True, "coordinates": SQUARE},
        {"id": 2, "enabled": True, "coordinates": SQUARE[:3]},
    ]

    with pytest.raises(HTTPException) as refused:
        await page.save(
            MASKS,
            "set_privacy_masks",
            schemas.PrivacyMaskUpdateRequest(enabled=True, regions=masks),
        )

    assert refused.value.status_code == 400
    assert refused.value.detail == (
        "Privacy mask 2 needs at least 4 points, or none to clear it (it has 3). "
        "Nothing was changed."
    )
    assert page.sent == []


async def test_a_mask_the_camera_itself_holds_with_three_points_is_written(page: _Page) -> None:
    """The page sends every mask back with each save: such a camera could save none."""
    three = AREA_POINTS[: AREA_POINTS.rindex("<RegionCoordinates>")]
    document = _drawn(MASKS).replace(AREA_POINTS, three)
    masks = [{"id": 1, "enabled": True, "coordinates": SQUARE[:3]}]

    await page.save(
        document, "set_privacy_masks", schemas.PrivacyMaskUpdateRequest(enabled=True, regions=masks)
    )

    assert len(_shape(_entry(page.sent[0]))[1]) == 3


def _held(document: str, count: int) -> str:
    """The camera's entry holds the first ``count`` of its four points."""
    for tag, points in (("RegionCoordinates", AREA_POINTS), ("Coordinates", LINE_POINTS)):
        kept = "".join(f"{p}</{tag}>" for p in points.split(f"</{tag}>")[:count])
        document = document.replace(f">{points}<", f">{kept}<")
    return document


FEW = [
    pytest.param(*CASES[1].values, 1, "Line 1 needs at least 2 points", id="line-1"),
    pytest.param(*CASES[2].values, 1, "Intrusion area 1 needs at least 3 points", id="area-1"),
    pytest.param(*CASES[2].values, 2, "Intrusion area 1 needs at least 3 points", id="area-2"),
]


@pytest.mark.parametrize("drawn", [False, True], ids=["camera-has-none", "camera-has-four"])
@pytest.mark.parametrize(("document", "endpoint", "model", "field", "count", "text"), FEW)
async def test_a_line_or_area_with_too_few_points_is_refused_before_anything_is_sent(
    page: _Page,
    document: str,
    endpoint: str,
    model: Any,
    field: str,
    count: int,
    text: str,
    drawn: bool,
) -> None:
    """E1087: the points were left out of the write, and the save was answered as done."""
    entries = [{"id": 1, "enabled": True, "coordinates": SQUARE[:count]}]

    with pytest.raises(HTTPException) as refused:
        await page.save(
            _drawn(document) if drawn else document,
            endpoint,
            model(enabled=True, **{field: entries}),
        )

    assert refused.value.status_code == 400
    assert refused.value.detail == (
        f"{text}, or none to clear it (it has {count}). Nothing was changed."
    )
    assert page.sent == []


@pytest.mark.parametrize(("document", "endpoint", "model", "field", "count", "text"), FEW)
async def test_as_few_points_as_the_camera_itself_holds_are_written(
    page: _Page, document: str, endpoint: str, model: Any, field: str, count: int, text: str
) -> None:
    """E1087: the page sends every line and area back with each save."""
    before = _held(_drawn(document), count)
    assert len(_shape(_entry(before))[1]) == count
    entries = [{"id": 1, "enabled": True, "coordinates": SQUARE[1 : count + 1]}]

    await page.save(before, endpoint, model(enabled=True, **{field: entries}))

    points = _shape(_entry(page.sent[0]))[1]
    assert len(points) == count
    assert points != _shape(_entry(before))[1]


@pytest.mark.parametrize(
    ("document", "endpoint", "model", "field", "count"),
    [
        pytest.param(*CASES[0].values, 3, id="mask-3"),
        pytest.param(*CASES[1].values, 1, id="line-1"),
        pytest.param(*CASES[2].values, 1, id="area-1"),
        pytest.param(*CASES[2].values, 2, id="area-2"),
    ],
)
async def test_the_undo_puts_back_as_few_points_as_the_camera_held(
    page: _Page, document: str, endpoint: str, model: Any, field: str, count: int
) -> None:
    """E1097: the camera took the save and its answer was lost. It holds the new points by
    then, so the undo was refused whole for the old ones."""
    before = _held(_drawn(document), count)
    entries = [{"id": 1, "enabled": True, "coordinates": SQUARE}]
    page.loses_an_answer = True

    with pytest.raises(HTTPException) as failed:
        await page.save(before, endpoint, model(enabled=True, **{field: entries}))

    assert failed.value.status_code == 500
    assert len(page.sent) == 2  # the save and its undo
    assert _shape(_entry(page.sent[1])) == _shape(_entry(before))


def _facing(direction: str | None) -> str:
    """The camera's line with this direction; None: without one."""
    held = "<directionSensitivity>both</directionSensitivity>"
    assert held in LINES
    return LINES.replace(held, held.replace("both", direction) if direction else "")


async def _face(page: _Page, document: str, direction: str) -> None:
    rules = [{"id": 1, "enabled": True, "direction": direction}]
    body = schemas.LineCrossingUpdateRequest(enabled=True, rules=rules)
    await page.save(document, "set_line_crossing", body)


def _direction(document: str) -> str | None:
    (held,) = [e.text for e in _entry(document) if e.tag.endswith("directionSensitivity")]
    return held


@pytest.mark.parametrize(
    ("held", "asked", "text"),
    [
        (
            "any",
            "left-to-right",
            "Line 1 has a direction FreeSDN does not know "
            "(it knows: any, both, left-right, right-left, A-B, B-A). Nothing was changed.",
        ),
        (None, "A-B", "The camera has no direction for line 1. Nothing was changed."),
    ],
    ids=["unknown-word", "camera-has-none"],
)
async def test_a_direction_that_would_not_be_sent_is_refused_before_anything_is_sent(
    page: _Page, held: str | None, asked: str, text: str
) -> None:
    """E1095: it was left out of the write, and the save was answered as done."""
    with pytest.raises(HTTPException) as refused:
        await _face(page, _facing(held), asked)

    assert (refused.value.status_code, refused.value.detail) == (400, text)
    assert page.sent == []


@pytest.mark.parametrize("held", ["any", "a-word-of-its-own"])
async def test_the_direction_the_camera_itself_holds_is_written_back(
    page: _Page, held: str
) -> None:
    """E1095: the page sends every line back with each save."""
    await _face(page, _facing(held), held)

    assert _direction(page.sent[0]) == held


async def test_a_line_without_a_direction_can_be_saved(page: _Page) -> None:
    """E1095: it is read as "both", which the page sends back."""
    await _face(page, _facing(None), "both")

    assert "directionSensitivity" not in page.sent[0]


async def test_a_line_can_be_set_back_to_any_direction(page: _Page) -> None:
    """E1095: "any" is what the recorded cameras hold, and FreeSDN did not send it."""
    await _face(page, _facing("left-right"), "any")

    assert _direction(page.sent[0]) == "any"


@pytest.mark.parametrize("held", ["any", "a-word-of-its-own"])
async def test_the_undo_puts_back_the_direction_the_camera_held(page: _Page, held: str) -> None:
    """E1095: the undo left the new direction on the camera and was recorded as made."""
    page.loses_an_answer = True

    with pytest.raises(HTTPException):
        await _face(page, _facing(held), "left-right")

    assert [_direction(sent) for sent in page.sent] == ["left-right", held]


@pytest.mark.parametrize(("document", "endpoint", "model", "field"), CASES)
async def test_a_null_is_as_good_as_left_out(
    page: _Page, document: str, endpoint: str, model: Any, field: str
) -> None:
    """E1091: the entries of a save take one, and none of them reaches the camera."""
    before = _drawn(document)
    names = {name for name in _entry_model(model, field).model_fields if name != "id"}

    await page.save(
        before, endpoint, model(enabled=False, **{field: [{"id": 1, **dict.fromkeys(names)}]})
    )

    (sent,) = page.sent
    assert [e.text for e in _entry(sent).iter()] == [e.text for e in _entry(before).iter()]


def _entry_model(model: Any, field: str) -> Any:
    """The model of one entry in a save."""
    model.model_rebuild()  # a schedule's is defined further down the module
    (entry,) = model.model_fields[field].annotation.__args__
    return entry


def _entry_models() -> list[Any]:
    schedules = [(p.values[1], "days") for p in SCHEDULES]
    return [_entry_model(*p.values[2:]) for p in CASES] + [_entry_model(*s) for s in schedules]


def test_the_api_says_that_the_camera_keeps_what_is_left_out() -> None:
    """E1091: it described an entry left without a sensitivity as 50, switched on and
    without points."""
    for model in (*_entry_models(), schemas.FaceDetectionUpdateRequest):
        schema = model.model_json_schema()
        described = schema["properties"]
        # A recorder's day keeps its action whatever a save names.
        for name in set(described) - {"id", "action_type", *schema.get("required", ())}:
            assert described[name].get("default") is None, (model, name)
            assert "kept" in described[name]["description"], (model, name)


async def test_a_face_setting_nobody_named_stays(page: _Page) -> None:
    """E1073: switching it on set sensitivity 50, interval 0 and speed 3 as well."""
    document = (
        f"<FaceDetect {NS}><enabled>false</enabled><sensitivityLevel>80</sensitivityLevel>"
        "<snapInterval>7</snapInterval><generationSpeed>5</generationSpeed></FaceDetect>"
    )

    await page.save(
        document, "set_face_detection", schemas.FaceDetectionUpdateRequest(enabled=True)
    )

    values = [e.text for e in ET.fromstring(page.sent[0])]
    assert values == ["true", "80", "7", "5"]


WEEK = f"<Schedule {NS}><enabled>true</enabled>" + "".join(
    f"<ScheduleAction><id>{day}</id><TimeBlockList><TimeBlock><beginTime>08:00</beginTime>"
    "<endTime>18:00</endTime><recordType>motion</recordType></TimeBlock></TimeBlockList>"
    "</ScheduleAction>"
    for day in (1, 2)
)
WEEK += "</Schedule>"
SCHEDULES = [
    pytest.param("set_recording_schedule", schemas.RecordingScheduleUpdateRequest, id="week"),
    pytest.param("set_holiday_schedule", schemas.HolidayScheduleUpdateRequest, id="holiday"),
]
NIGHT = {"begin_time": "20:00", "end_time": "23:00", "record_type": "continuous"}


def _blocks(document: str) -> list[list[str | None]]:
    """The texts of each day's blocks."""
    lists = [e for e in ET.fromstring(document).iter() if e.tag.endswith("TimeBlockList")]
    return [[value.text for block in day for value in block] for day in lists]


@pytest.mark.parametrize(("endpoint", "model"), SCHEDULES)
async def test_a_day_the_recorder_does_not_list_is_refused_before_anything_is_sent(
    page: _Page, endpoint: str, model: Any
) -> None:
    """E1073: the day was skipped, and the schedule was answered as saved."""
    days = [{"id": 1, "time_blocks": [NIGHT]}, {"id": 8, "time_blocks": [NIGHT]}]

    with pytest.raises(HTTPException) as refused:
        await page.save(WEEK, endpoint, model(enabled=True, days=days))

    assert refused.value.status_code == 400
    assert refused.value.detail == (
        "The camera has no schedule day 8 (it has: 1, 2). Nothing was changed."
    )
    assert page.sent == []


@pytest.mark.parametrize(("endpoint", "model"), SCHEDULES)
async def test_a_day_whose_blocks_are_not_named_keeps_them(
    page: _Page, endpoint: str, model: Any
) -> None:
    """E1073: the default of no blocks emptied that day: it was not recorded any more."""
    days = [{"id": 1}, {"id": 2, "time_blocks": [NIGHT]}]

    await page.save(WEEK, endpoint, model(enabled=True, days=days))

    assert _blocks(page.sent[0]) == [
        ["08:00", "18:00", "motion"],
        ["20:00", "23:00", "continuous"],
    ]


@pytest.mark.parametrize(("endpoint", "model"), SCHEDULES)
async def test_a_day_whose_blocks_are_named_empty_is_emptied(
    page: _Page, endpoint: str, model: Any
) -> None:
    await page.save(WEEK, endpoint, model(enabled=True, days=[{"id": 1, "time_blocks": []}]))

    assert _blocks(page.sent[0]) == [[], ["08:00", "18:00", "motion"]]
