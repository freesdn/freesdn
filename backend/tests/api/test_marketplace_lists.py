# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the plugin catalogue lists: every plugin once over its pages (E576), the version
that is known where there is no history (E577), how many reviews there are (E1530), and which
of them are from the signed catalog (E862)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import marketplace
from app.api.v1.endpoints.marketplace import (
    browse_plugins,
    featured_plugins,
    list_reviews,
    plugin_versions,
)
from app.db import get_session
from app.models.marketplace import MarketplacePlugin, PluginReview
from app.services.marketplace_catalog import publisher_identity


def _plugin(name: str, **values) -> MarketplacePlugin:
    slug = f"{name.lower().replace(' ', '-')}-{uuid4().hex[:8]}"
    given = {
        "short_description": "x",
        "author_name": "x",
        "category": "utility",
        "latest_version": "1.2.0",
        "min_core_version": "26.06.1",
        "download_url": "https://registry.example.test/x.zip",
        "checksum_sha256": "0" * 64,
        "created_at": datetime(2026, 12, 1, tzinfo=UTC),
        **values,
    }
    return MarketplacePlugin(plugin_id=slug, slug=slug, name=name, **given)


@pytest.mark.parametrize("sort", ["downloads", "rating", "newest", "name"])
async def test_every_plugin_is_on_one_page_and_in_a_fixed_order(
    db_session: AsyncSession, sort: str
) -> None:
    token = uuid4().hex[:8]
    names = [f"{token} plugin {n:02d}" for n in range(25)]
    for name in reversed(names):
        db_session.add(_plugin(name))
        await db_session.flush()
    listed = []
    for page in (1, 2, 3):
        answer = await browse_plugins(
            db_session, q=token, category=None, sort=sort, page=page, per_page=10
        )
        listed += [plugin["name"] for plugin in answer["plugins"]]
    assert listed == names


async def test_what_is_sorted_by_still_comes_first(db_session: AsyncSession) -> None:
    token = uuid4().hex[:8]
    db_session.add_all([_plugin(f"{token} a"), _plugin(f"{token} b", download_count=5, rating=4.5)])
    await db_session.flush()
    for sort in ("downloads", "rating"):
        answer = await browse_plugins(
            db_session, q=token, category=None, sort=sort, page=1, per_page=10
        )
        assert [plugin["name"] for plugin in answer["plugins"]] == [f"{token} b", f"{token} a"]


async def test_the_featured_ones_have_a_fixed_order(db_session: AsyncSession) -> None:
    for n in reversed(range(8)):
        db_session.add(_plugin(f"Plugin {n}", is_featured=True, download_count=10**6))
        await db_session.flush()
    listed = [plugin.name for plugin in await featured_plugins(db_session)]
    assert listed == [f"Plugin {n}" for n in range(6)]


@pytest.mark.parametrize(
    ("key", "listed_by", "signed"),
    [
        ("ab" * 32, "ab" * 32, True),
        ("ab" * 32, "cd" * 32, False),  # accepted before the pinned key was another one
        ("ab" * 32, None, False),  # the list that comes with FreeSDN, which nobody signed
        ("", "", False),  # a server that takes an unsigned catalog
    ],
)
async def test_a_plugin_of_the_signed_catalog_is_told_from_the_others(
    db_session: AsyncSession, monkeypatch, key: str, listed_by: str | None, signed: bool
) -> None:
    """E862: each plugin was only "not verified", also one that an install checks against the
    signed catalog. That is no review of its code, so ``is_verified`` stays what it is."""
    monkeypatch.setattr(marketplace, "MARKETPLACE_PUBLISHER_PUBLIC_KEY", key)
    url = marketplace.MARKETPLACE_REGISTRY_URL
    identity = None if listed_by is None else publisher_identity(url, listed_by)
    plugin = _plugin("Offered", is_featured=True, download_count=10**6, catalog_identity=identity)
    db_session.add(plugin)
    await db_session.flush()
    app = FastAPI()
    app.include_router(marketplace.router, prefix="/p")
    app.dependency_overrides[get_session] = lambda: db_session

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        page = (await http.get("/p", params={"q": "Offered"})).json()["plugins"]
        shown = [*page, (await http.get("/p/featured")).json()[0]]
        shown.append((await http.get(f"/p/{plugin.slug}")).json())

    assert [(one["slug"], one["signed_catalog"], one["is_verified"]) for one in shown] == [
        (plugin.slug, signed, False)
    ] * 3
    assert not any("catalog_identity" in one for one in shown)


async def test_reviews_of_one_moment_are_each_on_one_page(db_session: AsyncSession) -> None:
    plugin = _plugin("Reviewed")
    db_session.add(plugin)
    await db_session.flush()
    at = datetime(2026, 12, 1, tzinfo=UTC)
    reviews = [
        PluginReview(marketplace_plugin_id=plugin.id, user_id=uuid4(), rating=5, created_at=at)
        for _ in range(12)
    ]
    db_session.add_all(reviews)
    await db_session.flush()
    listed = []
    for page in (1, 2, 3):
        answer = await list_reviews(plugin.slug, db_session, page=page, per_page=5)
        listed += [review["id"] for review in answer["reviews"]]
        # E1530: a reader got a page of them and was not told that there are more.
        assert {key: value for key, value in answer.items() if key != "reviews"} == {
            "total": 12,
            "page": page,
            "per_page": 5,
            "pages": 3,
        }
    assert listed == [str(review_id) for review_id in sorted(review.id for review in reviews)]


async def test_a_plugin_nobody_reviewed_has_no_page_of_reviews(db_session: AsyncSession) -> None:
    """E1530: and those of another plugin are not counted."""
    plugin, other = _plugin("Quiet"), _plugin("Loud")
    db_session.add_all([plugin, other])
    await db_session.flush()
    db_session.add(PluginReview(marketplace_plugin_id=other.id, user_id=uuid4(), rating=5))
    await db_session.flush()

    answer = await list_reviews(plugin.slug, db_session, page=1, per_page=10)

    assert answer == {"reviews": [], "total": 0, "page": 1, "per_page": 10, "pages": 0}


@pytest.mark.parametrize("status", ["draft", "suspended"])
async def test_an_unpublished_plugin_has_no_versions_to_show(
    db_session: AsyncSession, status: str
) -> None:
    """Its page answers 404, and its history was open to anyone who knew the name."""
    plugin = _plugin("Hidden", status=status)
    db_session.add(plugin)
    await db_session.flush()
    with pytest.raises(HTTPException) as refused:
        await plugin_versions(plugin.slug, db_session)
    assert refused.value.status_code == 404


async def test_the_current_version_is_named_where_there_is_no_history(
    db_session: AsyncSession,
) -> None:
    plugin = _plugin("Versioned")
    db_session.add(plugin)
    await db_session.flush()
    answer = await plugin_versions(plugin.slug, db_session)
    assert answer == {
        "versions": [
            {
                "version": "1.2.0",
                "changelog": None,
                "min_core_version": "26.06.1",
                # Not known: the page shows a dash, and no date that is not true.
                "released_at": "",
            }
        ]
    }
