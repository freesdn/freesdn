# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which OPNsense aliases are saved and not loaded (E990): what is compared with what, and how
much is asked of the firewall for it. The questions themselves are in
``test_opnsense_waiting_loads``."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest

from app.adapters.opnsense.client import ConfigHistoryEntry, OPNsenseAPIError
from app.adapters.opnsense.saved_aliases import saved_and_not_loaded

ADMIN = "admin@198.51.100.20"


class _Client:
    """An OPNsense with these aliases and tables. ``sizes``: it lists how many entries of each
    were loaded last (26.7)."""

    def __init__(self, *, sizes: bool = True) -> None:
        self.rows: list[dict[str, Any]] = []
        self.tables: dict[str, list[str]] = {}
        self.read: list[str] = []
        self.sizes = sizes
        self.refuses: dict[str, int] = {}  # the status a table is answered with

    def add(self, name: str, saved: str, *runs: str, kind: str = "host") -> str:
        item = str(uuid4())
        row = {"uuid": item, "name": name, "type": kind, "enabled": "1", "content": saved}
        self.rows.append(row | ({"current_items": str(len(runs))} if self.sizes else {}))
        self.tables[name] = list(runs)
        return item

    async def get_aliases(self) -> dict[str, Any]:
        return {"rows": self.rows}

    async def alias_entries(self, name: str) -> list[str]:
        self.read.append(name)
        if name in self.refuses:
            raise OPNsenseAPIError("No", status_code=self.refuses[name])
        return self.tables[name]


def _entry(says: str) -> ConfigHistoryEntry:
    return ConfigHistoryEntry("config-1764835200.1234.xml", ADMIN, says)


def _save(path: str) -> ConfigHistoryEntry:
    return _entry(f"{path} made changes")


@pytest.mark.parametrize("save", ["set_item", "setItem", "toggle_item", "toggleItem"])
async def test_only_tables_that_can_differ_are_read(save: str) -> None:
    """The list says how many entries were loaded last. A table with as many as are saved is
    read only when that alias was saved lately: another address can be in the place of one.
    OPNsense's own pages save it as ``set_item``, and only ``setItem`` was known: nobody was
    asked about what a person had saved there."""
    box = _Client()
    box.add("same", "192.0.2.1", "192.0.2.1")
    box.add("more", "192.0.2.1\n192.0.2.2", "192.0.2.1")
    swapped = box.add("swapped", "192.0.2.3", "192.0.2.4")

    assert await saved_and_not_loaded(box, [], set()) == ["more"]
    assert box.read == ["more"]
    lately = [_save(f"/api/firewall/alias/{save}/{swapped}")]
    assert await saved_and_not_loaded(box, lately, set()) == ["more", "swapped"]
    assert "same" not in box.read


async def test_the_number_in_the_list_decides_nothing() -> None:
    """OPNsense counts what it loaded, and pf holds two spellings of one address once (26.7.11:
    2 in the list, one in the table)."""
    box = _Client()
    box.add("office", "192.0.2.7\n192.0.2.7/32", "192.0.2.7", kind="network")
    box.rows[0]["current_items"] = "2"

    assert await saved_and_not_loaded(box, [], set()) == []
    assert box.read == ["office"]


async def test_an_entry_only_the_table_has_counts_after_a_save_of_the_alias() -> None:
    """An address can be put into a table alone. It is a change that waits only where the
    alias was saved, or the whole configuration was put back. OPNsense's backup page says so
    in words of its own (E990): only its "made changes" was known, which it writes seldom."""
    box = _Client()
    item = box.add("allowed", "192.0.2.1", "192.0.2.1", "192.0.2.2")
    box.rows[0]["current_items"] = "1"

    assert await saved_and_not_loaded(box, [], set()) == []
    other = _save(f"/api/firewall/alias/del_item/{uuid4()}")
    assert await saved_and_not_loaded(box, [other], set()) == []
    for save in (
        _save(f"/api/firewall/alias/set_item/{item}"),
        _save(f"/api/firewall/alias/toggle_item/{item}/1"),
        _save("/api/firewall/alias/import"),
        _save("/api/core/backup/revert_backup/config-1764835100.1234.xml"),
        _save("/api/core/backup/revertBackup/config-1764835100.1234.xml"),
        _save("/diag_backup.php"),
        _entry("Restored sections (OPNsense.Firewall.Alias) of config file fw.xml"),
        _entry("System restore flushed local history"),
    ):
        assert await saved_and_not_loaded(box, [save], set()) == ["allowed"]


@pytest.mark.parametrize("enabled", ["1", "0"], ids=["removed", "switched-off"])
async def test_more_loaded_than_saved_counts_without_a_save_in_the_history(enabled: str) -> None:
    """E1010: the history holds the last saves only. Once the one of the alias had left it,
    nobody was asked about an address taken from the alias, or about one switched off."""
    box = _Client()
    box.add("allowed", "192.0.2.1", "192.0.2.1", "192.0.2.2")
    box.rows[0]["enabled"] = enabled

    assert await saved_and_not_loaded(box, [], set()) == ["allowed"]


async def test_an_alias_that_is_off_and_empty_takes_no_read_after_a_restore() -> None:
    """E1031: after a restore each alias that was switched off long ago took one of the twenty
    reads, and the one that waited was not among them."""
    box = _Client()
    for number in range(25):
        box.add(f"off_{number}", "192.0.2.1")
        box.rows[number]["enabled"] = "0"
    box.add("allowed", "192.0.2.1", "192.0.2.2")

    restored = [_save("/api/core/backup/revert_backup/config-1764835100.1234.xml")]

    assert await saved_and_not_loaded(box, restored, set()) == ["allowed"]
    assert box.read == ["allowed"]


@pytest.mark.parametrize("kind", ["host", "urltable", "GeoIP", "external"])
async def test_the_table_of_an_alias_that_is_switched_off_is_to_be_empty(kind: str) -> None:
    """E1031: a load empties it, whatever filled it, but for one that others fill. An address
    put into it alone is no change that waits."""
    box = _Client()
    item = box.add("allowed", "host.example.com", "192.0.2.1", kind=kind)
    box.rows[0]["enabled"] = "0"

    waits = ["allowed"] if kind != "external" else []
    lately = [_save(f"/api/firewall/alias/toggle_item/{item}")]
    assert await saved_and_not_loaded(box, lately, set()) == waits
    box.rows[0]["current_items"] = "0"
    assert await saved_and_not_loaded(box, [], set()) == []
    box.tables["allowed"] = []
    assert await saved_and_not_loaded(box, lately, set()) == []


@pytest.mark.parametrize(("status", "read"), [(500, 3), (404, 3), (403, 2)])
async def test_a_table_that_cannot_be_read_drops_no_other(status: int, read: int) -> None:
    """E1034: one failed read, and the aliases found before it were not named either. A key that
    may not read one table may read none, and is not tried again."""
    box = _Client()
    for name in ("first", "second", "third"):
        box.add(name, "192.0.2.1\n192.0.2.2", "192.0.2.1")
    box.refuses["second"] = status

    found = await saved_and_not_loaded(box, [], set())

    assert found == ["first", "third"][: read - 1]
    assert len(box.read) == read


@pytest.mark.parametrize(("status", "unread"), [(500, ["second"]), (403, ["second", "third"])])
async def test_a_table_that_was_not_read_is_named_as_that(status: int, unread: list[str]) -> None:
    """E1037: it was left out without a word, as if its alias were loaded."""
    box = _Client()
    for name in ("first", "second", "third"):
        box.add(name, "192.0.2.1\n192.0.2.2", "192.0.2.1")
    box.refuses["second"] = status

    found = await saved_and_not_loaded(box, [], set())

    assert found.unread == unread and found.refused is (status == 403)


@pytest.mark.parametrize("save", ["add_item", "add_item/", "addItem"])
async def test_an_older_version_is_asked_only_after_a_save_of_an_alias(save: str) -> None:
    """Up to 26.1 the list has no numbers: each table is a request of its own. OPNsense's own
    page adds one with a slash at the end (E990)."""
    box = _Client(sizes=False)
    box.add("new", "192.0.2.1")

    assert await saved_and_not_loaded(box, [_save("/firewall_rules_edit.php")], set()) == []
    assert box.read == []
    added = [_save(f"/api/firewall/alias/{save}")]
    assert await saved_and_not_loaded(box, added, set()) == ["new"]


async def test_no_more_than_twenty_tables_are_read_for_one_load() -> None:
    box = _Client()
    for number in range(30):
        box.add(f"hosts_{number}", "192.0.2.1\n192.0.2.2", "192.0.2.1")

    found = await saved_and_not_loaded(box, [], set())

    assert len(found) == len(box.read) == 20
    # E1037: the others were left out without a word.
    assert found.unread == [f"hosts_{number}" for number in range(20, 30)]


async def test_a_restore_that_was_loaded_since_takes_no_reads() -> None:
    """E1037: after any restore in the history each alias counted as changed, for every alias
    change since. Only a save after the last load of them says that one can wait."""
    box = _Client()
    for number in range(25):
        box.add(f"hosts_{number}", "192.0.2.1", "192.0.2.1")
    box.add("twice", "192.0.2.7\n192.0.2.7/32", "192.0.2.7")
    box.rows[-1]["current_items"] = "2"
    box.refuses["twice"] = 403

    found = await saved_and_not_loaded(box, [], set(), since_a_load=True)

    # OPNsense counts two entries of ``twice`` where there is one address: no change waits.
    assert (found, found.unread, box.read) == ([], [], ["twice"])


async def test_the_aliases_of_an_earlier_configuration_are_compared_with_what_runs() -> None:
    """E1030: an alias saved, never loaded and taken back since is in that configuration only."""
    box = _Client()
    box.add("office", "192.0.2.1", "192.0.2.1")
    earlier = {**box.rows[0], "content": "198.51.100.9"}
    del earlier["current_items"]
    saves = [_save(f"/api/firewall/alias/set_item/{earlier['uuid']}")]

    assert await saved_and_not_loaded(box, saves, set()) == []
    assert await saved_and_not_loaded(box, saves, set(), rows=[earlier]) == ["office"]


@pytest.mark.parametrize(
    ("kind", "saved", "runs"),
    [
        ("network", "192.0.2.0/24", ["192.0.2.0/25", "192.0.2.128/25"]),
        ("Network(s)", "192.0.2.7/24,2001:db8::/32", ["2001:db8::/32", "192.0.2.0/24"]),
        ("host", "2001:db8::1-2001:db8::4", ["2001:db8::1", "2001:db8::2/127", "2001:db8::4"]),
        ("host", "192.0.2.1\nhost.example.com", ["192.0.2.1"]),
        ("network", "192.0.2.0/0.0.0.7", []),
        ("host", "192.0.2.5-192.0.2.1", []),
        ("network", "0.0.0.0/0", ["0.0.0.0/1", "128.0.0.0/1"]),
        ("host", "office_hosts\n192.0.2.1", ["192.0.2.1"]),
        ("dynipv6host", "::1:2:3:4", []),
        ("mac", "00:00:5e:00:53:01", ["192.0.2.1"]),
    ],
)
async def test_what_is_the_same_or_cannot_be_compared_is_no_difference(
    kind: str, saved: str, runs: list[str]
) -> None:
    box = _Client()
    item = box.add("office", saved, *runs, kind=kind)

    lately = [_save(f"/api/firewall/alias/set_item/{item}")]

    assert await saved_and_not_loaded(box, lately, set()) == []


async def test_what_freesdn_saved_itself_is_left_out() -> None:
    box = _Client()
    own = box.add("office", "192.0.2.1\n192.0.2.2", "192.0.2.1")

    assert await saved_and_not_loaded(box, [], {own}) == []
    assert box.read == []
