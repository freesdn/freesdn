# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""R5: the controller discovery keeps a name the operator gave a device.

The discovery (``app/tasks/discovery.py``) wrote the controller's name over an existing
device's at every run, so a local rename came undone within five minutes. B28 fixed the
module imports' upsert; the controller discovery writes ORM rows, and takes the same
rule from :func:`apply_source_name`: ``discovery_data.source_name`` keeps the name the
controller last gave, and a shown name that differs from it was set here."""

from __future__ import annotations

from app.models.devices import Device
from app.services.device_sync import apply_source_name


def _device(name: str, data: dict | None = None, meta: dict | None = None) -> Device:
    return Device(name=name, discovery_data=dict(data or {}), device_metadata=meta)


def test_a_device_the_operator_renamed_keeps_its_name() -> None:
    device = _device("Lobby AP", {"source_name": "AP-1"})

    apply_source_name(device, "AP-1")

    assert device.name == "Lobby AP"
    assert device.discovery_data["source_name"] == "AP-1"


def test_a_controller_rename_is_recorded_but_does_not_undo_the_operators() -> None:
    device = _device("Lobby AP", {"source_name": "AP-1"})

    apply_source_name(device, "AP-1b")

    assert device.name == "Lobby AP"
    assert device.discovery_data["source_name"] == "AP-1b"


def test_a_device_never_renamed_follows_the_controllers_rename() -> None:
    device = _device("AP-1", {"source_name": "AP-1"})

    apply_source_name(device, "AP-1b")

    assert device.name == "AP-1b"
    assert device.discovery_data["source_name"] == "AP-1b"


def test_a_row_with_no_name_recorded_takes_the_controllers_and_records_it() -> None:
    """A row made before the name was recorded: the controller's name stands, as an
    import gave it before, and from then on a rename here is kept."""
    device = _device("old name")

    apply_source_name(device, "AP-1")

    assert device.name == "AP-1"
    assert device.discovery_data == {"source_name": "AP-1"}

    device.name = "Lobby AP"
    apply_source_name(device, "AP-1")
    assert device.name == "Lobby AP"


def test_a_rename_made_before_the_name_was_recorded_is_kept() -> None:
    """R17: a row from before 27.01 records no source name, and the first run after
    the upgrade wrote the controller's name over a rename made before it. The name
    the controller gave at its last read is in the raw data the discovery merged."""
    device = _device("Lobby AP", meta={"name": "AP-1", "mac": "AA-BB"})

    apply_source_name(device, "AP-1")

    assert device.name == "Lobby AP"
    assert device.discovery_data == {"source_name": "AP-1"}
    apply_source_name(device, "AP-1")  # and from then on by the recorded name
    assert device.name == "Lobby AP"


def test_a_row_not_renamed_before_the_name_was_recorded_follows_the_controller() -> None:
    """R17: the shown name is the one the controller gave at its last read, so a
    rename on the controller since then is taken."""
    device = _device("AP-1", meta={"name": "AP-1"})

    apply_source_name(device, "AP-1b")

    assert device.name == "AP-1b"
    assert device.discovery_data == {"source_name": "AP-1b"}


def test_a_recorded_name_outranks_the_raw_data() -> None:
    device = _device("AP-1", {"source_name": "AP-1"}, meta={"name": "other"})

    apply_source_name(device, "AP-1b")

    assert device.name == "AP-1b"


def test_raw_data_with_no_name_leaves_the_rule_as_it_was() -> None:
    for meta in ({}, {"name": ""}, {"name": 7}, None):
        device = _device("old name", meta=meta)

        apply_source_name(device, "AP-1")

        assert device.name == "AP-1", meta


def test_the_rest_of_discovery_data_is_kept_and_the_change_is_a_new_dict() -> None:
    """A new dict, so the JSONB column sees the change (an in-place edit of the same
    dict is not flushed)."""
    before = {"tags": ["lab"], "source_name": "AP-1"}
    device = _device("AP-1", before)
    seen = device.discovery_data

    apply_source_name(device, "AP-1b")

    assert device.discovery_data == {"tags": ["lab"], "source_name": "AP-1b"}
    assert device.discovery_data is not seen


def test_the_discovery_task_names_existing_devices_through_the_rule() -> None:
    """Both places the discovery writes an existing row's name take the rule: the
    device matched by its MAC, and the one another controller's discovery made first
    in the same wave (the IntegrityError branch)."""
    import inspect

    import app.tasks.discovery as discovery

    source = inspect.getsource(discovery._discover_devices_for_controller_impl)
    assert "existing_device.name = device_data.name" not in source
    assert "winner.name = device_data.name" not in source
    assert "apply_source_name(existing_device, device_data.name)" in source
    assert "apply_source_name(winner, device_data.name)" in source


def test_the_discovery_names_a_device_before_it_merges_this_runs_raw_data() -> None:
    """R17's rule reads the last run's raw name: the rule runs before this run's raw
    data is merged into ``device_metadata``."""
    import inspect

    import app.tasks.discovery as discovery

    source = inspect.getsource(discovery._discover_devices_for_controller_impl)
    named = source.index("apply_source_name(existing_device, device_data.name)")
    assert named < source.index("old_meta.update(device_data.raw_data)")
