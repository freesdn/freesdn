# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The payload keys a staged Proxmox change may have.

The appliers read the keys they know. Any other one was left out without a word: a CPU limit
beside the cores was never set and the change said applied (E915), and a prune with
``keep-last`` for ``keep_last``, or a misspelt ``vmid``, deleted by the storage's own retention
or for every guest (E916). Such a change is refused, with the names.

Not here, as an applier's other keys choose nothing there: power actions, snapshots, template
conversion, the cloud-init rebuild, and a node's services and package list. The reviewed
operations check their whole plan themselves (``validated_plan``), as a restore does its payload.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import HTTPException

from app.adapters.proxmox.adapter import PRUNE_KEEP_OPTIONS
from app.services.adapter_preflight_common import payload_flag
from app.services.adapter_proxmox_container import _CT_CLONE_KEYS, takes_ct_setting
from app.services.adapter_proxmox_vm import (
    _VM_CLONE_KEYS,
    takes_cloudinit_setting,
    takes_vm_setting,
)

_GUEST = frozenset({"node", "vmid"})
#: Not settings: the confirmation of the apply request, and the ``force`` every applier leaves out.
_CONTROL = frozenset({"confirmed", "force"})
_REMOTE_MIGRATE = _GUEST | {"target_endpoint", "target_storage", "target_bridge", "delete_source"}

#: Changes whose settings come as ``config`` or beside the guest, and which settings they take.
_SETTINGS: dict[str, Callable[[str], bool]] = {
    "proxmox.vm.config": takes_vm_setting,
    "proxmox.vm.cloudinit": takes_cloudinit_setting,
    "proxmox.container.config": takes_ct_setting,
}

#: Every key the change's applier reads, and those the guest pages send with it.
_KEYS: dict[str, frozenset[str]] = {
    "proxmox.vm.clone": _GUEST | {"newid"} | _VM_CLONE_KEYS,
    "proxmox.container.clone": _GUEST | {"newid"} | _CT_CLONE_KEYS,
    "proxmox.vm.migrate": _GUEST | {"target", "online", "restart"},
    "proxmox.container.migrate": _GUEST | {"target", "online", "restart"},
    "proxmox.vm.remote_migrate": _REMOTE_MIGRATE | {"online"},
    "proxmox.container.remote_migrate": _REMOTE_MIGRATE | {"restart"},
    "proxmox.vm.resize_disk": _GUEST | {"disk", "size"},
    "proxmox.container.resize_disk": _GUEST | {"disk", "size"},
    # ``command_form`` is FreeSDN's own mark (``mark_guest_command``).
    "proxmox.vm.guest_agent_exec": _GUEST | {"command", "input_data", "command_form"},
    "proxmox.vm.guest_agent_file_write": _GUEST | {"file", "content"},
    "proxmox.backup.run": _GUEST | {"vm_type", "storage", "mode", "compress"},
    "proxmox.backup.prune": _GUEST | {"storage", *PRUNE_KEEP_OPTIONS},
}


#: The yes-or-no keys, asked for when the change is staged as well as in its applier.
_FLAGS: dict[str, tuple[str, ...]] = {
    "proxmox.vm.clone": ("full",),
    "proxmox.container.clone": ("full",),
    "proxmox.vm.migrate": ("online",),
    "proxmox.vm.remote_migrate": ("online", "delete_source"),
    "proxmox.container.migrate": ("online", "restart"),
    "proxmox.container.remote_migrate": ("restart", "delete_source"),
    "proxmox.snapshot.create": ("vmstate",),
    "proxmox.backup.restore": ("start", "unique"),
}


def refuse_two_guests(feature: str, payload: dict[str, Any], target_id: str | None) -> None:
    """Refuse a change of a guest that names two (400): its applier takes ``target_id``,
    while what looks for another operation on the guest reads the payload's ``vmid``, and so
    may whoever reviews the change (E1394)."""
    named = payload.get("vmid")
    if (
        feature.startswith(("proxmox.vm.", "proxmox.container."))
        and target_id is not None
        and named is not None
        and str(target_id).strip() != str(named).strip()
    ):
        raise HTTPException(
            400,
            detail=(
                f"the change names two guests, {str(target_id)[:16]!r} and {str(named)[:16]!r}; "
                "nothing was staged"
            ),
        )


def refuse_unknown_keys(feature: str, payload: dict[str, Any], *, staged: bool) -> None:
    """Refuse a staged Proxmox change with a key its applier would leave out, or with a
    yes or no that is neither (400)."""
    for key in _FLAGS.get(feature, ()):
        payload_flag(payload, key, False)
    if payload.get("guest_change_version") is not None:
        return  # A reviewed guest change: its plan is checked as a whole.
    takes = _SETTINGS.get(feature)
    if takes is not None:
        config = payload.get("config")
        if config and not isinstance(config, dict):
            raise HTTPException(400, detail=f"{feature}: config must hold the settings by name")
        # With ``config`` given, the applier reads no setting beside it.
        beside = {k for k in payload if config or not takes(k)} - _GUEST - _CONTROL - {"config"}
        unknown = beside | ({k for k in config or {} if not takes(k)} - _CONTROL)
    elif feature in _KEYS:
        unknown = set(payload) - _KEYS[feature] - _CONTROL
    else:
        return
    if not unknown:
        return
    names = ", ".join(repr(key[:64]) for key in sorted(unknown)[:10])
    advice = (
        "nothing was staged"
        if staged
        else "nothing was written: discard this change and stage it again"
    )
    raise HTTPException(
        400, detail=f"{feature} does not take {names}, which would be left out; {advice}"
    )
