# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""How much memory this container may still take.

The kernel ends a process of a container that goes over its limit, with everything it was
doing. Work whose size is known before it starts looks here first.
"""

from __future__ import annotations

import contextlib
import ctypes
import gc
from pathlib import Path

_CGROUP = Path("/sys/fs/cgroup")


def give_back() -> None:
    """Hand what this process holds and no longer uses back to the system."""
    gc.collect()
    with contextlib.suppress(OSError, AttributeError):  # only glibc has it
        ctypes.CDLL(None).malloc_trim(0)


def memory_room() -> int | None:
    """In bytes. ``None`` without a limit, or where the kernel does not tell."""
    try:
        limit = (_CGROUP / "memory.max").read_text(encoding="ascii").strip()
        if not limit.isdigit():
            return None
        lines = (_CGROUP / "memory.stat").read_text(encoding="ascii").splitlines()
        stat = {name: int(size) for name, size in (line.split() for line in lines)}
        held = int((_CGROUP / "memory.current").read_text(encoding="ascii"))
        # What it keeps of files it has read is dropped when memory runs short.
        held -= stat["active_file"] + stat["inactive_file"]
    except (OSError, ValueError, KeyError):
        return None
    return max(int(limit) - held, 0)
