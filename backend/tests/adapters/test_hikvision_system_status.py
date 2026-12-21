# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An NVR's CPU and memory come from the lists ISAPI nests them in.

``/ISAPI/System/status`` reports ``CPUList/CPU/cpuUtilization`` (percent) and
``MemoryList/Memory/memoryUsage`` + ``memoryAvailable`` (MB used and MB free). The
adapter read them as top-level fields, so every NVR showed CPU 0% and memory 0%:
the office NVR recorded for 27.01 (no CPU figure, about 2374 MB used and 127 MB
free, each value after a line break) is the shape below.
"""

from __future__ import annotations

from typing import Any

from app.adapters.hikvision.adapter import HikvisionAdapter

_OFFICE_NVR_SHAPE = """<?xml version="1.0" encoding="UTF-8"?>
<DeviceStatus version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<currentDeviceTime>2026-12-07T08:00:00+02:00</currentDeviceTime>
<deviceUpTime>5296193</deviceUpTime>
<MemoryList>
<Memory>
<memoryDescription>DDR Memory</memoryDescription>
<memoryUsage>
2374.007812</memoryUsage>
<memoryAvailable>
127.488281</memoryAvailable>
</Memory>
</MemoryList>
</DeviceStatus>"""

_WITH_CPUS = """<?xml version="1.0" encoding="UTF-8"?>
<DeviceStatus version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">
<CPUList>
<CPU><cpuDescription>core 0</cpuDescription><cpuUtilization>30</cpuUtilization></CPU>
<CPU><cpuDescription>core 1</cpuDescription><cpuUtilization>41</cpuUtilization></CPU>
</CPUList>
<MemoryList><Memory><memoryUsage>512</memoryUsage><memoryAvailable>1536</memoryAvailable></Memory></MemoryList>
</DeviceStatus>"""


class _Resp:
    def __init__(self, text: str, status_code: int = 200) -> None:
        self.text = text
        self.status_code = status_code


class _Client:
    def __init__(self, text: str) -> None:
        self._text = text

    async def get(self, url: str, timeout: Any = None) -> _Resp:
        return _Resp(self._text)


def _adapter(xml: str) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="192.0.2.1", username="viewer", password="x", port=80)
    adapter._connected = True
    adapter._client = _Client(xml)  # type: ignore[assignment]
    return adapter


async def test_memory_from_the_nested_list_and_no_cpu_figure_is_unknown() -> None:
    status = await _adapter(_OFFICE_NVR_SHAPE).get_system_status()
    assert status["cpu_usage"] is None  # the page shows "-", not 0%
    assert status["memory_usage"] == 95  # 2374 / (2374 + 127.5)
    assert status["memory_used_mb"] == 2374.0
    assert status["memory_available_mb"] == 127.5
    assert status["memory_available"] == "127 MB"
    assert status["deviceUpTime"] == "5296193"
    assert "MemoryList" not in status


async def test_cpu_is_the_average_of_the_cpu_list() -> None:
    status = await _adapter(_WITH_CPUS).get_system_status()
    assert status["cpu_usage"] == 36  # (30 + 41) / 2, rounded
    assert status["memory_usage"] == 25
