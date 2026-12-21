# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A recorder's channel status entry without ``<online>`` is not an offline reading
(gate 08 follow-up): the adapter says it was not reported, and the channel status reply
keeps its shape."""

from __future__ import annotations

import httpx

from app.adapters.hikvision.adapter import HikvisionAdapter
from app.modules.cameras.schemas import ChannelStatusItem

_STATUS = """<?xml version="1.0" encoding="UTF-8"?>
<InputProxyChannelStatusList xmlns="http://www.hikvision.com/ver20/XMLSchema">
<InputProxyChannelStatus><id>1</id><name>door</name><online>true</online>
</InputProxyChannelStatus>
<InputProxyChannelStatus><id>2</id><name>yard</name><online>false</online>
</InputProxyChannelStatus>
<InputProxyChannelStatus><id>3</id><name>gate</name></InputProxyChannelStatus>
</InputProxyChannelStatusList>"""


async def test_an_entry_without_online_is_not_reported() -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/ISAPI/ContentMgmt/InputProxy/channels/status"
        return httpx.Response(200, text=_STATUS)

    nvr = HikvisionAdapter(host="192.0.2.11", username="synthetic", password="synthetic", port=80)
    nvr._client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    nvr._connected = True

    channels = await nvr.get_channel_status_list()

    assert [(c["id"], c["online"], c["online_reported"]) for c in channels] == [
        (1, True, True),
        (2, False, True),
        (3, False, False),
    ]
    # The channel status reply keeps its fields: the new key is not part of it.
    assert set(ChannelStatusItem.model_validate(channels[2]).model_dump()) == {
        "id",
        "name",
        "online",
        "ip_address",
    }
