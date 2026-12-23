# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The inputs of FreePBX's GraphQL writes, checked the way FreePBX checks them.

Taken from the source of the core, ringgroups and voicemail modules on the lab PBX
(FreePBX 17.0.33, 2026-12-22). Its GraphQL library converts nothing: text must be text, a
yes/no a boolean, a number a number, and a field it does not know refuses the whole change.
The stand-ins for a PBX in the write tests ask ``refusal`` first, so a wrong type fails
here and not on an operator's PBX (E183: a ring time sent as 20 instead of "20").

FreePBX's extension inputs have one field more than listed: its emergency caller ID, which
FreeSDN never sends (E567). Sent anyway, it is an unknown field here.
"""

from __future__ import annotations

import json
import re
from typing import Any

_EXTENSION = {
    "extensionId": "ID!",
    "tech": "String",
    "channelName": "String",
    "outboundCid": "String",
    "umEnable": "Boolean",
    "umGroups": "String",
    "vmEnable": "Boolean",
    "vmPassword": "String",
    "callerID": "String",
    "umPassword": "String",
    "maxContacts": "String",
    "ringtimer": "String",
}
_RING_GROUP = {
    "groupNumber": "ID!",
    "description": "String",
    "ringTime": "String",
    "groupPrefix": "String",
    "callerMessage": "String",
    "postAnswer": "String",
    "alertInfo": "String",
    "needConf": "Boolean",
    "receiverMessageConfirmCall": "String",
    "receiverMessage": "String",
    "ringingMusic": "String",
    "ignoreCallForward": "Boolean",
    "ignoreCallWait": "Boolean",
    "pickupCall": "Boolean",
    "callRecording": "String",
    "callProgress": "Boolean",
    "answeredElseWhere": "Boolean",
    "overrideRingerVolume": "String",
    "changecid": "String",
    "fixedcid": "String",
}
_ROUTE = {
    "cidnum": "String",
    "description": "String",
    "privacyman": "Boolean",
    "alertinfo": "String",
    "ringing": "Boolean",
    "mohclass": "String",
    "grppre": "String",
    "delay_answer": "Int",
    "pricid": "Boolean",
    "pmmaxretries": "String",
    "pmminlength": "String",
    "reversal": "Boolean",
    "rvolume": "String",
    "fanswer": "Boolean",
    "destination": "String!",
}

#: Input type -> field -> type, "!" for one that must be there.
INPUTS: dict[str, dict[str, str]] = {
    "addExtensionInput": {**_EXTENSION, "name": "String!", "email": "String!"},
    "updateExtensionInput": {
        **_EXTENSION,
        "name": "String",
        "email": "String",
        "extPassword": "String",
    },
    "deleteExtensionInput": {"extensionId": "ID!"},
    "updateCoreUserInput": {
        "extension": "ID!",
        "password": "String",
        "name": "String",
        "voicemail": "String",
        "ringtimer": "Int",
        "noanswer": "String",
        "recording": "String",
        "outboundcid": "String",
        "sipname": "String",
        "noanswer_cid": "String!",
        "busy_cid": "String!",
        "chanunavail_cid": "String!",
        "noanswer_dest": "String!",
        "busy_dest": "String!",
        "chanunavail_dest": "String!",
        "mohclass": "String",
        "callwaiting": "String",
        "recording_in_external": "String",
        "recording_out_external": "String",
        "recording_in_internal": "String",
        "recording_out_internal": "String",
        "recording_ondemand": "String",
        "recording_priority": "Int",
    },
    "enableVoiceMailInput": {
        "extensionId": "String!",
        "password": "String!",
        "name": "String",
        "email": "String",
        "pager": "String",
        "saycid": "Boolean",
        "envelope": "Boolean",
        "attach": "Boolean",
        "delete": "Boolean",
    },
    "disableVoiceMailInput": {"extensionId": "String!"},
    "addRingGroupInput": {**_RING_GROUP, "strategy": "String!", "extensionList": "String!"},
    "updateRingGroupInput": {**_RING_GROUP, "strategy": "String", "extensionList": "String"},
    "DeleteRingGroupInput": {"groupNumber": "Int!"},
    "addInboundRouteInput": {**_ROUTE, "extension": "String"},
    "updateInboundRouteInput": {
        **_ROUTE,
        "extension": "String!",
        "oldExtension": "String",
        "oldCidnum": "String",
    },
    "removeInboundRouteInput": {"id": "ID!"},
    "doreloadInput": {},
    "updateSettingsInput": {"keyword": "String", "value": "String"},
}

_FITS = {
    "String": lambda value: isinstance(value, str),
    "ID": lambda value: isinstance(value, str) or type(value) is int,
    "Boolean": lambda value: isinstance(value, bool),
    "Int": lambda value: type(value) is int,
}


def fits(kind: str, value: Any) -> bool:
    """Whether FreePBX takes ``value`` for a field declared as ``kind``."""
    return _FITS[kind.rstrip("!")](value)


def refusal(query: str, variables: dict[str, Any] | None) -> str | None:
    """FreePBX's error for a write whose ``$input`` is not as its schema declares it."""
    declared = re.search(r"mutation\s*\(\s*\$input:\s*(\w+)!", query)
    if declared is None:
        return None
    fields = INPUTS.get(declared.group(1))
    if fields is None:
        return f'Unknown type "{declared.group(1)}".'
    given = {k: v for k, v in ((variables or {}).get("input") or {}).items() if v is not None}
    wrong = 'Variable "$input" got invalid value; '
    for name, kind in fields.items():
        if kind.endswith("!") and name not in given:
            return f'{wrong}Field "{name}" of required type "{kind}" was not provided.'
    for name, value in given.items():
        if name not in fields:
            return f'{wrong}Field "{name}" is not defined by type "{declared.group(1)}".'
        kind = fields[name].rstrip("!")
        if not fits(kind, value):
            shown = json.dumps(value)
            return (
                f'Variable "$input" got invalid value {shown} at "input.{name}"; {kind} cannot '
                f"represent a non {kind.lower()} value: {shown}"
            )
    return None
