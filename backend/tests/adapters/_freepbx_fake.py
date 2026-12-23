# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A stand-in for FreePBX's API application that writes the way FreePBX writes.

Read in the source of the lab PBX (FreePBX 17, core 17.0.19, 2026-12-22). FreePBX changes an
inbound route or an extension by deleting it and adding it again from the request, and gives
every field that was not sent its default; its answer is "updated" all the same (E580). A
stand-in that merges the change into the old row passes a client that loses settings.

Inputs are checked by ``_freepbx_inputs``; a query of a field the type does not have is
refused whole, as FreePBX does.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
from collections.abc import Callable
from typing import Any

from app.adapters.freepbx.exceptions import (
    AMIProtocolError,
    AMITimeoutError,
    FreePBXApiError,
    FreePBXConnectionError,
)
from app.adapters.freepbx.rest_client import FreePBXRestClient
from tests.adapters._freepbx_inputs import refusal

ROUTE_DEFAULTS: dict[str, Any] = {
    "description": "",
    "privacyman": False,
    "alertinfo": "",
    "ringing": False,
    "mohclass": "default",
    "grppre": "",
    "delay_answer": 0,
    "pricid": False,
    "pmmaxretries": "3",
    "pmminlength": "10",
    "reversal": False,
    "rvolume": "",
    "fanswer": False,
}
USER_DEFAULTS: dict[str, Any] = {
    "password": "",
    "name": "",
    "voicemail": "novm",
    "ringtimer": 15,
    "noanswer": "",
    "recording": "",
    "outboundcid": "",
    "sipname": "",
    "noanswer_cid": "",
    "busy_cid": "",
    "chanunavail_cid": "",
    "noanswer_dest": "",
    "busy_dest": "",
    "chanunavail_dest": "",
    "mohclass": "default",
    "callwaiting": "enabled",
    "recording_in_external": "dontcare",
    "recording_out_external": "dontcare",
    "recording_in_internal": "dontcare",
    "recording_out_internal": "dontcare",
    "recording_ondemand": "disabled",
    "recording_priority": 10,
}
#: The names ``coreuser`` shows fields by where they are not the table's.
SHOWN_AS = {
    "outboundcid": "outboundCid",
    "noanswer_cid": "noanswerCid",
    "busy_cid": "busyCid",
    "chanunavail_cid": "chanunavailCid",
    "noanswer_dest": "noanswerDestination",
    "busy_dest": "busyDestination",
    "chanunavail_dest": "chanunavailDestination",
}
#: What writing a user's row leaves in Asterisk's database; None is no entry.
ASTDB_DEFAULTS: dict[str, str | None] = {
    "screen": None,
    "pinless": None,
    "accountcode": "",
    "rvolume": "",
    "cwtone": "disabled",
    "answermode": "disabled",
    "intercom": "enabled",
    "dialopts": None,
}


class FakeAstdb:
    """The AMI client's access to Asterisk's database. ``refuses`` holds the actions the AMI
    user has no permission for."""

    def __init__(self) -> None:
        self.connected = True
        self.entries: dict[str, str] = {}
        #: The entries that are the user's own name and caller ID.
        self.of_the_user: dict[str, str] = {}
        self.refuses: set[str] = set()
        #: An action that works once: the AMI user lost its permission, or the connection.
        self.refuses_after_the_first = ""
        #: After this many more questions Asterisk stops answering; each of those times out.
        self.answers_left: int | None = None
        self.unanswered = 0
        #: Seconds each answer takes.
        self.takes = 0.0
        #: Called before each question.
        self.asked: Callable[[], Any] | None = None
        #: FreePBX's Advanced Settings with the defaults of two entries.
        self.advanced = {"CONCURRENCYLIMITDEFAULT": "3", "CFRINGTIMERDEFAULT": "0"}
        self.written: list[tuple[str, str]] = []

    def set_defaults(self, number: str, user: dict[str, Any] | None = None) -> None:
        """What FreePBX leaves for an extension whose user it wrote."""
        for key, field in (("outboundcid", "outboundcid"), ("cidname", "name")):
            self.of_the_user[f"{number}/{key}"] = str((user or {}).get(field) or "")
        own = {
            "cidnum": number,
            "concurrency_limit": self.advanced["CONCURRENCYLIMITDEFAULT"],
            "cfringtimer": self.advanced["CFRINGTIMERDEFAULT"],
        }
        for key, value in {**ASTDB_DEFAULTS, **own}.items():
            if value is None:
                self.entries.pop(f"{number}/{key}", None)
            else:
                self.entries[f"{number}/{key}"] = value

    async def _allowed(self, action: str) -> None:
        if self.asked is not None:
            self.asked()
        if self.takes:
            await asyncio.sleep(self.takes)
        if self.answers_left is not None:
            if self.answers_left == 0:
                self.unanswered += 1
                raise AMITimeoutError(f"AMI action '{action}' timed out after 10.0s")
            self.answers_left -= 1
        if action in self.refuses:
            raise AMIProtocolError(f"AMI action '{action}' was refused: Permission denied")

    async def database_get(self, family: str, key: str) -> str | None:
        await self._allowed("DBGet")
        assert family == "AMPUSER"
        return self.entries.get(key, self.of_the_user.get(key))

    async def database_put(self, family: str, key: str, value: str) -> None:
        await self._allowed("DBPut")
        assert family == "AMPUSER"
        self.entries[key] = value
        self.written.append(("DBPut", key))
        self.refuses |= {self.refuses_after_the_first} & {"DBPut"}

    async def database_delete(self, family: str, key: str) -> None:
        await self._allowed("DBDel")
        assert family == "AMPUSER"
        del self.entries[key]
        self.written.append(("DBDel", key))


class FakeFreePbx:
    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], dict[str, Any]] = {}
        self.users: dict[str, dict[str, Any]] = {}
        self.devices: dict[str, dict[str, str]] = {}
        self.mailboxes: dict[str, dict[str, Any]] = {}
        self.groups: dict[str, dict[str, Any]] = {}
        self.astdb = FakeAstdb()
        self.reloads = 0
        self.calls: list[tuple[str, dict[str, Any]]] = []
        #: Mutation or query -> the error it is answered with.
        self.errors: dict[str, str] = {}
        #: Fields FreePBX does not store as sent.
        self.ignores: set[str] = set()
        #: Fields of a route it keeps as they were.
        self.keeps: set[str] = set()
        #: How many changes fail in the middle: the old row is deleted, none is added.
        self.fails_half_way = 0
        #: Parts of an extension FreePBX answers with null.
        self.hidden: set[str] = set()
        #: Entries of Asterisk's database somebody else writes during the change.
        self.changed_in_between: dict[str, str] = {}
        #: The same with "updated" as the answer.
        self.says_it_worked = False
        #: Mutation -> the error it is answered with once it is made.
        self.complains: dict[str, str] = {}
        #: For each of the next writes that gets no answer: what FreePBX still does with it,
        #: one step before each later question. "" nothing yet, "gone" the user's row is
        #: deleted, "row" the new row is there and Asterisk's database is as it was, "made"
        #: all of it, "unread" that question fails (a write does not).
        self.unanswered: list[list[str]] = []
        #: How many questions after the first write get no answer.
        self.reads_lost = 0
        #: Seconds an answer takes, and seconds until one that never comes is given up.
        self.takes = 0.0
        self.given_up_after = 0.0
        #: Query -> the seconds its answer takes in place of ``takes``.
        self.takes_for: dict[str, float] = {}
        #: It works off its requests one by one, as with one PHP session for all of them.
        self.one_at_a_time = False
        self._turn = asyncio.Lock()
        self._open: tuple[str, dict[str, Any], list[str]] | None = None
        self.destination_is_an_object = False
        #: Its Call Waiting module answers ``callwaiting`` as yes or no, in place of core.
        self.has_call_waiting_module = True
        self._secrets = 0

    # ── for the tests ────────────────────────────────────────────────────────

    def add_route(self, extension: str, cidnum: str = "", **fields: Any) -> None:
        route = {"extension": extension, "cidnum": cidnum, **ROUTE_DEFAULTS, **fields}
        self.routes[(extension, cidnum)] = route

    def add_user(self, number: str, **fields: Any) -> None:
        self.users[number] = {**USER_DEFAULTS, **fields}
        self.devices[number] = {"secret": self._new_secret(), "emergency_cid": ""}
        self.astdb.set_defaults(number, self.users[number])

    @property
    def writes(self) -> list[str]:
        return [field for field, _ in self.sent]

    @property
    def sent(self) -> list[tuple[str, dict[str, Any]]]:
        """Each mutation and its input."""
        return [
            (self._field(query), variables.get("input") or {})
            for query, variables in self.calls
            if query.startswith("mutation")
        ]

    async def graphql(
        self,
        query: str,
        variables: dict[str, Any] | None = None,
        *,
        operation_name: str | None = None,
        idempotent: bool = False,
    ) -> dict[str, Any]:
        """In place of the client's ``_graphql``."""
        is_a_write = query.startswith("mutation")
        lost = self.go_on() == "unread" and not is_a_write
        if self.reads_lost and self.writes and not is_a_write:
            self.reads_lost -= 1
            lost = True
        if is_a_write and self.unanswered:
            self.calls.append((query, variables or {}))
            self._open = (query, variables or {}, self.unanswered.pop(0))
            lost = True
        takes = self.takes_for.get(self._field(query), self.takes)
        if seconds := self.given_up_after if lost else takes:
            async with self._turn if self.one_at_a_time else contextlib.nullcontext():
                await asyncio.sleep(seconds)
        if lost:
            raise FreePBXConnectionError("FreePBX GraphQL request failed: ") from TimeoutError()
        answer = self.answer(query, variables or {})
        if "errors" in answer:
            reason = answer["errors"][0].get("message", "returned HTTP 400")
            raise FreePBXApiError(f"FreePBX GraphQL error: {reason}")
        return answer["data"]

    def go_on(self) -> str:
        """The next step of the write nobody waits for any more."""
        if self._open is None or not self._open[2]:
            return ""
        query, variables, steps = self._open
        step = steps.pop(0)
        if step == "gone":
            del self.users[str(variables["input"]["extension"])]
        elif step == "row":
            self._write_row(variables["input"])
        elif step == "made":
            getattr(self, f"_{self._field(query)}")(query, variables)
        return step

    def finish(self) -> None:
        """Every step that is left, once FreeSDN has stopped looking."""
        while self._open is not None and self._open[2]:
            self.go_on()

    # ── the PBX ──────────────────────────────────────────────────────────────

    @staticmethod
    def _field(query: str) -> str:
        found = re.search(r"\{\s*(?:\w+:\s*)?(\w+)", query)
        assert found is not None, query
        return found.group(1)

    def _new_secret(self) -> str:
        self._secrets += 1
        return f"made-by-the-pbx-{self._secrets}"

    def answer(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((query, variables))
        field = self._field(query)
        refused = refusal(query, variables)
        if refused is None:
            refused = self.errors.get(field)
        if refused is None:
            try:
                handler = getattr(self, f"_{field}", None)
                assert handler is not None, f"no field {field}"
                data = {field: handler(query, variables)}
                if aliases := re.findall(rf"(\w+): {field}\(keyword: \$(\w+)\)", query):
                    data = {a: handler(query, {"keyword": variables[v]}) for a, v in aliases}
                refused = self.complains.get(field)
                if refused is None:
                    return {"data": data}
            except _Refused as exc:
                refused = str(exc)
            except _RefusedWithoutAReason:
                return {"errors": [{"status": False}]}
        return {"errors": [{"message": refused}]}

    @staticmethod
    def _asked(query: str, block: str, row: dict[str, Any]) -> dict[str, Any]:
        """The fields the query asks of ``row``; one it does not have refuses the query."""
        found = re.search(rf"{block}\s*\{{([^{{}}]*)\}}", query)
        assert found is not None, query
        fields = found.group(1).split()
        for name in fields:
            if name not in row:
                raise _Refused(f'Cannot query field "{name}" on type "{block}".')
        return {name: row[name] for name in fields}

    def _half_way(self) -> bool:
        """Stop here, with the old row deleted, while ``fails_half_way`` says so."""
        if not self.fails_half_way:
            return False
        self.fails_half_way -= 1
        if not self.says_it_worked:
            raise _Refused("Internal server error")
        return True

    # inbound routes

    def _allInboundRoutes(self, query: str, _variables: dict[str, Any]) -> dict[str, Any]:
        if self.destination_is_an_object and "destinationConnection" in query:
            raise _Refused('Field "destinationConnection" must have a selection of subfields.')
        rows = [
            {
                **route,
                "id": f"{route['extension']}/{route['cidnum']}",
                "destinationConnection": f"Extensions:{route.get('destination', '')}",
            }
            for route in self.routes.values()
        ]
        if not rows:  # the query is checked all the same
            blank = {"id": "", "extension": "", "cidnum": "", "destinationConnection": ""}
            self._asked(query, "inboundRoutes", {**ROUTE_DEFAULTS, **blank})
        return {
            "inboundRoutes": [self._asked(query, "inboundRoutes", row) for row in rows],
            "totalCount": len(rows),
        }

    @staticmethod
    def _destination_is_wrong(inp: dict[str, Any]) -> bool:
        parts = str(inp.get("destination", "")).split(",")
        return len(parts) < 3 or not all(part.strip() for part in parts)

    def _add_route(self, inp: dict[str, Any]) -> bool:
        key = (str(inp.get("extension") or ""), str(inp.get("cidnum") or ""))
        if key in self.routes:
            return False
        sent = {k: v for k, v in inp.items() if k in ROUTE_DEFAULTS and k not in self.ignores}
        self.add_route(*key, **sent, destination=inp["destination"])
        if self.routes[key]["rvolume"] == "0":
            self.routes[key]["rvolume"] = ""
        return True

    def _addInboundRoute(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        if self._destination_is_wrong(variables["input"]):
            return {"status": False, "message": "Please provide the valid `destination` value"}
        if not self._add_route(variables["input"]):
            return {"status": False, "message": "Inbound Route already exists"}
        return {"status": True, "message": "Inbound Route created successfully"}

    def _updateInboundRoute(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        inp = variables["input"]
        if self._destination_is_wrong(inp):
            return {"status": False, "message": "Please provide the valid `destination` value"}
        key = (inp["extension"], inp.get("cidnum") or "")
        old = (inp.get("oldExtension") or "", inp.get("oldCidnum") or "")
        if not (old[0] and old[1]):
            # Without both old values it looks for the route by the new ones.
            old = key
            if key not in self.routes:
                return {"status": False, "message": "Inbound Route does not exists"}
        before = self.routes.pop(old, {})
        self._half_way()
        inp = {**inp, **{k: before[k] for k in self.keeps}}
        self._add_route(inp)  # a taken pair adds nothing, and is not said
        return {"status": True, "message": "Inbound Route updated successfully"}

    def _removeInboundRoute(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        parts = str(variables["input"]["id"]).split("/")
        key = (parts[0], parts[1] if len(parts) > 1 else "")
        if self.routes.pop(key, None) is None:
            return {"status": False, "message": "Inbound Route not found"}
        return {"status": True, "message": "Inbound Route deleted successfully"}

    # extensions

    def _shown_user(self, number: str) -> dict[str, Any]:
        user = self.users.get(number)
        row = USER_DEFAULTS if user is None else user
        shown = {SHOWN_AS.get(k, k): (None if user is None else v) for k, v in row.items()}
        if self.has_call_waiting_module and user is not None:
            shown["callwaiting"] = user["callwaiting"] == "enabled"
        secret = self.devices[number]["secret"] if number in self.devices else None
        return {**shown, "extPassword": secret}

    def _fetchAllExtensions(self, query: str, _variables: dict[str, Any]) -> dict[str, Any]:
        if not self.users:  # FreePBX answers an empty list this way
            raise _Refused("Sorry unable to find extensions")
        rows = [
            {"id": n, "extensionId": n, "user": self._asked(query, "user", self._shown_user(n))}
            for n in self.users
        ]
        return {"status": True, "totalCount": len(rows), "extension": rows}

    def _fetchExtension(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        number = str(variables["id"])
        answer: dict[str, Any] = {"status": number in self.devices}
        if "coreDevice" in query:
            device = self.devices.get(number, {})
            row = {"emergencyCid": device.get("emergency_cid")}
            answer["coreDevice"] = self._asked(query, "coreDevice", row)
            answer |= dict.fromkeys(self.hidden)
        else:
            answer["user"] = self._asked(query, "user", self._shown_user(number))
        return answer

    def _mailbox(self, number: str, pin: str | None, **fields: Any) -> None:
        """FreePBX writes a mailbox whole: blank text and "no" for what was not sent."""
        options = {k: "yes" if fields.get(k) else "no" for k in OPTIONS}
        text = {k: fields.get(k) or "" for k in ("name", "email", "pager")}
        self.mailboxes[number] = {"context": "default", "password": pin, **text, **options}
        self.users[number]["voicemail"] = "default"

    def _addExtension(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        inp = variables["input"]
        number = str(inp["extensionId"])
        if number in self.users:
            return {"status": False, "message": "This device id is already in use"}
        self.add_user(number, name=inp["name"], outboundcid=inp.get("outboundCid", ""))
        self.astdb.entries[f"{number}/dialopts"] = ""  # as its quick create leaves it
        if inp.get("vmEnable") and inp.get("vmPassword"):
            self._mailbox(number, inp["vmPassword"], name=inp["name"])
        return {"status": True, "message": "Extension created successfully"}

    def _updateExtension(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        """Deleted and made again: a new SIP secret, and no caller ID that was not sent."""
        inp = variables["input"]
        number = str(inp["extensionId"])
        user = self.users[number]
        user["outboundcid"] = inp.get("outboundCid", "")
        user["name"] = inp.get("name", user["name"])
        self.devices[number] = {"secret": self._new_secret(), "emergency_cid": ""}
        return {"status": True, "message": "Extension has been updated successfully"}

    def _updateCoreUser(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        inp = variables["input"]
        number = str(inp["extension"])
        self.users.pop(number, None)
        self.astdb.entries.pop(f"{number}/screen", None)
        if self._half_way():
            return {"coreuser": {"name": None}}
        self._write_row(inp)
        self.astdb.set_defaults(number, self.users[number])
        self.astdb.entries.update(self.changed_in_between)
        return {"coreuser": {"name": self.users[number]["name"]}}

    def _write_row(self, inp: dict[str, Any]) -> None:
        """The user's row, which FreePBX writes before Asterisk's database."""
        number = str(inp["extension"])
        sent = {k: v for k, v in inp.items() if k in USER_DEFAULTS and k not in self.ignores}
        box = self.mailboxes.get(number)
        sent["voicemail"] = "novm" if box is None else box["context"]
        sent["mohclass"] = "default"  # not among the columns it writes
        self.users[number] = {**USER_DEFAULTS, **sent}

    def _deleteExtension(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        number = str(variables["input"]["extensionId"])
        if number not in self.users:
            return {"status": False, "message": "Extension does not exists."}
        self.users.pop(number)
        self.devices.pop(number)
        self.mailboxes.pop(number, None)
        return {"status": True, "message": "Extension deleted successfully"}

    def _fetchVoiceMail(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        box = self.mailboxes.get(str(variables["id"]))
        if box is None:
            raise _RefusedWithoutAReason
        shown = {k: v for k, v in box.items() if k != "options"}
        return self._asked(query, r"fetchVoiceMail\([^)]*\)", {"status": True, **shown})

    def _enableVoiceMail(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        inp = {k: v for k, v in variables["input"].items() if k not in ("extensionId", "password")}
        number = str(variables["input"]["extensionId"])
        self._mailbox(number, variables["input"]["password"], **inp)
        entries = self.astdb.entries
        for name in ("novmpw", "novmstar"):
            entries.pop(f"{number}/{name}", None)
        for name in [n for n in entries if re.fullmatch(rf"{number}/vmx/\w+/0/\w+", n)]:
            del entries[name]
        if f"{number}/vmx/unavail/state" in entries:
            for mode in ("unavail", "busy", "temp"):
                entries[f"{number}/vmx/{mode}/state"] = "blocked"
        return {"status": True, "message": "Voicemail has been created successfully"}

    def _disableVoiceMail(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        number = str(variables["input"]["extensionId"])
        if self.mailboxes.pop(number, None) is None:
            return {"status": False, "message": "Sorry,voicemail does not  exists."}
        self.users[number]["voicemail"] = "novm"
        return {"status": True, "message": "Voicemail has been disabled"}

    # ring groups: the one write FreePBX merges into the stored row

    def _fetchAllRingGroups(self, _query: str, _variables: dict[str, Any]) -> dict[str, Any]:
        if not self.groups:
            raise _Refused("Sorry, unable to find any ringgroup")
        rows = list(self.groups.values())
        return {"ringgroups": rows, "totalCount": len(rows), "status": True}

    def _addRingGroup(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        inp = variables["input"]
        number = str(inp["groupNumber"])
        self.groups[number] = {
            "id": number,
            "groupNumber": int(number),
            "description": inp["description"],
            "groupList": inp["extensionList"],
            "groupTime": int(inp.get("ringTime", 20)),
            "strategy": inp["strategy"],
        }
        return {"status": True, "message": "done"}

    def _updateRingGroup(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        inp = variables["input"]
        group = self.groups[str(inp["groupNumber"])]
        group["description"] = inp.get("description", group["description"])
        return {"status": True, "message": "done"}

    def _deleteRingGroup(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        self.groups.pop(str(variables["input"]["groupNumber"]))
        return {"status": True, "message": "done"}

    # its Advanced Settings

    def _fetchAdvanceSetting(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        return {"status": True, "value": self.astdb.advanced.get(variables.get("keyword", ""))}

    def _updateAdvanceSettings(self, _query: str, variables: dict[str, Any]) -> dict[str, Any]:
        self.astdb.advanced[variables["input"]["keyword"]] = variables["input"]["value"]
        return {"status": True, "message": "Setting's updated successfully"}

    def _doreload(self, _query: str, _variables: dict[str, Any]) -> dict[str, Any]:
        self.reloads += 1
        return {"status": True, "message": "done"}


def client_of(pbx: FakeFreePbx) -> FreePBXRestClient:
    """The client, logged in to ``pbx``. Its writes are counted as on a real one."""
    client = FreePBXRestClient(
        host="pbx.example.test",
        username="admin",
        password="x",
        api_client_id="cid",
        api_client_secret="csec",
    )
    client._auth_mode = "oauth2"
    client._graphql_uncounted = pbx.graphql  # type: ignore[method-assign]
    return client


OPTIONS = ("attach", "saycid", "envelope", "delete")


class _Refused(Exception):
    """FreePBX's own error for a request."""


class _RefusedWithoutAReason(Exception):
    """HTTP 400 with ``{"errors": [{"status": false}]}``, as for a mailbox that is not there."""
