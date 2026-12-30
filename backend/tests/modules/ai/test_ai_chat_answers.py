# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The assistant's calls reach the provider in its own shape, and its answers, its token
count and its tools tell the truth (E407 to E411, E415, E428).

Real PostgreSQL. The provider's HTTP answers come from an ``httpx.MockTransport``, and
the month's token counter is a dictionary with Valkey's three calls.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections import defaultdict
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select, text

from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.core.events import event_bus
from app.core.fabric import ai_bridge
from app.core.fabric.execution import OperationResult
from app.core.fabric.executor import operation_executor
from app.core.fabric.operations import Operation
from app.core.fabric.registry import fabric_registry
from app.core.site_access import level_for_method, request_need_var
from app.db import session as db_module
from app.models.alert_rules import Alert, AlertRule, AlertSeverity
from app.models.automation import AutomationExecutionRecord, AutomationRuleRecord
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.modules.ai import api
from app.modules.ai import service as service_module
from app.modules.ai.governance import LLMBudgetExceededError, LLMOperation, governance
from app.modules.ai.models import (
    AIConversation,
    AIMessage,
    AIProviderConfig,
    LLMCallLog,
    OrgLLMPolicy,
)
from app.modules.ai.providers import anthropic as anthropic_module
from app.modules.ai.providers import ollama as ollama_module
from app.modules.ai.providers import openai as openai_module
from app.modules.ai.service import MAX_TOOL_ITERATIONS, AIChatService, _encrypt
from app.modules.ai.tools import TOOL_REGISTRY, AITool, load_tools
from app.modules.models import OrganizationModule
from app.services.analytics import DEVICE_RX_BYTES


class _Counter:
    """The month's reserved tokens, as Valkey keeps them."""

    def __init__(self) -> None:
        self.values: dict[str, int] = defaultdict(int)

    async def incrby(self, key: str, by: int) -> int:
        self.values[key] += by
        return self.values[key]

    async def decrby(self, key: str, by: int) -> int:
        return await self.incrby(key, -by)

    async def expire(self, _key: str, _seconds: int) -> None:
        return None

    @property
    def reserved(self) -> int:
        return sum(self.values.values())


class _Provider:
    """One model server: the requests it got, and the answers it still has to give."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.answers: list[Any] = []
        self.on_ask: Any = lambda: None

    @property
    def bodies(self) -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in self.requests if r.content]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"data": [], "models": []})
        self.on_ask()
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, int):
            return httpx.Response(answer, json={"error": {"message": "refused"}})
        return httpx.Response(200, json=answer)


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> _Provider:
    fake = _Provider()

    def _client(**kwargs: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=kwargs.get("base_url", ""),
            headers=kwargs.get("headers"),
            transport=httpx.MockTransport(fake),
        )

    for module in (anthropic_module, ollama_module, openai_module):
        monkeypatch.setattr(module, "build_async_client", _client)
    return fake


@pytest.fixture
def counter(monkeypatch: pytest.MonkeyPatch) -> _Counter:
    fake = _Counter()
    monkeypatch.setattr(event_bus, "_redis", fake)
    return fake


@pytest.fixture
def warnings(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    seen: list[Any] = []

    async def _publish(event: Any, **_kwargs: Any) -> None:
        seen.append(event)

    monkeypatch.setattr(event_bus, "publish", _publish)
    return seen


@pytest_asyncio.fixture
async def world(db_session, monkeypatch: pytest.MonkeyPatch, counter, warnings, server):
    monkeypatch.setenv("LLM_GLOBALLY_ENABLED", "true")
    load_tools()
    org = Organization(name="assistant", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    person = User(
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex,
        organization_id=org.id,
        role="super_admin",
        hashed_password="x",
        is_active=True,
    )
    policy = OrgLLMPolicy(
        organization_id=org.id, llm_org_policy="cloud_approved", monthly_token_budget=1_000_000
    )
    db_session.add_all([person, policy])
    await db_session.commit()

    @contextlib.asynccontextmanager
    async def _after_the_request() -> AsyncIterator[Any]:
        await db_session.rollback()  # the request's session ends without a commit
        yield db_session

    monkeypatch.setattr(db_module, "async_session_factory", _after_the_request)
    return SimpleNamespace(
        db=db_session,
        org=org,
        policy=policy,
        user=CurrentUser(user=person, permissions=["*"]),
        counter=counter,
        warnings=warnings,
        server=server,
    )


async def _set_up(w: SimpleNamespace, provider: str, **values: Any) -> None:
    w.db.add(
        AIProviderConfig(
            organization_id=w.org.id,
            provider=provider,
            is_enabled=True,
            api_key_encrypted=None if provider == "ollama" else _encrypt("k-1"),
            **values,
        )
    )
    await w.db.commit()


def _openai(
    text: str = "", *, call: str | None = None, finish: str = "stop", arguments: str = "{}"
) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": text}
    if call:
        message["tool_calls"] = [
            {"id": "c1", "type": "function", "function": {"name": call, "arguments": arguments}}
        ]
    return {
        "choices": [{"message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": 60, "completion_tokens": 40, "total_tokens": 100},
        "model": "m",
    }


def _anthropic(*blocks: dict[str, Any], stop: str = "end_turn") -> dict[str, Any]:
    return {
        "content": list(blocks),
        "stop_reason": stop,
        "usage": {"input_tokens": 60, "output_tokens": 40},
        "model": "m",
    }


@pytest.fixture
def probe(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """A tool answering what a SUM and a date column give."""
    called: list[dict[str, Any]] = []

    async def _handler(user: Any, db: Any, **kwargs: Any) -> dict[str, Any]:
        called.append(kwargs)
        return {"total": Decimal("12"), "at": datetime(2026, 12, 1, tzinfo=UTC)}

    parameters = {"type": "object", "properties": {"hours": {"type": "integer"}}}
    monkeypatch.setitem(
        TOOL_REGISTRY,
        "probe",
        AITool(name="probe", description="d", parameters=parameters, handler=_handler),
    )
    return called


# ── E407, E408, E410: one conversation, over both kinds of provider ──────────


async def test_a_later_question_sends_the_earlier_turn_in_its_order(world, probe) -> None:
    """E407: every message of a turn had the transaction's time, so the turn came back in
    reverse and the provider refused a result that stood before its call."""
    w = world
    await _set_up(w, "openai")
    w.server.answers = [_openai(call="probe"), _openai("first answer"), _openai("second answer")]
    chat = AIChatService()
    first = await chat.chat(w.user, w.db, "first question")
    await chat.chat(w.user, w.db, "second question", conversation_id=first["conversation_id"])

    sent = w.server.bodies[-1]["messages"]
    assert [m["role"] for m in sent] == ["system", "user", "assistant", "tool", "assistant", "user"]
    assert sent[1]["content"] == "first question"
    assert sent[4]["content"] == "first answer"
    assert sent[5]["content"] == "second question"


async def _conversation(w: SimpleNamespace, rows: list[dict[str, Any]], **values: Any) -> Any:
    values = {"provider": "openai", "model": "gpt-4o", **values}
    stored = AIConversation(user_id=w.user.id, organization_id=w.org.id, **values)
    w.db.add(stored)
    await w.db.flush()
    w.db.add_all([AIMessage(conversation_id=stored.id, **row) for row in rows])
    await w.db.commit()
    return stored.id


@pytest.mark.parametrize("ids", [range(6), reversed(range(6))], ids=["up", "down"])
async def test_a_turn_stored_with_one_time_is_read_in_its_order(world, ids) -> None:
    """E407: until 27.01 the rows of a turn had one time, so the database gave them back in
    any order, and the provider refused a conversation begun before the upgrade for good."""
    w = world
    await _set_up(w, "openai")
    calls = [
        {"id": c, "type": "function", "function": {"name": "probe", "arguments": "{}"}}
        for c in ("c1", "c2")
    ]
    turn = [
        {"role": "user", "content": "first question"},
        {"role": "assistant", "content": "", "tool_calls": calls[:1]},
        {"role": "tool", "content": "one", "tool_call_id": "c1", "tool_name": "probe"},
        {"role": "assistant", "content": "", "tool_calls": calls[1:]},
        {"role": "tool", "content": "two", "tool_call_id": "c2", "tool_name": "probe"},
        {"role": "assistant", "content": "first answer"},
    ]
    at = datetime(2026, 11, 1, tzinfo=UTC)
    rows = [
        {**row, "id": UUID(int=n + 1), "created_at": at} for row, n in zip(turn, ids, strict=True)
    ]
    old = await _conversation(w, rows)

    w.server.answers = [_openai("second answer")]
    await AIChatService().chat(w.user, w.db, "second question", conversation_id=old)
    sent = w.server.bodies[-1]["messages"][1:]
    # Which of two calls came first is not stored; each result follows its own.
    assert [m["role"] for m in sent] == [
        *("user", "assistant", "tool", "assistant", "tool", "assistant"),
        "user",
    ]
    assert (sent[0]["content"], sent[5]["content"]) == ("first question", "first answer")
    for call, result in ((sent[1], sent[2]), (sent[3], sent[4])):
        assert call["tool_calls"][0]["id"] == result["tool_call_id"]

    shown = await api.get_conversation(old, current_user=w.user, session=w.db)
    assert [m["role"] for m in shown.messages[:6]] == [m["role"] for m in sent[:6]]
    assert shown.messages[5]["content"] == "first answer"


async def test_a_long_conversation_is_sent_from_a_question_on(world) -> None:
    """The newest 50 messages can begin with an answer, which Anthropic refuses."""
    w = world
    await _set_up(w, "anthropic")
    start = datetime(2026, 12, 1, tzinfo=UTC)
    rows = [
        {
            "role": "user" if n % 2 else "assistant",
            "content": f"m{n}",
            "created_at": start + timedelta(minutes=n),
        }
        for n in range(1, 62)
    ]
    # A last question that got no answer: 61 rows, and the window begins with an answer.
    old = await _conversation(w, rows, provider="anthropic", model="claude-sonnet-5-6")
    w.server.answers = [_anthropic({"type": "text", "text": "done"})]
    await AIChatService().chat(w.user, w.db, "and now?", conversation_id=old)
    first = w.server.bodies[-1]["messages"][0]
    assert (first["role"], first["content"]) == ("user", "m13")


@pytest.mark.parametrize("provider", ["ollama", "openai", "anthropic"])
async def test_a_conversation_whose_model_is_gone_goes_on_with_the_usual_one(
    world, provider
) -> None:
    """E409: until 27.01 a conversation with every provider was stored with gpt-4o."""
    w = world
    await _set_up(w, provider, default_model="usual")
    old = await _conversation(w, [], provider=provider)
    hello = {"type": "text", "text": "hello"}
    w.server.answers = [404, _anthropic(hello) if provider == "anthropic" else _openai("hello")]
    answer = await AIChatService().chat(w.user, w.db, "hi", conversation_id=old)
    assert [b["model"] for b in w.server.bodies] == ["gpt-4o", "usual"]
    assert (answer["message"], answer["model"]) == ("hello", "usual")
    kept = await w.db.scalar(select(AIConversation.model).where(AIConversation.id == old))
    assert kept == "usual"


@pytest.mark.parametrize(
    "usage", [None, {"prompt_tokens": 60, "completion_tokens": None, "total_tokens": None}]
)
@pytest.mark.parametrize("provider", ["openai", "ollama"])
async def test_an_answer_without_a_count_of_tokens_is_an_answer(world, provider, usage) -> None:
    w = world
    await _set_up(w, provider)
    w.server.answers = [{**_openai("done"), "usage": usage}]
    answer = await AIChatService().chat(w.user, w.db, "hello?", provider_id=provider)
    assert answer["message"] == "done"


async def test_a_value_json_cannot_hold_does_not_end_the_chat(world, probe) -> None:
    """E410: the bandwidth tool answers a Decimal, and the whole chat failed on it."""
    w = world
    await _set_up(w, "openai")
    w.server.answers = [_openai(call="probe"), _openai("done")]
    answer = await AIChatService().chat(w.user, w.db, "who uses most?")
    assert answer["message"] == "done"
    assert '"12"' in w.server.bodies[-1]["messages"][-1]["content"]


async def test_anthropic_gets_a_tool_call_in_its_own_shape(world, probe) -> None:
    """E408: it got OpenAI's shape, which it refuses with a 400, a temperature its
    current models refuse too, and tools without their parameters."""
    w = world
    await _set_up(w, "anthropic")
    w.server.answers = [
        _anthropic(
            {"type": "text", "text": "Let me look."},
            {"type": "tool_use", "id": "t1", "name": "probe", "input": {"hours": 2}},
            {"type": "tool_use", "id": "t2", "name": "probe", "input": {}},
            stop="tool_use",
        ),
        _anthropic({"type": "text", "text": "done"}),
    ]
    answer = await AIChatService().chat(w.user, w.db, "look", provider_id="anthropic")
    assert answer["message"] == "done"
    assert probe == [{"hours": 2}, {}]

    first, second = w.server.bodies
    offered = {t["name"]: t["input_schema"] for t in first["tools"]}
    assert offered["probe"]["properties"] == {"hours": {"type": "integer"}}
    for body in (first, second):
        assert not {"temperature", "top_p", "top_k"} & body.keys()
        assert all(set(m) == {"role", "content"} for m in body["messages"])
    question, called, results = second["messages"]
    assert question == {"role": "user", "content": "look"}
    assert called["role"] == "assistant"
    assert called["content"] == [
        {"type": "text", "text": "Let me look."},
        {"type": "tool_use", "id": "t1", "name": "probe", "input": {"hours": 2}},
        {"type": "tool_use", "id": "t2", "name": "probe", "input": {}},
    ]
    # Both results in one user message, as the API wants them.
    assert results["role"] == "user"
    assert [(b["type"], b["tool_use_id"]) for b in results["content"]] == [
        ("tool_result", "t1"),
        ("tool_result", "t2"),
    ]


# ── E518: a tool's credentials stay here ─────────────────────────────────────


SECRETS = ["wlan-pa", "ss 1", "tok-22", "pw-333", "psk-4444", "raw-55555", "com-666"]


@pytest.fixture
def secretive(monkeypatch: pytest.MonkeyPatch) -> None:
    """A tool whose answer holds a credential in each way one can stand in it."""

    async def _handler(user: Any, db: Any, **_kwargs: Any) -> dict[str, Any]:
        return {
            "name": "core-switch",
            "has_password": True,
            "password": None,
            "wifi": [{"ssid": "office", "preSharedKey": 'wlan-pa"ss 1'}],
            "vpn": {"peers": [{"private-key": {"value": "psk-4444"}}]},
            "note": "{'token': 'tok-22', 'x': 1}",
            "raw": '{"a": "{\\"password\\": \\"pw-333\\"}"}',
            "url": "https://u:raw-55555@h/",
            "snmp": {"community": "com-666"},
            "port_count": 48,
        }

    tool = AITool(name="probe", description="d", parameters={"type": "object"}, handler=_handler)
    monkeypatch.setitem(TOOL_REGISTRY, "probe", tool)


def _sent(w: SimpleNamespace) -> str:
    """Everything the provider got, with the quotes as the model reads them."""
    return "\n".join(m["content"] or "" for body in w.server.bodies for m in body["messages"])


async def test_a_cloud_provider_gets_no_credential_of_a_tool(world, secretive) -> None:
    """E518: in JSON a quote stands between the name and the colon, so the text pattern
    found none, and each password in a tool's answer went to the provider."""
    w = world
    await _set_up(w, "openai")
    w.server.answers = [_openai(call="probe"), _openai("done"), _openai("more")]
    chat = AIChatService()
    first = await chat.chat(w.user, w.db, "look")
    await chat.chat(w.user, w.db, "again", conversation_id=first["conversation_id"])
    sent = _sent(w)
    assert not [s for s in SECRETS if s in sent]
    # What is no credential arrives, and the answer still reads as JSON.
    tool = w.server.bodies[-1]["messages"][3]["content"]
    data = json.loads(tool.partition(">")[2].removesuffix("</tool_result>"))
    assert (data["name"], data["port_count"], data["has_password"]) == ("core-switch", 48, True)
    assert data["wifi"][0]["ssid"] == "office"


async def test_a_local_model_reads_the_answer_as_it_is(world, secretive) -> None:
    w = world
    await _set_up(w, "ollama")
    w.server.answers = [_openai(call="probe"), _openai("done")]
    await AIChatService().chat(w.user, w.db, "look", provider_id="ollama")
    assert "psk-4444" in _sent(w)


@pytest.mark.parametrize("cut", [False, True])
async def test_an_answer_stored_before_is_not_sent_with_its_credentials(world, probe, cut) -> None:
    w = world
    await _set_up(w, "openai")
    w.server.answers = [_openai(call="probe"), _openai("done"), _openai("more")]
    chat = AIChatService()
    first = await chat.chat(w.user, w.db, "look")
    stored = (await w.db.execute(select(AIMessage).where(AIMessage.role == "tool"))).scalar_one()
    text = '{"device": "sw1", "login": {"password": "pw-333"}}'
    if cut:
        text = text[:-4] + "... (truncated, 9 more chars)"
    stored.content = f'<tool_result name="probe">{text}</tool_result>'
    await w.db.commit()

    await chat.chat(w.user, w.db, "again", conversation_id=first["conversation_id"])
    tool = w.server.bodies[-1]["messages"][3]["content"]
    assert "pw-333" not in tool
    assert ("cut short" if cut else "sw1") in tool


@pytest.mark.parametrize(
    "text",
    [
        "the password: pw-333",
        "secret = pw-333",
        '{"user": "a", "password": "pw-333 x", "port": 22}',
        "{'token': 'pw-333 x', 'port': 22}",
        '"{\\"api_key\\": \\"pw-333 x\\", \\"port\\": 22}"',
    ],
)
async def test_a_credential_in_a_question_is_hidden_from_a_cloud_provider(world, text) -> None:
    w = world
    await _set_up(w, "openai")
    w.server.answers = [_openai("ok")]
    await AIChatService().chat(w.user, w.db, f"why does this fail? {text}")
    assert "why does this fail?" in _sent(w)
    assert "pw-333" not in _sent(w)


# ── E409: the model that is asked for ────────────────────────────────────────


@pytest.mark.parametrize(
    ("provider", "configured", "asked"),
    [
        ("anthropic", None, "claude-sonnet-5-6"),
        ("anthropic", "claude-opus-5-5", "claude-opus-5-5"),
        ("ollama", None, "llama3"),
        ("ollama", "qwen3", "qwen3"),
        ("openai", None, "gpt-4o"),
    ],
)
async def test_a_chat_asks_for_a_model_the_provider_has(world, provider, configured, asked) -> None:
    """E409: "gpt-4o" was asked of every provider with no model configured."""
    w = world
    await _set_up(w, provider, default_model=configured)
    text = {"type": "text", "text": "hi"}
    w.server.answers = [_anthropic(text) if provider == "anthropic" else _openai("hi")]
    answer = await AIChatService().chat(w.user, w.db, "hi", provider_id=provider)
    assert w.server.bodies[0]["model"] == asked
    assert answer["model"] == asked


async def test_an_automation_uses_the_provider_and_model_set_up(world) -> None:
    """E409: an LLM action naming no provider went to OpenAI, which was not set up, and
    to the built-in model where it was."""
    w = world
    await _set_up(w, "ollama", default_model="qwen3")
    w.server.answers = [_openai("network")]
    answer = await governance.execute_structured(
        w.db, w.org.id, LLMOperation.CLASSIFY, {"title": "x", "_labels": "network,other"}
    )
    assert answer["result"] == "network"
    assert w.server.bodies[0]["model"] == "qwen3"


# ── E411: a call that was not made costs nothing ─────────────────────────────


@pytest.mark.parametrize(
    ("stored", "said"),
    [
        (None, "not configured or not enabled"),
        ({"is_enabled": False}, "not configured or not enabled"),
        ({"is_enabled": True, "api_key_encrypted": "not-a-key"}, "Re-enter the key"),
    ],
)
async def test_the_chat_says_why_the_provider_cannot_be_used(world, stored, said) -> None:
    """E496: it answered "Invalid chat request" and the reason was only in the log."""
    if stored is not None:
        world.db.add(AIProviderConfig(organization_id=world.org.id, provider="openai", **stored))
        await world.db.commit()
    with pytest.raises(api.HTTPException) as refused:
        await api.chat(api.ChatRequest(message="hello"), current_user=world.user, session=world.db)
    assert refused.value.status_code == 400
    assert said in str(refused.value.detail)


async def test_no_other_fault_of_a_question_is_quoted(world) -> None:
    """E496: a fault that is not about the provider's setup stays in the log."""
    with pytest.raises(api.HTTPException) as refused:
        await api.chat(
            api.ChatRequest(message="hello", conversation_id=uuid4()),
            current_user=world.user,
            session=world.db,
        )
    assert refused.value.detail == "Invalid chat request"


async def test_a_chat_with_no_provider_gives_its_tokens_back(world) -> None:
    w = world
    with pytest.raises(ValueError):
        await AIChatService().chat(w.user, w.db, "hi", provider_id="anthropic")
    assert w.counter.reserved == 0


async def test_an_automation_with_no_provider_gives_its_tokens_back(world) -> None:
    w = world
    with pytest.raises(ValueError):
        await governance.execute_structured(
            w.db, w.org.id, LLMOperation.SUMMARIZE, {"text": "x"}, provider_id="anthropic"
        )
    assert w.counter.reserved == 0


async def test_a_refused_call_does_not_use_up_the_budget(world) -> None:
    """Each refusal added its estimate, so a raised budget was still used up."""
    w = world
    w.policy.monthly_token_budget = 1000
    await w.db.commit()
    for _ in range(3):
        with pytest.raises(LLMBudgetExceededError):
            await governance.check_token_budget(w.db, w.org.id, estimated_tokens=4000)
    assert w.counter.reserved == 0
    await governance.check_token_budget(w.db, w.org.id, estimated_tokens=900)
    assert w.counter.reserved == 900


async def _tokens_and_calls(w: SimpleNamespace, org: Any) -> tuple[int, list[Any]]:
    used = await w.db.scalar(
        select(OrgLLMPolicy.tokens_used_this_month).where(OrgLLMPolicy.organization_id == org)
    )
    calls = await w.db.scalars(select(LLMCallLog).where(LLMCallLog.organization_id == org))
    return used, [(c.operation, c.success, c.prompt_tokens + c.completion_tokens) for c in calls]


@pytest.mark.parametrize(
    ("answers", "split"),
    [
        ([_openai(call="probe"), _openai("done")], (120, 80)),
        ([_openai(call="probe"), 500], (60, 40)),
        # The second answer names only the total: nothing says that the model wrote them.
        (
            [_openai(call="probe"), {**_openai("done"), "usage": {"total_tokens": 100}}],
            (160, 40),
        ),
    ],
    ids=["works", "fails", "total only"],
)
async def test_the_tokens_the_model_wrote_are_its_own(world, probe, answers, split) -> None:
    """E1691: each chat was on record with all its tokens as the question's."""
    w = world
    org = w.org.id
    await _set_up(w, "openai")
    w.server.answers = answers
    with contextlib.suppress(httpx.HTTPStatusError):
        await AIChatService().chat(w.user, w.db, "hello")
    [call] = await w.db.scalars(select(LLMCallLog).where(LLMCallLog.organization_id == org))
    assert (call.prompt_tokens, call.completion_tokens) == split


async def test_the_list_counts_the_messages_of_each_conversation(world) -> None:
    """E1691: it said 0 for every one. The same number as in the conversation itself."""
    w = world
    row = {"role": "user", "content": "question"}
    counts = {await _conversation(w, [row] * number): number for number in (3, 0, 1)}
    listed = await api.list_conversations(current_user=w.user, session=w.db)
    assert {c.id: c.message_count for c in listed} == counts
    for key, number in counts.items():
        shown = await api.get_conversation(key, current_user=w.user, session=w.db)
        assert shown.message_count == number


@pytest.mark.parametrize(
    ("answers", "tokens"),
    [([500], 0), ([_openai(call="probe"), 500], 100)],
    ids=["first", "second"],
)
async def test_a_chat_that_fails_is_on_record_with_its_tokens(
    world, probe, answers, tokens
) -> None:
    """The page of the AI calls showed the ones that worked only, and the tokens of the
    turn before the failure were given back with the reservation."""
    w = world
    org = w.org.id
    await _set_up(w, "openai")
    w.server.answers = answers
    with pytest.raises(api.HTTPException) as failed:
        await api.chat(api.ChatRequest(message="hello"), current_user=w.user, session=w.db)
    assert failed.value.status_code == 503
    assert await _tokens_and_calls(w, org) == (tokens, [("chat", False, tokens)])
    assert w.counter.reserved == tokens
    # A question nothing was done for is not kept: it can be asked again. What a tool did
    # stays on record with its question.
    kept = (await w.db.scalars(select(AIMessage.role).order_by(AIMessage.created_at))).all()
    assert kept == (["user", "assistant", "tool"] if tokens else [])
    assert len((await w.db.scalars(select(AIConversation.id))).all()) == bool(tokens)


async def test_a_failed_question_leaves_its_conversation_as_it_was(world) -> None:
    w = world
    await _set_up(w, "openai")
    rows = [{"role": "user", "content": "before"}, {"role": "assistant", "content": "yes"}]
    start = datetime(2026, 12, 1, tzinfo=UTC)
    rows = [{**row, "created_at": start + timedelta(minutes=n)} for n, row in enumerate(rows)]
    old = await _conversation(w, rows)
    w.server.answers = [500]
    with pytest.raises(httpx.HTTPStatusError):
        await AIChatService().chat(w.user, w.db, "and now?", conversation_id=old)
    kept = await w.db.scalars(select(AIMessage.content).where(AIMessage.conversation_id == old))
    assert sorted(kept) == ["before", "yes"]


async def test_no_database_transaction_waits_for_the_provider(world, probe) -> None:
    """E1457: a slow model held a connection, and what the chat had locked, for minutes."""
    w = world
    await _set_up(w, "openai")
    w.server.answers = [_openai(call="probe"), _openai("done")]
    open_then: list[bool] = []
    w.server.on_ask = lambda: open_then.append(w.db.in_transaction())
    answer = await AIChatService().chat(w.user, w.db, "hello")
    assert answer["message"] == "done"
    assert open_then == [False, False]


@pytest.mark.parametrize("provider", ["openai", "ollama"])
@pytest.mark.parametrize("arguments", ['{"hours": 3', "[1]", "three hours"])
async def test_arguments_that_cannot_be_read_do_not_end_the_chat(
    world, probe, provider, arguments
) -> None:
    """E1452: the whole question was answered with "Invalid chat request"."""
    w = world
    await _set_up(w, provider)
    w.server.answers = [_openai(call="probe", arguments=arguments), _openai("done")]
    answer = await AIChatService().chat(w.user, w.db, "hello", provider_id=provider)
    assert (answer["message"], probe) == ("done", [])
    told = w.server.bodies[-1]["messages"][-1]
    assert told["role"] == "tool" and "not a JSON object" in told["content"]


async def _until_booked() -> None:
    for _ in range(500):
        if not service_module._ending:
            return
        await asyncio.sleep(0.01)


@pytest.mark.parametrize(
    ("stage", "tokens", "calls"),
    [
        ("the provider is looked up", 0, []),
        ("the first call", 0, [("chat", False, 0)]),
        ("the second call", 100, [("chat", False, 100)]),
        ("the booking", 100, [("chat", False, 100)]),
        ("the commit", 100, [("chat", False, 100)]),
        ("the end of the commit", 100, [("chat", True, 100)]),
    ],
)
async def test_a_chat_the_browser_left_is_booked_with_what_it_used(
    world, probe, monkeypatch, stage, tokens, calls
) -> None:
    """Wherever it was stopped. Its reservation was given back during its calls only, and
    then the tokens it had used were counted in Valkey alone, with no record of the call."""
    w = world
    org = w.org.id
    await _set_up(w, "openai")
    there = asyncio.Event()

    async def _stopped_here(*_args: Any, **_kwargs: Any) -> Any:
        there.set()
        await asyncio.sleep(30)

    asked = openai_module.OpenAIProvider.chat
    w.server.answers = [_openai(call="probe"), _openai("done")]

    async def _ask(provider: Any, **kwargs: Any) -> Any:
        if len(w.server.requests) == {"the first call": 0, "the second call": 1}.get(stage):
            await _stopped_here()
        return await asked(provider, **kwargs)

    monkeypatch.setattr(openai_module.OpenAIProvider, "chat", _ask)
    if stage == "the provider is looked up":
        monkeypatch.setattr(AIChatService, "_get_provider", _stopped_here)
    if stage == "the booking":
        w.server.answers = [_openai("done")]
        booked = governance.record_token_usage

        async def _booking(*args: Any) -> None:
            await (booked(*args) if there.is_set() else _stopped_here())

        monkeypatch.setattr(governance, "record_token_usage", _booking)
    if "commit" in stage:
        w.server.answers = [_openai("done")]
        commit = w.db.commit

        async def _commit() -> None:
            if there.is_set() or not w.server.requests:  # the one before the question
                return await commit()
            if stage == "the end of the commit":
                await commit()
            await _stopped_here()

        monkeypatch.setattr(w.db, "commit", _commit)

    chat = asyncio.create_task(AIChatService().chat(w.user, w.db, "hello"))
    await asyncio.wait_for(there.wait(), 10)
    assert w.counter.reserved > 1000
    chat.cancel()
    with pytest.raises(asyncio.CancelledError):
        await chat
    await _until_booked()
    assert w.counter.reserved == tokens
    assert await _tokens_and_calls(w, org) == (tokens, calls)


@pytest.fixture
def storing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A tool that commits on the chat's own session, as one that stages a change does."""

    async def _handler(user: Any, db: Any, **_kwargs: Any) -> dict[str, Any]:
        await db.commit()
        return {"staged": True}

    tool = AITool(name="probe", description="d", parameters={"type": "object"}, handler=_handler)
    monkeypatch.setitem(TOOL_REGISTRY, "probe", tool)


@pytest.mark.parametrize(
    ("ends", "calls"),
    [
        ("the provider fails", [("chat", False, 100)]),
        ("stopped in the second call", [("chat", False, 100)]),
        ("stopped at the end of the commit", [("chat", True, 100)]),
    ],
)
async def test_a_chat_whose_tool_stored_something_is_booked_once(
    world, storing, monkeypatch, ends, calls
) -> None:
    """The stored question was taken as proof that the chat was booked. A tool that stages a
    change stores it long before, so a provider error or a closed browser after that left no
    record of the call, and its tokens in Valkey alone."""
    w = world
    org = w.org.id
    await _set_up(w, "openai")
    there = asyncio.Event()

    async def _stopped_here() -> None:
        there.set()
        await asyncio.sleep(30)

    w.server.answers = [_openai(call="probe"), 500]
    asked, commit, commits = openai_module.OpenAIProvider.chat, w.db.commit, []

    async def _ask(provider: Any, **kwargs: Any) -> Any:
        if ends == "stopped in the second call" and w.server.requests:
            await _stopped_here()
        return await asked(provider, **kwargs)

    async def _commit() -> None:
        await commit()
        commits.append(1)
        if len(commits) == 4:  # before each of two calls, the tool's, and the last
            await _stopped_here()

    monkeypatch.setattr(openai_module.OpenAIProvider, "chat", _ask)
    if ends == "stopped at the end of the commit":
        w.server.answers = [_openai(call="probe"), _openai("done")]
        monkeypatch.setattr(w.db, "commit", _commit)

    chat = asyncio.create_task(AIChatService().chat(w.user, w.db, "change it"))
    if ends == "the provider fails":
        with pytest.raises(httpx.HTTPStatusError):
            await chat
    else:
        await asyncio.wait_for(there.wait(), 10)
        chat.cancel()
        with pytest.raises(asyncio.CancelledError):
            await chat
    await _until_booked()
    # What the tool stored is there, and so is the question it was stored with.
    assert "user" in (await w.db.scalars(select(AIMessage.role))).all()
    tokens = 200 if calls[0][1] else 100
    assert await _tokens_and_calls(w, org) == (tokens, [(*calls[0][:2], tokens)])
    assert w.counter.reserved == tokens


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
async def test_a_call_whose_result_was_never_stored_gets_an_answer(world, provider) -> None:
    """The chat ended right after a tool had stored it with its change. A provider refuses a
    call without a result, so every further question of that conversation failed."""
    w = world
    await _set_up(w, provider)
    calls = [
        {"id": c, "type": "function", "function": {"name": "probe", "arguments": "{}"}}
        for c in ("c1", "c2")
    ]
    start = datetime(2026, 12, 1, tzinfo=UTC)
    rows = [
        {"role": "user", "content": "change both"},
        {"role": "assistant", "content": "", "tool_calls": calls},
        {"role": "tool", "content": '"one"', "tool_call_id": "c1", "tool_name": "probe"},
        {"role": "user", "content": "and?"},
        {"role": "assistant", "content": "", "tool_calls": calls[1:]},
    ]
    rows = [{**row, "created_at": start + timedelta(minutes=n)} for n, row in enumerate(rows)]
    old = await _conversation(w, rows, provider=provider)
    done = {"type": "text", "text": "done"}
    w.server.answers = [_anthropic(done) if provider == "anthropic" else _openai("done")]
    answer = await AIChatService().chat(w.user, w.db, "is it done?", conversation_id=old)
    assert answer["message"] == "done"

    sent = w.server.bodies[-1]["messages"]
    results: list[dict[str, str]] = []
    if provider == "anthropic":
        for turn, after in zip(sent, sent[1:], strict=False):
            blocks = turn["content"] if isinstance(turn["content"], list) else []
            asked = {b["id"] for b in blocks if b["type"] == "tool_use"}
            if asked:
                results.append({b["tool_use_id"]: b["content"] for b in after["content"]})
                assert results[-1].keys() == asked
    else:
        for place, turn in enumerate(sent):
            if turn.get("tool_calls"):
                ids = [c["id"] for c in turn["tool_calls"]]
                after = sent[place + 1 : place + 1 + len(ids)]
                results.append({m["tool_call_id"]: m["content"] for m in after})
                assert results[-1].keys() == set(ids)
    assert len(results) == 2
    assert "one" in results[0]["c1"]
    assert "No result" in results[0]["c2"]
    assert "No result" in results[1]["c2"]
    assert "is it done?" in json.dumps(sent[-1])


async def test_an_empty_answer_counts_its_tokens(world) -> None:
    """The provider counts them. The whole reservation was given back, and the month
    showed nothing."""
    w = world
    org = w.org.id
    await _set_up(w, "openai")
    w.server.answers = [_openai("")]
    answer = await AIChatService().chat(w.user, w.db, "hello")
    assert answer["message"] == ""
    assert await _tokens_and_calls(w, org) == (100, [("chat", False, 100)])
    assert w.counter.reserved == 100


# ── E428: the smaller ones ───────────────────────────────────────────────────


async def test_a_budget_of_zero_means_no_tokens(world) -> None:
    w = world
    w.policy.monthly_token_budget = 0
    await w.db.commit()
    with pytest.raises(LLMBudgetExceededError, match="is 0"):
        await governance.check_token_budget(w.db, w.org.id, estimated_tokens=1)
    assert w.counter.reserved == 0


async def test_the_budget_warning_comes_once(world) -> None:
    w = world
    w.policy.monthly_token_budget = 1000
    await w.db.commit()
    for _ in range(4):
        await governance.record_token_usage(w.db, w.org.id, 300)
    assert [e.payload["used"] for e in w.warnings] == [900]


async def test_a_cut_or_declined_answer_says_so(world, probe) -> None:
    w = world
    await _set_up(w, "openai")
    chat = AIChatService()
    # A call in a cut answer may lack part of its arguments, so it is not made.
    w.server.answers = [_openai("The first half", call="probe", finish="length")]
    cut = (await chat.chat(w.user, w.db, "list all"))["message"]
    assert cut.startswith("The first half")
    assert "not complete" in cut
    assert probe == []

    w.server.answers = [_openai("", finish="content_filter")]
    assert "declined" in (await chat.chat(w.user, w.db, "hm"))["message"]


async def test_the_answer_after_too_many_tool_calls_is_stored(world, probe) -> None:
    """It was shown once and gone when the conversation was opened again."""
    w = world
    await _set_up(w, "openai")
    w.server.answers = [_openai(call="probe")]
    answer = await AIChatService().chat(w.user, w.db, "loop")
    assert len(probe) == MAX_TOOL_ITERATIONS
    last = (
        await w.db.execute(select(AIMessage).order_by(AIMessage.created_at.desc()).limit(1))
    ).scalar_one()
    assert (last.role, last.content) == ("assistant", answer["message"])


async def test_ollama_can_be_tested(world) -> None:
    """It has no key, so its test always answered "not configured"."""
    w = world
    await _set_up(w, "ollama", base_url="http://192.0.2.9:11434")
    assert await api.test_provider("ollama", w.user, w.db) == {"success": True}
    assert w.server.requests[0].url.host == "192.0.2.9"


async def test_a_key_that_cannot_be_read_fails_the_test(world) -> None:
    """E1463: it answered 500."""
    w = world
    await _set_up(w, "openai")
    row = await w.db.scalar(select(AIProviderConfig))
    row.api_key_encrypted = _encrypt("k-2")[:-12] + "AAAAAAAAAAA="  # of another installation
    await w.db.commit()
    answer = await api.test_provider("openai", w.user, w.db)
    assert answer["success"] is False and "Connection test failed" in answer["error"]


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
async def test_the_test_goes_to_the_configured_address(world, provider) -> None:
    w = world
    await _set_up(w, provider, base_url="https://gateway.example.net/v1")
    assert await api.test_provider(provider, w.user, w.db) == {"success": True}
    assert w.server.requests[0].url.host == "gateway.example.net"


# ── The tools' numbers ───────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def estate(world):
    w = world
    a, b = (Site(name=n, slug=uuid4().hex, organization_id=w.org.id) for n in ("a", "b"))
    rule = AlertRule(organization_id=w.org.id, name="r", rule_type="custom", severity="warning")
    w.db.add_all([a, b, rule])
    await w.db.flush()
    device = Device(name="b1", site_id=b.id, device_type="switch", status="online")
    w.db.add(device)
    await w.db.flush()

    def _alert(severity: str, **where: Any) -> Alert:
        return Alert(
            organization_id=w.org.id,
            rule_id=rule.id,
            severity=severity,
            title="t",
            message="m",
            status="firing",
            fired_at=datetime.now(UTC),
            fingerprint=uuid4().hex,
            **where,
        )

    w.db.add_all(
        [
            _alert("warning", site_id=a.id),
            _alert("critical", device_id=device.id),
            _alert("info"),
        ]
    )
    await w.db.commit()
    w.a, w.b = a, b
    person = User(id=uuid4(), email="s@example.com", organization_id=w.org.id, role="site_admin")
    w.limited = CurrentUser(user=person, permissions=["*"], accessible_site_ids={a.id})
    return w


async def test_a_tool_counts_every_row_not_only_the_shown_ones(estate) -> None:
    w = estate
    shown = await TOOL_REGISTRY["get_alerts"].handler(user=w.user, db=w.db, limit=1)
    assert (len(shown["alerts"]), shown["total"]) == (1, 3)


def test_the_severity_filter_offers_the_severities_there_are() -> None:
    load_tools()
    offered = TOOL_REGISTRY["get_alerts"].parameters["properties"]["severity"]["enum"]
    assert set(offered) == {s.value for s in AlertSeverity}


async def test_an_alert_of_another_site_is_not_attached_to_none(estate) -> None:
    """Asked for one site, the assistant said that two alerts belong to no site."""
    w = estate
    health = await TOOL_REGISTRY["get_site_health"].handler(user=w.user, db=w.db, site_name="a")
    assert [s["open_alerts"] for s in health["sites"]] == [1]
    assert health["alerts_not_attached_to_a_site"] == 1


async def test_a_site_limited_caller_gets_the_counts_of_its_sites(estate) -> None:
    w = estate
    summary = await TOOL_REGISTRY["get_estate_summary"].handler(user=w.limited, db=w.db)
    assert summary["alerts_by_severity"] == {"warning": 1}
    # E1459: nor one of no site, which the Alerts page does not show such a person.
    listed = await TOOL_REGISTRY["get_alerts"].handler(user=w.limited, db=w.db)
    assert [a["severity"] for a in listed["alerts"]] == ["warning"]
    health = await TOOL_REGISTRY["get_site_health"].handler(user=w.limited, db=w.db)
    assert health["alerts_not_attached_to_a_site"] == 0


# ── E415 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("enabled", [False, True, None])
@pytest.mark.parametrize(
    ("name", "module"),
    [
        ("search_collector_logs", "collector"),
        ("get_top_talkers", "collector"),
        ("get_vlans", "network"),
    ],
)
async def test_a_tool_of_a_module_turned_off_is_refused(world, name, module, enabled) -> None:
    """E415: the module's routes answered 403, and the assistant read its data anyway.
    Only an explicit "off" counts, as for the routes."""
    w = world
    if enabled is not None:
        w.db.add(OrganizationModule(organization_id=w.org.id, module_id=module, is_enabled=enabled))
        await w.db.commit()
    call = service_module.ToolCall(id="c", name=name, arguments={})
    answer = await service_module._execute_tool(call, w.user, w.db)
    assert ("disabled" in str(answer.get("error"))) is (enabled is False)


# ── E1211, E1212: a tool asks for the rights its page asks for ───────────────


async def _asked(w: SimpleNamespace, user: CurrentUser, name: str, **arguments: Any) -> Any:
    """The tool as a chat runs it: the chat is a POST, which needs a write grant."""
    level = request_need_var.set(level_for_method("POST"))
    try:
        call = service_module.ToolCall(id="c", name=name, arguments=arguments)
        return await service_module._execute_tool(call, user, w.db)
    finally:
        assert request_need_var.get() == "write"  # the chat's own level is back
        request_need_var.reset(level)


def _reader(w: SimpleNamespace, site: Site) -> CurrentUser:
    person = User(id=uuid4(), email="r@example.com", organization_id=w.org.id, role="operator")
    return CurrentUser(
        user=person,
        permissions=DEFAULT_ROLE_PERMISSIONS["operator"],
        accessible_site_ids={site.id},
        site_access_levels={site.id: "read"},
    )


async def test_a_read_only_grant_reads_a_device_through_the_assistant(estate, monkeypatch) -> None:
    """E1211: the page showed the device to a person whose grant on its site only reads,
    and the assistant answered that the access is read-only."""
    w = estate
    logdb = MagicMock()  # the test database has no table of metrics
    points = SimpleNamespace(all=lambda: [(DEVICE_RX_BYTES, 8.0)])
    logdb.__aenter__.return_value.execute = AsyncMock(return_value=points)
    monkeypatch.setattr(db_module, "get_logdb_factory", lambda: lambda: logdb)
    device = await w.db.scalar(select(Device).where(Device.site_id == w.b.id))
    device.cpu_usage_percent = 12.0
    await w.db.commit()
    device_id = str(device.id)

    health = await _asked(w, _reader(w, w.b), "get_device_health", device_id=device_id)
    traffic = await _asked(w, _reader(w, w.b), "get_bandwidth_usage", device_id=device_id)
    assert [a.get("error") for a in (health, traffic)] == [None, None]
    assert (health["cpu_percent"], traffic["avg_rx_bps"]) == (12.0, 8.0)

    elsewhere = await _asked(w, _reader(w, w.a), "get_device_health", device_id=device_id)
    assert "not found" in elsewhere["error"]


@pytest.mark.parametrize(("writes", "level"), [(False, "read"), (True, "write")])
async def test_a_fabric_tool_reaches_what_its_kind_of_operation_may(
    estate, monkeypatch, writes, level
) -> None:
    """E1211: every Fabric tool ran at the level of the chat's POST, so a read of a site
    with a read-only grant was refused. A write still reaches no such site."""
    w = estate
    ran: list[tuple[str, Any]] = []

    async def _execute(_op: Any, ctx: Any) -> OperationResult:
        ran.append((request_need_var.get(), ctx.accessible_site_ids))
        return OperationResult.ok()

    async def _handler(_ctx: Any) -> OperationResult:
        return OperationResult.ok()

    kind = {"write": True, "feature": "x"} if writes else {"handler": _handler}
    op = Operation(id="probe.op", title="P", permission="device:read", provider_id="probe", **kind)
    monkeypatch.setattr(fabric_registry, "list_operations", lambda: [op])
    monkeypatch.setattr(ai_bridge, "_WRAPPED", set())
    monkeypatch.setattr(operation_executor, "execute", _execute)
    monkeypatch.setitem(TOOL_REGISTRY, "probe_op", None)  # taken out again at the end
    del TOOL_REGISTRY["probe_op"]
    assert ai_bridge.register_fabric_ops_as_ai_tools() == 1

    assert (await _asked(w, _reader(w, w.b), "probe_op"))["success"]
    assert ran == [(level, set() if writes else {w.b.id})]


@pytest.mark.parametrize("name", ["list_automation_rules", "get_execution_history"])
@pytest.mark.parametrize(
    ("role", "scoped", "allowed"),
    [
        ("operator", False, False),
        ("site_admin", False, False),
        ("org_admin", False, True),
        ("org_admin", True, False),
    ],
)
async def test_automation_is_shown_to_whom_its_page_shows_it(
    world, name, role, scoped, allowed
) -> None:
    """E1212: the page is for organization admins, and an operator read every rule and run
    of the organization through the assistant."""
    w = world
    rule = AutomationRuleRecord(organization_id=w.org.id, name="night", trigger_type="event")
    w.db.add(rule)
    await w.db.flush()
    run = AutomationExecutionRecord(
        organization_id=w.org.id, rule_id=rule.id, triggered_at=datetime.now(UTC)
    )
    w.db.add(run)
    await w.db.commit()
    there = {"list_automation_rules": [str(rule.id)], "get_execution_history": [str(run.id)]}
    person = User(id=uuid4(), email="p@example.com", organization_id=w.org.id, role=role)
    user = CurrentUser(user=person, permissions=DEFAULT_ROLE_PERMISSIONS[role], scoped=scoped)
    assert user.has_permission("automation.rules.read")
    answer = await _asked(w, user, name)
    if allowed:
        rows = answer["rules" if name == "list_automation_rules" else "executions"]
        assert [r["id"] for r in rows] == there[name]
    else:
        assert answer == {"error": "Permission denied: requires an organization admin"}


# ── E1213: one bad tool call does not end the chat ───────────────────────────


@pytest.mark.parametrize("ends", ["raises", "answers for itself", "a refused flush"])
async def test_a_statement_the_database_refuses_does_not_end_the_chat(
    world, monkeypatch, ends
) -> None:
    """E1213: the refused statement ended the transaction the chat's own rows were in. The
    question could not be answered or stored any more, and the page got a 503."""
    w = world

    async def _handler(user: Any, db: Any, **_kwargs: Any) -> dict[str, Any]:
        try:
            if ends == "a refused flush":
                db.add(Site(name="s", slug="s", organization_id=uuid4()))  # no such one
                await db.flush()
            await db.execute(text("SELECT 1 LIMIT -1"))
        except Exception:
            if ends == "raises":
                raise
        return {"error": "it could not be read"}

    tool = AITool(name="probe", description="d", parameters={"type": "object"}, handler=_handler)
    monkeypatch.setitem(TOOL_REGISTRY, "probe", tool)
    await _set_up(w, "openai")
    w.server.answers = [_openai(call="probe"), _openai("that did not work")]

    answer = await AIChatService().chat(w.user, w.db, "how many?")

    assert answer["message"] == "that did not work"
    told = w.server.bodies[-1]["messages"][-1]["content"]
    assert "error" in told
    if ends != "raises":
        assert "it could not be read" in told  # its own words, not those of the check
    await w.db.rollback()  # what the chat committed is there
    stored = (await w.db.scalars(select(AIMessage).order_by(AIMessage.created_at))).all()
    assert [m.role for m in stored] == ["user", "assistant", "tool", "assistant"]


async def test_a_tool_that_committed_before_the_refusal_does_not_end_the_chat(
    world, monkeypatch
) -> None:
    """E1266: staging a change commits, which closes the savepoint; a statement refused after
    that left the session in a failed transaction, and the page got a 503."""
    w = world

    async def _handler(user: Any, db: Any, **_kwargs: Any) -> dict[str, Any]:
        await db.commit()
        await db.execute(text("SELECT 1 LIMIT -1"))
        return {}

    tool = AITool(name="probe", description="d", parameters={"type": "object"}, handler=_handler)
    monkeypatch.setitem(TOOL_REGISTRY, "probe", tool)
    await _set_up(w, "openai")
    w.server.answers = [_openai(call="probe"), _openai("that did not work")]

    answer = await AIChatService().chat(w.user, w.db, "how many?")

    assert answer["message"] == "that did not work"
    await w.db.rollback()
    stored = (await w.db.scalars(select(AIMessage).order_by(AIMessage.created_at))).all()
    assert [m.role for m in stored] == ["user", "assistant", "tool", "assistant"]


@pytest.mark.parametrize(
    ("name", "rows"),
    [
        ("get_devices", "devices"),
        ("get_alerts", "alerts"),
        ("get_sites", "sites"),
        ("list_automation_rules", "rules"),
        ("get_execution_history", "executions"),
        ("get_top_talkers", "top_talkers"),
        ("search_collector_logs", "logs"),
    ],
)
async def test_a_limit_below_one_is_one(estate, name, rows) -> None:
    """E1213: the model's "-1" for "all" went to the database, which refuses it."""
    answer = await _asked(estate, estate.user, name, limit=-1)
    assert "error" not in answer
    assert len(answer[rows]) <= 1


@pytest.mark.parametrize("name", ["get_top_talkers", "search_collector_logs"])
@pytest.mark.parametrize(("asked", "searched"), [(-5, 1), (5000, 720)])
async def test_the_hours_said_are_the_hours_searched(estate, name, asked, searched) -> None:
    """E1213: hours below one looked for rows of the future, and more than a month was cut
    without a word: the answer named the hours the model had asked for."""
    answer = await _asked(estate, estate.user, name, hours=asked)
    assert answer["hours_searched"] == searched
