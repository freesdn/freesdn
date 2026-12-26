# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - LLM Provider Base
==================================

Abstract base class for LLM providers.
Providers implement chat() and stream_chat() using direct httpx calls
(no provider-specific SDKs — just REST).
"""

import json
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass
from types import TracebackType
from typing import Any

JSONDict = dict[str, Any]


@dataclass
class ToolCall:
    """A tool call requested by the LLM."""

    id: str
    name: str
    arguments: JSONDict
    # The model wrote no JSON object. The tool is not run, and the model is told so.
    unreadable: bool = False

    @classmethod
    def read(cls, call_id: str, name: str, arguments: str | None) -> "ToolCall":
        """A call whose arguments come as text. A small local model writes broken JSON now
        and then, and the whole question was refused for it (E1452)."""
        try:
            parsed = json.loads(arguments or "{}")
        except (TypeError, ValueError):
            parsed = None
        if not isinstance(parsed, dict):
            return cls(id=call_id, name=name, arguments={}, unreadable=True)
        return cls(id=call_id, name=name, arguments=parsed)


@dataclass
class TokenUsage:
    """Token usage stats from an LLM API call."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


@dataclass
class LLMResponse:
    """Completed LLM response."""

    content: str
    tool_calls: list[ToolCall] | None = None
    usage: TokenUsage | None = None
    model: str = ""
    finish_reason: str = "stop"


@dataclass
class LLMStreamChunk:
    """Single streaming chunk."""

    delta: str = ""
    finish_reason: str | None = None
    tool_call_delta: JSONDict | None = None


class BaseLLMProvider(ABC):
    """Abstract base class for LLM providers."""

    PROVIDER_ID: str
    PROVIDER_NAME: str
    #: Asked for when the operator configured no model for this provider.
    DEFAULT_MODEL: str
    #: The model the operator configured, set by ``AIChatService._get_provider``.
    configured_model: str | None = None

    def _model(self, asked: str | None) -> str:
        return asked or self.configured_model or self.DEFAULT_MODEL

    @abstractmethod
    async def chat(
        self,
        messages: list[JSONDict],
        tools: list[JSONDict] | None = None,
        model: str | None = None,
        temperature: float = 0.7,
        max_tokens: int = 4096,
    ) -> LLMResponse:
        """Send a chat request and return the full response."""
        ...

    @abstractmethod
    async def stream_chat(
        self,
        messages: list[JSONDict],
        tools: list[JSONDict] | None = None,
        model: str | None = None,
        temperature: float = 0.7,
        max_tokens: int = 4096,
    ) -> AsyncIterator[LLMStreamChunk]:
        """Send a chat request and yield streaming chunks."""
        ...

    @abstractmethod
    def list_models(self) -> list[str]:
        """Built-in fallback model IDs, used when the provider cannot be asked.

        This is deliberately NOT the list to show an operator. Which models a
        key may call depends on the account and tier, so prefer
        :meth:`fetch_models`, which asks the provider with the configured
        credentials. This signature is sync and therefore cannot make a
        request -- that is why ``fetch_models`` exists.
        """
        ...

    async def fetch_models(self) -> list[str]:
        """Model IDs this provider will actually accept for these credentials.

        Overridden per provider to query the live listing endpoint. The base
        implementation falls back to the built-in list so a provider that has
        no listing API still works. Must never raise: a provider that is
        unreachable degrades to the fallback rather than breaking the settings
        page.
        """
        return self.list_models()

    @abstractmethod
    async def test_connection(self) -> bool:
        """Verify the provider is reachable with current credentials."""
        ...

    async def close(self) -> None:  # noqa: B027
        """Close any underlying HTTP clients. Override in subclasses."""
        pass

    async def __aenter__(self) -> "BaseLLMProvider":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> bool:
        await self.close()
        return False
