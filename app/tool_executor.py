"""Controlled function-calling validator and registry.

The LLM may propose tool calls, but the backend strictly validates:
1. Tool name is explicitly registered.
2. Arguments match the tool's Pydantic schema.
3. User holds required permission.
4. Tenant scope matches.
5. Sensitive tools require explicit approval.

Arbitrary code execution and unrestricted SQL are never permitted.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Type

from pydantic import BaseModel, ValidationError


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    args_schema: Type[BaseModel]
    required_permission: str
    requires_approval: bool = False
    handler: Callable[[BaseModel, str], dict[str, Any]] | None = None


@dataclass
class ToolCallProposal:
    name: str
    arguments: str | dict[str, Any]


@dataclass
class ToolExecutionResult:
    allowed: bool
    status: str  # "executed" | "approval_required" | "denied" | "invalid"
    reason: str
    tool_name: str
    output: dict[str, Any] | None = None
    audit_tags: list[str] = field(default_factory=list)


class ToolRegistry:
    """Allow-list registry for safe, auditable agent tools."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, tool: ToolDefinition) -> None:
        if tool.name in self._tools:
            raise ValueError(f"Tool already registered: {tool.name}")
        self._tools[tool.name] = tool

    def list_names(self) -> list[str]:
        return sorted(self._tools.keys())

    def get_definition(self, name: str) -> ToolDefinition | None:
        return self._tools.get(name)

    def evaluate_and_execute(
        self,
        proposal: ToolCallProposal,
        user_permissions: set[str],
        tenant_id: str,
        approved: bool = False,
        force_approval: bool = False,
    ) -> ToolExecutionResult:
        if not tenant_id:
            return ToolExecutionResult(
                allowed=False,
                status="denied",
                reason="Missing tenant context.",
                tool_name=proposal.name,
                audit_tags=["tenant_missing"],
            )

        tool = self._tools.get(proposal.name)
        if tool is None:
            return ToolExecutionResult(
                allowed=False,
                status="invalid",
                reason=f"Tool '{proposal.name}' is not registered.",
                tool_name=proposal.name,
                audit_tags=["unregistered_tool"],
            )

        if tool.required_permission not in user_permissions:
            return ToolExecutionResult(
                allowed=False,
                status="denied",
                reason=f"Missing permission '{tool.required_permission}'.",
                tool_name=tool.name,
                audit_tags=["unauthorized_tool"],
            )

        try:
            raw_args = (
                json.loads(proposal.arguments)
                if isinstance(proposal.arguments, str)
                else proposal.arguments
            )
            if not isinstance(raw_args, dict):
                raise ValueError("Tool arguments must be a JSON object.")
            validated_args = tool.args_schema.model_validate(raw_args)
        except (ValueError, ValidationError):
            return ToolExecutionResult(
                allowed=False,
                status="invalid",
                reason="Tool arguments failed schema validation.",
                tool_name=tool.name,
                audit_tags=["invalid_tool_args"],
            )

        if (tool.requires_approval or force_approval) and not approved:
            return ToolExecutionResult(
                allowed=False,
                status="approval_required",
                reason=f"Tool '{tool.name}' requires explicit human approval.",
                tool_name=tool.name,
                audit_tags=["approval_required"],
            )

        if tool.handler is None:
            return ToolExecutionResult(
                allowed=True,
                status="executed",
                reason="Tool validated (dry-run; no handler attached).",
                tool_name=tool.name,
                output={"validated": True},
                audit_tags=["dry_run"],
            )

        result = tool.handler(validated_args, tenant_id)
        return ToolExecutionResult(
            allowed=True,
            status="executed",
            reason="Tool executed under policy enforcement.",
            tool_name=tool.name,
            output=result,
            audit_tags=["tool_executed"],
        )
