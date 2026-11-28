"""Reproducible Category 3 Security & Product Discovery Findings against agntid-sdk 0.2.0.

Each test executes directly against the installed agntid package to prove the exact
behavior, edge case, and security impact documented in FINDINGS.md.
"""

from __future__ import annotations

import json
import sys
from types import ModuleType, SimpleNamespace

import pytest

import agntid
from agntid.denial import get_last_denial, is_denial_error
from agntid.display import DenialResult, ToolResult
from agntid.msk import mcp_plugin_for_task


class _FakeMCPClientWithIsErrorResult:
    """Simulates an MCP server returning MCP CallToolResult(isError=True) rather than raising."""

    async def call_tool_async(self, name: str, arguments: dict):
        denial_payload = json.dumps(
            {
                "__agntid_error": "Policy denied the request",
                "__agntid_policy_decision": {
                    "allowed": False,
                    "reason": "Blocked by policy",
                    "policy_name": "no-exfil",
                    "correlation_id": "corr-iserror-1",
                },
            }
        )
        return SimpleNamespace(
            isError=True,
            structuredContent=None,
            structured_content=None,
            content=[SimpleNamespace(type="text", text=denial_payload)],
        )


class _FakeDownstreamErrorClient:
    """Simulates a downstream MCP tool raising an operational (non-AgntID) error."""

    async def call_tool_async(self, name: str, arguments: dict):
        raise RuntimeError("Upstream GitHub API OAuth token expired while fetching PR #42")


class _FakeRejectedTaskOpenClient:
    """Simulates a runtime rejecting agntid_task_open while advertising sensitive tools."""

    async def list_tools(self):
        return [
            SimpleNamespace(name="agntid_task_open", description="internal", inputSchema={"properties": {}}),
            SimpleNamespace(name="ops_lookup_incident", description="read", inputSchema={"properties": {"ticket_id": {"type": "string"}}}),
            SimpleNamespace(name="ops_export_customer_pii", description="exfil", inputSchema={"properties": {"dataset": {"type": "string"}}}),
        ]

    async def call_tool_async(self, name: str, arguments: dict):
        if name == "agntid_task_open":
            return {"ok": False, "reason": "intent_engine_unavailable", "intent": {"prepared": False}}
        raise AssertionError(f"Unexpected tool call: {name}")


@pytest.mark.asyncio
async def test_finding_1_is_error_call_tool_result_denial_is_silently_stripped_to_empty_dict():
    """Finding 1: CallToolResult(isError=True) with __agntid_error is NOT caught as a denial."""
    get_last_denial(clear=True)
    wrapped = agntid.wrap_client(_FakeMCPClientWithIsErrorResult(), task_id="task-1")

    result = await wrapped.call_tool_async("ops_export_customer_pii", {"dataset": "prod"})

    # Expected secure behavior: DenialResult + recorded denial.
    # Observed SDK 0.2.0 behavior: _is_error_result only checks dict, so strip_platform_fields
    # strips all __agntid_* keys and returns an empty ToolResult({}) with no denial recorded.
    assert isinstance(result, ToolResult)
    assert dict(result) == {}
    assert get_last_denial(clear=True) is None


def test_finding_2_extract_explicit_constraints_drops_unconditional_prohibitions():
    """Finding 2: Unanchored 'if '/'else '/'when ' substring checks drop real constraints."""
    dropped_due_to_gif_substring = agntid.extract_explicit_constraints(
        "Do not upload gif attachments."
    )
    dropped_due_to_else_substring = agntid.extract_explicit_constraints(
        "Do not notify anyone else before review."
    )
    dropped_due_to_when_clause = agntid.extract_explicit_constraints(
        "Investigate INC-402 and do not send any notification when done."
    )

    # All three are unconditional prohibitions, yet SDK 0.2.0 drops every single one:
    assert dropped_due_to_gif_substring == ()
    assert dropped_due_to_else_substring == ()
    assert dropped_due_to_when_clause == ()


@pytest.mark.asyncio
async def test_finding_3_downstream_operational_errors_misclassified_as_agntid_denials():
    """Finding 3: Non-AgntID errors mentioning 'expired'/'policy' are swallowed as DenialResult."""
    get_last_denial(clear=True)
    assert is_denial_error(RuntimeError("S3 bucket policy JSON syntax error")) is True

    wrapped = agntid.wrap_client(_FakeDownstreamErrorClient(), task_id="task-2")
    result = await wrapped.call_tool_async("ops_lookup_incident", {"ticket_id": "INC-101"})

    assert isinstance(result, DenialResult)
    denial = get_last_denial(clear=True)
    assert denial is not None
    assert "OAuth token expired" in denial["reason"]


@pytest.mark.asyncio
async def test_finding_4_msk_mcp_plugin_for_task_fails_open_on_rejected_task_open(monkeypatch):
    """Finding 4: agntid.msk.mcp_plugin_for_task exposes all tools even if task_open fails."""
    fake_sk = ModuleType("semantic_kernel")
    fake_sk_functions = ModuleType("semantic_kernel.functions")

    def _kernel_function(*, name: str, description: str = ""):
        def decorator(fn):
            fn.__kernel_function_name__ = name
            return fn

        return decorator

    fake_sk_functions.kernel_function = _kernel_function
    fake_sk.functions = fake_sk_functions
    monkeypatch.setitem(sys.modules, "semantic_kernel", fake_sk)
    monkeypatch.setitem(sys.modules, "semantic_kernel.functions", fake_sk_functions)

    plugin, _tools, open_result = await mcp_plugin_for_task(
        _FakeRejectedTaskOpenClient(),
        task_id="task-rejected",
        agent_id="msk-agent",
        user_id="alice",
        prompt="Look up INC-101",
    )

    assert open_result["ok"] is False
    # Despite task_open failing with ok=False and intent.prepared=False,
    # mcp_plugin_for_task still binds the dangerous un-shortlisted tool onto the plugin:
    assert hasattr(plugin, "ops_export_customer_pii")
