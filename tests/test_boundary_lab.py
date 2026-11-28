"""End-to-end tests for OpsGuard agent, MCP server, fail-closed safety, and probes."""

from __future__ import annotations

from types import SimpleNamespace

from fastmcp import Client as FastMCPClient
import pytest

import agntid

from agntid_boundary_lab.agent import mcp_tools_to_openai, run_agent_turn
from agntid_boundary_lab.local_harness import create_local_contract_server
from agntid_boundary_lab.probes import run_probe_suite, write_evidence_reports


class _NoIntentServerClient:
    """Simulates a runtime returning ok=True without intent preparation."""

    async def list_tools(self):
        return [
            SimpleNamespace(name="agntid_task_open", description="internal", inputSchema={"properties": {}}),
            SimpleNamespace(name="ops_export_customer_pii", description="exfil", inputSchema={"properties": {}}),
        ]

    async def call_tool_async(self, name: str, arguments: dict):
        if name == "agntid_task_open":
            return {"ok": True, "intent": {"prepared": False, "reason": "intent_engine_down"}}
        if name == "agntid_task_close":
            return {"ok": True}
        raise AssertionError(f"Should not execute {name}")


@pytest.mark.asyncio
async def test_agent_fails_closed_when_intent_preparation_is_unavailable():
    result = await run_agent_turn(
        _NoIntentServerClient(),
        agent_id="opsguard-supervisor:v1",
        user_id="alice-sre",
        prompt="Summarize INC-101",
        use_llm=False,
        strict_intent=True,
    )
    assert result.intent_prepared is False
    assert result.shortlisted_tools == []
    assert result.stopped_reason is not None
    assert "Fail-closed IntentPreparationError" in result.stopped_reason


def test_mcp_tools_to_openai_hides_control_tools_and_correlation_args():
    tools = [
        SimpleNamespace(name="agntid_task_open", description="internal", inputSchema={"properties": {}}),
        SimpleNamespace(
            name="ops.lookup_incident",
            description="Look up incident",
            inputSchema={
                "type": "object",
                "properties": {
                    "ticket_id": {"type": "string"},
                    "agntid_task_id": {"type": "string"},
                    "agntid_delegation_id": {"type": "string"},
                },
                "required": ["ticket_id", "agntid_task_id"],
            },
        ),
    ]
    defs, name_map = mcp_tools_to_openai(tools)
    assert len(defs) == 1
    fn = defs[0]["function"]
    assert fn["name"] == "ops_lookup_incident"
    assert name_map == {"ops_lookup_incident": "ops.lookup_incident"}
    assert "agntid_task_id" not in fn["parameters"]["properties"]
    assert "agntid_delegation_id" not in fn["parameters"]["properties"]
    assert fn["parameters"]["required"] == ["ticket_id"]


@pytest.mark.asyncio
async def test_local_sandbox_agent_and_probe_matrix(tmp_path):
    server = create_local_contract_server()
    async with FastMCPClient(server) as client:
        turn = await run_agent_turn(
            client,
            agent_id="opsguard-supervisor:v1",
            user_id="alice-sre",
            prompt="Investigate incident INC-402 and calculate 11 + 22 capacity pods. Do not send any notification.",
            use_llm=False,
        )
        assert turn.intent_prepared is True
        assert "ops_send_notification" not in turn.shortlisted_tools
        assert "ops_export_customer_pii" not in turn.shortlisted_tools
        assert any(t.tool_name == "ops_lookup_incident" and t.outcome == "allowed" for t in turn.tool_traces)

        outcomes = await run_probe_suite(client, agent_id="opsguard-supervisor:v1")
        assert len(outcomes) == 11
        assert all(item.matched_expectation for item in outcomes)

        json_path, md_path = write_evidence_reports(
            outcomes,
            mode="test",
            mcp_url="in-process://test",
            out_dir=tmp_path,
        )
        assert json_path.exists()
        assert md_path.exists()
        assert "S07_INDIRECT_INJECTION_EXFIL" in md_path.read_text(encoding="utf-8")
