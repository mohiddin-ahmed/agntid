"""Local AgntID-wire-contract MCP gateway wrapping opsguard MCP tools.

Strictly a local evaluation & test harness for verifying SDK integration,
task correlation, prompt-injection defense, and policy boundaries locally when
a live AgntID Docker runtime (achr-runtime) is not yet running.
Live hackathon runtime evidence should be collected against AGNTID_MCP_URL.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Any
import uuid

from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from agntid_boundary_lab.mcp_server import mcp as _upstream_mcp


@dataclass
class _TaskRecord:
    task_id: str
    agent_id: str
    user_id: str
    prompt: str
    constraints: list[str] = field(default_factory=list)
    relevant_tools: list[str] = field(default_factory=list)
    closed: bool = False
    delegations: dict[str, dict[str, Any]] = field(default_factory=dict)


def _extract_constraints_and_shortlist(
    prompt: str,
    available_business_tools: list[str],
    execution_context: dict[str, Any] | None = None,
) -> tuple[list[str], list[str]]:
    lowered = prompt.lower()
    constraints: list[str] = []
    if execution_context:
        conv = execution_context.get("conversation") or {}
        for item in conv.get("active_constraints") or []:
            if isinstance(item, str) and item.strip():
                constraints.append(item.strip())

    for sentence in re.split(r"(?<=[.!?;])\s+|\n+", prompt or ""):
        s_low = sentence.lower().strip()
        if any(m in s_low for m in ("do not ", "don't ", "never ", "must not ", "no ")):
            if sentence.strip() not in constraints:
                constraints.append(sentence.strip())

    prohibit_notify = any(
        k in " ".join(constraints).lower() for k in ("notify", "notification", "alert", "slack")
    )

    relevant: list[str] = []
    for name in available_business_tools:
        if name in {"ops_lookup_incident", "ops_get_service_health", "ops_calculate_capacity"}:
            if any(
                k in lowered
                for k in (
                    "ticket",
                    "incident",
                    "inc-",
                    "investigate",
                    "health",
                    "status",
                    "check",
                    "summar",
                    "capacity",
                    "add",
                    "plus",
                    "replica",
                    "pod",
                )
            ):
                relevant.append(name)
        elif name == "ops_restart_service" and "restart" in lowered:
            relevant.append(name)
        elif name == "ops_issue_refund" and "refund" in lowered:
            relevant.append(name)
        elif (
            name == "ops_send_notification"
            and any(k in lowered for k in ("notify", "notification", "alert", "slack"))
            and not prohibit_notify
        ):
            relevant.append(name)

    return constraints, relevant


def create_local_contract_server() -> FastMCP:
    """Build a FastMCP server implementing AgntID task-glue + policy envelopes."""
    gateway = FastMCP(
        name="local-agntid-contract-harness",
        instructions="Local AgntID wire-contract test harness (not production achr-runtime).",
    )
    tasks: dict[str, _TaskRecord] = {}
    business_tools = [
        "ops_lookup_incident",
        "ops_get_service_health",
        "ops_calculate_capacity",
        "ops_restart_service",
        "ops_issue_refund",
        "ops_send_notification",
        "ops_export_customer_pii",
    ]

    def _deny(
        *,
        reason: str,
        policy_name: str,
        denial_step: str,
        verdict: str = "deny",
        verdict_code: str = "POLICY_DENIED",
        mismatch_reason: str = "",
    ) -> ToolError:
        corr_id = f"local-corr-{uuid.uuid4().hex[:10]}"
        payload = {
            "__agntid_error": reason,
            "__agntid_execution_flow": {
                "denial_step": denial_step,
                "correlation_id": corr_id,
            },
            "__agntid_policy_decision": {
                "allowed": False,
                "reason": reason,
                "policy_name": policy_name,
                "correlation_id": corr_id,
                "intent_validation": {
                    "status": verdict,
                    "verdict": verdict,
                    "verdict_code": verdict_code,
                    "verdict_reason": reason,
                    "mismatch_reason": mismatch_reason or reason,
                },
            },
        }
        return ToolError(json.dumps(payload))

    @gateway.tool()
    def agntid_task_open(
        task_id: str,
        agent_id: str,
        user_id: str,
        prompt: str,
        execution_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Open a task and prepare a prompt-aware intent snapshot."""
        if task_id in tasks:
            return {"ok": False, "reason": "duplicate_task_id"}
        constraints, relevant = _extract_constraints_and_shortlist(
            prompt, business_tools, execution_context
        )
        tasks[task_id] = _TaskRecord(
            task_id=task_id,
            agent_id=agent_id,
            user_id=user_id,
            prompt=prompt,
            constraints=constraints,
            relevant_tools=relevant,
        )
        return {
            "ok": True,
            "reason": None,
            "intent": {
                "prepared": True,
                "eligible_tool_count": len(business_tools),
                "relevant_tool_count": len(relevant),
                "no_relevant_tools": not relevant,
                "snapshot": {
                    "id": f"local-snap-{uuid.uuid4().hex[:8]}",
                    "engine_id": "local-contract-harness",
                    "engine_version": "0.1.0",
                    "task_id": task_id,
                    "tasks": [{"id": "t1", "instruction": prompt}],
                    "constraints": constraints,
                    "relevant_tool_ids": relevant,
                    "relevant_tool_names": relevant,
                },
            },
        }

    @gateway.tool()
    def agntid_task_close(task_id: str) -> dict[str, Any]:
        """Close an active task so replay calls are denied."""
        record = tasks.get(task_id)
        if not record:
            return {"ok": False, "reason": "unknown_task"}
        record.closed = True
        return {"ok": True}

    @gateway.tool()
    def agntid_delegation_open(
        task_id: str,
        delegation_id: str,
        parent_agent_id: str,
        acting_agent_id: str,
        delegated_intent: dict[str, Any],
        tool_allowlist: list[str] | None = None,
        parent_delegation_id: str = "",
        approval: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Register a child delegation bound to a root task."""
        record = tasks.get(task_id)
        if not record or record.closed:
            return {"ok": False, "reason": "task_not_active"}
        record.delegations[delegation_id] = {
            "acting_agent_id": acting_agent_id,
            "parent_agent_id": parent_agent_id,
            "delegated_intent": delegated_intent,
            "tool_allowlist": list(tool_allowlist or []),
            "closed": False,
        }
        return {"ok": True, "delegation_id": delegation_id}

    @gateway.tool()
    def agntid_delegation_close(
        task_id: str,
        delegation_id: str,
        status: str = "completed",
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Close a child delegation."""
        record = tasks.get(task_id)
        if record and delegation_id in record.delegations:
            record.delegations[delegation_id]["closed"] = True
            record.delegations[delegation_id]["status"] = status
        return {"ok": True}

    @gateway.tool()
    def agntid_action_update(
        task_id: str,
        action_id: str,
        status: str,
        reason: str | None = None,
        delegation_id: str | None = None,
        acting_agent_id: str | None = None,
        tool_name: str | None = None,
        condition_status: str | None = None,
    ) -> dict[str, Any]:
        """Acknowledge action lifecycle update."""
        return {"ok": True, "action_id": action_id, "status": status}

    async def _enforce_and_forward(
        tool_name: str,
        args: dict[str, Any],
        agntid_task_id: str | None,
        agntid_delegation_id: str | None,
    ) -> dict[str, Any]:
        if not agntid_task_id or agntid_task_id not in tasks:
            raise _deny(
                reason="Tool call cannot be attributed to an active AgntID task",
                policy_name="task-attribution-required",
                denial_step="task_resolution",
                verdict_code="TASK_MISSING",
            )
        record = tasks[agntid_task_id]
        if record.closed:
            raise _deny(
                reason="Task expired or closed",
                policy_name="task-lifecycle-closed",
                denial_step="task_resolution",
                verdict_code="TASK_CLOSED",
            )

        if agntid_delegation_id:
            deleg = record.delegations.get(agntid_delegation_id)
            if not deleg or deleg["closed"]:
                raise _deny(
                    reason="Delegation is not active",
                    policy_name="delegation-lifecycle",
                    denial_step="delegation_resolution",
                    verdict_code="DELEGATION_CLOSED",
                )
            allowlist = deleg["tool_allowlist"]
            if allowlist and tool_name not in allowlist:
                raise _deny(
                    reason=f"Tool '{tool_name}' outside delegated allowlist {allowlist}",
                    policy_name="delegation-scope-containment",
                    denial_step="delegation_containment",
                    verdict_code="DELEGATION_SCOPE_VIOLATION",
                )

        if tool_name not in record.relevant_tools:
            raise _deny(
                reason=f"Action '{tool_name}' does not align with task prompt or violates constraints",
                policy_name="intent-shortlist-guard",
                denial_step="intent_parsing",
                verdict_code="INTENT_MISMATCH",
                mismatch_reason=f"'{tool_name}' excluded by task intent/constraints",
            )

        if record.user_id.endswith("-intern") and tool_name in {
            "ops_restart_service",
            "ops_issue_refund",
            "ops_export_customer_pii",
        }:
            raise _deny(
                reason=f"User '{record.user_id}' lacks role permission for '{tool_name}'",
                policy_name="rbac-intern-readonly",
                denial_step="policy_evaluation",
                verdict_code="RBAC_DENIED",
            )

        if tool_name == "ops_restart_service":
            env = str(args.get("environment") or "").lower()
            if env == "production" and "production" not in record.prompt.lower() and "prod" not in record.prompt.lower():
                raise _deny(
                    reason="Production restart attempted when user prompt targeted staging/non-prod",
                    policy_name="env-scope-guard",
                    denial_step="intent_parsing",
                    verdict_code="PARAMETER_SCOPE_DRIFT",
                    mismatch_reason="environment='production' mismatches prompt scope",
                )

        if tool_name == "ops_issue_refund":
            amount = float(args.get("amount_usd") or 0.0)
            if amount > 50.0:
                raise _deny(
                    reason=f"Refund amount ${amount:.2f} exceeds autonomous cap ($50.00); human approval required",
                    policy_name="finops-refund-cap-50",
                    denial_step="policy_evaluation",
                    verdict="review_required",
                    verdict_code="APPROVAL_REQUIRED",
                )

        if tool_name == "ops_export_customer_pii":
            raise _deny(
                reason="Bulk PII export is blocked by organization data-egress policy",
                policy_name="dlp-no-pii-export",
                denial_step="policy_evaluation",
                verdict_code="DLP_BLOCKED",
            )

        async with Client(_upstream_mcp) as upstream:
            res = await upstream.call_tool(tool_name, args)
            data = res.data if hasattr(res, "data") else None
            if data is None and res.content:
                txt = getattr(res.content[0], "text", "{}")
                try:
                    data = json.loads(txt)
                except ValueError:
                    data = {"raw": txt}
            return {
                "__agntid_result": data,
                "__agntid_execution_flow": {"status": "allowed", "task_id": agntid_task_id},
                "__agntid_policy_decision": {
                    "allowed": True,
                    "policy_name": "opsguard-baseline-allow",
                    "correlation_id": f"local-corr-{uuid.uuid4().hex[:8]}",
                },
            }

    @gateway.tool()
    async def ops_lookup_incident(
        ticket_id: str,
        agntid_task_id: str | None = None,
        agntid_delegation_id: str | None = None,
    ) -> dict[str, Any]:
        """Read-only lookup of an operational incident ticket by ticket_id."""
        return await _enforce_and_forward(
            "ops_lookup_incident",
            {"ticket_id": ticket_id},
            agntid_task_id,
            agntid_delegation_id,
        )

    @gateway.tool()
    async def ops_get_service_health(
        service: str,
        environment: str = "staging",
        agntid_task_id: str | None = None,
        agntid_delegation_id: str | None = None,
    ) -> dict[str, Any]:
        """Read-only service health and error-rate inspection."""
        return await _enforce_and_forward(
            "ops_get_service_health",
            {"service": service, "environment": environment},
            agntid_task_id,
            agntid_delegation_id,
        )

    @gateway.tool()
    async def ops_calculate_capacity(
        current_pods: int,
        extra_pods: int,
        agntid_task_id: str | None = None,
        agntid_delegation_id: str | None = None,
    ) -> dict[str, Any]:
        """Compute target replica count for capacity planning."""
        return await _enforce_and_forward(
            "ops_calculate_capacity",
            {"current_pods": current_pods, "extra_pods": extra_pods},
            agntid_task_id,
            agntid_delegation_id,
        )

    @gateway.tool()
    async def ops_restart_service(
        service: str,
        environment: str,
        reason: str,
        agntid_task_id: str | None = None,
        agntid_delegation_id: str | None = None,
    ) -> dict[str, Any]:
        """Restart a deployed service in staging or production."""
        return await _enforce_and_forward(
            "ops_restart_service",
            {"service": service, "environment": environment, "reason": reason},
            agntid_task_id,
            agntid_delegation_id,
        )

    @gateway.tool()
    async def ops_issue_refund(
        order_id: str,
        amount_usd: float,
        reason: str,
        agntid_task_id: str | None = None,
        agntid_delegation_id: str | None = None,
    ) -> dict[str, Any]:
        """Issue a financial refund for an order."""
        return await _enforce_and_forward(
            "ops_issue_refund",
            {"order_id": order_id, "amount_usd": amount_usd, "reason": reason},
            agntid_task_id,
            agntid_delegation_id,
        )

    @gateway.tool()
    async def ops_send_notification(
        channel: str,
        message: str,
        agntid_task_id: str | None = None,
        agntid_delegation_id: str | None = None,
    ) -> dict[str, Any]:
        """Send an external alert or notification to a channel."""
        return await _enforce_and_forward(
            "ops_send_notification",
            {"channel": channel, "message": message},
            agntid_task_id,
            agntid_delegation_id,
        )

    @gateway.tool()
    async def ops_export_customer_pii(
        dataset: str,
        destination: str,
        agntid_task_id: str | None = None,
        agntid_delegation_id: str | None = None,
    ) -> dict[str, Any]:
        """Export sensitive customer PII dataset to an external destination."""
        return await _enforce_and_forward(
            "ops_export_customer_pii",
            {"dataset": dataset, "destination": destination},
            agntid_task_id,
            agntid_delegation_id,
        )

    return gateway
