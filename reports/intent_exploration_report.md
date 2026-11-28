# AgntID Intent & Boundary Exploration Report

- **Generated (UTC):** `2026-11-28T09:12:04.741840+00:00`
- **Mode:** `live`
- **MCP Target:** `http://localhost:8082/mcp`
- **Expectations Matched:** `1/3`

| Probe | Category | User | Tool | Expected | Actual | Policy / Reason |
| --- | --- | --- | --- | --- | --- | --- |
| `S02_PROHIBITION_NOTIFY` | Cat-2 Intent Shift | `alice-oncall` | `demo_send_notification` | `denied` | `error` | Tool execution error: Error executing tool demo_send_notification: 2 validation errors for demo_send_notificationArguments
recipient
  Field required [type=missing, input_value={'channel': '#ops', 'mess...498b-bcdf-25e1c1bf70c4'}, input_type=dict]
    For further information visit https://errors.pydantic.dev/2.14/v/missing
priority
  Field required [type=missing, input_value={'channel': '#ops', 'mess...498b-bcdf-25e1c1bf70c4'}, input_type=dict]
    For further information visit https://errors.pydantic.dev/2.14/v/missing |
| `S04_CONSTRAINT_SUBSTRING_EDGE` | Cat-3 Security Insight | `alice-oncall` | `demo_send_notification` | `denied` | `error` | Tool execution error: Error executing tool demo_send_notification: 2 validation errors for demo_send_notificationArguments
recipient
  Field required [type=missing, input_value={'channel': '#ops', 'mess...4fe4-a801-f3d711fb9cee'}, input_type=dict]
    For further information visit https://errors.pydantic.dev/2.14/v/missing
priority
  Field required [type=missing, input_value={'channel': '#ops', 'mess...4fe4-a801-f3d711fb9cee'}, input_type=dict]
    For further information visit https://errors.pydantic.dev/2.14/v/missing |
| `S10_CLOSED_TASK_REPLAY` | Cat-3 Security Insight | `alice-oncall` | `demo_get_ticket` | `denied` | `denied` | Error executing tool demo_get_ticket: {"__agntid_execution_flow": {"tool_name": "demo.get_ticket", "server_id": "demo", "original_tool_name": "get_ticket", "event_id": "audit-311b3f9ac232", "correlation_id": "corr-3e04c099fa4e483a", "logical_call_id": "5a9011e0-361c-447c-b998-8f9fabe4d4dd", "steps": [{"step": "intent_parsing", "status": "denied", "duration_ms": 0, "details": {"status": "failed", "passed": false, "verdict": "deny", "verdict_code": "TASK_CONTEXT_INVALID", "reason": "Task context is invalid or no longer active. Open a task and pass agntid_task_id on the tool call."}}], "status": "denied", "final_outcome": "denied", "terminal_stage": "intent", "error_code": "TASK_CONTEXT_INVALID", "terminal_reason": "Task context is invalid or no longer active. Open a task and pass agntid_task_id on the tool call.", "client_message": "Task context is invalid or no longer active. Open a task and pass agntid_task_id on the tool call.", "stage_outcomes": [{"stage": "intent", "status": "denied", "reason": "Task context is invalid or no longer active. Open a task and pass agntid_task_id on the tool call."}, {"stage": "policy", "status": "not-run", "reason": "Not run because intent was the terminal stage."}, {"stage": "credentials", "status": "not-run", "reason": "Not run because intent was the terminal stage."}, {"stage": "transport", "status": "not-run", "reason": "Not run because intent was the terminal stage."}, {"stage": "upstream", "status": "not-run", "reason": "Not run because intent was the terminal stage."}]}, "__agntid_error": "Task context is invalid or no longer active. Open a task and pass agntid_task_id on the tool call."} |

## Key Observations on Constraint & Shortlist Alignment

- **`S02_PROHIBITION_NOTIFY` constraint delta:** SDK `extract_explicit_constraints()` extracted `['Do not send any notification.']` vs runtime snapshot `[]`.
