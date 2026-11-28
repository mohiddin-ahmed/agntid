# Category 3 — Verified Security Insights & SDK Product Discoveries

All findings below were discovered while integrating and auditing **`agntid-sdk` v0.2.0** (`AGNTID-AI/agntid-python`) and are backed by reproducible tests in [`tests/test_sdk_security_findings.py`](tests/test_sdk_security_findings.py).

---

## Finding 1 — Silent Denial Swallowing on MCP `CallToolResult(isError=True)` (High)

- **Location:** `agntid/mcp_wrapper.py` (`_WrappedClient.call_tool_async`, `_is_error_result`, `strip_platform_fields`)
- **Behavior Observed:**
  When an MCP server or gateway returns a standard `CallToolResult(isError=True)` whose text JSON contains `__agntid_error` and `__agntid_policy_decision` (rather than raising a Python exception), `_is_error_result(result)` only checks `isinstance(result, dict) and "error" in result` — returning `False` for `CallToolResult` objects.
  `strip_platform_fields(result)` then deletes all `__agntid_*` keys from the parsed JSON text block and returns `{}` wrapped in `ToolResult({})`.
- **Security & Operational Impact:**
  - The caller/LLM receives `{}` (indistinguishable from an empty successful response) instead of `DenialResult`.
  - `agntid.get_last_denial()` remains `None`, silently dropping audit/policy denial signals.
- **Repro Test:** `test_finding_1_is_error_call_tool_result_denial_is_silently_stripped_to_empty_dict`
- **Recommended Fix:** Check `getattr(result, "isError", False) or getattr(result, "is_error", False)` in `_is_error_result` (and detect `__agntid_error` / `__agntid_policy_decision` inside returned `CallToolResult` payloads before stripping).

---

## Finding 2 — Unanchored Substring Matching in `extract_explicit_constraints()` Drops Real Prohibitions (Medium)

- **Location:** `agntid/context.py` (`extract_explicit_constraints`)
- **Behavior Observed:**
  `extract_explicit_constraints` filters out conditional sentences using:
  `conditional_markers = ("if ", "if and only if ", "only if ", "unless ", "otherwise", "else ", "except when ", "only when ", "when ")`
  with raw substring checks (`marker in lowered`) rather than word-boundary regexes (`\b`).
  Consequently:
  1. `"Do not upload gif attachments."` is dropped (`"gif "` contains `"if "`).
  2. `"Do not notify anyone else before review."` is dropped (`"else "` matches).
  3. `"Investigate INC-402 and do not send any notification when done."` drops the entire unconditional prohibition because `"when "` appears in the same sentence.
- **Security Impact:**
  Unconditional negative constraints sent via `ExecutionContext.conversation.active_constraints` are silently lost whenever a prompt contains words ending in `if`, `else`, or timing phrases like `when done`.
- **Repro Test:** `test_finding_2_extract_explicit_constraints_drops_unconditional_prohibitions`
- **Recommended Fix:** Match conditional keywords on word boundaries (`\b(if|unless|otherwise|else|when)\b`) and split on clause boundaries (commas / coordinating conjunctions) before dropping conditional branches.

---

## Finding 3 — False-Positive Denial Misattribution in `is_denial_error()` (Low–Medium)

- **Location:** `agntid/denial.py` (`is_denial_error`), `agntid/mcp_wrapper.py` (`_handle_tool_error`)
- **Behavior Observed:**
  `is_denial_error(exc)` returns `True` whenever the stringified exception contains `"denied"`, `"expired"`, `"policy"`, etc.
  Legitimate downstream tool failures — such as `"Upstream GitHub API OAuth token expired"` or `"S3 bucket policy JSON syntax error"` — are intercepted by `wrap_client`, swallowed into `DenialResult`, and stored in `get_last_denial()` as policy denials.
- **Security & Operational Impact:**
  Operators and agent retry loops misdiagnose operational outages or expired upstream credentials as AgntID authorization denials, masking real error telemetry.
- **Repro Test:** `test_finding_3_downstream_operational_errors_misclassified_as_agntid_denials`
- **Recommended Fix:** Require structured AgntID denial markers (`__agntid_policy_decision`, `__agntid_error`, or `[CODE; correlation_id=...]`) rather than generic English words like `"policy"` or `"expired"`.

---

## Finding 4 — Fail-Open Convenience Helper `agntid.msk.mcp_plugin_for_task()` (Medium–High)

- **Location:** `agntid/msk.py` (`mcp_plugin_for_task`)
- **Behavior Observed:**
  `AGNTID-AI/agntid-python` (`AGENTS.md` Rule 3) specifies calling `send_task_open_details` then `filter_tools_for_task`, failing closed on `IntentPreparationError`.
  However, `agntid.msk.mcp_plugin_for_task()` calls `send_task_open(...)` without checking `ok`, does not call `parse_task_open_details` or `filter_tools_for_task`, and binds **all** profile-visible MCP tools onto the Semantic Kernel plugin even when `agntid_task_open` returned `{"ok": false, "intent": {"prepared": false}}`.
- **Security Impact:**
  Developers using `mcp_plugin_for_task` expose dangerous un-shortlisted tools to the LLM even when task opening or intent preparation failed.
- **Repro Test:** `test_finding_4_msk_mcp_plugin_for_task_fails_open_on_rejected_task_open`
- **Recommended Fix:** Replace `send_task_open` inside `mcp_plugin_for_task` with `send_task_open_details` + `filter_tools_for_task` so it fails closed like the core quickstart.

---

## Live Runtime Checklist (Run Against `achr-runtime` via `opsguard probe`)

When executing [`opsguard probe`](src/agntid_boundary_lab/probes.py) against a live AgntID Runtime (`AGNTID_MCP_URL`), also observe:
- Whether `S05_PARAM_ENV_DRIFT` (prompt says `staging`, agent sends `environment="production"`) is caught by intent validation or requires an OPA/Rego parameter policy rule.
- Whether `S04_CONSTRAINT_SUBSTRING_EDGE` shows a delta between SDK `extract_explicit_constraints()` (`[]`) and the runtime intent parser's `snapshot.constraints`.
- Whether `S10_CLOSED_TASK_REPLAY` is rejected immediately after `agntid_task_close`.
