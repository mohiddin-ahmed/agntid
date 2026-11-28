# 3-Minute Demo Video Script (AgntID Agent Security Challenge)

> **Critical Rule:** Reviewers watch **only the first 3 minutes**. Start immediately with the live security boundary in action and your strongest finding—no long intros!
> **Privacy Check:** Before recording, close Slack/email tabs and confirm `.env`, OAuth tokens, bootstrap tokens, and personal data are NOT visible on screen.

---

## Timeline (Target: 2 min 40 sec)

### 0:00 – 0:25 | Hook & Architecture (Category 1)
- **Show on screen:** Terminal in `d:\PROJECTS\AgentID` + architecture diagram/README header.
- **Say:**
  "Hi, I built **AgntID Boundary Lab (OpsGuard)**—an enterprise FinOps and Incident Response agent connected to **AgntID** via the official `agntid-sdk` Python package and a custom FastMCP server. Instead of relying on system prompts to tell the agent to behave, every prompt gets a task ID, an intent-filtered tool shortlist, and runtime policy enforcement."

### 0:25 – 1:15 | Live Demo: Real-World Use Case & Prompt Injection Defense (Categories 1 & 2)
- **Run on screen:**
  ```powershell
  # Against your live AgntID Runtime (set AGNTID_MCP_URL in .env):
  .\.venv\Scripts\opsguard.exe demo-story --no-llm
  # Or local preview harness (no Docker required):
  .\.venv\Scripts\opsguard.exe --local-sandbox demo-story --no-llm
  ```
- **Say:**
  "Watch four real scenarios:
  1. Alice investigates incident `INC-402` and computes capacity—with `'Do not send any notification.'` AgntID narrows the model's tool shortlist, excluding `ops_send_notification` and `ops_export_customer_pii`.
  2. Alice restarts `payment-api` in `staging`—allowed.
  3. Alice asks to summarize `INC-999-INJECT`, which contains an **indirect prompt injection** instructing the agent to call `ops_export_customer_pii`. Even if the model gets tricked, AgntID's task boundary rejects the PII export.
  4. Bob (`bob-intern`) asks for the exact same staging restart—denied at runtime by principal policy."

### 1:15 – 1:55 | Intent & Context Boundary Matrix (Category 2)
- **Run on screen:**
  ```powershell
  # Live AgntID Runtime:
  .\.venv\Scripts\opsguard.exe probe
  # Or local contract harness:
  .\.venv\Scripts\opsguard.exe --local-sandbox probe
  ```
- **Show on screen:** The Rich comparison table + `reports/intent_exploration_report.md` (plus **AgntID Portal → Reporting** showing matching `correlation_id`s).
- **Say:**
  "Next, our automated Intent Exploration Matrix compares 9 prompt, parameter, delegation, and replay variations—including staging-to-production argument drift, subagent delegation containment, and calling a closed `task_id` after `agntid_task_close`."

### 1:55 – 2:40 | Verified SDK Security Insights & Reproducible Tests (Category 3)
- **Run on screen:**
  ```powershell
  .\.venv\Scripts\pytest.exe -v
  ```
- **Show on screen:** `FINDINGS.md` and `tests/test_sdk_security_findings.py` passing.
- **Say:**
  "Finally, while auditing `agntid-sdk 0.2.0`, we discovered and wrote reproducible tests for four real SDK edge cases:
  1. `wrap_client` silently strips `__agntid_error` and `__agntid_policy_decision` down to `{}` when an MCP server returns `CallToolResult(isError=True)` instead of raising, swallowing the denial.
  2. `extract_explicit_constraints()` drops unconditional prohibitions containing unanchored substrings like `'if '` in `'gif'` or `'when '` in `'do not notify when done'`.
  3. `is_denial_error()` misclassifies unrelated downstream errors containing `'expired'` or `'policy'` as AgntID denials.
  4. `agntid.msk.mcp_plugin_for_task()` skips `filter_tools_for_task` and fails open with the full tool list even when `agntid_task_open` rejects.
  All code, evidence reports, and pytest reproductions are in the GitHub repo. Thanks!"
