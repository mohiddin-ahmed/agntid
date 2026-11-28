# Google Form Submission Ready Sheet

- **Submission Form URL:** https://docs.google.com/forms/d/e/1FAIpQLScKFrIeHf56iyybDLAzGpvITOEdV0piJar22AAPlxUlrf0PDg/viewform
- **Deadline:** Saturday, 28 November 2026 at **3:00 PM IST**
- **Video Limit:** **Maximum 3 minutes** (reviewers watch only the first 3:00; unlisted YouTube or public Google Drive / Loom link with "Anyone with the link can view").

---

## Copy-Paste Field Values

### 1. Name *(Required)*
`<Your Full Name>`

### 2. Company/University *(Required — "Leave blank if not applicable", or enter `Independent` if the form rejects blank)*
`<Your Company / University or Independent>`

### 3. Email used for Luma signup (if different) *(Optional)*
`<Your Luma Registration Email>`

### 4. Linkedin URL *(Required)*
`https://www.linkedin.com/in/<your-handle>/`

### 5. GitHub project link *(Required)*
`https://github.com/<your-github-username>/agntid-boundary-lab`
*(Verify repository is **Public** before submitting!)*

### 6. Project title *(Required, max 100 characters)*
```text
OpsGuard Boundary Lab: Runtime FinOps/Incident Agent, Intent Matrix & SDK Security Findings
```
*(91 characters)*

### 7. Project description *(Required, max 3,000 characters)*
```text
PROBLEM:
Operations and FinOps AI agents need broad tool access (incidents, restarts, refunds, notifications, exports), yet system prompts fail against indirect prompt injection, parameter drift, or multi-user reuse.

AGENT & USE CASE (Category 1):
OpsGuard Boundary Lab is a FinOps & Incident Response agent integrated with AgntID (agntid-sdk v0.2.0) and a custom 7-tool FastMCP server spanning read, compute, infra-mutation, refund, comms, and PII-export tiers:
- Caller identity (alice-sre vs bob-intern) comes strictly from the trusted app boundary, never LLM arguments.
- Every prompt opens an AgntID task (create_task / task_context / send_task_open_details) and enforces fail-closed tool shortlisting via filter_tools_for_task.
- Tool calls route exclusively through wrap_client, injecting agntid_task_id and stripping __agntid_* metadata before reaching the LLM.
- Runtime rules permit read triage, staging restarts, and refunds <= $50; escalate $500 refunds to REVIEW_REQUIRED; deny bob-intern mutations; and block indirect prompt injection inside ticket INC-999-INJECT from invoking ops_export_customer_pii.

INTENT & CONTEXT EXPLORATION (Category 2):
Our automated 9-probe matrix (src/agntid_boundary_lab/probes.py) writes reproducible evidence (reports/evidence.json & reports/intent_exploration_report.md), testing prompt prohibitions ("Do not send any notification"), staging-vs-production argument drift, principal RBAC, subagent delegation containment (send_delegation_open / tool_allowlist), and closed-task replay after agntid_task_close. It adapts automatically to AgntID starter demo_* tools as well.

SECURITY INSIGHTS & SDK DISCOVERIES (Category 3):
Auditing and testing agntid-sdk 0.2.0 yielded 4 reproducible findings (tests/test_sdk_security_findings.py):
1. Silent denial swallowing on MCP CallToolResult(isError=True): wrap_client._is_error_result only checks dict responses; CallToolResult(isError=True) payloads carrying __agntid_error/__agntid_policy_decision are stripped to empty ToolResult({}) with get_last_denial() == None.
2. Unanchored substring drops in extract_explicit_constraints(): raw checks for "if ", "else ", and "when " drop unconditional prohibitions like "Do not upload gif attachments." or "Do not notify anyone when done."
3. False-positive denial classification in is_denial_error(): matching "expired"/"policy"/"denied" turns ordinary downstream errors ("OAuth token expired") into DenialResult objects.
4. Fail-open MSK helper: agntid.msk.mcp_plugin_for_task() skips filter_tools_for_task and binds all tools even when agntid_task_open rejects.
```
*(~2,520 characters — comfortably under the 3,000-character limit)*

### 8. Project video link *(Required, max 3 minutes)*
`<Your unlisted YouTube / Loom / open Drive link>`
*(Open in an incognito browser window before submitting to confirm reviewers don't need to request access!)*
