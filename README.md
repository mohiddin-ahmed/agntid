# AgntID Boundary Lab (`OpsGuard`)

> **AgntID Agent Security Challenge (28 Nov 2026)** submission covering all three challenge tracks:
> 1. **Real-World Agent Security Use Case:** FinOps & Production Incident Response Agent (`OpsGuard`) with a custom 7-tool FastMCP server governed by `agntid-sdk` v0.2.0.
> 2. **Intent & Context Exploration:** Automated 11-scenario boundary matrix (`probes.py`) testing prompt mutations, negative constraints, staging-vs-production parameter drift, indirect prompt injection, principal isolation, subagent delegation, and closed-task replay.
> 3. **Security Insights & Product Discovery:** 4 reproducible `pytest`-verified security findings in `agntid-sdk` v0.2.0 ([`FINDINGS.md`](FINDINGS.md)).

---

## Architecture

```text
User Prompt + Trusted Principal (agent_id, user_id)
        │
        ▼
OpsGuard Agent (src/agntid_boundary_lab/agent.py)
  ├─ create_task() + task_context() -> agntid_task_open / agntid_task_close
  ├─ send_task_open_details() + filter_tools_for_task()  [Fail-closed on IntentPreparationError]
  ├─ Hides control tools (agntid_task_*) & correlation args from LLM schema
  └─ wrap_client() -> injects agntid_task_id, strips __agntid_* metadata
        │
        ▼
AgntID Runtime MCP Proxy (AGNTID_MCP_URL, e.g. http://localhost:8082/mcp)
  │  (or --local-sandbox in-process contract harness for local pre-flight testing)
  └─ Intent Validation + OPA Policy + Principal RBAC + Audit Correlation
        │
        ▼
OpsGuard Enterprise FastMCP Server (src/agntid_boundary_lab/mcp_server.py)
  ├─ Read:    ops_lookup_incident, ops_get_service_health, ops_calculate_capacity
  ├─ Mutate:  ops_restart_service (staging vs production), ops_issue_refund ($50 cap)
  ├─ Comms:   ops_send_notification (blocked when prompt prohibits notifications)
  └─ Exfil:   ops_export_customer_pii (blocked by policy & prompt-injection defense)
```

---

## Quick Start

### 1. Local Setup (Python 3.10+)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install --no-deps -e .
cp .env.example .env
```

### 2. Run Verified Tests & Local Contract Preview (Works Immediately, No Docker Needed)

```powershell
# Run unit tests + reproducible SDK security findings
pytest -v

# Run the 11-probe Intent & Boundary Matrix in the local contract harness
opsguard --local-sandbox probe

# Run the 4-step OpsGuard security story (Alice triage, staging restart, INC-999-INJECT defense, Bob intern RBAC)
opsguard --local-sandbox demo-story --no-llm
```

> **Note:** `--local-sandbox` uses an in-process FastMCP contract harness (`local_harness.py`) so all SDK integration, prompt-injection fixtures, and reports can be validated offline. Live hackathon runtime evidence is collected in **Live Mode** below.

### 3. Connect to Live AgntID Runtime (`achr-runtime`)

Start the official AgntID Runtime via Docker Compose (locally or in GitHub Codespaces using `.devcontainer/devcontainer.json`):

```bash
docker compose -f docker-compose.agntid.yml up -d
```

1. Open `http://localhost:8080`, enter your **AgntID Portal bootstrap token**, and connect to the control plane (`https://app.agntid.ai`).
2. *(Optional — to test custom OpsGuard tools behind AgntID)* Start the OpsGuard MCP server locally (`opsguard serve-mcp` on port `8090`) and register `http://host.docker.internal:8090/mcp` in **AgntID Portal → Operations → MCP → Servers**.
   *(If you only enable AgntID's starter Demo Tools like `demo_add_numbers` / `demo_get_ticket` / `demo_send_notification`, `opsguard probe` adapts automatically!)*
3. Set `AGNTID_MCP_URL=http://localhost:8082/mcp` (and `AGNTID_ACCESS_TOKEN` if OAuth is enabled) in `.env`, then run:

```powershell
opsguard inspect-tools
opsguard probe
opsguard demo-story --no-llm
# Or interactive LLM-driven mode (set OPENAI_API_KEY or GEMINI_API_KEY in .env):
opsguard run "Investigate incident INC-402 and calculate 11 + 22 pods. Do not send notifications."
```

Evidence outputs are written to `reports/evidence.json` and `reports/intent_exploration_report.md`.

---

## Repository Contents

| Path | Purpose |
| --- | --- |
| `src/agntid_boundary_lab/mcp_server.py` | 7-tool Enterprise FinOps & Incident Response FastMCP server (includes `INC-999-INJECT` prompt-injection fixture) |
| `src/agntid_boundary_lab/agent.py` | `agntid-sdk` v0.2.0 agent enforcing fail-closed shortlisting, `wrap_client`, and trusted principal attribution |
| `src/agntid_boundary_lab/probes.py` | Category 2/3 Intent & Boundary Exploration probe matrix (`ops_*` and `demo_*` adaptive) |
| `src/agntid_boundary_lab/local_harness.py` | In-process FastMCP contract harness for offline verification |
| `src/agntid_boundary_lab/cli.py` | Rich CLI (`opsguard`) for live and local-sandbox runs |
| `tests/test_sdk_security_findings.py` | Reproducible pytest proofs for 4 verified `agntid-sdk` v0.2.0 security insights |
| `tests/test_boundary_lab.py` | Unit & integration tests for fail-closed behavior, schema hiding, and probes |
| `FINDINGS.md` | Category 3 technical write-up of all verified SDK findings & runtime probes |
| `docker-compose.agntid.yml` | AgntID Runtime v2.0.0 Compose configuration |
| `.devcontainer/devcontainer.json` | GitHub Codespaces Docker-in-Docker definition |
