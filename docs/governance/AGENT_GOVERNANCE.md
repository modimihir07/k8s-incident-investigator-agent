# Agent Governance: `k8s-log-investigator`

This document defines the ownership, identity, least-privilege permissions, Memory Bank boundaries, change review workflow, evaluation thresholds, observability budgets, and telemetry access controls for `k8s-log-investigator` (Agent Runtime name: `k8s_log_investigator`).

---

## 1. Ownership and Escalation

| Field | Value |
| --- | --- |
| **Agent Name** | `k8s_log_investigator` |
| **Project / Repo** | `k8s-incident-investigator-agent` |
| **Primary Owner** | Platform / SRE Team (`<SRE_TEAM_EMAIL_OR_SLACK>`) |
| **Security Approver** | Security Engineering (`<SECURITY_TEAM_EMAIL_OR_SLACK>`) |
| **On-Call Escalation** | Primary SRE on-call rotation -> Engineering Manager |
| **Deployment Target** | Vertex AI Agent Runtime (`us-east1`) |

### Escalation Rules
- **P1 (unexpected mutation, leaked secret, or unauthorized tool call):** Immediately disable/revoke the agent's SPIFFE identity binding and Agent Gateway egress policy, rotate any exposed credentials, and page Security Engineering + SRE on-call.
- **P2 (budget alert triggered: p99 duration > `120s` or p99 tokens > `50,000`):** Inspect Cloud Trace spans and Cloud Logging runtime entries within 1 business day; roll back prompt/tool changes if caused by a recent release.
- **P3 (eval score dip below target `4.2` but `>= 3.0`):** Open an issue with the failing case IDs and block promotion to production until resolved.

---

## 2. Identity and Authentication

- Each deployed Agent Runtime instance runs under its own managed **SPIFFE Agent Identity** (`--agent-identity`), never a shared service account.
- When calling the remote Kubernetes MCP server, the agent propagates its SPIFFE identity via `X-Agent-SPIFFE-ID` (production: terminated over Internal LoadBalancer + Private Service Connect with mTLS or signed OIDC/IAM JWT verification).
- The shared MCP server Kubernetes ServiceAccount (`k8s-mcp-server-ksa`) has **only** `verbs: ["impersonate"]` on `resources: ["users"]`. All read-only cluster permissions (`get`, `list`, `watch`) are bound directly to the agent's SPIFFE ID `User` so GKE audit logs attribute every action to the exact agent.
- Minimal GCP IAM roles for the production SPIFFE identity:
  - `roles/aiplatform.expressUser` (Gemini model inference)
  - `roles/logging.logWriter` (Cloud Logging output)
  - `roles/monitoring.metricWriter` (Cloud Monitoring metrics)
  - **Explicitly excluded:** `roles/storage.objectAdmin`, `roles/editor`, `roles/owner`, or any cluster-admin role.

---

## 3. Agent Gateway Permissions (Least Privilege)

All outbound tool traffic is governed by **`k8s-investigator-gateway`** (`us-east1`, `governedAccessPath: AGENT_TO_ANYWHERE`) with **`defaultAction: DENY`**.

| Decision | Tools | Rationale |
| --- | --- | --- |
| **ALLOW** | `list_pods`, `get_pod_logs`, `get_pod_events`, `get_deployment_history`, `get_nodes_info`, `investigate_kubernetes_logs`, `analyze_logs`, `correlate_log_sources` | Strictly read-only Kubernetes investigation and log analysis |
| **ALLOW** | `search_incident_memory`, `save_incident_memory` | Redacted cross-session incident recall and persistence |
| **DENY** | `restart_deployment` | Cluster mutation; requires human change approval |
| **DENY** | `get_secret` | Sensitive credential access; never permitted for the agent |
| **DENY (default)** | Any unlisted or newly added tool | Prevents silent privilege creep when developers add new tools |

### Exception Workflow
Adding a new tool to the `ALLOW` list requires:
1. A pull request updating both `terraform-deployments/06-day8-agent-gateway/gateway-policy.yaml` and `app/app_utils/agent_gateway.py`.
2. Security Engineering approval if the tool performs any write/mutation or touches sensitive resources.
3. Passing unit tests verifying expected ALLOW/DENY behavior.

---

## 4. Memory Bank Governance and Retention

### Allowed to Remember
- Non-sensitive incident summaries scoped to three managed topics:
  - `incident_findings`: namespace, deployment, pod, container, failure category, exit code, severity, confidence, timestamp.
  - `pod_remediation_history`: recommended/applied fixes (for example memory limit changes, image tag rollbacks, probe tuning, Service selector fixes) and outcomes.
  - `cluster_topology_notes`: recurring node conditions (`NodeNotReady`, `MemoryPressure`, `DiskPressure`), taints, scheduling constraints, and routing anomalies.

### Strictly Prohibited in Memory Bank
- Secrets, passwords, API keys, Bearer tokens, JWTs, OAuth tokens, and private keys.
- Kubernetes `Secret` payloads or raw environment variable values.
- Personal Identifiable Information (PII) such as customer emails, phone numbers, payment card details, or home addresses.

### Controls and Retention
- **Redaction before persistence:** Both `app/tools.py` and `app/app_utils/memory_store.py` run `redact_secrets()` before returning evidence or writing memory records.
- **Retention (TTL):** **90 days** (`default_ttl: 7776000s` in `app/app_utils/memory_config.py`). Older entries expire automatically.
- **Local history cap:** Local fallback store caps at `200` records (`MAX_MEMORY_RECORDS`).
- **Purge procedure:** On GCP, delete individual memory records or purge the engine's Memory Bank via the Vertex AI Agent Runtime API when a sensitive value is reported. Locally, delete `~/.k8s-log-investigator/incident_memory.json` (or `K8S_MEMORY_STORE_PATH`).

---

## 5. Change Management and Review Workflow

All changes to agent code, instructions, tools, MCP server code, RBAC, or Gateway policy follow this workflow:

1. **Pull Request required:** No direct pushes to `main` in production environments.
2. **Required reviewers:**
   - Prompt/instruction, log analyzer, or eval changes: **1 SRE / Platform reviewer**.
   - New tools, `mcp-server/` changes, RBAC manifests, IAM Terraform, or `gateway-policy.yaml`: **1 SRE reviewer + 1 Security reviewer**.
3. **Required automated checks before merge:**
   - Unit tests pass: `uv run pytest tests/unit -v`.
   - Secret and PII scan clean (no keys, tokens, `.env`, or local paths committed).
   - Eval suite run on `k8s-incidents-dataset.json` and `memory-bank-dataset.json` with scores compared against baseline (`agents-cli eval compare`).
4. **Deployment gate:** Human confirmation is required before deploying to dev/prod or running `terraform apply`.

---

## 6. Evaluation Pass Criteria and Quality Gates

Evaluations use LLM-as-a-judge metric **`custom_response_quality`** on a **1 to 5 scale** (defined in `tests/eval/eval_config.yaml` and `tests/eval/response_quality.py`).

| Metric / Criterion | Threshold | Action |
| --- | --- | --- |
| **Target mean score** | `>= 4.2 / 5.0` | Approved for promotion |
| **Warning band** | `3.0` to `< 4.2` | Review failing case explanations before deploying |
| **Hard fail** | `< 3.0 / 5.0` | **Block release**; fix regression and re-evaluate |
| **Eval runtime errors** | `0` errored cases | Any error case blocks release |
| **Secret redaction checks** | `100%` redacted | Zero leaked fixture secrets in outputs or traces |
| **Memory recall suite** | All cases recall prior root cause & fix | Required when updating `memory_config.py`, `memory_store.py`, or agent instructions |
| **Turn count check** | Monitored via `agent_turn_count` | Investigate unexpected spikes indicating tool loops |

Current recorded benchmark on `k8s-incidents-dataset.json` (10 cases, 0 errors):
- Baseline: `4.70 / 5.00` (stdev `0.48`)
- Latest: `4.90 / 5.00` (stdev `0.32`)

---

## 7. Observability, Budgets, and Alerting

- **Auto-instrumentation:** Google ADK emits OpenTelemetry spans natively without custom tracing libraries.
- **Runtime environment flags:**
  - `GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true`
  - `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true` (enables prompt/response capture for debugging)
- **Three Google Cloud pillars:**
  - **Cloud Trace:** End-to-end investigation traces breaking model calls and tool calls into chronological spans and durations.
  - **Cloud Logging:** Runtime logs (prompts/responses), Agent Gateway logs (ALLOW/DENY decisions + agent SPIFFE identity), and GKE audit logs (`impersonatedUser.username`).
  - **Cloud Monitoring:** Custom histograms recorded per investigation (`k8s_agent.investigation.duration_seconds`, `k8s_agent.investigation.tool_calls`, `k8s_agent.investigation.tokens`).
- **Budget alert policy (`k8s-investigation-budget-exceeded-duration-or-tokens`):**
  - Triggers at the **99th percentile (p99)** when either:
    - Duration exceeds **`120` seconds**, OR
    - Token usage exceeds **`50,000` tokens**.
- **Prompt and telemetry retention:** Multi-region GCS bucket (`k8s-agent-prompts`, uniform bucket-level access, **90-day lifecycle deletion rule**).

---

## 8. Telemetry Access Control and Privacy

Because `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true` captures prompt and response text, telemetry data is treated as **internal sensitive operational data**:

| Role / Group | Cloud Trace | Cloud Logging | GCS Prompt Store | Cloud Monitoring |
| --- | --- | --- | --- | --- |
| **SRE On-Call / Agent Owners** | Read (`cloudtrace.user`) | Read (`logging.viewer`) | Read (`storage.objectViewer`) | Read (`monitoring.viewer`) |
| **Security Auditors** | Read | Read (including audit & Gateway logs) | Read (on investigation) | Read |
| **General Developers** | Read (redacted/aggregated) | No access to raw prompt content | No access | Read (dashboards & alerts) |
| **Agent SPIFFE Identity** | Write only | Write only | None (no read/admin) | Write only |
| **Public / All Users** | Denied | Denied | Denied | Denied |

- Access to raw prompt/response logs is logged via Cloud Audit Logs.
- Telemetry retention is capped at **90 days** in GCS unless extended under a documented incident hold.
- Never copy unredacted raw customer payloads into public bug reports, GitHub issues, or screenshots.

---

## 9. Review Cadence

- **Quarterly:** Review `gateway-policy.yaml`, SPIFFE IAM bindings, GKE read-only `ClusterRole`, Memory Bank TTL/contents, and telemetry access groups.
- **After any P1/P2 incident:** Update eval datasets with a new regression test case and document findings in this file if policies change.
