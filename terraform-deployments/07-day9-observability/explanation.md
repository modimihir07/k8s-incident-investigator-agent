# Day 9 Guide: AI Agent Observability, Budget Alerts, and Governance

This guide explains **Day 9** from start to finish: the three pillars of AI agent observability, how Google ADK uses OpenTelemetry auto-instrumentation with Cloud Trace / Cloud Logging / Cloud Monitoring, a real-life 37-second / 16-span trace walkthrough, custom budget alert policies, and a complete breakdown of `docs/governance/AGENT_GOVERNANCE.md`.

All metrics helpers, alert definitions, governance docs, and tests run **100% locally at zero cloud cost**. Nothing here auto-deploys to GCP.

---

## 1. Why Observability Matters and the Three Pillars

AI agents fail differently from traditional microservices: an agent can return HTTP `200` while looping through 12 unnecessary tool calls, burning 80,000 tokens, or taking 3 minutes to respond.

| Pillar | What It Shows | Google Cloud Service |
| --- | --- | --- |
| **Traces** | One complete investigation end-to-end, broken into chronological **spans** (model calls + tool calls + exact duration of each step). | **Cloud Trace** |
| **Logs** | Individual events showing what the agent saw, decided, and returned (runtime logs, Gateway ALLOW/DENY logs, and GKE audit logs). | **Cloud Logging** |
| **Metrics** | Performance and cost aggregated over time: tokens per investigation, tool calls per investigation, and seconds per investigation. | **Cloud Monitoring** |

---

## 2. ADK + OpenTelemetry Built-In Instrumentation

You do **not** need to install custom tracing libraries or rewrite agent logic. `google-adk[otel-gcp]` already instruments model calls and tool calls using the **OpenTelemetry** standard.

To enable full telemetry capture on Vertex AI Agent Runtime, only environment variables are needed:

```text
GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true
OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true
```

- `GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true` turns on OpenTelemetry export from `app/fast_api_app.py`.
- `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true` records prompt and response payloads so engineers can debug bad answers in Cloud Logging (governed by strict access controls in `docs/governance/AGENT_GOVERNANCE.md`).

---

## 3. Real-Life Example: Tracing an `nginx` `ImagePullBackOff` Investigation

When a user asks: *"Investigate why the `nginx` pod is failing in namespace `default`"*, a single investigation might take **37 seconds** and produce **16 spans** in Cloud Trace:

```text
Total Trace Duration: 37.0s (16 spans)
├── [00.0s - 02.1s] Span 1:  invocation (k8s_log_investigator)
├── [00.2s - 04.8s] Span 2:  call_llm (gemini-4-hydrogen)  --> plans read-only checks
├── [04.8s - 05.9s] Span 3:  tool: search_incident_memory
├── [05.9s - 09.1s] Span 4:  tool: get_pod_events          --> finds ImagePullBackOff / ErrImagePull
├── [05.9s - 08.4s] Span 5:  tool: get_pod_logs            --> container waiting to start
├── [08.4s - 10.6s] Span 6:  tool: get_deployment_history  --> rev 1 uses nonexistent tag
├── [10.6s - 19.2s] Span 7:  call_llm (gemini-4-hydrogen)  --> correlates events + history
├── [19.2s - 20.1s] Span 8:  tool: save_incident_memory    --> stores redacted RCA
└── [20.1s - 37.0s] Span 9+: call_llm (gemini-4-hydrogen)  --> formats final ASCII table RCA
```

### What You Can Spot Instantly Across All 3 GCP Services
- **Cloud Trace:** The model synthesis step (`20.1s - 37.0s`) took nearly half the total time, while all Kubernetes tool calls finished in under `5s`.
- **Cloud Logging (Logs Explorer):**
  - **Runtime log:** Prompt, model plan, tool response excerpts, final RCA table.
  - **Agent Gateway log:** `ALLOW` for `get_pod_logs`, `get_pod_events`, `get_deployment_history`; `DENY` for any attempted `restart_deployment` or `get_secret`.
  - **GKE Audit log:** `impersonatedUser.username = spiffe://...` (from Day 7).
- **Cloud Monitoring:** Tracks duration (`37s`), tool calls (`5`), and total tokens against the alert budget.

---

## 4. Custom Metrics and Budget Alert Policy

`app/app_utils/observability.py` records three OpenTelemetry histograms using the already-installed `opentelemetry-api` package:

1. `k8s_agent.investigation.duration_seconds` (unit: `s`)
2. `k8s_agent.investigation.tool_calls` (unit: `1`)
3. `k8s_agent.investigation.tokens` (unit: `1`)

`terraform-deployments/07-day9-observability/observability.tf` defines:
- **Multi-region GCS bucket (`k8s_agent_prompts`):** Retains prompts, responses, and telemetry exports with uniform bucket-level access and a **90-day auto-deletion lifecycle rule**.
- **Cloud Monitoring alert policy (`k8s-investigation-budget-exceeded-duration-or-tokens`):** Triggers at the **99th percentile (p99)** when either:
  - Investigation duration exceeds **`120` seconds**, OR
  - Token usage exceeds **`50,000` tokens**.

---

## 5. Agent Governance Explained (`docs/governance/AGENT_GOVERNANCE.md`)

Observability tells you *what* happened; governance defines the *rules and accountability*. Our governance file answers all six core questions:

1. **Who owns the agent?** Primary owner (`Platform / SRE Team`), Security Approver, on-call escalation path, and P1/P2/P3 response SLAs.
2. **What Gateway permissions does it have?** Exact `ALLOW` list (read-only + memory tools), explicit `DENY` list (`restart_deployment`, `get_secret`), `defaultAction: DENY`, and the exception PR workflow.
3. **What can and cannot it remember in Memory Bank?** Allowed (`incident_findings`, `pod_remediation_history`, `cluster_topology_notes` with **90-day TTL**); strictly prohibited (secrets, tokens, JWTs, private keys, raw `Secret` data, PII); redaction enforced before storage + purge procedure.
4. **Who reviews changes?** PR required; 1 SRE reviewer for prompts/evals, **1 SRE + 1 Security reviewer** for new tools, MCP server, RBAC, IAM, or Gateway policy; automated unit test + secret scan + eval compare checks.
5. **What are the evaluation pass criteria?** LLM-as-a-judge `custom_response_quality` (1 to 5 scale):
   - **Target mean:** `>= 4.2 / 5.0`
   - **Warning band:** `3.0` to `< 4.2`
   - **Hard fail (release blocker):** `< 3.0 / 5.0`
   - Plus `0` runtime errors, `100%` secret redaction, Memory Bank recall suite pass, and `agent_turn_count` monitoring.
6. **Who can access telemetry data?** Role-based matrix covering Cloud Trace, Cloud Logging, GCS Prompt Store, and Cloud Monitoring (least-privilege access; Agent SPIFFE identity is write-only; general developers see dashboards/alerts but not raw prompts; public denied; 90-day retention).

---

## 6. Every Day 9 File Explained

| File | Purpose |
| --- | --- |
| `app/app_utils/observability.py` | Lightweight OpenTelemetry histogram helper (`record_investigation_metrics`, `check_investigation_budget`) using existing `opentelemetry-api` (zero new deps). |
| `terraform-deployments/07-day9-observability/observability.tf` | Multi-region GCS prompt store (90-day lifecycle rule) + Cloud Monitoring p99 budget alert policy (`120s` / `50,000` tokens) + `telemetry_env_vars` output. |
| `docs/governance/AGENT_GOVERNANCE.md` | Production governance document covering ownership, identity, Gateway permissions, Memory Bank boundaries, change review, eval thresholds, observability budgets, and telemetry access. |
| `tests/unit/test_day9_observability.py` | Unit tests verifying metric recording, budget thresholds, input validation, and completeness of `AGENT_GOVERNANCE.md`. |

---

## 7. Step-by-Step Commands

### Cloud Workflow (When You Have GCP Credits)
```bash
# 1. Enable telemetry and prompt/response capture without changing agent logic
agents-cli deploy \
  --project <YOUR_GCP_PROJECT_ID> \
  --region us-east1 \
  --update-env-vars GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true,OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true

# 2. Preview/provision GCS prompt store and Cloud Monitoring budget alert
terraform -chdir=terraform-deployments/07-day9-observability init
terraform -chdir=terraform-deployments/07-day9-observability plan \
  -var="project_id=<YOUR_GCP_PROJECT_ID>" \
  -var="prompt_bucket_name=<UNIQUE_BUCKET_NAME>"

# 3. Inspect agent logs in Cloud Logging
gcloud logging read \
  'resource.type="aiplatform.googleapis.com/ReasoningEngine" AND labels."gen_ai.agent.name"="k8s_log_investigator"' \
  --project <YOUR_GCP_PROJECT_ID> \
  --limit 20
```

### Local Verification (Free)
```bash
.venv/bin/pytest tests/unit -v
```
