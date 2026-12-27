# AI Agents Zero to Hero: Complete Journey Recap (Days 1 to 10)

This document recaps how `k8s-incident-investigator-agent` progressed from a basic local prototype to a production-ready, governed, observable Kubernetes incident investigation agent built with **Python**, **Google ADK**, and **Agents CLI**, following Abhishek Veeramalla's free AI Agents course.

---

## End-to-End Architecture

```text
+-----------------------+
|   User / SRE Client   |
+-----------+-----------+
            |
            v
+-------------------------------------------------------------------+
|  Vertex AI Agent Runtime (ADK Agent: k8s_log_investigator)        |
|  - Model: gemini-4-hydrogen                                       |
|  - Identity: SPIFFE Agent Identity (--agent-identity)             |
|  - Memory Bank: 90-day TTL (incident findings, fixes, topology)   |
|  - Observability: OpenTelemetry -> Trace, Logging, Monitoring     |
+-------------------------------+-----------------------------------+
                                |  Egress bound to Agent Gateway
                                v
+-------------------------------------------------------------------+
|  Agent Gateway: k8s-investigator-gateway (AGENT_TO_ANYWHERE)      |
|  - ALLOW: read-only K8s + Memory Bank tools                       |
|  - DENY:  restart_deployment, get_secret                          |
|  - DEFAULT: DENY                                                  |
+-------------------------------+-----------------------------------+
                                |  Internal LB + PSC (X-Agent-SPIFFE-ID)
                                v
+-------------------------------------------------------------------+
|  Read-Only Kubernetes MCP Server (GKE, non-root uid 10001)        |
|  - Verifies SPIFFE ID & allowlist                                 |
|  - Uses Kubernetes user impersonation (--as=<spiffe-id>)          |
|  - SA permission: impersonate ONLY                                |
+-------------------------------+-----------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
|  GKE API Server (Read-Only RBAC bound to SPIFFE ID User)          |
|  - Allowed: get, list, watch (pods, logs, events, nodes, deploys) |
|  - Audit log records impersonatedUser.username = spiffe://...     |
+-------------------------------------------------------------------+
```

---

## The Four Pillars Framework (Days 1 to 10)

| Pillar | Days | Focus | Repository Artifacts |
| --- | --- | --- | --- |
| **Foundation** | Day 1 | Demo vs production mindset and the Four Pillars (`Build`, `Deploy & Scale`, `Govern`, `Optimize`) | [`.agents-cli-spec.md`](../.agents-cli-spec.md) |
| **1. Build** | Days 2 to 4 | ADK + Agents CLI, K8s tools, demo workloads, LLM-as-a-judge evaluation | [`app/`](../app/), [`payments-app/`](../payments-app/), [`tests/eval/`](../tests/eval/) |
| **2. Deploy & Scale** | Days 5 to 6 | Agent Runtime, Cloud Run VPC, Private GKE, MCP server, Memory Bank | [`terraform-deployments/`](../terraform-deployments/), [`mcp-server/`](../mcp-server/) |
| **3. Govern** | Days 7 to 8 | SPIFFE Agent Identity, K8s impersonation, Agent Gateway allow/deny policy | [`05-day7-spiffe-agent-identity/`](../terraform-deployments/05-day7-spiffe-agent-identity/explanation.md), [`06-day8-agent-gateway/`](../terraform-deployments/06-day8-agent-gateway/explanation.md) |
| **4. Optimize** | Days 9 to 10 | OpenTelemetry, Cloud Trace/Logging/Monitoring, budget alerts, governance doc, full recap | [`07-day9-observability/`](../terraform-deployments/07-day9-observability/explanation.md), [`AGENT_GOVERNANCE.md`](governance/AGENT_GOVERNANCE.md) |

---

## Day-by-Day Summary

### Day 1: Demo vs Production
A local prototype needs only a model, a prompt, and a loop. A production AI agent requires deterministic tools, secret redaction, reproducible evaluation, isolated deployment, verifiable identity, least-privilege policy enforcement, observability, and written governance.

### Pillar 1: Build (Days 2 to 4)
- **Day 2 (ADK and Agents CLI):** Replaced ad-hoc loops with a structured Google ADK `Agent` exported via `app/agent.py` (`root_agent` and `app`), backed by `gemini-4-hydrogen`.
- **Day 3 (Kubernetes Investigation Tools):** Built validated, secret-redacting tools in `app/tools.py` and the pure-stdlib parser/signature engine in `app/log_analyzer.py`:
  - `get_pod_logs`, `get_pod_events`, `get_deployment_history`, `get_nodes_info`, `analyze_logs`, `correlate_log_sources`.
  - Created local `kind-demo-cluster` demos for `ImagePullBackOff` (`demo-app`) and `OOMKilled` / exit code `137` (`payments-app/`).
  - Refined report formatting into a single fixed-width ASCII table for clean terminal readability (plus `output_format="json"`).
- **Day 4 (Evaluation):** Built a 10-case incident evaluation dataset (`tests/eval/datasets/k8s-incidents-dataset.json`) graded by LLM-as-a-judge (`custom_response_quality`, 1 to 5 scale):
  - Baseline mean: **`4.70 / 5.00`** (`stdev 0.48`)
  - Latest mean: **`4.90 / 5.00`** (`stdev 0.32`, **`+0.20`** improvement, `0` regressions)

### Pillar 2: Deploy and Scale (Days 5 to 6)
- **Day 5 (Deployment Targets):** Switched `agents-cli-manifest.yaml` to `agent_runtime` and created local Terraform suites for all three production targets under `terraform-deployments/`:
  - `01-agent-runtime/`: managed Vertex AI Reasoning Engine with Agent Identity.
  - `02-cloud-run-vpc/`: Cloud Run v2 with custom VPC (`k8s-agent-prod-vpc`), private egress subnet (`10.10.1.0/24`), Cloud NAT, `ALLOWED_CIDRS` middleware in `app/fast_api_app.py`, and an `allow_unauthenticated` toggle.
  - `03-gke-private/`: VPC-native private GKE cluster with Workload Identity, read-only RBAC, LoadBalancer, and Gateway API + Cloud Armor reference manifest.
- **Day 6 (MCP and Memory Bank):**
  - Built standalone read-only HTTP JSON-RPC MCP server (`mcp-server/server.py`, non-root `Dockerfile`, hardened GKE manifest) plus optional remote client (`app/app_utils/mcp_client.py` via `K8S_MCP_SERVER_URL`).
  - Added Memory Bank configuration (`app/app_utils/memory_config.py` with 90-day TTL and 3 custom topics), zero-cost local store (`app/app_utils/memory_store.py` with secret redaction), and 3-case multi-turn recall eval dataset (`tests/eval/datasets/memory-bank-dataset.json`).

### Pillar 3: Govern (Days 7 to 8)
- **Day 7 (SPIFFE Identity and User Impersonation):**
  - Propagated `X-Agent-SPIFFE-ID` from `app/app_utils/mcp_client.py`.
  - Updated `mcp-server/server.py` to validate/allowlist SPIFFE IDs and run `kubectl` with `--as=<spiffe-id>` via a thread/async-safe `ContextVar`.
  - Removed direct cluster reads from the shared MCP ServiceAccount (`mcp-server/k8s/mcp-server-impersonation-rbac.yaml`), granting it `impersonate` only and binding read-only permissions directly to the agent's SPIFFE ID `User`.
  - Documented minimal prod IAM (`roles/aiplatform.expressUser`, `roles/logging.logWriter`, `roles/monitoring.metricWriter`) and Internal LB + PSC networking.
- **Day 8 (Agent Gateway):**
  - Added local policy engine (`app/app_utils/agent_gateway.py`) mirroring `k8s-investigator-gateway` (`AGENT_TO_ANYWHERE`, `defaultAction: DENY`).
  - Added gated `restart_deployment` and `get_secret` tools that are **blocked by default** (`AGENT_GATEWAY_ENFORCED=true`) both locally and at the MCP boundary.
  - Created declarative reference policy (`terraform-deployments/06-day8-agent-gateway/gateway-policy.yaml`) and Terraform outputs (`gateway.tf`).

### Pillar 4: Optimize (Days 9 to 10)
- **Day 9 (Observability and Governance):**
  - Added OpenTelemetry histogram helper (`app/app_utils/observability.py`) recording duration, tool calls, and tokens per investigation using already-installed `opentelemetry-api`.
  - Added Terraform reference (`terraform-deployments/07-day9-observability/observability.tf`) for a multi-region GCS prompt store (90-day TTL) and Cloud Monitoring p99 budget alert (`k8s-investigation-budget-exceeded-duration-or-tokens`: `> 120s` or `> 50,000` tokens).
  - Created production governance document (`docs/governance/AGENT_GOVERNANCE.md`) covering ownership, escalation, identity, Gateway rules, Memory Bank limits, change review, eval pass criteria (`>= 4.2` target, `< 3.0` hard fail), and telemetry access controls.
- **Day 10 (Recap and Conclusion):**
  - Consolidated the complete Four Pillars architecture, repository inventory, and verified metrics in this document.

---

## Final Project Scorecard

| Metric | Result |
| --- | --- |
| Registered agent tools | `10` (8 allowed read-only/memory + 2 Gateway-gated demo tools) |
| Unit tests (`tests/unit/`) | `78 passed` (100% pass rate, zero cluster/cloud cost) |
| Incident evaluation (`k8s-incidents-dataset.json`) | `4.90 / 5.00` mean (`+0.20` over `4.70` baseline, `0` errors) |
| Memory Bank recall dataset | `3` multi-turn ("N+1") cases ready |
| Terraform deployment modules | `6` (`01-agent-runtime` through `07-day9-observability`) |
| Secret and PII audit | `0` leaked credentials or personal data in tracked files |
| License | Apache License 2.0 (`LICENSE`) |

---

## Where to Go Next
- Switch `.env` to a free-tier Google AI Studio `GEMINI_API_KEY` to continue testing locally at zero cost.
- When ready to deploy to Google Cloud, start with `terraform-deployments/explanation.md`, then apply Day 6 (`mcp-server/`), Day 7 (`--agent-identity`), Day 8 (`--agent-gateway-egress`), and Day 9 (`observability.tf`).
- Run `agents-cli eval run` against both datasets before every release, keeping `custom_response_quality >= 4.2` and `0` errored cases.
