# Kubernetes Incident Investigator Agent

A strictly read-only Kubernetes log and incident investigation agent built with Python and Google ADK (`google-adk`), scaffolded using `agents-cli`. It inspects live cluster state through validated, read-only `kubectl` commands (locally or over a remote Kubernetes MCP server with SPIFFE Agent Identity and Kubernetes user impersonation), enforces least-privilege tool governance via Agent Gateway, remembers past incidents across sessions via Memory Bank, and produces structured, evidence-backed Root Cause Analysis (RCA) reports in a terminal-aligned table or JSON format.

Built as hands-on practice following Abhishek Veeramalla's free AI Agents course (Days 1 to 10 complete).

## Capabilities

- **Read-only live cluster tools (local or remote MCP-backed):**
  - `get_pod_logs`: runs `kubectl logs` with timestamps, a 5 MB byte cap, optional `--previous`, `--since`, container selection, and `--all-containers --prefix`.
  - `get_pod_events`: runs `kubectl get events -o json` scoped to a single pod, parses timestamps across Kubernetes event versions, caps output at the 100 most recent events, and detects failure signatures.
  - `get_deployment_history`: runs `kubectl rollout history` and `kubectl get replicasets -o json` (filtered strictly by `ownerReferences`) to diff image tags, CPU/memory requests and limits, added/removed containers, and environment variable names across revisions.
  - `get_nodes_info`: runs `kubectl get nodes -o json` to inspect readiness, roles, `unschedulable` state, taints, capacity/allocatable resources, and node conditions (`NodeNotReady`, `MemoryPressure`, `DiskPressure`, `PIDPressure`, `NetworkUnavailable`).
- **Agent Gateway least-privilege governance (Day 8):**
  - `app/app_utils/agent_gateway.py`: local policy engine mirroring `k8s-investigator-gateway` (`AGENT_TO_ANYWHERE`) with default-deny enforcement (`AGENT_GATEWAY_ENFORCED=true` by default).
  - Explicitly allows approved read-only and memory tools; explicitly denies `restart_deployment` and `get_secret` before any `kubectl` command executes (both in `app/tools.py` and in `mcp-server/server.py`).
- **Cross-session Memory Bank tools (Day 6):**
  - `search_incident_memory`: searches past recorded incidents (workload, category, root cause, remediation, exit code) before investigating recurring issues.
  - `save_incident_memory`: persists confirmed incident findings with automatic secret redaction to local JSON memory (`~/.k8s-log-investigator/incident_memory.json`) for zero-cost local testing.
  - `app/app_utils/memory_config.py`: defines the managed Vertex AI Agent Platform Memory Bank `context_spec` (`incident_findings`, `pod_remediation_history`, `cluster_topology_notes`) with safe `--dry-run` and explicit `--apply` modes.
- **Standalone read-only MCP server with SPIFFE impersonation (Days 6 and 7):**
  - Exposes all four Kubernetes tools over HTTP JSON-RPC 2.0 (`POST /mcp`, `GET /healthz`).
  - Set `K8S_MCP_SERVER_URL` to switch `app/agent.py` from local `kubectl` execution to the remote MCP server running in GKE.
  - Supports `X-Agent-SPIFFE-ID` propagation (`AGENT_SPIFFE_ID`), verification (`MCP_REQUIRE_SPIFFE`, `MCP_ALLOWED_SPIFFE_IDS`), and Kubernetes user impersonation (`--as=<spiffe-id>`) so audit logs attribute actions to the exact agent instead of a shared service account.
- **Log analysis and correlation tools:**
  - `analyze_logs`: deterministic parsing for plain text, ISO-timestamped logs, JSONL structured logs, `kubectl logs --prefix`, and `kubectl describe` Events output.
  - `correlate_log_sources`: merges multiple log snippets into a unified chronological timeline and highlights shared pods, exit codes, and failure categories.
- **Failure signature matching:** covers 12 categories (`OOMKilled`, `CrashLoopBackOff`, `ImagePullBackOff`, `CreateContainerConfigError`, `ProbeFailure`, `DNS/Networking`, `TLSCertificateError`, `RBAC/Permission`, `Scheduling/ResourceExhaustion`, `Storage/VolumeError`, `Database/DependencyError`, and `ApplicationError`), plus exit code explanations (`0, 1, 2, 126, 127, 137, 139, 143, 255`).
- **Observability, budget alerts, and governance (Day 9):**
  - `app/app_utils/observability.py`: records OpenTelemetry histograms for duration, tool calls, and tokens per investigation using the existing `opentelemetry-api` package (zero new tracing libraries).
  - `terraform-deployments/07-day9-observability/observability.tf`: multi-region GCS prompt store (90-day lifecycle deletion) and Cloud Monitoring alert policy `k8s-investigation-budget-exceeded-duration-or-tokens` (p99 duration > `120s` or tokens > `50,000`).
  - `docs/governance/AGENT_GOVERNANCE.md`: ownership, escalation, SPIFFE identity, Gateway permissions, Memory Bank boundaries, change review workflow, eval pass criteria (`>= 4.2` target, `< 3.0` hard fail), and telemetry access controls.
- **Output formats:**
  - Default: a single fixed-width ASCII table inside a fenced code block (22-character label column, 72-character wrapped detail column) leading with `Incident`, `Status`, `Severity`, `Confidence`, `Summary`, and `Root Cause`, followed by timeline, verbatim redacted evidence, and remediation.
  - JSON mode (`output_format="json"`): returns a structured `schema_version: "1.0"` RCA payload covering all six report sections.

## Safety Model

- Read-only investigation tools execute only `kubectl` `logs`, `get events`, `rollout history`, `get replicasets`, and `get nodes`. No arbitrary shell execution is permitted (`shell=False`).
- Mutating (`restart_deployment`) and secret-reading (`get_secret`) tools are registered for Day 8 governance demonstration but are **blocked by default** by the Agent Gateway policy (`AGENT_GATEWAY_ENFORCED=true`, returning `decision: "DENY"` without invoking `kubectl`). Even if unblocked for unit testing, `get_secret` redacts all secret values.
- All subprocess calls use strict RFC 1123 regex validation, strict `spiffe://` validation for impersonation IDs, bounded timeouts (`1` to `120` seconds), and result caps (`5 MB` logs, `5,000` tail lines, `100` events, `50` revisions, `100` nodes).
- Secret redaction (`redact_secrets`) runs before returning evidence, event messages, rollout change-cause annotations, node condition messages, stderr, or Memory Bank records. Environment variable values are never exposed in deployment diffs.
- Production Day 7 RBAC (`mcp-server/k8s/mcp-server-impersonation-rbac.yaml`) removes direct cluster reads from the shared MCP service account, granting it only `impersonate` on `users` while binding read-only permissions directly to each agent's SPIFFE ID.

## Project Structure

```text
.
├── app/
│   ├── agent.py                   # root_agent, App export, RCA prompt, 10 registered tools
│   ├── tools.py                   # ADK tool wrappers, SPIFFE impersonation, gated demo tools
│   ├── log_analyzer.py            # Deterministic parser, redactor, signatures, JSON formatter
│   ├── fast_api_app.py            # FastAPI server with configurable ALLOWED_CIDRS middleware
│   └── app_utils/
│       ├── a2a.py                 # A2A protocol routes
│       ├── agent_gateway.py       # Day 8 Agent Gateway least-privilege policy engine
│       ├── mcp_client.py          # Remote MCP client with X-Agent-SPIFFE-ID header
│       ├── memory_config.py       # Managed Agent Platform Memory Bank context_spec CLI
│       ├── memory_store.py        # Local persistent incident Memory Bank (redacted JSON)
│       ├── observability.py       # Day 9 OpenTelemetry metrics & budget helper
│       ├── reasoning_engine_adapter.py
│       └── services.py
├── docs/
│   └── governance/
│       └── AGENT_GOVERNANCE.md    # Day 9 ownership, policy, memory, eval, telemetry doc
├── mcp-server/                    # Standalone read-only Kubernetes MCP server (Days 6-8)
│   ├── server.py                  # HTTP JSON-RPC 2.0 server (SPIFFE + Gateway enforcement)
│   ├── Dockerfile                 # Non-root container image with kubectl
│   ├── k8s/
│   │   ├── mcp-server-deployment.yaml
│   │   └── mcp-server-impersonation-rbac.yaml  # Day 7 impersonation + Internal LB + PSC
│   └── README.md
├── payments-app/                  # OOMKilled demo Deployment (64Mi limit), Service, README
├── sample_logs/                   # Static logs for unit testing (OOM, JSONL DNS/probe, ImagePull)
├── terraform-deployments/         # Reference IaC and full guides for Lectures 5-8
│   ├── 01-agent-runtime/          # Managed Agent Runtime (Reasoning Engine) + Agent Identity
│   ├── 02-cloud-run-vpc/          # Cloud Run v2 + custom VPC + Cloud NAT + public toggle
│   ├── 03-gke-private/            # Private GKE + Workload Identity + K8s manifests
│   ├── 04-day6-mcp-and-memory-bank/
│   │   └── explanation.md         # Complete Day 6 guide with Memory Bank walkthrough
│   ├── 05-day7-spiffe-agent-identity/
│   │   ├── iam-spiffe.tf          # Minimal prod IAM (expressUser + logWriter + metricWriter)
│   │   └── explanation.md         # Complete Day 7 guide with before/after audit log example
│   ├── 06-day8-agent-gateway/
│   │   ├── gateway.tf             # k8s-investigator-gateway Terraform reference
│   │   ├── gateway-policy.yaml    # Least-privilege SPIFFE allow/deny policy
│   │   └── explanation.md         # Complete Day 8 guide with before/after governance example
│   ├── 07-day9-observability/
│   │   ├── observability.tf       # GCS prompt store + p99 budget alert policy
│   │   └── explanation.md         # Complete Day 9 guide with trace & governance walkthrough
│   └── explanation.md             # Lecture 5 architecture, IAM, and run/destroy guide
├── deployment/terraform/          # CLI-scaffolded Terraform for agent_runtime
├── tests/
│   ├── unit/                      # Unit tests (kubectl, redaction, MCP, Memory, SPIFFE, Gateway)
│   ├── integration/               # Server end-to-end test scaffold
│   └── eval/
│       ├── eval_config.yaml       # custom_response_quality LLM-as-judge config
│       ├── response_quality.py    # Local grading function
│       └── datasets/
│           ├── k8s-incidents-dataset.json  # 10 reproducible incident cases
│           └── memory-bank-dataset.json    # 3 multi-turn Memory Bank recall cases
├── agents-cli-manifest.yaml       # agents-cli metadata (deployment_target: agent_runtime)
├── pyproject.toml                 # Project metadata and dependencies
└── uv.lock                        # Locked dependency versions
```

## Quick Start (Local)

### Prerequisites
- Python `3.11` to `3.13` and `uv`
- `agents-cli` (`google-agents-cli`)
- `kubectl` configured against a local or remote cluster (optional for pasted-log analysis)

### Install and Configure
```bash
agents-cli install
```

Copy `.env.example` to `.env` and configure either:
- **Google AI Studio (free tier):** set `GEMINI_API_KEY` and comment out the `GOOGLE_*` variables.
- **Gemini platform (GCP ADC):** run `gcloud auth login --update-adc` and keep `GOOGLE_GENAI_USE_ENTERPRISE=true`, `GOOGLE_CLOUD_PROJECT`, and `GOOGLE_CLOUD_LOCATION=global`.

### Run the Agent
```bash
# Start the local FastAPI server
uv run uvicorn app.fast_api_app:app --host 127.0.0.1 --port 18080

# Query a live pod in a second terminal
agents-cli run "identify issue with the pod <pod-name>" --url http://127.0.0.1:18080 --mode adk
```

Optional environment variables:
- `ALLOWED_CIDRS`: comma-separated CIDRs to restrict HTTP ingress (unset = public).
- `K8S_MCP_SERVER_URL`: switch live cluster tools to the remote MCP server (for example `http://127.0.0.1:8090/mcp`).
- `K8S_MCP_BEARER_TOKEN`: optional bearer token sent to the remote MCP server.
- `AGENT_SPIFFE_ID`: SPIFFE ID sent as `X-Agent-SPIFFE-ID` on remote MCP calls.
- `MCP_REQUIRE_SPIFFE`: set `true` on `mcp-server` to require a valid `X-Agent-SPIFFE-ID` header.
- `MCP_ALLOWED_SPIFFE_IDS`: comma-separated allowlist of authorized agent SPIFFE IDs on `mcp-server`.
- `AGENT_GATEWAY_ENFORCED`: defaults to `true` (blocks `restart_deployment`, `get_secret`, and unlisted tools).
- `AGENT_GATEWAY_POLICY_PATH`: optional path to a custom Gateway policy JSON file.
- `K8S_MEMORY_STORE_PATH`: override path for the local incident Memory Bank JSON file.

## Testing and Evaluation

### Unit Tests
```bash
uv run pytest tests/unit -v
```
Current status: `78 passed` across redaction, log parsing, line-range and tail slicing, multi-file correlation, JSON output schema, mocked `kubectl` error paths, MCP server JSON-RPC handling, remote MCP client, Memory Bank `context_spec`, local cross-session Memory Bank recall, SPIFFE identity validation plus `--as=<spiffe-id>` impersonation, Agent Gateway least-privilege policy enforcement, and Day 9 OpenTelemetry metrics plus governance verification.

### Evaluation Suites
1. **Incident investigation suite (`tests/eval/datasets/k8s-incidents-dataset.json`):** 10 self-contained incident cases covering OOMKilled (with secret redaction check), CPU throttling, container SIGSEGV crash, CrashLoopBackOff, node MemoryPressure eviction, node NotReady/PLEG unhealthy, readiness/liveness probe failures, invalid resource requests/limits, Service with no endpoints, and Service routing to unhealthy canary pods.
   - Baseline `custom_response_quality` score: `4.70 / 5.00` (stdev `0.48`)
   - Latest `custom_response_quality` score: `4.90 / 5.00` (stdev `0.32`, `+0.20` improvement, 0 regressions)
2. **Memory Bank recall suite (`tests/eval/datasets/memory-bank-dataset.json`):** 3 multi-turn ("N+1") cases verifying that the agent recalls past `payments-app` OOMKilled, `demo-app` ImagePullBackOff, and `worker-node-03` MemoryPressure incidents across turns.

```bash
agents-cli eval run \
  --dataset tests/eval/datasets/k8s-incidents-dataset.json \
  --url http://127.0.0.1:18080 \
  --app-name app

agents-cli eval run \
  --dataset tests/eval/datasets/memory-bank-dataset.json \
  --url http://127.0.0.1:18080 \
  --app-name app
```

## Documentation and Deployment Guides

- [Complete Course Recap (Days 1 to 10)](docs/COURSE_RECAP.md): end-to-end Four Pillars architecture, day-by-day summary, and final project scorecard.
- [Lecture 5 Terraform Guide](terraform-deployments/explanation.md): covers `01-agent-runtime/`, `02-cloud-run-vpc/`, and `03-gke-private/` with full IAM breakdowns, run commands, and cleanup steps.
- [Lecture 6 MCP and Memory Bank Guide](terraform-deployments/04-day6-mcp-and-memory-bank/explanation.md): covers remote Kubernetes MCP server setup, real-life Day 1 to Day 2 Memory Bank walkthrough, `memory_config.py`, and security hardening.
- [Lecture 7 SPIFFE Identity and Impersonation Guide](terraform-deployments/05-day7-spiffe-agent-identity/explanation.md): covers SPIFFE IDs, before/after GKE audit logs, Internal LB + PSC production architecture, minimal IAM (`expressUser`, `logWriter`, `metricWriter`), and Kubernetes user impersonation.
- [Lecture 8 Agent Gateway Guide](terraform-deployments/06-day8-agent-gateway/explanation.md): covers `k8s-investigator-gateway`, least-privilege allow/deny policies, before/after `payment-api` governance walkthrough, and egress binding commands.
- [Lecture 9 Observability and Governance Guide](terraform-deployments/07-day9-observability/explanation.md): covers traces/logs/metrics, ADK OpenTelemetry auto-instrumentation, Cloud Trace/Logging/Monitoring, budget alerts (`120s` / `50,000` tokens), and governance walkthrough.
- [Agent Governance Document](docs/governance/AGENT_GOVERNANCE.md): ownership, Gateway policy, Memory Bank boundaries, change review, eval thresholds (`>= 4.2` target, `< 3.0` hard fail), and telemetry access controls.
- [MCP Server Quickstart](mcp-server/README.md): local execution and GKE deployment instructions.

## Demo Workload (`payments-app/`)

To reproduce an `OOMKilled` / exit code `137` scenario on a local `kind` cluster:
```bash
kubectl apply -f payments-app/deployment.yaml
kubectl apply -f payments-app/service.yaml
```
See `payments-app/README.md` for verification, investigation, remediation, and cleanup commands.

## License

Apache 2.0 (see `LICENSE`).
