# Kubernetes Incident Investigator Agent

A strictly read-only Kubernetes log and incident investigation agent built with Python and Google ADK (`google-adk`), scaffolded using `agents-cli`. It inspects live cluster state through validated, read-only `kubectl` commands (or analyzes pasted logs and events) and produces structured, evidence-backed Root Cause Analysis (RCA) reports in a terminal-aligned table or JSON format.

Built as hands-on practice following Abhishek Veeramalla's free AI Agents course.

## Capabilities

- **Read-only live cluster tools:**
  - `get_pod_logs`: runs `kubectl logs` with timestamps, a 5 MB byte cap, optional `--previous`, `--since`, container selection, and `--all-containers --prefix`.
  - `get_pod_events`: runs `kubectl get events -o json` scoped to a single pod, parses timestamps across Kubernetes event versions, caps output at the 100 most recent events, and detects failure signatures.
  - `get_deployment_history`: runs `kubectl rollout history` and `kubectl get replicasets -o json` (filtered strictly by `ownerReferences`) to diff image tags, CPU/memory requests and limits, added/removed containers, and environment variable names across revisions.
  - `get_nodes_info`: runs `kubectl get nodes -o json` to inspect readiness, roles, `unschedulable` state, taints, capacity/allocatable resources, and node conditions (`NodeNotReady`, `MemoryPressure`, `DiskPressure`, `PIDPressure`, `NetworkUnavailable`).
- **Log analysis and correlation tools:**
  - `analyze_logs`: deterministic parsing for plain text, ISO-timestamped logs, JSONL structured logs, `kubectl logs --prefix`, and `kubectl describe` Events output.
  - `correlate_log_sources`: merges multiple log snippets into a unified chronological timeline and highlights shared pods, exit codes, and failure categories.
- **Failure signature matching:** covers 12 categories (`OOMKilled`, `CrashLoopBackOff`, `ImagePullBackOff`, `CreateContainerConfigError`, `ProbeFailure`, `DNS/Networking`, `TLSCertificateError`, `RBAC/Permission`, `Scheduling/ResourceExhaustion`, `Storage/VolumeError`, `Database/DependencyError`, and `ApplicationError`), plus exit code explanations (`0, 1, 2, 126, 127, 137, 139, 143, 255`).
- **Output formats:**
  - Default: a single fixed-width ASCII table inside a fenced code block (22-character label column, 72-character wrapped detail column) leading with `Incident`, `Status`, `Severity`, `Confidence`, `Summary`, and `Root Cause`, followed by timeline, verbatim redacted evidence, and remediation.
  - JSON mode (`output_format="json"`): returns a structured `schema_version: "1.0"` RCA payload covering all six report sections.

## Safety Model

- Only read-only `kubectl` subcommands are executed: `logs`, `get events`, `rollout history`, `get replicasets`, and `get nodes`. No cluster mutations, `kubectl exec`, or arbitrary shell execution are permitted.
- All subprocess calls use `shell=False` with strict RFC 1123 regex validation for pod, node, deployment, namespace, and container names, plus bounded timeouts (`1` to `120` seconds) and result caps (`5 MB` logs, `5,000` tail lines, `100` events, `50` revisions, `100` nodes).
- Secret redaction (`redact_secrets`) runs before returning evidence, event messages, rollout change-cause annotations, node condition messages, or stderr. Environment variable values are never exposed in deployment diffs.
- Tools return structured dictionaries for missing data, invalid input, timeouts, and command failures instead of raising raw exceptions.
- The agent does not read local log files. Helper functions (`read_log_file`, `investigate_log_file`, `investigate_log_files`) remain in `app/tools.py` only to support existing unit tests and are not registered on `root_agent`.

## Project Structure

```text
.
├── app/
│   ├── agent.py                   # root_agent, App export, RCA prompt, 6 registered tools
│   ├── tools.py                   # ADK tool wrappers (kubectl + log analysis)
│   ├── log_analyzer.py            # Deterministic parser, redactor, signatures, JSON formatter
│   ├── fast_api_app.py            # FastAPI server with configurable ALLOWED_CIDRS middleware
│   └── app_utils/                 # A2A routes, session/artifact services, Agent Runtime adapter
├── payments-app/                  # OOMKilled demo Deployment (64Mi limit), Service, README
├── sample_logs/                   # Static logs for unit testing (OOM, JSONL DNS/probe, ImagePull)
├── terraform-deployments/         # Reference IaC for all three Lecture 5 deployment targets
│   ├── 01-agent-runtime/          # Managed Agent Runtime (Reasoning Engine) + Agent Identity
│   ├── 02-cloud-run-vpc/          # Cloud Run v2 + custom VPC + Cloud NAT + public toggle
│   ├── 03-gke-private/            # Private GKE + Workload Identity + K8s manifests
│   └── explanation.md             # End-to-end architecture, IAM, and run/destroy guide
├── deployment/terraform/          # CLI-scaffolded Terraform for agent_runtime
├── tests/
│   ├── unit/                      # 34 unit tests (mocked kubectl, redaction, slicing, JSON)
│   ├── integration/               # Server end-to-end test scaffold
│   └── eval/
│       ├── eval_config.yaml       # custom_response_quality LLM-as-judge config
│       ├── response_quality.py    # Local grading function
│       └── datasets/
│           └── k8s-incidents-dataset.json  # 10 reproducible incident cases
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

Set `ALLOWED_CIDRS` (comma-separated CIDRs) in the environment to restrict HTTP access to specific client IPs. Leaving it unset allows all requests.

## Testing and Evaluation

### Unit Tests
```bash
uv run pytest tests/unit -v
```
Current status: `34 passed` across redaction, log parsing, line-range and tail slicing, multi-file correlation, JSON output schema, and mocked `kubectl` error paths for all four cluster tools.

### Evaluation Suite
`tests/eval/datasets/k8s-incidents-dataset.json` contains 10 self-contained incident cases: OOMKilled (with secret redaction check), CPU throttling, container SIGSEGV crash, CrashLoopBackOff, node MemoryPressure eviction, node NotReady/PLEG unhealthy, readiness/liveness probe failures, invalid resource requests/limits, Service with no endpoints, and Service routing to unhealthy canary pods.

```bash
agents-cli eval run \
  --dataset tests/eval/datasets/k8s-incidents-dataset.json \
  --url http://127.0.0.1:18080 \
  --app-name app
```

Recorded `custom_response_quality` scores (1 to 5 scale, 10 valid cases, 0 errors):
- Baseline run: `4.70 / 5.00` (stdev `0.48`)
- Latest run: `4.90 / 5.00` (stdev `0.32`, `+0.20` improvement, 0 regressions)

## Deployment Targets (Terraform Reference)

All three deployment patterns from Lecture 5 are documented as local Infrastructure as Code under `terraform-deployments/` (see `terraform-deployments/explanation.md` for full IAM details, run commands, and cleanup steps):

1. **Agent Runtime (`01-agent-runtime/`):** managed `google_vertex_ai_reasoning_engine` with Agent Identity, GCS staging bucket, and BigQuery telemetry dataset.
2. **Cloud Run with VPC Egress (`02-cloud-run-vpc/`):** custom VPC (`k8s-agent-prod-vpc`), private egress subnet (`10.10.1.0/24`), Cloud Router and Cloud NAT, Direct VPC Egress, `ALLOWED_CIDRS` filtering, and an `allow_unauthenticated` toggle.
3. **Private GKE (`03-gke-private/`):** VPC-native private cluster with secondary Pod/Service ranges, Cloud NAT, Workload Identity (`KSA -> GSA`), strictly read-only RBAC, LoadBalancer exposure, and a Gateway API plus Cloud Armor reference manifest for IP allowlisting and denylisting.

Note: When deployed to Agent Runtime on Google Cloud, the `kubectl` tools cannot reach a local `kind` cluster. They require either connectivity and read-only IAM/RBAC to a remote cluster (such as GKE) or pasted logs via `analyze_logs` and `correlate_log_sources`.

## Demo Workload (`payments-app/`)

To reproduce an `OOMKilled` / exit code `137` scenario on a local `kind` cluster:
```bash
kubectl apply -f payments-app/deployment.yaml
kubectl apply -f payments-app/service.yaml
```
See `payments-app/README.md` for verification, investigation, remediation, and cleanup commands.

## License

Apache 2.0 (see source file headers).
