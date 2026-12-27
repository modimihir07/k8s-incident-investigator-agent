# Day 6 Guide: Remote Kubernetes MCP Server and Memory Bank

This guide explains both Day 6 capabilities in complete detail from start to finish, including a real-life walkthrough of how the Memory Bank recalls past incidents across separate sessions, how the read-only MCP server bridges Vertex AI Agent Runtime to a GKE cluster, and every command needed to test locally or deploy on Google Cloud.

All code in this repository is designed to run and pass tests **100% locally at zero cloud cost**. Nothing here auto-deploys to GCP.

---

## 1. The Problem Day 6 Solves

After Lecture 5, two real-world gaps remain when moving the agent into production:

1. **Cluster connectivity (solved by MCP):**
   An agent hosted in managed **Vertex AI Agent Runtime** does not sit inside your Kubernetes cluster and does not have your laptop's `~/.kube/config`. Moving the four read-only `kubectl` tools (`get_pod_logs`, `get_pod_events`, `get_deployment_history`, `get_nodes_info`) into a standalone **MCP server** running inside GKE lets the remote agent query live cluster state cleanly over HTTP JSON-RPC without copying kubeconfig credentials into Agent Runtime.

2. **Cross-session amnesia (solved by Memory Bank):**
   Without persistent memory, every new chat session starts blank. If an SRE diagnoses a `payments-app` `OOMKilled` crash on Monday (Session 1) and the same pod crashes again on Wednesday (Session 2), a stateless agent treats it like a brand-new mystery. **Memory Bank** extracts key incident facts after each investigation and retrieves relevant past incidents automatically in future sessions.

---

## 2. Architecture Overview

```text
+-----------------------+         +-------------------------------------------+
|   User / SRE Client   | ------> |   Vertex AI Agent Runtime (ADK Agent)     |
+-----------------------+         |   k8s_log_investigator                    |
                                  |                                           |
                                  |   Memory Bank (context_spec):             |
                                  |   - incident_findings                     |
                                  |   - pod_remediation_history               |
                                  |   - cluster_topology_notes                |
                                  +---------------------+---------------------+
                                                        |
                                                        | HTTP JSON-RPC (POST /mcp)
                                                        | K8S_MCP_SERVER_URL
                                                        v
                                  +-------------------------------------------+
                                  |   GKE Cluster (Private VPC)               |
                                  |                                           |
                                  |   mcp-server (port 8090, read-only RBAC)  |
                                  |   - get_pod_logs                          |
                                  |   - get_pod_events                        |
                                  |   - get_deployment_history                |
                                  |   - get_nodes_info                        |
                                  +-------------------------------------------+
```

### Dual Mode (Zero Friction Locally, Remote-Ready in Cloud)
- **Local mode (default, `K8S_MCP_SERVER_URL` unset):**
  - `app/agent.py` uses the four local read-only `kubectl` tools from `app/tools.py` plus `analyze_logs`, `correlate_log_sources`, `search_incident_memory`, and `save_incident_memory` (backed by `~/.k8s-log-investigator/incident_memory.json`).
- **Remote MCP mode (`K8S_MCP_SERVER_URL` set):**
  - `app/agent.py` automatically swaps the four `kubectl` tools for thin MCP client wrappers from `app/app_utils/mcp_client.py` that forward every call over HTTP JSON-RPC 2.0 to `mcp-server/server.py` running inside GKE.
  - Tool names and arguments stay identical, so the agent prompt and workflow do not change.

---

## 3. Real-Life Example: How Memory Bank Works End-to-End

Imagine you are on call for an e-commerce platform running `payments-app` in namespace `prod`.

### Monday, 10:00 AM (Session 1: First Incident)
You open a fresh session and ask:
> *"Investigate why `payments-app-868cb8957f-mjmhn` is crashing in namespace `prod`."*

What happens step by step:
1. **Recall check (`search_incident_memory`):** The agent searches memory for `payments-app` in `prod`. Nothing matches yet (`match_count: 0`).
2. **Live investigation (`get_pod_logs`, `get_pod_events`, `get_deployment_history`):** The agent finds:
   - Container `payments-api` allocated `56MiB` while loading its payment rules cache.
   - It hit the `64Mi` memory limit and terminated with `exit code 137` (`OOMKilled`).
   - Recommended fix: raise `resources.limits.memory` from `64Mi` to `256Mi` and profile cache growth.
3. **Secret redaction before saving (`save_incident_memory`):** Suppose the startup log contained `DB_PASSWORD=RealSecretValue`. Before anything is written to Memory Bank, `redact_secrets()` strips the password and stores `[REDACTED]`.
4. **Stored memory record:**
   ```json
   {
     "recorded_at": "2026-12-26T10:00:12Z",
     "workload": "payments-app",
     "namespace": "prod",
     "category": "OOMKilled",
     "severity": "Critical",
     "exit_code": "137",
     "root_cause": "Container payments-api exceeded its 64Mi memory limit while loading the payment rules cache (56MiB+ RSS).",
     "remediation": "Increase resources.limits.memory from 64Mi to 256Mi and profile cache growth."
   }
   ```
5. **You close Session 1.** In a stateless agent, all of that context disappears forever.

### Wednesday, 02:15 PM (Session 2: Recurring Incident, Brand-New Session)
Two days later, a brand-new session starts. You ask:
> *"`payments-app` in `prod` is crashing again with exit code 137! Have we seen this before, and what was recommended last time?"*

What happens step by step:
1. **Recall check (`search_incident_memory`):** The agent queries `query="payments-app OOMKilled 137", namespace="prod"`.
2. **Memory hit:** It immediately retrieves Monday's redacted record (on GCP, **Vertex AI Memory Bank** performs semantic similarity search using `text-embedding-005` across `incident_findings`, `pod_remediation_history`, and `cluster_topology_notes`; locally, `app/app_utils/memory_store.py` performs keyword + namespace ranking).
3. **Context-aware answer:** Instead of treating Wednesday as an isolated crash, the agent explicitly cites:
   - Monday's incident date (`2026-12-26T10:00:12Z`),
   - The previous root cause (`64Mi` limit exceeded while loading the payment rules cache, exit code `137`),
   - The prior remediation (`raise resources.limits.memory from 64Mi to 256Mi`), and
   - Checks live pod state/deployment history to confirm whether the limit increase was ever rolled out or if a true memory leak is growing past `256Mi`.

### Why This Matters for Real SRE Teams
- **Faster MTTR:** Engineers immediately see if an incident is a repeat or regression instead of re-deriving the same diagnosis from scratch.
- **No secret leakage into memory:** Every stored finding passes through `redact_secrets()` before persistence.
- **Managed TTL and scoped topics:** On Agent Platform, `context_spec` defines `default_ttl` (90 days) and three custom topics (`incident_findings`, `pod_remediation_history`, `cluster_topology_notes`) so memory stays relevant and bounded.

---

## 4. Every Day 6 File Explained

| File | Purpose |
| --- | --- |
| `mcp-server/server.py` | Standalone HTTP JSON-RPC 2.0 MCP server (`POST /mcp`, `GET /healthz`). Reuses `app/tools.py` directly so all validation, timeouts, caps, and secret redaction stay enforced. Supports `initialize`, `tools/list`, and `tools/call`. |
| `mcp-server/Dockerfile` | Non-root container image (`uid 10001`) installing `kubectl` and running `server.py` on port `8090`. |
| `mcp-server/k8s/mcp-server-deployment.yaml` | Kubernetes `ServiceAccount`, strictly read-only `ClusterRole` (`get`, `list`, `watch` on `pods`, `pods/log`, `events`, `nodes`, `deployments`, `replicasets`), `ClusterRoleBinding`, hardened `Deployment` (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, dropped capabilities), and internal `ClusterIP` `Service`. |
| `mcp-server/README.md` | Quickstart for running `mcp-server` locally or deploying to GKE. |
| `app/app_utils/mcp_client.py` | Lightweight stdlib HTTP JSON-RPC client (`call_mcp_tool`, `build_remote_k8s_tools`). Activated automatically when `K8S_MCP_SERVER_URL` is set. Supports optional `K8S_MCP_BEARER_TOKEN`. |
| `app/app_utils/memory_config.py` | Defines the Agent Platform Memory Bank `context_spec` (`MEMORY_TOPICS`, `build_memory_bank_context_spec`, `apply_memory_bank_config`). Safe `--dry-run` by default; only calls Vertex AI with explicit `--apply`. |
| `app/app_utils/memory_store.py` | Zero-cost local persistent incident Memory Bank (`save_incident_memory`, `search_incident_memory`) with automatic secret redaction and bounded history (`200` records). Override file path via `K8S_MEMORY_STORE_PATH`. |
| `app/agent.py` | Registers all 8 tools (4 cluster tools local or MCP-backed, `analyze_logs`, `correlate_log_sources`, `search_incident_memory`, `save_incident_memory`) and instructs the agent to search memory first and save confirmed findings afterward. |
| `tests/eval/datasets/memory-bank-dataset.json` | 3 multi-turn ("N+1" Shape B) evaluation cases verifying Memory Bank recall for `payments-app` OOMKilled, `demo-app` ImagePullBackOff, and `worker-node-03` MemoryPressure. |
| `tests/unit/test_day6_mcp_memory.py` | Unit tests covering MCP server JSON-RPC handling, remote MCP client round-trip and network errors, `context_spec` validation, local memory save/search/redaction/persistence, and agent tool wiring. |

---

## 5. Step-by-Step Commands

### A. Preview Memory Bank `context_spec` Locally (Free)
```bash
uv run python -m app.app_utils.memory_config --dry-run
```

### B. Run the MCP Server Locally (Free)
```bash
python mcp-server/server.py --host 127.0.0.1 --port 8090
```
In another terminal, inspect available tools and call `get_nodes_info`:
```bash
curl -s http://127.0.0.1:8090/healthz
curl -s http://127.0.0.1:8090/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
curl -s http://127.0.0.1:8090/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_nodes_info","arguments":{}}}'
```

### C. Run Unit Tests Locally (Free)
```bash
uv run pytest tests/unit -v
```

### D. Run the Memory Bank Evaluation
```bash
agents-cli eval run \
  --dataset tests/eval/datasets/memory-bank-dataset.json \
  --url http://127.0.0.1:18080 \
  --app-name app
```

### E. Full Cloud Workflow (When You Have GCP Credits)
```bash
# 1. Build and push the MCP server image to Artifact Registry
docker build -f mcp-server/Dockerfile \
  -t us-east1-docker.pkg.dev/<YOUR_GCP_PROJECT_ID>/k8s-agent-images/k8s-mcp-server:latest .
docker push us-east1-docker.pkg.dev/<YOUR_GCP_PROJECT_ID>/k8s-agent-images/k8s-mcp-server:latest

# 2. Deploy the read-only MCP server to your GKE cluster
kubectl apply -f mcp-server/k8s/mcp-server-deployment.yaml

# 3. Deploy the agent to Vertex AI Agent Runtime pointing at the MCP server
agents-cli deploy \
  --project <YOUR_GCP_PROJECT_ID> \
  --region us-east1 \
  --update-env-vars K8S_MCP_SERVER_URL=http://<MCP_INTERNAL_HOST>:8090/mcp

# 4. Apply the Memory Bank context_spec to the deployed Reasoning Engine
uv run python -m app.app_utils.memory_config \
  --project <YOUR_GCP_PROJECT_ID> \
  --region us-east1 \
  --engine-id <REASONING_ENGINE_ID> \
  --apply
```

---

## 6. Security Notes
- The MCP server runs as non-root (`uid 10001`), with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and all Linux capabilities dropped.
- Its `ClusterRole` grants **only** `get`, `list`, and `watch` on `pods`, `pods/log`, `events`, `nodes`, `deployments`, and `replicasets`. It cannot mutate resources, execute into pods, or read Kubernetes `Secret` objects.
- Keep the MCP `Service` as `ClusterIP` (reachable from Agent Runtime through a Private Service Connect network attachment) or an Internal LoadBalancer behind authentication (`K8S_MCP_BEARER_TOKEN`). Avoid exposing it unauthenticated on the public internet.
- Memory Bank records are passed through `redact_secrets()` before writing to disk locally; never store raw passwords, API keys, JWTs, or private keys in incident summaries.
