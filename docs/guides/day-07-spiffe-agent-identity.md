# Day 7 Guide: Agent Identity Management, SPIFFE IDs, and Kubernetes User Impersonation

This guide explains **Day 7** from start to finish: why shared service accounts create an auditability blind spot in Kubernetes, how **SPIFFE IDs** solve it on Google Cloud Agent Runtime, how the MCP server uses **Kubernetes user impersonation** (`--as=<spiffe-id>`), and what changes for production hardening.

All code and RBAC manifests are verified **100% locally at zero cloud cost**. Nothing here auto-deploys to GCP.

---

## 1. The Core Auditing and Security Problem

In the Day 6 setup:
1. The agent running on Vertex AI Agent Runtime calls `mcp-server`.
2. `mcp-server` queries the GKE API server using its own shared Kubernetes ServiceAccount (`system:serviceaccount:default:k8s-mcp-server-ksa`).

If **five different AI agents** share that same MCP server, Kubernetes audit logs show the exact same caller for every single request:

```text
user.username = "system:serviceaccount:default:k8s-mcp-server-ksa"
```

You cannot answer basic security questions:
- Which specific agent read pod logs for `nginx`?
- Which agent triggered a burst of API calls?
- If one agent is compromised, how do you revoke only that agent's cluster access without breaking every other agent sharing the MCP server?

---

## 2. How SPIFFE and Kubernetes User Impersonation Fix It

**SPIFFE** (Secure Production Identity Framework for Everyone, a CNCF standard) assigns every software workload a globally unique, verifiable URI identity:

```text
spiffe://agents.global.proj-<PROJECT_NUMBER>.system.id.goog/resources/aiplatform/projects/<PROJECT_NUMBER>/locations/us-east1/reasoningEngines/<ENGINE_ID>
```

Instead of letting `mcp-server` read cluster resources as itself:
1. The agent sends its verified SPIFFE ID on every MCP call (`X-Agent-SPIFFE-ID` header).
2. `mcp-server` validates the SPIFFE ID format and checks it against `MCP_ALLOWED_SPIFFE_IDS`.
3. `mcp-server` invokes `kubectl` with **`--as=<spiffe-id>`** (Kubernetes user impersonation).
4. The shared MCP ServiceAccount (`k8s-mcp-server-ksa`) has **only** `verbs: ["impersonate"]` on `resources: ["users"]`. It can no longer read pods, logs, events, nodes, or deployments directly.
5. Read-only cluster permissions (`get`, `list`, `watch`) are bound directly to the **agent's SPIFFE ID**.

```text
+-----------------------------------+
|  Agent Runtime (--agent-identity) |
|  SPIFFE ID: spiffe://.../987654   |
+-----------------+-----------------+
                  |  POST /mcp
                  |  Header: X-Agent-SPIFFE-ID: spiffe://.../987654
                  |  (Prod: Internal LB + PSC network attachment)
                  v
+-----------------------------------+
|  mcp-server (GKE)                 |
|  1. Validate SPIFFE ID format     |
|  2. Check MCP_ALLOWED_SPIFFE_IDS  |
|  3. Run kubectl --as=spiffe://... |
|  SA permission: impersonate ONLY  |
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
|  GKE API Server                   |
|  - RBAC checks SPIFFE ID User     |
|  - Audit log records SPIFFE ID    |
+-----------------------------------+
```

---

## 3. Real-Life Example: Before vs After GKE Audit Logs

Scenario: An engineer asks the agent *"Why is the `nginx` pod stuck in `ImagePullBackOff` in namespace `default`?"* The agent calls `get_pod_logs` and `get_pod_events`.

### Before Day 7 (Shared Service Account)
```json
{
  "verb": "get",
  "resource": "pods/log",
  "namespace": "default",
  "name": "nginx",
  "user": {
    "username": "system:serviceaccount:default:k8s-mcp-server-ksa"
  },
  "authorization.k8s.io/decision": "allow"
}
```
Notice the problem: the audit log hides which agent made the request. It only shows the generic MCP server account.

### After Day 7 (SPIFFE Agent Identity + Impersonation)
```json
{
  "verb": "get",
  "resource": "pods/log",
  "namespace": "default",
  "name": "nginx",
  "user": {
    "username": "system:serviceaccount:default:k8s-mcp-server-ksa"
  },
  "impersonatedUser": {
    "username": "spiffe://agents.global.proj-123456.system.id.goog/resources/aiplatform/projects/123456/locations/us-east1/reasoningEngines/987654"
  },
  "authorization.k8s.io/decision": "allow",
  "authorization.k8s.io/reason": "RBAC: allowed by ClusterRoleBinding \"k8s-agent-spiffe-readonly-binding\" of ClusterRole \"k8s-agent-spiffe-readonly\" to User \"spiffe://agents.global.proj-123456.system.id.goog/.../987654\""
}
```
Now you get full accountability:
- **`impersonatedUser.username`** identifies the exact AI agent.
- **`authorization.k8s.io/reason`** proves Kubernetes RBAC authorized that specific SPIFFE ID, not the shared MCP server account.
- If a rogue or unknown SPIFFE ID attempts a call, either `mcp-server` rejects it with HTTP `403` (allowlist check) or Kubernetes RBAC rejects it because no binding exists for that ID.

---

## 4. Production Hardening Notes (Very Important)

1. **Use Internal LoadBalancer + PSC instead of a public LoadBalancer:**
   Do not expose `mcp-server` to the public internet with a regular `type: LoadBalancer`. In production on GKE, annotate the service with `networking.gke.io/load-balancer-type: "Internal"` (included in `mcp-server/k8s/mcp-server-impersonation-rbac.yaml`) and connect Vertex AI Agent Runtime through a **Private Service Connect (PSC)** network attachment.
2. **Use minimal IAM roles for the SPIFFE Agent Identity:**
   Production agents typically need only:
   - `roles/aiplatform.expressUser` (call Gemini models on Agent Platform)
   - `roles/logging.logWriter` (write logs)
   - `roles/monitoring.metricWriter` (write metrics)

   Do **not** grant broad roles like `roles/storage.objectAdmin` (Storage Admin) or `roles/editor` unless the agent actually reads/writes GCS objects. See `terraform-deployments/05-day7-spiffe-agent-identity/iam-spiffe.tf`.
3. **Require cryptographic verification in production:**
   The `X-Agent-SPIFFE-ID` header shown here models identity propagation and RBAC impersonation cleanly in Python. In production, terminate **mTLS (with SPIFFE SVIDs)** or **signed OIDC/IAM JWT verification** at the gateway/MCP server before trusting the caller's SPIFFE ID header.

---

## 5. Every Day 7 File Explained

| File | Purpose |
| --- | --- |
| `app/tools.py` | Adds `validate_spiffe_id()`, thread/async-safe `impersonate_spiffe_user()` context manager (`ContextVar`), and `_apply_impersonation()`, automatically appending `--as=<spiffe-id>` to `kubectl logs`, `kubectl get events`, `kubectl rollout history`, `kubectl get replicasets`, and `kubectl get nodes` when inside a verified SPIFFE context. |
| `app/app_utils/mcp_client.py` | Adds `resolve_agent_spiffe_id()` (reads `AGENT_SPIFFE_ID` or `SPIFFE_ID`) and sends `X-Agent-SPIFFE-ID` on every MCP HTTP request. |
| `mcp-server/server.py` | Adds `verify_spiffe_identity()` enforcing `MCP_REQUIRE_SPIFFE` (`401` on missing/invalid) and `MCP_ALLOWED_SPIFFE_IDS` (`403` on untrusted). Wraps every `tools/call` inside `with impersonate_spiffe_user(verified_spiffe):`. |
| `mcp-server/k8s/mcp-server-impersonation-rbac.yaml` | Defines `k8s-mcp-impersonator` (`impersonate` verb on `users` only for the shared MCP SA), `k8s-agent-spiffe-readonly` (`get`, `list`, `watch` bound directly to the agent's SPIFFE ID `User`), and an Internal LoadBalancer `Service`. |
| `terraform-deployments/05-day7-spiffe-agent-identity/iam-spiffe.tf` | Minimal production IAM Terraform assigning only `roles/aiplatform.expressUser`, `roles/logging.logWriter`, and `roles/monitoring.metricWriter` to the SPIFFE principal (no Storage Admin). |
| `tests/unit/test_day7_spiffe.py` | Unit tests verifying SPIFFE ID validation, `--as=<spiffe-id>` attachment and cleanup across all four `kubectl` tools, header propagation in `mcp_client.py`, `MCP_REQUIRE_SPIFFE` / `MCP_ALLOWED_SPIFFE_IDS` enforcement, and impersonated `tools/call` execution. |

---

## 6. Six-Step Deployment Workflow (When You Have GCP Credits)

```bash
# Step 1: Deploy agent with its own SPIFFE Agent Identity
agents-cli deploy \
  --project <YOUR_GCP_PROJECT_ID> \
  --region us-east1 \
  --agent-identity

# Step 2: Apply minimal production IAM roles to the assigned SPIFFE principal
# (See terraform-deployments/05-day7-spiffe-agent-identity/iam-spiffe.tf)
terraform -chdir=terraform-deployments/05-day7-spiffe-agent-identity init
terraform -chdir=terraform-deployments/05-day7-spiffe-agent-identity apply

# Step 3: Remove old direct-read ClusterRoleBinding from shared MCP SA,
#         then apply impersonation + SPIFFE read-only RBAC
kubectl delete clusterrolebinding k8s-mcp-server-readonly-binding --ignore-not-found
kubectl apply -f mcp-server/k8s/mcp-server-impersonation-rbac.yaml

# Step 4: Configure MCP server env vars to enforce SPIFFE verification
#   MCP_REQUIRE_SPIFFE=true
#   MCP_ALLOWED_SPIFFE_IDS=<YOUR_AGENT_SPIFFE_ID>
# And set on the Agent Runtime deployment:
#   AGENT_SPIFFE_ID=<YOUR_AGENT_SPIFFE_ID>
#   K8S_MCP_SERVER_URL=http://<INTERNAL_LB_OR_PSC_HOST>:8090/mcp

# Step 5: Re-run evaluation suites to confirm nothing regressed
agents-cli eval run --dataset tests/eval/datasets/k8s-incidents-dataset.json
agents-cli eval run --dataset tests/eval/datasets/memory-bank-dataset.json

# Step 6: Inspect GKE audit logs for `impersonatedUser.username`
gcloud logging read \
  'resource.type="k8s_cluster" AND protoPayload.authenticationInfo.principalEmail:*' \
  --project <YOUR_GCP_PROJECT_ID> \
  --limit 20
```

## 7. Run Day 7 Verification Locally (Free)

```bash
.venv/bin/pytest tests/unit -v
```
