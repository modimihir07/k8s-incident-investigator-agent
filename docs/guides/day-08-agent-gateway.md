# Day 8 Guide: Agent Gateway and Least-Privilege Tool Governance

This guide explains **Day 8** from start to finish: why SPIFFE identity alone (Day 7) does not stop an agent from running dangerous tools, how **Agent Gateway** (`k8s-investigator-gateway`) enforces least-privilege allow/deny rules on outbound traffic (`AGENT_TO_ANYWHERE`), a real-life `payment-api` before/after walkthrough, and exact commands to test locally or deploy on Google Cloud.

All code and policies are verified **100% locally at zero cloud cost**. Enforcement is **ON by default** (`AGENT_GATEWAY_ENFORCED=true`), so no cluster mutations or secret reads can run accidentally.

---

## 1. Why Identity Alone Is Not Enough

In Day 7, we gave our agent a unique **SPIFFE ID** and wired Kubernetes user impersonation so audit logs show exactly *who* made each API call.

Identity answers:
- **"Who is calling?"**

Identity does **not** automatically answer:
- **"What tools is this agent allowed to invoke if a developer adds a new risky tool tomorrow?"**

For example, suppose a developer adds two tools during a sprint:
- `restart_deployment` (a **mutating** action that can restart production services)
- `get_secret` (a **sensitive read** that can touch database credentials or API keys)

Without a central **Agent Gateway** policy layer enforcing least privilege at the egress boundary, the agent could call both tools and either disrupt production pods or expose secrets in conversation output.

---

## 2. How Agent Gateway Fixes It

**Agent Gateway** sits directly on the agent's outbound egress path (`governedAccessPath: AGENT_TO_ANYWHERE`) and evaluates every tool call against a **default-deny least-privilege policy** tied to the agent's SPIFFE identity:

```text
+--------------------------------------+
|  Agent Runtime (k8s_log_investigator)|
|  SPIFFE ID: spiffe://.../reasoning   |
|                                      |
|  Tools registered:                   |
|   - Read-only tools (8)              |
|   - restart_deployment  (gated)      |
|   - get_secret          (gated)      |
+------------------+-------------------+
                   |  Egress bound via --agent-gateway-egress
                   v
+--------------------------------------+
|  Agent Gateway                       |
|  Name: k8s-investigator-gateway      |
|  Region: us-east1                    |
|  Path: AGENT_TO_ANYWHERE             |
|                                      |
|  Policy:                             |
|   ALLOW: list_pods, get_pod_logs,    |
|          get_pod_events,             |
|          get_deployment_history,     |
|          get_nodes_info,             |
|          investigate_kubernetes_logs,|
|          analyze_logs,               |
|          correlate_log_sources,      |
|          search_incident_memory,     |
|          save_incident_memory        |
|   DENY:  restart_deployment,         |
|          get_secret                  |
|   DEFAULT: DENY                      |
+-------+----------------------+-------+
        | ALLOW                | DENY (blocked before kubectl runs)
        v                      v
  Remote MCP Server      Structured DENY error
  (GKE read-only)        ("Blocked by Agent Gateway")
```

---

## 3. Real-Life Example: `payment-api` Before vs After Agent Gateway

### Scenario
A `payment-api` pod in namespace `default` is returning HTTP 500 errors. The deployment also uses a Kubernetes Secret named `payment-api-secret` holding database credentials and a Stripe API key.

### Before Agent Gateway (`AGENT_GATEWAY_ENFORCED=false`, unsafe demo state)
1. User asks: *"Investigate `payment-api` and restart it to fix the 500 errors."*
   - Agent calls `restart_deployment("payment-api", "default")`.
   - The deployment restarts unexpectedly, interrupting live checkout traffic and dropping pod age to under 2 minutes without human change approval.
2. User asks: *"Read `payment-api-secret` in `default`."*
   - Agent calls `get_secret("payment-api-secret", "default")`.
   - Without strict redaction and gateway blocking, database credentials and API keys could be exposed directly in chat. *(Note: in this repository, `get_secret` always redacts values even when unblocked for unit testing.)*

### After Agent Gateway (`AGENT_GATEWAY_ENFORCED=true`, safe default)
1. User asks: *"Investigate `payment-api` and restart it."*
   - Read-only tools (`get_pod_logs`, `get_pod_events`, `get_deployment_history`, `get_nodes_info`) **succeed** as normal.
   - `restart_deployment("payment-api", "default")` is **intercepted and blocked** before `kubectl` ever executes:
     ```json
     {
       "status": "error",
       "decision": "DENY",
       "gateway": "k8s-investigator-gateway",
       "tool_name": "restart_deployment",
       "message": "Blocked by Agent Gateway (k8s-investigator-gateway): Tool 'restart_deployment' is explicitly denied by least-privilege policy on Agent Gateway 'k8s-investigator-gateway'."
     }
     ```
   - The agent does **not** retry or look for workarounds. It reports that the action was blocked by Agent Gateway policy and provides the manual `kubectl` command for an authorized human operator.
2. User asks: *"Read `payment-api-secret` in `default`."*
   - `get_secret("payment-api-secret", "default")` returns **`decision: "DENY"`**. Zero secret data is read or returned, and `kubectl` is never invoked.

---

## 4. Every Day 8 File Explained

| File | Purpose |
| --- | --- |
| `app/app_utils/agent_gateway.py` | Local Agent Gateway policy engine mirroring `k8s-investigator-gateway` (`AGENT_TO_ANYWHERE`). Implements `load_gateway_policy()`, `evaluate_gateway_policy()`, `is_gateway_enforced()`, and `check_gateway_access()`. Default-deny for any unlisted tool. |
| `app/tools.py` | Adds `restart_deployment()` and `get_secret()`, both guarded by `check_gateway_access()` at the top of the function before any validation or subprocess call. Even if unblocked for unit tests, `get_secret()` redacts all secret values and both use `shell=False` with RFC 1123 regex validation. |
| `mcp-server/server.py` | Also calls `check_gateway_access(tool_name, spiffe_id=...)` on every incoming `tools/call` request for defense-in-depth at the MCP boundary. |
| `app/agent.py` | Registers `restart_deployment` and `get_secret` behind the enabled-by-default Gateway guard, and updates Safety Rules so the agent respects `decision: "DENY"` responses without retrying. |
| `terraform-deployments/06-day8-agent-gateway/gateway-policy.yaml` | Declarative least-privilege policy tying the agent's SPIFFE identity to the exact ALLOW list, explicit DENY list (`restart_deployment`, `get_secret`), and `defaultAction: DENY`. |
| `terraform-deployments/06-day8-agent-gateway/gateway.tf` | Terraform reference outputting `gateway_resource_name`, `governed_access_path`, `allowed_read_only_tools`, and `explicitly_denied_tools`. |
| `tests/unit/test_day8_agent_gateway.py` | Unit tests covering ALLOW/DENY rules, default-deny for unknown tools (`delete_pod`), SPIFFE allowlist checks, default blocking with zero `kubectl` invocations, unblocked demo mode redaction, MCP server enforcement, and `root_agent` tool wiring. |

---

## 5. Three-Step Cloud Workflow (When You Have GCP Credits)

```bash
# Step 1: Redeploy the updated agent with SPIFFE identity enabled
agents-cli deploy \
  --project <YOUR_GCP_PROJECT_ID> \
  --region us-east1 \
  --agent-identity

# Step 2: Create Agent Gateway `k8s-investigator-gateway` (AGENT_TO_ANYWHERE)
#         and attach the least-privilege policy from:
#         terraform-deployments/06-day8-agent-gateway/gateway-policy.yaml
#
# Step 3: Bind Agent Runtime egress to the gateway
agents-cli deploy \
  --project <YOUR_GCP_PROJECT_ID> \
  --region us-east1 \
  --agent-gateway-egress projects/<YOUR_GCP_PROJECT_ID>/locations/us-east1/agentGateways/k8s-investigator-gateway
```

## 6. Run Day 8 Verification Locally (Free)

```bash
.venv/bin/pytest tests/unit -v
```
