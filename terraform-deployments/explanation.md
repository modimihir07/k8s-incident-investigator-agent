# Lecture 5 — Complete Terraform Deployment Guide & Explanation (`k8s-log-investigator`)

This folder contains **all three production deployment architectures** covered in Lecture 5 of Abhishek Veeramalla's AI Agents course — written as clean, reusable **Infrastructure as Code (Terraform + Kubernetes manifests)** so you can study, review, and deploy any of them whenever you have GCP credits in the future.

> **No cloud resources were created or applied.** Everything here is strictly local code ready for `terraform init` / `terraform plan` / `terraform apply` when you choose.

---

## Folder Structure

```text
terraform-deployments/
├── 01-agent-runtime/               # Prompt 1: Managed Agent Runtime in Gemini Platform
│   ├── providers.tf
│   ├── variables.tf
│   ├── terraform.tfvars.example
│   ├── apis.tf
│   ├── iam.tf
│   ├── storage.tf
│   ├── service.tf
│   └── outputs.tf
├── 02-cloud-run-vpc/               # Prompts 2 & 3: Cloud Run + Custom VPC + NAT + Public Toggle
│   ├── providers.tf
│   ├── variables.tf
│   ├── terraform.tfvars.example
│   ├── apis.tf
│   ├── network.tf
│   ├── iam.tf
│   ├── artifact_registry.tf
│   ├── service.tf
│   └── outputs.tf
├── 03-gke-private/                 # Prompt 4: Private GKE Cluster + Workload Identity + LoadBalancer
│   ├── providers.tf
│   ├── variables.tf
│   ├── terraform.tfvars.example
│   ├── apis.tf
│   ├── network.tf
│   ├── iam.tf
│   ├── artifact_registry.tf
│   ├── gke.tf
│   ├── outputs.tf
│   └── k8s/
│       ├── serviceaccount.yaml     # Workload Identity KSA + strictly read-only ClusterRole/Binding
│       ├── deployment.yaml         # Agent Deployment (health probes, resources, ALLOWED_CIDRS)
│       ├── service-loadbalancer.yaml # External LoadBalancer (with optional loadBalancerSourceRanges)
│       └── gateway-ip-policy.yaml  # Gateway API + Cloud Armor reference for IP allow/deny
└── explanation.md                  # This complete guide
```

---

## Quick Comparison of the 3 Deployment Targets

| Feature | `01-agent-runtime` | `02-cloud-run-vpc` | `03-gke-private` |
| --- | --- | --- | --- |
| **Compute** | Fully managed Agent Runtime (Reasoning Engine) | Serverless container (Cloud Run v2) | Self-managed private GKE nodes |
| **Scaling** | `0 → 10` (managed) | `0 → 10` (scale to zero) | `1 → 3` nodes (`e2-standard-2`) |
| **Sessions** | Managed internally by Agent Runtime | In-memory (or external DB/Redis) | In-memory (or external DB/Redis) |
| **Networking** | Managed Google platform | Custom VPC + Direct VPC Egress + Cloud NAT | Custom VPC + secondary Pod/Service ranges + Cloud NAT |
| **Auth / Identity** | Managed **Agent Identity** principal | Dedicated GSA (`k8s-investigator-sa`) | **GKE Workload Identity** (`KSA → GSA`, zero keys) |
| **Ingress Control** | IAM / Gemini platform playground | `allow_unauthenticated` + `ALLOWED_CIDRS` env var | LoadBalancer `loadBalancerSourceRanges` or Gateway API + Cloud Armor |
| **Best Fit** | Fastest managed ADK hosting | Serverless HTTP/A2A API with VPC egress | Full Kubernetes control & **native in-cluster investigation** |
| **Cost Profile** | Pay per request/compute + tokens | Cheapest when idle (scales to 0) + NAT | Highest (nodes + NAT + LB run 24×7) |

---

## Deep Dive 1 — `01-agent-runtime/` (Prompt 1)

### What Every File Does
- **`providers.tf`** — Configures `google` and `google-beta` providers (`>= 6.0.0`). `google-beta` is needed for `google_vertex_ai_reasoning_engine` and `google_project_service_identity`.
- **`variables.tf` / `terraform.tfvars.example`** — Parameterizes `project_id`, `project_name`, `region` (`us-east1`), `model_location` (`global`), CPU/memory (`1` / `4Gi`), scaling (`0 → 10`), and `enable_gke_readonly` (`false` by default).
- **`apis.tf`** — Enables required GCP APIs (`aiplatform`, `cloudbuild`, `artifactregistry`, `storage`, `logging`, `cloudtrace`, `monitoring`, `bigquery`, `cloudresourcemanager`, `iam`). `disable_on_destroy = false` prevents accidentally disabling shared APIs during teardown.
- **`storage.tf`** — Creates:
  - GCS bucket `<project_id>-<project_name>-logs` (`uniform_bucket_level_access = true`) for staging artifacts and telemetry.
  - BigQuery dataset `k8s_log_investigator_telemetry` for optional GenAI request/response analytics.
- **`service.tf`** — Declares `google_vertex_ai_reasoning_engine.k8s_agent`:
  - `agent_framework = "google-adk"` (lets Google Cloud Console pick the right playground UI).
  - `identity_type = "AGENT_IDENTITY"` (gives the engine its own unique IAM principal instead of sharing a broad service account).
  - Injects `GOOGLE_GENAI_USE_ENTERPRISE=true`, `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION`, and `GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true`.
  - Uses `lifecycle.ignore_changes` on `source_code_spec` and `container_spec` so Terraform doesn't overwrite code updates pushed by `agents-cli deploy`.
- **`iam.tf`** — Grants permissions to three identities (explained in full below).
- **`outputs.tf`** — Prints `reasoning_engine_id`, `effective_identity`, `logs_bucket`, and `telemetry_dataset`.

### IAM & Permissions Explained (What the Agent CAN & CANNOT Do)

#### A. GCP Cloud IAM Permissions (`iam.tf`)
| Principal | Role | Why It's Needed |
| --- | --- | --- |
| `<project_number>-compute@developer.gserviceaccount.com` | `roles/cloudbuild.builds.builder` | Builds the agent container image from source via Cloud Build |
| `vertex_sa` (`aiplatform.googleapis.com` service agent) | Platform-managed | Orchestrates the Agent Runtime container lifecycle |
| **Agent Identity** (`effective_identity`) | `roles/aiplatform.user` | Calls Gemini models (`gemini-4-hydrogen`) — **no API keys needed** |
| **Agent Identity** | `roles/logging.logWriter` | Writes structured runtime & audit logs to Cloud Logging |
| **Agent Identity** | `roles/cloudtrace.agent` | Exports OpenTelemetry traces to Cloud Trace |
| **Agent Identity** | `roles/monitoring.metricWriter` | Exports latency/error metrics to Cloud Monitoring |
| **Agent Identity** | `roles/storage.objectAdmin` (bucket-scoped only) | Writes/reads staging & telemetry objects in its **own** GCS bucket |
| **Agent Identity** *(optional, `enable_gke_readonly = true`)* | `roles/container.clusterViewer` | Read-only view of GKE cluster metadata (cannot create, delete, or modify clusters) |

#### B. What Investigation Can It Perform on a Cloud Cluster?
1. **By default on Agent Runtime (no kubeconfig inside the container):**
   - It **can** fully analyze any pasted logs/events via `analyze_logs` and `correlate_log_sources`.
   - It **cannot** reach your local WSL `kind-demo-cluster`.
   - It **cannot** run `kubectl` against a GKE cluster unless you explicitly attach VPC connectivity (`--network-attachment`), authenticate to GKE, and grant read-only IAM + Kubernetes RBAC.
2. **With read-only GKE RBAC + IAM enabled (e.g., in `03-gke-private/k8s/serviceaccount.yaml`):**
   - **Allowed (read-only):** `get`, `list`, `watch` on `pods`, `pods/log`, `events`, `nodes`, `deployments`, and `replicasets`.
   - **Strictly forbidden (by both code & RBAC):** `create`, `update`, `patch`, `delete`, `exec`, `secrets` read, `port-forward`, or arbitrary shell commands.
3. **Note on `agents-cli` scaffold mirror:** This repo also contains the CLI-generated copy in `deployment/terraform/single-project/` (kept untouched). `01-agent-runtime/` is a clean, readable standalone version of the same architecture.

### How to Run `01-agent-runtime` (When Ready)
```bash
cd terraform-deployments/01-agent-runtime
cp terraform.tfvars.example terraform.tfvars   # edit project_id
terraform init
terraform plan
terraform apply

# Then deploy the actual agent code via agents-cli:
cd ../..
agents-cli deploy --project <YOUR_PROJECT_ID> --region us-east1
```

---

## Deep Dive 2 — `02-cloud-run-vpc/` (Prompts 2 & 3)

### Architecture Flow
```text
Internet Client
   │
   ├── (Prompt 3: allow_unauthenticated = true) → roles/run.invoker for allUsers
   ├── (Optional private app filter) → ALLOWED_CIDRS checked in app/fast_api_app.py
   ▼
Cloud Run v2: k8s-investigator  (us-east1, min=0, max=10, 1 vCPU / 4Gi RAM)
   │  Direct VPC Egress (no expensive VPC Access Connector!)
   ▼
Subnet: k8s-agent-egress-subnet (10.10.1.0/24, Private Google Access = ON)
   │  VPC: k8s-agent-prod-vpc
   ├── Internal / Google APIs (Gemini, Logging, Trace) → Private Google Access
   └── External Internet → Cloud Router (k8s-agent-nat-router) → Cloud NAT (k8s-agent-nat)
```

### What Every File Does
- **`network.tf`** — Creates:
  1. Custom VPC **`k8s-agent-prod-vpc`** (`auto_create_subnetworks = false`, `REGIONAL`).
  2. Private egress subnet **`k8s-agent-egress-subnet`** (`10.10.1.0/24` in `us-east1`) with **`private_ip_google_access = true`** so Cloud Run reaches Google APIs privately without traversing the public internet.
  3. Cloud Router **`k8s-agent-nat-router`** in `us-east1`.
  4. Cloud NAT gateway **`k8s-agent-nat`** (`AUTO_ONLY` NAT IPs, `ERRORS_ONLY` logging) attached specifically to `k8s-agent-egress-subnet`.
- **`artifact_registry.tf`** — Creates Docker repository `k8s-agent-images` in `us-east1`.
- **`iam.tf`** —
  - Creates dedicated runtime SA **`k8s-investigator-sa`** with `aiplatform.user`, `logging.logWriter`, `cloudtrace.agent`, `monitoring.metricWriter` (plus commented `container.clusterViewer`).
  - **Prompt 3 toggle:** `google_cloud_run_v2_service_iam_member.public_invoker` grants `roles/run.invoker` to `allUsers` when `allow_unauthenticated = true` (allows access from anywhere on the internet). Set `allow_unauthenticated = false` to lock it down to IAM-authenticated callers only.
- **`service.tf`** — Deploys Cloud Run v2 service **`k8s-investigator`**:
  - **Direct VPC Egress** attached directly to `k8s-agent-prod-vpc` / `k8s-agent-egress-subnet` (`ALL_TRAFFIC` by default — routes outbound traffic through the VPC & Cloud NAT).
  - Sets `ALLOWED_CIDRS` env var from `var.allowed_cidrs`.
  - Uses `min_instance_count = 0`, `max_instance_count = 10`, port `8080`, `1 vCPU`, `4Gi` RAM.
- **`outputs.tf`** — Prints `cloud_run_url`, `vpc_id`, `egress_subnet_id`, `nat_gateway_name`, `service_account_email`.

### Configurable `ALLOWED_CIDRS` in `app/fast_api_app.py`
Added directly to [app/fast_api_app.py](file:///mnt/c/Users/user1/Desktop/k8s-log-investigator/app/fast_api_app.py):
- **Private mode:** Set `ALLOWED_CIDRS="10.10.0.0/16,203.0.113.10/32"` — requests outside those CIDRs receive **`HTTP 403 Forbidden`**. It inspects the first IP in `X-Forwarded-For` (set by Cloud Run / Load Balancer proxies) or falls back to `request.client.host`.
- **Public mode (option A):** Leave `ALLOWED_CIDRS` empty/unset — middleware passes every request through.
- **Public mode (option B):** Comment out the `@app.middleware("http")` block in `app/fast_api_app.py` so the API stays permanently public regardless of env vars.

### How to Run `02-cloud-run-vpc` (When Ready)
```bash
# 1. Build & push container image to Artifact Registry
export PROJECT_ID="k8s-investigation-agent"
export REGION="us-east1"
export IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/k8s-agent-images/k8s-investigator:latest"

gcloud auth configure-docker ${REGION}-docker.pkg.dev
docker build -t "${IMAGE}" .
docker push "${IMAGE}"

# 2. Provision VPC + NAT + Cloud Run + IAM with Terraform
cd terraform-deployments/02-cloud-run-vpc
cp terraform.tfvars.example terraform.tfvars   # set project_id, image_uri, allowed_cidrs, allow_unauthenticated
terraform init
terraform plan
terraform apply

# 3. Alternative via agents-cli (after switching deployment_target to cloud_run):
# agents-cli scaffold enhance --deployment-target cloud_run
# agents-cli deploy --project k8s-investigation-agent --region us-east1
```

---

## Deep Dive 3 — `03-gke-private/` (Prompt 4 + Outro)

### Architecture Flow
```text
Internet / Office VPN
   │
   ▼
Service: LoadBalancer  (or Gateway API + Cloud Armor for IP allow/deny lists!)
   │
   ▼
Private GKE Cluster: k8s-agent-private-gke  (us-east1, VPC-native)
   ├── Control Plane: 172.16.0.0/28  (master_authorized_networks_config)
   ├── Nodes Subnet:  10.20.0.0/20   (NO public node IPs, Private Google Access = ON)
   ├── Pods Range:    10.24.0.0/14   (secondary IP range)
   └── Services Range:10.28.0.0/20   (secondary IP range)
         │
         ▼
   Agent Pod (KSA: k8s-agent-ksa)
         ├── Read-only ClusterRole: get/list/watch pods, pods/log, events, nodes, deployments, replicasets
         ├── Workload Identity → GSA: k8s-agent-wi-sa (calls Gemini API — NO JSON keys!)
         └── Outbound → Cloud Router + Cloud NAT
```

### What Every File Does
- **`network.tf`** — Creates custom VPC **`k8s-gke-private-vpc`**, private subnet **`k8s-gke-nodes-subnet`** (`10.20.0.0/20`) with secondary ranges **`gke-pods-range` (`10.24.0.0/14`)** and **`gke-services-range` (`10.28.0.0/20`)**, plus Cloud Router and Cloud NAT so private nodes can pull images and reach external APIs without public IPs.
- **`iam.tf`** —
  - **`k8s-gke-nodes-sa`** — Dedicated least-privilege node pool SA (`logging.logWriter`, `monitoring.metricWriter`, `monitoring.viewer`, `artifactregistry.reader`).
  - **`k8s-agent-wi-sa`** — Workload Identity Google SA for the agent pod (`aiplatform.user`, `logging.logWriter`, `cloudtrace.agent`, `container.viewer`).
  - **`workload_identity_binding`** — Grants `roles/iam.workloadIdentityUser` to `<project_id>.svc.id.goog[default/k8s-agent-ksa]` (zero static JSON keys!).
- **`artifact_registry.tf`** — Docker repository `k8s-agent-images`.
- **`gke.tf`** — Creates private VPC-native GKE cluster **`k8s-agent-private-gke`**:
  - `enable_private_nodes = true` (nodes have zero public IPs).
  - `enable_private_endpoint = false` with `master_authorized_networks_config` (replace `0.0.0.0/0` with your VPN/office `/32` IP!). Set `enable_private_endpoint = true` when using a bastion/VPN.
  - `workload_identity_config` enabled + `GKE_METADATA` on nodes.
  - Separate autoscaling node pool `primary-pool` (`1 → 3` `e2-standard-2` nodes, Shielded VMs enabled).
- **`k8s/serviceaccount.yaml`** — Annotates `k8s-agent-ksa` with the GSA email **and** binds a strictly read-only `ClusterRole` (`pods`, `pods/log`, `events`, `nodes`, `deployments`, `replicasets` — `get`, `list`, `watch` only).
- **`k8s/deployment.yaml`** — Runs `k8s-log-investigator` with `serviceAccountName: k8s-agent-ksa`, CPU/memory requests & limits, `readinessProbe` & `livenessProbe` on `/list-apps:8080`, and `ALLOWED_CIDRS`.
- **`k8s/service-loadbalancer.yaml`** — Exposes port `80 → 8080` via `type: LoadBalancer`, with commented `loadBalancerSourceRanges` for basic IP allowlisting.
- **`k8s/gateway-ip-policy.yaml`** — Implements Abhishek's closing recommendation: **Gateway API (`HTTPRoute`) + `GCPBackendPolicy` referencing a Cloud Armor security policy** for full **IP whitelisting (allowlist) AND blacklisting (denylist)** + rate limiting!

### How to Run `03-gke-private` (When Ready)
```bash
# 1. Provision VPC + NAT + Artifact Registry + Workload Identity + Private GKE
cd terraform-deployments/03-gke-private
cp terraform.tfvars.example terraform.tfvars   # set project_id & your public IP in master_authorized_cidrs!
terraform init
terraform plan
terraform apply

# 2. Fetch cluster credentials
gcloud container clusters get-credentials k8s-agent-private-gke \
  --region us-east1 --project k8s-investigation-agent

# 3. Build & push container image to Artifact Registry
export IMAGE="us-east1-docker.pkg.dev/k8s-investigation-agent/k8s-agent-images/k8s-investigator:latest"
gcloud auth configure-docker us-east1-docker.pkg.dev
docker build -t "${IMAGE}" ../..
docker push "${IMAGE}"

# 4. Deploy Kubernetes ServiceAccount, read-only RBAC, Deployment, and LoadBalancer
kubectl apply -f k8s/serviceaccount.yaml
kubectl apply -f k8s/deployment.yaml
kubectl apply -f k8s/service-loadbalancer.yaml

# 5. Get the external LoadBalancer IP
kubectl get service k8s-log-investigator-lb -w

# 6. (Optional - Abhishek's outro tip) Apply Gateway API + Cloud Armor IP allow/deny policy
# kubectl apply -f k8s/gateway-ip-policy.yaml
```

---

## Clean Up / Destroy (Avoid Ongoing Charges!)
When you finish testing any module in the future:
```bash
# For 03-gke-private: delete LoadBalancer Service first so GCP releases the forwarding rule,
# and set deletion_protection = false in gke.tf before running destroy:
kubectl delete -f terraform-deployments/03-gke-private/k8s/service-loadbalancer.yaml
terraform -chdir=terraform-deployments/03-gke-private destroy

# For 02-cloud-run-vpc:
terraform -chdir=terraform-deployments/02-cloud-run-vpc destroy

# For 01-agent-runtime:
terraform -chdir=terraform-deployments/01-agent-runtime destroy
```
