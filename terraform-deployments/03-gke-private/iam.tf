# 1. Least-privilege service account for GKE worker nodes (replaces default Compute SA).
resource "google_service_account" "gke_nodes_sa" {
  account_id   = "k8s-gke-nodes-sa"
  display_name = "Dedicated GKE node pool service account"
  depends_on   = [google_project_service.apis]
}

locals {
  node_roles = [
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
    "roles/monitoring.viewer",
    "roles/artifactregistry.reader", # Pull container images from Artifact Registry
  ]
}

resource "google_project_iam_member" "gke_nodes_roles" {
  for_each = toset(local.node_roles)

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.gke_nodes_sa.email}"
}

# 2. Google Service Account (GSA) for the agent Pod via GKE Workload Identity.
#    No static JSON keys are ever created or mounted into the pod.
resource "google_service_account" "agent_wi_sa" {
  account_id   = "k8s-agent-wi-sa"
  display_name = "Workload Identity GSA for k8s-log-investigator pod"
  depends_on   = [google_project_service.apis]
}

locals {
  agent_wi_roles = [
    "roles/aiplatform.user",      # Call Gemini models without API keys
    "roles/logging.logWriter",    # Write logs
    "roles/cloudtrace.agent",     # Export OTel traces
    "roles/container.viewer",     # Read-only cluster inspection (pods, events, deployments, nodes)
  ]
}

resource "google_project_iam_member" "agent_wi_roles" {
  for_each = toset(local.agent_wi_roles)

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.agent_wi_sa.email}"
}

# Bind Kubernetes ServiceAccount (KSA) -> Google ServiceAccount (GSA) via Workload Identity.
resource "google_service_account_iam_member" "workload_identity_binding" {
  service_account_id = google_service_account.agent_wi_sa.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[${var.k8s_namespace}/${var.k8s_service_account}]"
}
