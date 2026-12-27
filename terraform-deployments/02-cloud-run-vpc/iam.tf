# Dedicated least-privilege runtime service account for Cloud Run.
resource "google_service_account" "agent_sa" {
  account_id   = "${var.service_name}-sa"
  display_name = "Service account for ${var.service_name} Cloud Run agent"
  depends_on   = [google_project_service.apis]
}

locals {
  agent_roles = [
    "roles/aiplatform.user",      # Call Gemini models on Vertex AI / Gemini platform
    "roles/logging.logWriter",    # Write structured application logs
    "roles/cloudtrace.agent",     # Export OpenTelemetry traces
    "roles/monitoring.metricWriter",
    # Optional read-only GKE inspection (uncomment if targeting a remote GKE cluster):
    # "roles/container.clusterViewer",
  ]
}

resource "google_project_iam_member" "agent_sa_roles" {
  for_each = toset(local.agent_roles)

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.agent_sa.email}"
}

# Prompt 3: Allow unauthenticated public access from anywhere on the internet.
# Set allow_unauthenticated = false to require IAM Bearer tokens instead.
resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count = var.allow_unauthenticated ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.k8s_investigator.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}
