data "google_project" "current" {
  project_id = var.project_id
  depends_on = [google_project_service.apis]
}

# Managed Vertex AI / Agent Runtime service agent
resource "google_project_service_identity" "vertex_sa" {
  provider   = google-beta
  project    = var.project_id
  service    = "aiplatform.googleapis.com"
  depends_on = [google_project_service.apis]
}

# Allow Cloud Build (default Compute SA) to build container images from source.
resource "google_project_iam_member" "cloudbuild_builder" {
  project    = var.project_id
  role       = "roles/cloudbuild.builds.builder"
  member     = "serviceAccount:${data.google_project.current.number}-compute@developer.gserviceaccount.com"
  depends_on = [google_project_service.apis]
}

# Grant least-privilege runtime roles to the Agent Runtime's own Agent Identity principal.
# Note: effective_identity only exists once the reasoning engine resource is created.
resource "google_project_iam_member" "agent_identity_roles" {
  for_each = toset(var.agent_identity_roles)

  project = var.project_id
  role    = each.value
  member  = "principal://${google_vertex_ai_reasoning_engine.k8s_agent.spec[0].effective_identity}"
}

# Optional: Read-only GKE inspection role (does NOT grant exec, mutate, or secret-read permissions).
resource "google_project_iam_member" "agent_gke_viewer" {
  count = var.enable_gke_readonly ? 1 : 0

  project = var.project_id
  role    = "roles/container.clusterViewer"
  member  = "principal://${google_vertex_ai_reasoning_engine.k8s_agent.spec[0].effective_identity}"
}

# Allow the agent identity to write redacted logs/telemetry objects to its dedicated bucket.
resource "google_storage_bucket_iam_member" "agent_logs_bucket_rw" {
  bucket = google_storage_bucket.agent_logs.name
  role   = "roles/storage.objectAdmin"
  member = "principal://${google_vertex_ai_reasoning_engine.k8s_agent.spec[0].effective_identity}"
}
