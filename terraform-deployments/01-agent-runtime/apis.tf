locals {
  required_apis = [
    "aiplatform.googleapis.com",        # Vertex AI & Agent Runtime (Reasoning Engine)
    "cloudbuild.googleapis.com",        # Builds agent container from source
    "artifactregistry.googleapis.com",  # Stores built agent image
    "storage.googleapis.com",           # Staging & telemetry GCS bucket
    "logging.googleapis.com",           # Cloud Logging export
    "cloudtrace.googleapis.com",        # OpenTelemetry trace export
    "monitoring.googleapis.com",        # Metrics export
    "bigquery.googleapis.com",          # Optional GenAI logs/telemetry dataset
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
  ]
}

resource "google_project_service" "apis" {
  for_each = toset(local.required_apis)

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}
