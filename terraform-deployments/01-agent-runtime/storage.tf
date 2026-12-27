# GCS bucket for Agent Runtime staging artifacts, prompts, and telemetry exports.
resource "google_storage_bucket" "agent_logs" {
  name                        = "${var.project_id}-${var.project_name}-logs"
  location                    = var.region
  uniform_bucket_level_access = true
  force_destroy               = false

  depends_on = [google_project_service.apis]
}

# BigQuery dataset for optional GenAI request/response analytics.
resource "google_bigquery_dataset" "telemetry" {
  dataset_id = replace("${var.project_name}_telemetry", "-", "_")
  location   = var.region

  depends_on = [google_project_service.apis]
}
