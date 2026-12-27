output "reasoning_engine_id" {
  description = "Full resource name of the deployed Agent Runtime engine."
  value       = google_vertex_ai_reasoning_engine.k8s_agent.id
}

output "effective_identity" {
  description = "Managed Agent Identity principal assigned to this engine."
  value       = google_vertex_ai_reasoning_engine.k8s_agent.spec[0].effective_identity
}

output "logs_bucket" {
  description = "GCS bucket created for staging and telemetry."
  value       = google_storage_bucket.agent_logs.name
}

output "telemetry_dataset" {
  description = "BigQuery dataset created for telemetry analytics."
  value       = google_bigquery_dataset.telemetry.dataset_id
}
