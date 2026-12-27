# Day 7: Least-Privilege IAM for SPIFFE Agent Identity (Production Reference)
#
# Production rule of thumb:
# Grant ONLY what the agent needs at runtime:
#   - roles/aiplatform.expressUser (call Gemini models on Agent Platform)
#   - roles/logging.logWriter      (write structured Cloud Logging logs)
#   - roles/monitoring.metricWriter (write telemetry metrics)
# Do NOT grant broad roles like roles/storage.objectAdmin or roles/editor
# unless the agent explicitly manages GCS objects.

variable "project_id" {
  description = "GCP project ID."
  type        = string
}

variable "agent_spiffe_principal" {
  description = "Full principal:// URI assigned by Agent Runtime when deployed with --agent-identity."
  type        = string
}

locals {
  minimal_prod_agent_roles = [
    "roles/aiplatform.expressUser",
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
  ]
}

resource "google_project_iam_member" "spiffe_agent_minimal_roles" {
  for_each = toset(local.minimal_prod_agent_roles)

  project = var.project_id
  role    = each.value
  member  = var.agent_spiffe_principal
}
