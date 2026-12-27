# Day 9: Observability Infrastructure (GCS Prompt Store + Budget Alert Policy)
#
# No cloud resources are applied automatically. Review with `terraform plan`
# when deploying to a GCP project with active credits.

variable "project_id" {
  description = "GCP project ID."
  type        = string
}

variable "region" {
  description = "Primary GCP region for Agent Runtime."
  type        = string
  default     = "us-east1"
}

variable "prompt_bucket_name" {
  description = "Globally unique multi-region GCS bucket for prompt/telemetry retention."
  type        = string
}

variable "duration_budget_seconds" {
  description = "p99 investigation duration threshold (seconds)."
  type        = number
  default     = 120
}

variable "token_budget" {
  description = "p99 total tokens per investigation threshold."
  type        = number
  default     = 50000
}

variable "notification_channel_ids" {
  description = "Optional Cloud Monitoring notification channel resource names."
  type        = list(string)
  default     = []
}

# Multi-region GCS bucket to retain prompts, responses, and telemetry exports.
resource "google_storage_bucket" "k8s_agent_prompts" {
  name                        = var.prompt_bucket_name
  location                    = "US"
  uniform_bucket_level_access = true
  force_destroy               = false

  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      age = 90
    }
  }
}

# Cloud Monitoring alert policy: triggers at p99 if an investigation exceeds
# 120 seconds duration OR 50,000 tokens.
resource "google_monitoring_alert_policy" "investigation_budget_exceeded" {
  display_name = "k8s-investigation-budget-exceeded-duration-or-tokens"
  combiner     = "OR"
  project      = var.project_id

  conditions {
    display_name = "p99 investigation duration > ${var.duration_budget_seconds}s"

    condition_threshold {
      filter          = "metric.type=\"workload.googleapis.com/k8s_agent.investigation.duration_seconds\" AND resource.type=\"global\""
      duration        = "60s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.duration_budget_seconds

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_PERCENTILE_99"
      }
    }
  }

  conditions {
    display_name = "p99 investigation tokens > ${var.token_budget}"

    condition_threshold {
      filter          = "metric.type=\"workload.googleapis.com/k8s_agent.investigation.tokens\" AND resource.type=\"global\""
      duration        = "60s"
      comparison      = "COMPARISON_GT"
      threshold_value = var.token_budget

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_PERCENTILE_99"
      }
    }
  }

  notification_channels = var.notification_channel_ids

  documentation {
    mime_type = "text/markdown"
    content   = "A k8s-log-investigator run exceeded the p99 budget (${var.duration_budget_seconds}s duration or ${var.token_budget} tokens). Inspect Cloud Trace spans and Cloud Logging runtime entries for the reasoning engine."
  }
}

output "telemetry_env_vars" {
  description = "Environment variables passed to `agents-cli deploy --update-env-vars`."
  value = {
    GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY         = "true"
    OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT = "true"
    AGENT_PROMPT_RETENTION_BUCKET                      = google_storage_bucket.k8s_agent_prompts.name
  }
}
