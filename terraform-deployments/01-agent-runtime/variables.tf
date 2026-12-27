variable "project_id" {
  description = "GCP project ID where Agent Runtime will be deployed."
  type        = string
}

variable "project_name" {
  description = "Logical name prefix for created resources."
  type        = string
  default     = "k8s-log-investigator"
}

variable "region" {
  description = "GCP region for Agent Runtime and supporting storage."
  type        = string
  default     = "us-east1"
}

variable "model_location" {
  description = "Location used by Gemini models (often 'global')."
  type        = string
  default     = "global"
}

variable "cpu" {
  description = "CPU allocation for the Agent Runtime container."
  type        = string
  default     = "1"
}

variable "memory" {
  description = "Memory allocation for the Agent Runtime container."
  type        = string
  default     = "4Gi"
}

variable "min_instances" {
  description = "Minimum idle instances (0 = scale to zero when idle)."
  type        = number
  default     = 0
}

variable "max_instances" {
  description = "Maximum autoscaled instances."
  type        = number
  default     = 10
}

variable "container_concurrency" {
  description = "Concurrent requests per instance."
  type        = number
  default     = 8
}

variable "enable_gke_readonly" {
  description = "Grant read-only GKE viewer role so the agent identity can inspect GKE clusters (not local kind)."
  type        = bool
  default     = false
}

variable "agent_identity_roles" {
  description = "IAM roles granted directly to the Agent Runtime's Agent Identity principal."
  type        = list(string)
  default = [
    "roles/aiplatform.user",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
    "roles/monitoring.metricWriter",
  ]
}
