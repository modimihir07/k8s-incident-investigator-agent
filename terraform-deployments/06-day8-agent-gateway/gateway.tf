# Day 8: Agent Gateway Reference Configuration (Terraform)
#
# Note: Google Cloud Agent Gateway APIs are evolving rapidly. Use this file as
# the declarative architecture reference alongside `agents-cli deploy
# --agent-gateway-egress <GATEWAY_RESOURCE_NAME>` (shown in explanation.md).

variable "project_id" {
  description = "GCP project ID."
  type        = string
}

variable "region" {
  description = "GCP region for the Agent Gateway."
  type        = string
  default     = "us-east1"
}

variable "gateway_name" {
  description = "Name of the Agent Gateway resource."
  type        = string
  default     = "k8s-investigator-gateway"
}

variable "agent_spiffe_id" {
  description = "SPIFFE identity assigned to the deployed Agent Runtime engine."
  type        = string
}

locals {
  gateway_resource_name = "projects/${var.project_id}/locations/${var.region}/agentGateways/${var.gateway_name}"

  allowed_read_only_tools = [
    "list_pods",
    "get_pod_logs",
    "get_pod_events",
    "get_deployment_history",
    "get_nodes_info",
    "investigate_kubernetes_logs",
    "analyze_logs",
    "correlate_log_sources",
    "search_incident_memory",
    "save_incident_memory",
  ]

  explicitly_denied_tools = [
    "restart_deployment",
    "get_secret",
  ]
}

output "gateway_resource_name" {
  description = "Resource name passed to `agents-cli deploy --agent-gateway-egress`."
  value       = local.gateway_resource_name
}

output "governed_access_path" {
  value = "AGENT_TO_ANYWHERE"
}

output "allowed_read_only_tools" {
  value = local.allowed_read_only_tools
}

output "explicitly_denied_tools" {
  value = local.explicitly_denied_tools
}
