variable "project_id" {
  description = "GCP project ID."
  type        = string
  default     = "k8s-investigation-agent"
}

variable "region" {
  description = "GCP region."
  type        = string
  default     = "us-east1"
}

variable "service_name" {
  description = "Cloud Run service name."
  type        = string
  default     = "k8s-investigator"
}

variable "vpc_name" {
  description = "Custom VPC name for Cloud Run egress."
  type        = string
  default     = "k8s-agent-prod-vpc"
}

variable "subnet_name" {
  description = "Private egress subnet name for Direct VPC Egress."
  type        = string
  default     = "k8s-agent-egress-subnet"
}

variable "subnet_cidr" {
  description = "CIDR block for the private egress subnet."
  type        = string
  default     = "10.10.1.0/24"
}

variable "nat_router_name" {
  description = "Cloud Router name."
  type        = string
  default     = "k8s-agent-nat-router"
}

variable "nat_name" {
  description = "Cloud NAT gateway name."
  type        = string
  default     = "k8s-agent-nat"
}

variable "artifact_repo_id" {
  description = "Artifact Registry Docker repository ID."
  type        = string
  default     = "k8s-agent-images"
}

variable "image_uri" {
  description = "Full container image URI in Artifact Registry."
  type        = string
  default     = "us-east1-docker.pkg.dev/k8s-investigation-agent/k8s-agent-images/k8s-investigator:latest"
}

variable "allowed_cidrs" {
  description = "Comma-separated CIDR allowlist passed via ALLOWED_CIDRS env var (empty = public)."
  type        = string
  default     = ""
}

variable "allow_unauthenticated" {
  description = "Prompt 3 toggle: true grants roles/run.invoker to allUsers (public internet access)."
  type        = bool
  default     = true
}

variable "vpc_egress_mode" {
  description = "Direct VPC Egress mode: ALL_TRAFFIC or PRIVATE_RANGES_ONLY."
  type        = string
  default     = "ALL_TRAFFIC"
}

variable "model_location" {
  description = "Gemini model location."
  type        = string
  default     = "global"
}
