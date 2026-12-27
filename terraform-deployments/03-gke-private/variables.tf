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

variable "cluster_name" {
  description = "Private GKE cluster name."
  type        = string
  default     = "k8s-agent-private-gke"
}

variable "vpc_name" {
  description = "Custom VPC network name for private GKE."
  type        = string
  default     = "k8s-gke-private-vpc"
}

variable "subnet_name" {
  description = "Private subnet name for GKE nodes."
  type        = string
  default     = "k8s-gke-nodes-subnet"
}

variable "nodes_cidr" {
  description = "Primary CIDR block for GKE nodes."
  type        = string
  default     = "10.20.0.0/20"
}

variable "pods_cidr" {
  description = "Secondary CIDR block for GKE Pods."
  type        = string
  default     = "10.24.0.0/14"
}

variable "services_cidr" {
  description = "Secondary CIDR block for GKE Services."
  type        = string
  default     = "10.28.0.0/20"
}

variable "master_ipv4_cidr_block" {
  description = "/28 CIDR block reserved for the private GKE control plane."
  type        = string
  default     = "172.16.0.0/28"
}

variable "master_authorized_cidrs" {
  description = "CIDRs allowed to reach the GKE control plane endpoint (restrict to your office/VPN IP)."
  type = list(object({
    cidr_block   = string
    display_name = string
  }))
  default = [
    {
      cidr_block   = "0.0.0.0/0" # Replace with "<YOUR_PUBLIC_IP>/32" in production!
      display_name = "replace-with-admin-ip"
    }
  ]
}

variable "artifact_repo_id" {
  description = "Artifact Registry repository ID for GKE agent image."
  type        = string
  default     = "k8s-agent-images"
}

variable "k8s_namespace" {
  description = "Kubernetes namespace hosting the agent workload."
  type        = string
  default     = "default"
}

variable "k8s_service_account" {
  description = "Kubernetes ServiceAccount bound to the Google SA via Workload Identity."
  type        = string
  default     = "k8s-agent-ksa"
}
