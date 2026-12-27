output "cluster_name" {
  value = google_container_cluster.private_gke.name
}

output "cluster_endpoint" {
  value     = google_container_cluster.private_gke.endpoint
  sensitive = true
}

output "get_credentials_command" {
  value = "gcloud container clusters get-credentials ${google_container_cluster.private_gke.name} --region ${var.region} --project ${var.project_id}"
}

output "artifact_registry_repo" {
  value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.agent_repo.repository_id}"
}

output "agent_workload_identity_gsa" {
  value = google_service_account.agent_wi_sa.email
}
