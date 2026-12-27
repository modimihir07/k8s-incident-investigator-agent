resource "google_artifact_registry_repository" "agent_repo" {
  repository_id = var.artifact_repo_id
  location      = var.region
  format        = "DOCKER"
  description   = "Container images for k8s-investigator Cloud Run service"

  depends_on = [google_project_service.apis]
}
