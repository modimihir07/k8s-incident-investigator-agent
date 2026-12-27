# Managed Agent Runtime resource in Gemini platform (Vertex AI Reasoning Engine).
# Note: In practice, `agents-cli deploy --project <id> --region us-east1` builds
# your container image and deploys/updates this engine automatically.
# This Terraform resource documents and provisions the engine shell declaratively.
resource "google_vertex_ai_reasoning_engine" "k8s_agent" {
  provider     = google-beta
  project      = var.project_id
  region       = var.region
  display_name = var.project_name
  description  = "Strictly read-only Kubernetes log and incident investigation agent (ADK Python)"

  spec {
    agent_framework = "google-adk"

    # Managed Agent Identity principal (preferred over sharing a broad service account).
    identity_type = "AGENT_IDENTITY"

    deployment_spec {
      min_instances         = var.min_instances
      max_instances         = var.max_instances
      container_concurrency = var.container_concurrency

      resource_limits = {
        cpu    = var.cpu
        memory = var.memory
      }

      env {
        name  = "GOOGLE_GENAI_USE_ENTERPRISE"
        value = "true"
      }
      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GOOGLE_CLOUD_LOCATION"
        value = var.model_location
      }
      env {
        name  = "GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY"
        value = "true"
      }
    }
  }

  lifecycle {
    ignore_changes = [
      # Ignore container source/image updates pushed later by `agents-cli deploy`.
      spec[0].source_code_spec,
      spec[0].container_spec,
    ]
  }

  depends_on = [google_project_service.apis]
}
