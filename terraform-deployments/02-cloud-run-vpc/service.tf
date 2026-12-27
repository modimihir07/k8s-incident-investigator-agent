resource "google_cloud_run_v2_service" "k8s_investigator" {
  name     = var.service_name
  location = var.region
  # INGRESS_TRAFFIC_ALL lets public callers hit the service (or ALLOWED_CIDRS filters at app layer).
  # Switch to INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER for stricter private-only ingress.
  ingress  = "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.agent_sa.email

    scaling {
      min_instance_count = 0
      max_instance_count = 10
    }

    # Direct VPC Egress attached to k8s-agent-egress-subnet (no Serverless VPC Connector needed).
    vpc_access {
      egress = var.vpc_egress_mode
      network_interfaces {
        network    = google_compute_network.prod_vpc.name
        subnetwork = google_compute_subnetwork.egress_subnet.name
      }
    }

    containers {
      image = var.image_uri

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "4Gi"
        }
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
        name  = "ALLOWED_CIDRS"
        value = var.allowed_cidrs
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_compute_router_nat.nat_gateway,
  ]
}
