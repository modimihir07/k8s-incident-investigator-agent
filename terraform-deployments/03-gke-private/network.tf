# Custom VPC for private GKE cluster
resource "google_compute_network" "gke_vpc" {
  name                    = var.vpc_name
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
  description             = "Custom VPC for private GKE cluster hosting k8s-log-investigator"

  depends_on = [google_project_service.apis]
}

# Private subnet with VPC-native secondary ranges for Pods and Services
resource "google_compute_subnetwork" "gke_subnet" {
  name                     = var.subnet_name
  region                   = var.region
  network                  = google_compute_network.gke_vpc.id
  ip_cidr_range            = var.nodes_cidr
  private_ip_google_access = true

  secondary_ip_range {
    range_name    = "gke-pods-range"
    ip_cidr_range = var.pods_cidr
  }

  secondary_ip_range {
    range_name    = "gke-services-range"
    ip_cidr_range = var.services_cidr
  }
}

# Cloud Router + Cloud NAT so private GKE nodes (no external IPs) can reach
# Google APIs/registries or external services outbound.
resource "google_compute_router" "gke_nat_router" {
  name    = "${var.cluster_name}-nat-router"
  region  = var.region
  network = google_compute_network.gke_vpc.id
}

resource "google_compute_router_nat" "gke_nat" {
  name                               = "${var.cluster_name}-nat"
  router                             = google_compute_router.gke_nat_router.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"

  log_config {
    enable = true
    filter = "ERRORS_ONLY"
  }
}
