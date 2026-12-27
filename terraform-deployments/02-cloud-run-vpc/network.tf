# 1. Custom VPC (auto_create_subnetworks = false for full CIDR control)
resource "google_compute_network" "prod_vpc" {
  name                    = var.vpc_name
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
  description             = "Custom VPC for k8s-investigator Cloud Run Direct VPC Egress"

  depends_on = [google_project_service.apis]
}

# 2. Private egress subnet with Private Google Access enabled
resource "google_compute_subnetwork" "egress_subnet" {
  name                     = var.subnet_name
  region                   = var.region
  network                  = google_compute_network.prod_vpc.id
  ip_cidr_range            = var.subnet_cidr
  private_ip_google_access = true
  description              = "Private egress subnet (10.10.1.0/24) for Cloud Run Direct VPC Egress"
}

# 3. Cloud Router for Cloud NAT
resource "google_compute_router" "nat_router" {
  name    = var.nat_router_name
  region  = var.region
  network = google_compute_network.prod_vpc.id
}

# 4. Cloud NAT gateway providing controlled outbound internet access
#    (e.g., external registries/APIs) without assigning public IPs to workloads.
resource "google_compute_router_nat" "nat_gateway" {
  name                               = var.nat_name
  router                             = google_compute_router.nat_router.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"

  subnetwork {
    name                    = google_compute_subnetwork.egress_subnet.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }

  log_config {
    enable = true
    filter = "ERRORS_ONLY"
  }
}
