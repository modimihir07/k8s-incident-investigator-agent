# Private VPC-native GKE cluster with Workload Identity enabled.
resource "google_container_cluster" "private_gke" {
  name     = var.cluster_name
  location = var.region

  # Manage our own node pool separately (best practice).
  remove_default_node_pool = true
  initial_node_count       = 1
  deletion_protection      = true

  network    = google_compute_network.gke_vpc.id
  subnetwork = google_compute_subnetwork.gke_subnet.id

  # VPC-native IP allocation using secondary ranges defined in network.tf
  ip_allocation_policy {
    cluster_secondary_range_name  = "gke-pods-range"
    services_secondary_range_name = "gke-services-range"
  }

  # Private nodes: worker VMs have NO public IP addresses.
  # Private endpoint is false here so authorized admins can run kubectl from their IP;
  # set enable_private_endpoint = true when accessing exclusively from a bastion/VPN.
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
    master_ipv4_cidr_block  = var.master_ipv4_cidr_block
  }

  master_authorized_networks_config {
    dynamic "cidr_blocks" {
      for_each = var.master_authorized_cidrs
      content {
        cidr_block   = cidr_blocks.value.cidr_block
        display_name = cidr_blocks.value.display_name
      }
    }
  }

  # Enable GKE Workload Identity for keyless Pod -> GCP authentication.
  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }

  release_channel {
    channel = "REGULAR"
  }

  depends_on = [
    google_project_service.apis,
    google_compute_router_nat.gke_nat,
  ]
}

resource "google_container_node_pool" "primary_nodes" {
  name     = "primary-pool"
  location = var.region
  cluster  = google_container_cluster.private_gke.name

  autoscaling {
    min_node_count = 1
    max_node_count = 3
  }

  node_config {
    machine_type    = "e2-standard-2"
    disk_size_gb    = 50
    service_account = google_service_account.gke_nodes_sa.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]

    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
  }
}
