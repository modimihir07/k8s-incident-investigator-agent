output "cloud_run_url" {
  description = "HTTPS endpoint of the deployed Cloud Run service."
  value       = google_cloud_run_v2_service.k8s_investigator.uri
}

output "vpc_id" {
  value = google_compute_network.prod_vpc.id
}

output "egress_subnet_id" {
  value = google_compute_subnetwork.egress_subnet.id
}

output "nat_gateway_name" {
  value = google_compute_router_nat.nat_gateway.name
}

output "service_account_email" {
  value = google_service_account.agent_sa.email
}
