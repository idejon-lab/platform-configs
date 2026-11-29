output "network" {
  description = "Management VNet and stable subnet identifiers, with no peering required."
  value       = { id = module.network.id, subnets = module.network.subnets }
}
output "nva" {
  description = "Independent WireGuard recovery endpoint; server public key is retrieved privately after deployment."
  value       = { id = module.nva.id, private_ip = local.nva_ip, public_ip = azurerm_public_ip.wireguard.ip_address, wireguard_port = 51820 }
}
output "runner" {
  description = "Private dedicated amd64 node. Healthy K3s does not imply runner enrollment or revocation succeeded."
  value       = { id = module.runner.id, private_ip = local.runner_ip, k3s_api = "https://${local.runner_ip}:6443", enrollment_identity = var.enrollment_identity }
  depends_on  = [azurerm_virtual_machine_extension.k3s_ready]
}
output "seed_vault_private_endpoint_id" {
  description = "Vault private connectivity only; no secret material is read by Terraform."
  value       = azurerm_private_endpoint.seed_vault.id
}
