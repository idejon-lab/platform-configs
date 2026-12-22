# Management half of the connection to each environment network. The environment's own root
# creates the other half, its routes and its NSG rules; traffic flows only when both exist.
locals {
  # Every environment takes one /16 from this pool; the management network is the first.
  environment_pool = "10.64.0.0/12"
  # Workload subnets that may reach the internet through the NVA and be reached from the tunnel.
  # nsg_slot fixes the priorities of this environment's rules on the NVA subnet; never reuse or change one.
  environments = {
    dev01 = { workloads_cidr = "10.65.1.0/24", nsg_slot = 0 }
  }
  environment_names = sort(keys(local.environments))
}

# The remote ID is built from fixed names, so planning needs no read access to the environment's
# resource group. Applying needs the peer action on the remote network, granted by platform-bootstrap.
resource "azurerm_virtual_network_peering" "environment" {
  for_each                     = local.environments
  name                         = "peer-management-to-${each.key}"
  resource_group_name          = local.context.resource_group_name
  virtual_network_name         = module.network.name
  remote_virtual_network_id    = "/subscriptions/${var.subscription_id}/resourceGroups/rg-${var.project}-${each.key}/providers/Microsoft.Network/virtualNetworks/vnet-${var.project}-${each.key}"
  allow_virtual_network_access = true
  # Everything an environment sends here carries its own addresses, so nothing arrives forwarded.
  allow_forwarded_traffic = false
  allow_gateway_transit   = false
  use_remote_gateways     = false
}
