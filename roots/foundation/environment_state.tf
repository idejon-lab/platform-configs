# Private name resolution for the environment state account that platform-bootstrap creates.
# The private endpoint itself is not a resource of this root: scripts/session.py creates it at
# 10.64.2.5 for each session (`up`) and removes it afterwards. Only the zone and its link stay,
# so the endpoint's record has somewhere to go and other blob hosts still resolve.

# Fallback to internet lets other blob hosts, which this zone does not list, still resolve.
resource "azurerm_private_dns_zone" "blob" {
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = local.context.resource_group_name
  tags                = local.context.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "blob" {
  name                  = "management"
  resource_group_name   = local.context.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.blob.name
  virtual_network_id    = module.network.id
  registration_enabled  = false
  resolution_policy     = "NxDomainRedirect"
  tags                  = local.context.tags
}
