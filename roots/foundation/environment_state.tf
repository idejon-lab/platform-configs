# Private path to the environment state account that platform-bootstrap creates.
# Only Azure control-plane objects are managed here, so public runners can plan it.
locals {
  # Same derivation as platform-bootstrap: a hash of the project and subscription.
  ownership_suffix = substr(sha256(jsonencode({ project = var.project, subscription = var.subscription_id })), 0, 8)
  # The bootstrap vault and the state account share the bootstrap resource group.
  environment_state_account_id = "${split("/providers/", var.bootstrap_vault.id)[0]}/providers/Microsoft.Storage/storageAccounts/stidejonlabenv${local.ownership_suffix}"
  environment_state_ip         = "10.64.2.5"
}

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

resource "azurerm_private_endpoint" "environment_state" {
  name                = "pe-${var.project}-environment-state"
  resource_group_name = local.context.resource_group_name
  location            = local.context.location
  subnet_id           = module.network.subnets.private_endpoints.id
  private_service_connection {
    name                           = "environment-state"
    private_connection_resource_id = local.environment_state_account_id
    subresource_names              = ["blob"]
    is_manual_connection           = true
    request_message                = "idejon-lab environment state; administrator approval required."
  }
  # Fixed so the runner job network policy can allow exactly this address.
  ip_configuration {
    name               = "blob"
    private_ip_address = local.environment_state_ip
    subresource_name   = "blob"
    member_name        = "blob"
  }
  private_dns_zone_group {
    name                 = "blob"
    private_dns_zone_ids = [azurerm_private_dns_zone.blob.id]
  }
  tags = local.context.tags

  lifecycle {
    precondition {
      condition     = endswith(var.bootstrap_vault.name, substr(local.ownership_suffix, 0, 6))
      error_message = "The derived state account name does not match this bootstrap. Check project and subscription_id."
    }
  }
}
