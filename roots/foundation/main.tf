locals {
  context = {
    resource_group_name = var.management_resource_group.name
    location            = var.region
    tags = merge(var.tags, {
      project = var.project, environment = "management-dev", managed_by = "terraform",
      repo    = "https://github.com/idejon-lab/platform-configs", owner = "idejon", operating_model = "on-demand"
    })
  }
  # One management VNet holds the appliance, the runner and the private endpoints.
  subnets = {
    hub_nva           = { name = "snet-nva", address_prefixes = ["10.64.0.0/24"] }
    runners           = { name = "snet-runners", address_prefixes = ["10.64.1.0/24"] }
    private_endpoints = { name = "snet-private-endpoints", address_prefixes = ["10.64.2.0/24"], private_endpoint_network_policies = "Enabled" }
    management        = { name = "snet-management", address_prefixes = ["10.64.3.0/24"] }
  }
  nva_ip    = "10.64.0.4"
  runner_ip = "10.64.1.4"
  vpn_cidr  = "172.30.240.0/24"
}

resource "terraform_data" "reviewed_inputs" {
  input = { resource_group_id = var.management_resource_group.id }
  lifecycle {
    precondition {
      condition     = var.connected_network_inventory_confirmed
      error_message = "Confirm the address allocation against connected networks before planning a deployable foundation."
    }
    precondition {
      condition     = startswith(lower(var.management_resource_group.id), lower("/subscriptions/${var.subscription_id}/")) && startswith(lower(var.bootstrap_vault.id), lower("/subscriptions/${var.subscription_id}/")) && startswith(lower(var.enrollment_identity.id), lower("/subscriptions/${var.subscription_id}/"))
      error_message = "Management RG, bootstrap vault and enrollment identity must belong to the selected subscription."
    }
    precondition {
      condition = var.runner_bootstrap == null ? true : try(
        jsondecode(var.runner_bootstrap.config_json).tenant_id == var.tenant_id &&
        jsondecode(var.runner_bootstrap.config_json).enrollment_client_id == var.enrollment_identity.client_id &&
        jsondecode(var.runner_bootstrap.config_json).vault_uri == trimsuffix(var.bootstrap_vault.uri, "/") &&
        jsondecode(var.runner_bootstrap.config_json).secret_name == var.bootstrap_vault.arc_secret_name,
        false
      )
      error_message = "Enrollment configuration must reference this receipt's tenant, identity and vault secret."
    }
    precondition {
      condition = var.runner_bootstrap == null ? true : can(regex(
        "^https://${var.bootstrap_artifacts.account_name}\\.blob\\.core\\.windows\\.net/${var.bootstrap_artifacts.container_name}/[a-zA-Z0-9._-]+$",
        var.runner_bootstrap.bundle_url
      ))
      error_message = "Enrollment bundle URL must be a single artifact filename in the receipt's authenticated bootstrap account/container, without SAS or redirects."
    }
  }
}

module "network" {
  source        = "../../../tf-module-virtual-network"
  name          = "vnet-${var.project}-management"
  context       = local.context
  address_space = ["10.64.0.0/16"]
  subnets       = local.subnets
  depends_on    = [terraform_data.reviewed_inputs]
}

resource "azurerm_public_ip" "wireguard" {
  name                = "pip-${var.project}-wireguard"
  resource_group_name = local.context.resource_group_name
  location            = local.context.location
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.context.tags
}

module "nva" {
  source                           = "../../../tf-module-linux-vm"
  name                             = "vm-${var.project}-nva"
  context                          = local.context
  admin                            = var.admin
  image                            = var.image
  size                             = var.vm_sizes.nva
  os_disk_type                     = "StandardSSD_LRS"
  system_assigned_identity_enabled = false
  network = {
    subnet_id    = module.network.subnets.hub_nva.id, private_ip = local.nva_ip,
    public_ip_id = azurerm_public_ip.wireguard.id, ip_forwarding = true
  }
  custom_data = local.nva_cloud_init
  depends_on  = [azurerm_subnet_network_security_group_association.management]
}

# No route to the appliance is attached until actual in-guest services are ready.
# This extension's reviewed script is run later by the approved Terraform apply.
# It also installs the environment firewall rules, without replacing the VM.
resource "azurerm_virtual_machine_extension" "nva_ready" {
  name                       = "foundation-nva-readiness"
  virtual_machine_id         = module.nva.id
  publisher                  = "Microsoft.Azure.Extensions"
  type                       = "CustomScript"
  type_handler_version       = "2.1"
  auto_upgrade_minor_version = false
  automatic_upgrade_enabled  = false
  settings                   = jsonencode({ script = base64encode(local.nva_ready_script) })
  tags                       = local.context.tags
}

module "routes" {
  source      = "../../../tf-module-route-table"
  name        = "rt-${var.project}-runner-egress"
  context     = local.context
  next_hop_ip = local.nva_ip
  routes = {
    internet = { prefix = "0.0.0.0/0" }
    recovery = { prefix = local.vpn_cidr }
  }
}

resource "azurerm_subnet_route_table_association" "runners" {
  subnet_id      = module.network.subnets.runners.id
  route_table_id = module.routes.id
  depends_on     = [azurerm_virtual_machine_extension.nva_ready]
}

module "recovery_routes" {
  source      = "../../../tf-module-route-table"
  name        = "rt-${var.project}-private-recovery"
  context     = local.context
  next_hop_ip = local.nva_ip
  routes      = { recovery = { prefix = local.vpn_cidr } }
}

resource "azurerm_subnet_route_table_association" "recovery" {
  for_each       = toset(["private_endpoints", "management"])
  subnet_id      = module.network.subnets[each.key].id
  route_table_id = module.recovery_routes.id
  depends_on     = [azurerm_virtual_machine_extension.nva_ready]
}

module "vault_dns" {
  source    = "../../../tf-module-private-dns-zone"
  context   = local.context
  zone_name = "privatelink.vaultcore.azure.net"
  networks  = { management = { id = module.network.id } }
}

resource "azurerm_private_endpoint" "seed_vault" {
  name                = "pe-${var.project}-seed-vault"
  resource_group_name = local.context.resource_group_name
  location            = local.context.location
  subnet_id           = module.network.subnets.private_endpoints.id
  private_service_connection {
    name                           = "seed-vault"
    private_connection_resource_id = var.bootstrap_vault.id
    subresource_names              = ["vault"]
    is_manual_connection           = true
    request_message                = "idejon-lab private ARC enrollment; administrator approval required before vault access."
  }
  private_dns_zone_group {
    name                 = "vault"
    private_dns_zone_ids = [module.vault_dns.id]
  }
  tags = local.context.tags
}

module "runner" {
  source                           = "../../../tf-module-linux-vm"
  name                             = "vm-${var.project}-runner"
  context                          = local.context
  admin                            = var.admin
  image                            = var.image
  size                             = var.vm_sizes.runner
  os_disk_type                     = "StandardSSD_LRS"
  system_assigned_identity_enabled = false
  network                          = { subnet_id = module.network.subnets.runners.id, private_ip = local.runner_ip }
  identity_ids                     = [var.enrollment_identity.id]
  custom_data                      = local.runner_cloud_init
  depends_on                       = [azurerm_subnet_route_table_association.runners, azurerm_private_endpoint.seed_vault]
}

resource "azurerm_virtual_machine_extension" "k3s_ready" {
  name                       = "foundation-k3s-readiness"
  virtual_machine_id         = module.runner.id
  publisher                  = "Microsoft.Azure.Extensions"
  type                       = "CustomScript"
  type_handler_version       = "2.1"
  auto_upgrade_minor_version = false
  automatic_upgrade_enabled  = false
  settings                   = jsonencode({ script = base64encode(local.runner_ready_script) })
  tags                       = local.context.tags
}
