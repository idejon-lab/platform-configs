# Offline checks of the environment connection. The provider is mocked, so nothing here shows
# that Azure accepts the plan, that the identity may apply it, or what a plan against real
# state would change. All identifiers are fixtures.
mock_provider "azurerm" {}

variables {
  tenant_id                 = "11111111-1111-4111-8111-111111111111"
  subscription_id           = "22222222-2222-4222-8222-222222222222"
  management_resource_group = { name = "rg-test", id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-test" }
  bootstrap_vault = {
    id   = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-test/providers/Microsoft.KeyVault/vaults/kv-fixture-f65822"
    name = "kv-fixture-f65822", uri = "https://kv-fixture-f65822.vault.azure.net/", arc_secret_name = "arc-github-app"
  }
  enrollment_identity = {
    id        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/enroll"
    client_id = "33333333-3333-4333-8333-333333333333", principal_id = "44444444-4444-4444-8444-444444444444"
  }
  admin                                 = { username = "laboperator", ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } # all-zero fixture key
  image                                 = { publisher = "Canonical", offer = "ubuntu-24_04-lts", sku = "server", version = "24.04.202601010" }
  wireguard                             = { operator_public_cidrs = ["192.0.2.1/32"], client_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }
  k3s                                   = { version = "v1.99.1+k3s1", sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
  bootstrap_artifacts                   = { account_name = "stfixture", container_name = "bootstrap-artifacts" }
  connected_network_inventory_confirmed = true
}

run "environment_connection" {
  command = plan

  assert {
    condition     = keys(azurerm_virtual_network_peering.environment) == ["dev01"]
    error_message = "Exactly one environment is connected."
  }
  assert {
    condition     = azurerm_virtual_network_peering.environment["dev01"].remote_virtual_network_id == "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-idejon-lab-dev01/providers/Microsoft.Network/virtualNetworks/vnet-idejon-lab-dev01"
    error_message = "The remote network must be the dev01 VNet in the planned subscription."
  }
  assert {
    condition = alltrue([for p in values(azurerm_virtual_network_peering.environment) :
      p.allow_virtual_network_access == true && p.allow_forwarded_traffic == false && p.allow_gateway_transit == false && p.use_remote_gateways == false && p.virtual_network_name == "vnet-idejon-lab-management" && p.resource_group_name == "rg-test"
    ])
    error_message = "The management half allows access only: no forwarded traffic and no gateways."
  }
  assert {
    condition = (
      local.nsg_rules.hub_nva.dev01_web_transit == { priority = 150, direction = "Inbound", access = "Allow", protocol = "Tcp", destination_ports = ["80", "443"], sources = ["10.65.1.0/24"], destination = "Internet" } &&
      local.nsg_rules.hub_nva.dev01_time_transit == { priority = 160, direction = "Inbound", access = "Allow", protocol = "Udp", destination_ports = ["123"], sources = ["10.65.1.0/24"], destination = "AzureCloud" } &&
      local.nsg_rules.hub_nva.dev01_recovery_out == { priority = 150, direction = "Outbound", access = "Allow", protocol = "Tcp", destination_ports = ["22", "443", "6443"], sources = ["172.30.240.0/24"], destination = "10.65.1.0/24" }
    )
    error_message = "The NVA subnet admits dev01 web and time transit and lets the tunnel out to dev01 workloads, nothing else."
  }
  assert {
    condition     = sort([for name, r in local.nsg_rules.hub_nva : name if r.access == "Allow" && length(regexall("10\\.65\\.", jsonencode(r))) > 0]) == tolist(["dev01_recovery_out", "dev01_time_transit", "dev01_web_transit"])
    error_message = "Only the three reviewed rules mention dev01 addresses."
  }
  assert {
    condition     = length(local.nsg_rules.hub_nva) == 15 && local.nsg_rules.hub_nva.deny_in.priority == 4096 && local.nsg_rules.hub_nva.deny_out.priority == 4096
    error_message = "The ten existing allows, three new ones and both deny-all rules make fifteen."
  }
  assert {
    condition     = length(regexall("10\\.65\\.", jsonencode([for name, rules in local.nsg_rules : rules if name != "hub_nva"]))) == 0
    error_message = "No other management subnet admits or reaches dev01."
  }
  assert {
    condition     = strcontains(base64decode(jsondecode(azurerm_virtual_machine_extension.nva_ready.settings).script), "ip saddr 10.65.1.0/24 ip daddr != @internal_v4 masquerade")
    error_message = "The NVA extension carries the environment firewall rules."
  }
}
