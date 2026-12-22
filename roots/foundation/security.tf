locals {
  deny_in  = { priority = 4096, direction = "Inbound", access = "Deny", protocol = "*", destination_ports = ["*"], sources = ["*"], destination = "*" }
  deny_out = merge(local.deny_in, { direction = "Outbound" })
  allow    = { priority = 200, direction = "Inbound", access = "Allow", protocol = "Tcp", destination_ports = ["443"], sources = ["*"], destination = "*" }
  # Per environment: workload egress through the NVA, and the tunnel's way out to the workloads.
  environment_nva_rules = merge([for name, environment in local.environments : {
    "${name}_web_transit"  = merge(local.allow, { priority = 150 + 20 * environment.nsg_slot, destination_ports = ["80", "443"], sources = [environment.workloads_cidr], destination = "Internet" })
    "${name}_time_transit" = merge(local.allow, { priority = 160 + 20 * environment.nsg_slot, protocol = "Udp", destination_ports = ["123"], sources = [environment.workloads_cidr], destination = "AzureCloud" })
    "${name}_recovery_out" = merge(local.allow, { priority = 150 + 10 * environment.nsg_slot, direction = "Outbound", destination_ports = ["22", "443", "6443"], sources = [local.vpn_cidr], destination = environment.workloads_cidr })
  }]...)
  nsg_rules = {
    hub_nva = merge(local.environment_nva_rules, {
      wireguard    = merge(local.allow, { priority = 100, protocol = "Udp", destination_ports = ["51820"], sources = var.wireguard.operator_public_cidrs, destination = local.nva_ip })
      dns_udp      = merge(local.allow, { priority = 110, protocol = "Udp", destination_ports = ["53"], sources = ["10.64.1.0/24"], destination = local.nva_ip })
      dns_tcp      = merge(local.allow, { priority = 120, destination_ports = ["53"], sources = ["10.64.1.0/24"], destination = local.nva_ip })
      web_transit  = merge(local.allow, { priority = 130, destination_ports = ["80", "443"], sources = ["10.64.1.0/24"], destination = "Internet" })
      time_transit = merge(local.allow, { priority = 140, protocol = "Udp", destination_ports = ["123"], sources = ["10.64.1.0/24"], destination = "AzureCloud" })
      web_out      = merge(local.allow, { priority = 100, direction = "Outbound", destination_ports = ["80", "443"], destination = "Internet" })
      dns_out      = merge(local.allow, { priority = 110, direction = "Outbound", protocol = "*", destination_ports = ["53"], destination = "168.63.129.16" })
      agent_out    = merge(local.allow, { priority = 120, direction = "Outbound", destination_ports = ["80", "32526"], destination = "168.63.129.16" })
      time_out     = merge(local.allow, { priority = 130, direction = "Outbound", protocol = "Udp", destination_ports = ["123"], destination = "AzureCloud" })
      recovery_out = merge(local.allow, { priority = 140, direction = "Outbound", destination_ports = ["22", "443", "6443"], sources = [local.vpn_cidr], destination = "10.64.0.0/16" })
      deny_in      = local.deny_in
      deny_out     = local.deny_out
    })
    runners = {
      recovery          = merge(local.allow, { priority = 100, destination_ports = ["22", "6443"], sources = [local.vpn_cidr], destination = local.runner_ip })
      dns_out           = merge(local.allow, { priority = 100, direction = "Outbound", protocol = "*", destination_ports = ["53"], destination = local.nva_ip })
      private_https_out = merge(local.allow, { priority = 110, direction = "Outbound", destination = "10.64.2.0/24" })
      web_out           = merge(local.allow, { priority = 120, direction = "Outbound", destination_ports = ["80", "443"], destination = "Internet" })
      agent_out         = merge(local.allow, { priority = 130, direction = "Outbound", destination_ports = ["80", "32526"], destination = "168.63.129.16" })
      time_out          = merge(local.allow, { priority = 140, direction = "Outbound", protocol = "Udp", destination_ports = ["123"], destination = "AzureCloud" })
      deny_in           = local.deny_in
      deny_out          = local.deny_out
    }
    private_endpoints = {
      runner_https   = merge(local.allow, { priority = 100, sources = ["10.64.1.0/24"] })
      recovery_https = merge(local.allow, { priority = 110, sources = [local.vpn_cidr] })
      deny_in        = local.deny_in
      deny_out       = local.deny_out
    }
    management = {
      recovery = merge(local.allow, { priority = 100, destination_ports = ["22", "443"], sources = [local.vpn_cidr] })
      deny_in  = local.deny_in
      deny_out = local.deny_out
    }
  }
}

module "nsg" {
  for_each = local.nsg_rules
  source   = "../../../tf-module-network-security-group"
  name     = "nsg-${var.project}-${replace(each.key, "_", "-")}"
  context  = local.context
  rules    = each.value
}

resource "azurerm_subnet_network_security_group_association" "management" {
  for_each                  = local.subnets
  subnet_id                 = module.network.subnets[each.key].id
  network_security_group_id = module.nsg[each.key].id
}
