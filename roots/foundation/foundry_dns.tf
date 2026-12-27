# Private name resolution for Foundry resources (Microsoft.CognitiveServices accounts of kind
# AIServices). A Foundry private endpoint registers one record in each of these three zones.
# No endpoint and no Foundry resource is defined in this root: the environment pipeline is to
# create the resource and scripts/session.py its endpoint per session. Only the zones and
# their links to the management VNet stay, as for the vault zone in main.tf.
# The keys match the session grant targets in platform-bootstrap (`<key>_dns_zone`).
locals {
  foundry_zones = {
    cognitive = "privatelink.cognitiveservices.azure.com"
    openai    = "privatelink.openai.azure.com"
    foundry   = "privatelink.services.ai.azure.com"
  }
}

module "foundry_dns" {
  for_each  = local.foundry_zones
  source    = "../../../tf-module-private-dns-zone"
  context   = local.context
  zone_name = each.value
  networks  = { management = { id = module.network.id } }
}
