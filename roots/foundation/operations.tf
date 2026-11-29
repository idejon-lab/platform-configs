# Azure schedules run independently of the VMs, ARC and the operator's laptop.
# Register Microsoft.DevTestLab before applying this foundation.
resource "azurerm_dev_test_global_vm_shutdown_schedule" "nightly" {
  for_each           = { nva = module.nva.id, runner = module.runner.id }
  virtual_machine_id = each.value
  location           = var.region
  enabled            = true

  daily_recurrence_time = "0000"
  timezone              = "Central Standard Time (Mexico)"
  notification_settings {
    enabled = false
  }
  tags = local.context.tags
}
