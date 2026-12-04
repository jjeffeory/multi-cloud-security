variable "nsg_function_key" {
  description = "Authentication key for the NSG detection function"
  type        = string
  sensitive   = true
}

resource "azurerm_monitor_action_group" "security_function" {
  name                = "multi-cloud-security-function-actions"
  resource_group_name = data.azurerm_resource_group.existing.name
  short_name          = "mcsecfunc"

  azure_function_receiver {
    name                     = "nsg-detection"
    function_app_resource_id = azurerm_function_app_flex_consumption.remediation.id
    function_name            = "nsg_remediation"
    http_trigger_url         = "https://${azurerm_function_app_flex_consumption.remediation.default_hostname}/api/nsg-remediation?code=${var.nsg_function_key}"
    use_common_alert_schema  = true
  }

  tags = {
    Project     = "multi-cloud-security"
    Environment = "development"
    ManagedBy   = "Terraform"
  }
}

resource "azurerm_monitor_activity_log_alert" "security_rule_write" {
  name                = "multi-cloud-security-rule-write-alert"
  resource_group_name = data.azurerm_resource_group.existing.name
  location            = "global"
  scopes              = [data.azurerm_network_security_group.existing.id]
  description         = "Inspect NSG security rules following successful write operations."
  enabled             = true

  criteria {
    category       = "Administrative"
    operation_name = "Microsoft.Network/networkSecurityGroups/securityRules/write"
    status         = "Succeeded"
  }

  action {
    action_group_id = azurerm_monitor_action_group.security_function.id
  }

  tags = {
    Project     = "multi-cloud-security"
    Environment = "development"
    ManagedBy   = "Terraform"
  }
}
