variable "security_alert_email" {
  description = "Email recipient for Azure security violation alerts"
  type        = string
  sensitive   = true
}

resource "azurerm_monitor_action_group" "security_email" {
  name                = "multi-cloud-security-email-actions"
  resource_group_name = data.azurerm_resource_group.existing.name
  short_name          = "mcsecemail"

  email_receiver {
    name                    = "security-administrator"
    email_address           = var.security_alert_email
    use_common_alert_schema = true
  }

  tags = {
    Project     = "multi-cloud-security"
    Environment = "development"
    ManagedBy   = "Terraform"
  }
}

resource "azurerm_monitor_scheduled_query_rules_alert_v2" "ssh_violation" {
  name                = "multi-cloud-security-ssh-violation-alert"
  display_name        = "Azure Unrestricted SSH Detection"
  description         = "Detect unrestricted SSH violations reported by the Azure security function."
  resource_group_name = data.azurerm_resource_group.existing.name
  location            = data.azurerm_resource_group.existing.location

  scopes = [
    azurerm_log_analytics_workspace.security.id
  ]

  evaluation_frequency      = "PT1M"
  window_duration           = "PT1M"
  query_time_range_override = "PT10M"
  severity                  = 2
  enabled                   = true
  auto_mitigation_enabled   = false
  skip_query_validation     = false

  criteria {
    query = <<-QUERY
      AppTraces
      | where Message startswith "SECURITY_VIOLATION: "
      | extend SecurityEvent = parse_json(
          substring(Message, strlen("SECURITY_VIOLATION: "))
        )
      | where tostring(SecurityEvent.cloud_provider) == "Azure"
      | where tostring(SecurityEvent.alert_type) == "UNRESTRICTED_SSH_DETECTED"
      | where tostring(SecurityEvent.classification) == "UNSAFE"
      | extend RuleId = tostring(SecurityEvent.rule_id)
      | extend RemediationStatus = tostring(SecurityEvent.remediation_status)
    QUERY

    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    dimension {
      name     = "RuleId"
      operator = "Include"
      values   = ["*"]
    }

    dimension {
      name     = "RemediationStatus"
      operator = "Include"
      values   = ["*"]
    }

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [
      azurerm_monitor_action_group.security_email.id
    ]

    email_subject = "Azure Security Alert - Unrestricted SSH Detected"
  }

  tags = {
    Project     = "multi-cloud-security"
    Environment = "development"
    ManagedBy   = "Terraform"
  }
}