resource "azurerm_role_assignment" "nsg_reader" {
  scope                = data.azurerm_network_security_group.existing.id
  role_definition_name = "Reader"

  principal_id = azurerm_function_app_flex_consumption.remediation.identity[0].principal_id

  principal_type = "ServicePrincipal"
}