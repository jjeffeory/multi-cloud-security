data "azurerm_resource_group" "existing" {
  name = "multi-cloud-security-rg"
}

data "azurerm_network_security_group" "existing" {
  name                = "multi-cloud-security-test-nsg"
  resource_group_name = data.azurerm_resource_group.existing.name
}