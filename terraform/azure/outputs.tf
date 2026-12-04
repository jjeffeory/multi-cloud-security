output "resource_group_name" {
  value = data.azurerm_resource_group.existing.name
}

output "location" {
  value = data.azurerm_resource_group.existing.location
}

output "nsg_name" {
  value = data.azurerm_network_security_group.existing.name
}