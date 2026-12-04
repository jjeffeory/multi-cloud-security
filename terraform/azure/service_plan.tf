resource "azurerm_service_plan" "functions" {
  name                = "multi-cloud-security-plan"
  resource_group_name = data.azurerm_resource_group.existing.name
  location            = data.azurerm_resource_group.existing.location

  os_type  = "Linux"
  sku_name = "FC1"

  tags = {
    Project     = "multi-cloud-security"
    Environment = "development"
    ManagedBy   = "Terraform"
  }
}