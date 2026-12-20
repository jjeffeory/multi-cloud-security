resource "azurerm_storage_account" "functions" {
  name                     = "multicloudsecfuncstorage"
  resource_group_name      = data.azurerm_resource_group.existing.name
  location                 = data.azurerm_resource_group.existing.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  allow_nested_items_to_be_public = false
  public_network_access_enabled   = false

  tags = {
    Project     = "multi-cloud-security"
    Environment = "development"
    ManagedBy   = "Terraform"
  }
}

resource "azurerm_storage_container" "deployment" {
  name                  = "function-deployment"
  storage_account_id    = azurerm_storage_account.functions.id
  container_access_type = "private"
}
