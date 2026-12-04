resource "azurerm_function_app_flex_consumption" "remediation" {
  name                = "multi-cloud-security-remediation"
  resource_group_name = data.azurerm_resource_group.existing.name
  location            = data.azurerm_resource_group.existing.location
  service_plan_id     = azurerm_service_plan.functions.id

  storage_container_type                         = "blobContainer"
  webdeploy_publish_basic_authentication_enabled = false
  storage_container_endpoint                     = "${azurerm_storage_account.functions.primary_blob_endpoint}${azurerm_storage_container.deployment.name}"

  storage_authentication_type = "StorageAccountConnectionString"
  storage_access_key          = azurerm_storage_account.functions.primary_access_key

  runtime_name           = "python"
  runtime_version        = "3.12"
  maximum_instance_count = 40
  instance_memory_in_mb  = 2048

  https_only                    = true
  public_network_access_enabled = true

  identity {
    type = "SystemAssigned"
  }

  site_config {
    minimum_tls_version      = "1.2"
    scm_minimum_tls_version  = "1.2"
    remote_debugging_enabled = false

    application_insights_connection_string = azurerm_application_insights.security.connection_string
  }

  app_settings = {
    AzureWebJobsStorage = azurerm_storage_account.functions.primary_connection_string

    AZURE_SUBSCRIPTION_ID = split("/", data.azurerm_resource_group.existing.id)[2]
    AZURE_RESOURCE_GROUP  = data.azurerm_resource_group.existing.name
    AZURE_NSG_NAME        = data.azurerm_network_security_group.existing.name
    REMEDIATION_DRY_RUN   = "true"
  }

  tags = {
    Project     = "multi-cloud-security"
    Environment = "development"
    ManagedBy   = "Terraform"
  }
}