from azure_remediation import is_custom_nsg_rule


EXPECTED_SCHEMA = "azureMonitorCommonAlertSchema"

EXPECTED_OPERATION = (
    "Microsoft.Network/networkSecurityGroups/"
    "securityRules/write"
)


def extract_rule_id(payload):
    """
    Extract a custom NSG security rule resource ID from
    a successful Azure Monitor Activity Log alert.

    Return None for malformed or unsupported alerts.

    This function does not authenticate to Azure or
    modify cloud resources.
    """

    if not isinstance(payload, dict):
        return None

    if payload.get("schemaId") != EXPECTED_SCHEMA:
        return None

    data = payload.get("data")

    if not isinstance(data, dict):
        return None

    essentials = data.get("essentials")

    if not isinstance(essentials, dict):
        return None

    monitor_condition = essentials.get("monitorCondition")

    if not isinstance(monitor_condition, str):
        return None

    if monitor_condition.casefold() != "fired":
        return None

    context = data.get("alertContext")

    if not isinstance(context, dict):
        return None

    operation = context.get("operationName")

    if not isinstance(operation, str):
        return None

    if operation.casefold() != EXPECTED_OPERATION.casefold():
        return None

    status = context.get("status")

    if not isinstance(status, str):
        return None

    if status.casefold() != "succeeded":
        return None

    resource_id = context.get("resourceId")

    if not is_custom_nsg_rule(resource_id):
        return None

    return resource_id