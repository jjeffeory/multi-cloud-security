import json
import logging
import os

import azure.functions as func
from azure.identity import DefaultAzureCredential
from azure.mgmt.network import NetworkManagementClient

from azure_remediation import remediate_ssh_rule

app = func.FunctionApp()


@app.route(route="nsg-remediation", auth_level=func.AuthLevel.FUNCTION)
def nsg_remediation(req: func.HttpRequest) -> func.HttpResponse:
    """Inspect an NSG rule after receiving an HTTP request."""

    try:
        alert = req.get_json()
    except ValueError:
        return func.HttpResponse(
            "Invalid JSON request.",
            status_code=400,
        )

    # Require a rule name in the request.
    rule_name = alert.get("rule_name") if isinstance(alert, dict) else None

    if not isinstance(rule_name, str) or not rule_name:
        return func.HttpResponse(
            "Missing rule_name.",
            status_code=400,
        )

    # Read the authorized Azure resource configuration.
    subscription_id = os.environ["AZURE_SUBSCRIPTION_ID"]
    resource_group = os.environ["AZURE_RESOURCE_GROUP"]
    nsg_name = os.environ["AZURE_NSG_NAME"]

    # Dry-run remains enabled unless explicitly disabled.
    dry_run = os.getenv("REMEDIATION_DRY_RUN", "true").lower() != "false"

    # Construct the rule ID within our configured test NSG.
    rule_id = (
        f"/subscriptions/{subscription_id}"
        f"/resourceGroups/{resource_group}"
        f"/providers/Microsoft.Network/networkSecurityGroups/{nsg_name}"
        f"/securityRules/{rule_name}"
    )

    # Authenticate to Azure.
    credential = DefaultAzureCredential()
    client = NetworkManagementClient(credential, subscription_id)

    # Use our existing, tested remediation function.
    result = remediate_ssh_rule(
        rule_id=rule_id,
        resource_group=resource_group,
        nsg_name=nsg_name,
        subscription_id=subscription_id,
        azure_client=client,
        dry_run=dry_run,
    )

    logging.info(
        "NSG remediation result: %s",
        result["status"],
    )

    return func.HttpResponse(
        json.dumps(result),
        status_code=200,
        mimetype="application/json",
    )