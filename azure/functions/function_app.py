import json
import logging
import os

import azure.functions as func
from azure.identity import DefaultAzureCredential
from azure.mgmt.network import NetworkManagementClient

from azure_remediation import remediate_ssh_rule
from azure_alert_parser import extract_rule_id

app = func.FunctionApp()


@app.route(route="nsg-remediation", auth_level=func.AuthLevel.FUNCTION)
def nsg_remediation(req: func.HttpRequest) -> func.HttpResponse:
    """Inspect an NSG rule after receiving an HTTP request."""

    try:
        alert = req.get_json()
    except ValueError:
        logging.warning("Request rejected: invalid JSON.")
        return func.HttpResponse(
            "Invalid JSON request.",
            status_code=400,
        )

    # Read the authorized Azure resource configuration.
    subscription_id = os.environ["AZURE_SUBSCRIPTION_ID"]
    resource_group = os.environ["AZURE_RESOURCE_GROUP"]
    nsg_name = os.environ["AZURE_NSG_NAME"]

    # Dry-run remains enabled unless explicitly disabled.
    dry_run = os.getenv(
        "REMEDIATION_DRY_RUN", "true"
    ).lower() != "false"

    if not isinstance(alert, dict):
        logging.warning("Request rejected: payload is not a dictionary.")
        return func.HttpResponse(
            "Invalid alert payload.",
            status_code=400,
        )
    logging.info(
        "Incoming request keys: %s",
        sorted(alert.keys()),
    )
    if "schemaId" in alert:
        # Process an Azure Monitor notification.
        rule_id = extract_rule_id(alert)

        if rule_id is None:
            logging.warning(
                "Azure Monitor alert rejected by parser."
            )
            return func.HttpResponse(
                "Unsupported or invalid Azure Monitor alert.",
                status_code=400,
            )

    else:
        # Preserve manual testing in dry-run mode only.
        if not dry_run:
            return func.HttpResponse(
                "Manual requests require dry-run mode.",
                status_code=403,
            )

        rule_name = alert.get("rule_name")

        if (
            not isinstance(rule_name, str)
            or not rule_name.strip()
            or "/" in rule_name
        ):
            return func.HttpResponse(
                "Invalid or missing rule_name.",
                status_code=400,
            )

        rule_id = (
            f"/subscriptions/{subscription_id}"
            f"/resourceGroups/{resource_group}"
            f"/providers/Microsoft.Network/"
            f"networkSecurityGroups/{nsg_name}"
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
    # Emit a dedicated security violation event for Azure Monitor.
    if result.get("classification") == "UNSAFE":
        security_event = {
            "alert_type": "UNRESTRICTED_SSH_DETECTED",
            "cloud_provider": "Azure",
            "severity": "HIGH",
            "rule_id": result.get("rule_id", rule_id),
            "classification": result["classification"],
            "remediation_status": result["status"],
            "dry_run": dry_run,
        }

        logging.warning(
            "SECURITY_VIOLATION: %s",
            json.dumps(security_event, sort_keys=True),
        )
    return func.HttpResponse(
        json.dumps(result),
        status_code=200,
        mimetype="application/json",
    )