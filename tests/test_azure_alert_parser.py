import sys
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "azure" / "functions"),
)

from azure_alert_parser import extract_rule_id


RULE_ID = (
    "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
    "providers/Microsoft.Network/networkSecurityGroups/"
    "multi-cloud-security-test-nsg/securityRules/AllowSSH"
)


def make_alert():
    return {
        "schemaId": "azureMonitorCommonAlertSchema",
        "data": {
            "essentials": {
                "monitoringService": "Activity Log - Administrative",
                "monitorCondition": "Fired",
                "signalType": "Activity Log",
            },
            "alertContext": {
                "operationName": (
                    "Microsoft.Network/networkSecurityGroups/"
                    "securityRules/write"
                ),
                "status": "Succeeded",
                "resourceId": RULE_ID,
            },
        },
    }


def test_extracts_security_rule_resource_id():
    assert extract_rule_id(make_alert()) == RULE_ID


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        "",
        {},
        {"data": {}},
        {"data": {"alertContext": {}}},
    ],
)
def test_rejects_malformed_alerts(payload):
    assert extract_rule_id(payload) is None


def test_rejects_unsuccessful_operation():
    alert = make_alert()
    alert["data"]["alertContext"]["status"] = "Failed"

    assert extract_rule_id(alert) is None


def test_rejects_delete_operation():
    alert = make_alert()
    alert["data"]["alertContext"]["operationName"] = (
        "Microsoft.Network/networkSecurityGroups/"
        "securityRules/delete"
    )

    assert extract_rule_id(alert) is None


def test_rejects_parent_nsg_write():
    alert = make_alert()
    alert["data"]["alertContext"]["operationName"] = (
        "Microsoft.Network/networkSecurityGroups/write"
    )

    assert extract_rule_id(alert) is None


def test_rejects_missing_resource_id():
    alert = make_alert()
    del alert["data"]["alertContext"]["resourceId"]

    assert extract_rule_id(alert) is None

def test_rejects_incorrect_schema():
    alert = make_alert()
    alert["schemaId"] = "unsupportedSchema"

    assert extract_rule_id(alert) is None


@pytest.mark.parametrize(
    "resource_id",
    [
        None,
        "",
        12345,
        [],
        "invalid-resource-id",
        RULE_ID.replace("/securityRules/", "/defaultSecurityRules/"),
        RULE_ID.rsplit("/securityRules/", 1)[0],
    ],
)
def test_rejects_invalid_resource_ids(resource_id):
    alert = make_alert()
    alert["data"]["alertContext"]["resourceId"] = resource_id

    assert extract_rule_id(alert) is None


def test_accepts_case_insensitive_operation_and_status():
    alert = make_alert()
    context = alert["data"]["alertContext"]

    context["operationName"] = context["operationName"].upper()
    context["status"] = "SUCCEEDED"

    assert extract_rule_id(alert) == RULE_ID


def test_rejects_resolved_alert():
    alert = make_alert()
    alert["data"]["essentials"]["monitorCondition"] = "Resolved"

    assert extract_rule_id(alert) is None


def test_rejects_missing_essentials():
    alert = make_alert()
    del alert["data"]["essentials"]

    assert extract_rule_id(alert) is None

def test_extracts_resource_id_from_live_azure_alert():
    alert = make_alert()
    context = alert["data"]["alertContext"]
    essentials = alert["data"]["essentials"]

    del context["resourceId"]

    context["authorization"] = {
        "action": context["operationName"],
        "scope": RULE_ID,
    }

    essentials["alertTargetIDs"] = [
        RULE_ID.lower()
    ]

    assert extract_rule_id(alert) == RULE_ID

def make_live_azure_alert():
    alert = make_alert()
    context = alert["data"]["alertContext"]

    del context["resourceId"]

    context["authorization"] = {
        "action": context["operationName"],
        "scope": RULE_ID,
    }

    alert["data"]["essentials"]["alertTargetIDs"] = [
        RULE_ID.lower()
    ]

    return alert


def test_rejects_missing_authorization():
    alert = make_live_azure_alert()
    del alert["data"]["alertContext"]["authorization"]

    assert extract_rule_id(alert) is None


def test_rejects_missing_authorization_scope():
    alert = make_live_azure_alert()
    del alert["data"]["alertContext"]["authorization"]["scope"]

    assert extract_rule_id(alert) is None


def test_rejects_missing_target_ids():
    alert = make_live_azure_alert()
    del alert["data"]["essentials"]["alertTargetIDs"]

    assert extract_rule_id(alert) is None


def test_rejects_conflicting_resource_ids():
    alert = make_live_azure_alert()
    alert["data"]["essentials"]["alertTargetIDs"] = [
        RULE_ID.replace("AllowSSH", "DifferentRule")
    ]

    assert extract_rule_id(alert) is None


def test_rejects_multiple_target_ids():
    alert = make_live_azure_alert()
    alert["data"]["essentials"]["alertTargetIDs"] = [
        RULE_ID,
        RULE_ID.replace("AllowSSH", "DifferentRule"),
    ]

    assert extract_rule_id(alert) is None


@pytest.mark.parametrize(
    "target_ids",
    [None, [], "", 123, [None], [123], [{}]],
)
def test_rejects_malformed_target_ids(target_ids):
    alert = make_live_azure_alert()
    alert["data"]["essentials"]["alertTargetIDs"] = target_ids

    assert extract_rule_id(alert) is None