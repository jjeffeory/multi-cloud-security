import json
import sys
from pathlib import Path
from unittest.mock import patch

import azure.functions as func
import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "azure" / "functions"),
)

from function_app import nsg_remediation


@pytest.fixture(autouse=True)
def configure_environment(monkeypatch):
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "test")
    monkeypatch.setenv("AZURE_RESOURCE_GROUP", "test-rg")
    monkeypatch.setenv("AZURE_NSG_NAME", "test-nsg")
    monkeypatch.setenv("REMEDIATION_DRY_RUN", "true")


def make_request(payload):
    return func.HttpRequest(
        method="POST",
        url="/api/nsg-remediation",
        headers={"Content-Type": "application/json"},
        params={},
        route_params={},
        body=json.dumps(payload).encode("utf-8"),
    )


def invoke_handler(request):
    return nsg_remediation.build().get_user_function()(request)


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {},
        {"rule_name": ""},
        {"rule_name": 123},
        {"rule_name": "../AllowSSH"},
        {"schemaId": "unsupportedSchema"},
    ],
)
def test_rejects_invalid_requests(payload):
    with patch("function_app.DefaultAzureCredential") as credential:
        response = invoke_handler(make_request(payload))

        assert response.status_code == 400
        credential.assert_not_called()


def test_rejects_manual_request_in_live_mode(monkeypatch):
    monkeypatch.setenv("REMEDIATION_DRY_RUN", "false")

    with patch("function_app.DefaultAzureCredential") as credential:
        response = invoke_handler(
            make_request({"rule_name": "AllowSSH"})
        )

        assert response.status_code == 403
        credential.assert_not_called()


def test_accepts_manual_dry_run_request():
    with (
        patch("function_app.DefaultAzureCredential"),
        patch("function_app.NetworkManagementClient"),
        patch("function_app.remediate_ssh_rule") as remediate,
    ):
        remediate.return_value = {
            "status": "DRY_RUN",
            "classification": "UNSAFE",
        }

        response = invoke_handler(
            make_request({"rule_name": "AllowSSH"})
        )

        assert response.status_code == 200
        assert remediate.call_args.kwargs["dry_run"] is True

        assert remediate.call_args.kwargs["rule_id"] == (
            "/subscriptions/test/resourceGroups/test-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "test-nsg/securityRules/AllowSSH"
        )

@pytest.mark.parametrize(
    "status,classification",
    [
        ("DRY_RUN", "UNSAFE"),
        ("SKIPPED", "UNSAFE"),
        ("REMEDIATED", "UNSAFE"),
        ("DRY_RUN", "NOT_MATCHED"),
        ("DRY_RUN", "INVALID"),
        ("UNAUTHORIZED", None),
        ("ERROR", None),
        ("IDENTITY_MISMATCH", None),
        ("IDENTITY_UNVERIFIED", None),
    ],
)
def test_security_violation_logging(
    status,
    classification,
    caplog,
    monkeypatch,
):
    dry_run = status not in ("SKIPPED", "REMEDIATED")

    monkeypatch.setenv(
        "REMEDIATION_DRY_RUN",
        str(dry_run).lower(),
    )

    rule_id = (
        "/subscriptions/test/resourceGroups/test-rg/"
        "providers/Microsoft.Network/networkSecurityGroups/"
        "test-nsg/securityRules/AllowSSH"
    )

    result = {
        "status": status,
        "rule_id": rule_id,
    }

    if classification is not None:
        result["classification"] = classification

    with (
        patch("function_app.DefaultAzureCredential"),
        patch("function_app.NetworkManagementClient"),
        patch(
            "function_app.extract_rule_id",
            return_value=rule_id,
        ),
        patch(
            "function_app.remediate_ssh_rule",
            return_value=result,
        ),
    ):
        response = invoke_handler(
            make_request({
                "schemaId": "azureMonitorCommonAlertSchema",
            })
        )

    assert response.status_code == 200

    violation_logs = [
        record
        for record in caplog.records
        if record.getMessage().startswith(
            "SECURITY_VIOLATION: "
        )
    ]

    if classification != "UNSAFE":
        assert violation_logs == []
        return

    assert len(violation_logs) == 1

    record = violation_logs[0]

    assert record.levelname == "WARNING"

    event = json.loads(
        record.getMessage().split(": ", 1)[1]
    )

    assert event == {
        "alert_type": "UNRESTRICTED_SSH_DETECTED",
        "cloud_provider": "Azure",
        "severity": "HIGH",
        "rule_id": rule_id,
        "classification": "UNSAFE",
        "remediation_status": status,
        "dry_run": dry_run,
    }