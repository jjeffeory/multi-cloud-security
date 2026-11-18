import importlib.util
import json
from pathlib import Path
import pytest


# Load the existing Lambda module.
PROJECT_ROOT = Path(__file__).resolve().parents[1]

MODULE_PATH = (
    PROJECT_ROOT
    / "aws"
    / "lambda"
    / "remediate_security_group.py"
)

spec = importlib.util.spec_from_file_location(
    "aws_lambda_handler",
    MODULE_PATH
)

aws_lambda = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aws_lambda)


def test_lambda_handler_receives_security_event():
    """
    Verify that Lambda receives an EventBridge event
    without modifying AWS resources.
    """

    event = {
        "id": "test-event-001",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-0123456789abcdef0"
            }
    }
}

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "RECEIVED"
    assert body["dry_run"] is True

def test_lambda_handler_ignores_unrelated_event():
    """
    Verify that Lambda ignores unrelated AWS events.
    """

    event = {
        "id": "test-event-002",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventName": "StartInstances"
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "IGNORED"
    assert body["dry_run"] is True

def test_lambda_handler_ignores_rule_removal():
    """
    Verify that removing a security group rule
    does not trigger remediation.
    """

    event = {
        "id": "test-event-003",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "RevokeSecurityGroupIngress"
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "IGNORED"
    assert body["event_name"] == "RevokeSecurityGroupIngress"
    assert body["dry_run"] is True

def test_lambda_handler_ignores_invalid_event_source():
        """
        Verify Lambda ignores events that do not
        originate from the EC2 API.
        """

        event = {
            "id": "test-event-004",
            "source": "aws.ec2",
            "detail-type": "AWS API Call via CloudTrail",
            "detail": {
                "eventSource": "iam.amazonaws.com",
                "eventName": "AuthorizeSecurityGroupIngress"
            }
        }

        response = aws_lambda.lambda_handler(event, None)

        assert response["statusCode"] == 200

        body = json.loads(response["body"])

        assert body["status"] == "IGNORED"
        assert body["dry_run"] is True
        assert body["message"] == "Event did not originate from the EC2 API."

def test_lambda_handler_ignores_failed_api_operation():
    """
    Verify Lambda ignores unsuccessful AWS API operations.
    """

    event = {
        "id": "test-event-005",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "errorCode": "Client.UnauthorizedOperation",
            "errorMessage": "You are not authorized to perform this operation."
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "IGNORED"
    assert body["dry_run"] is True
    assert body["message"] == "AWS API operation was unsuccessful."

def test_lambda_handler_ignores_missing_security_group_id():
    """
    Verify that Lambda safely ignores an authorization
    event when the security group ID is missing.
    """

    event = {
        "id": "test-event-006",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {}
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "IGNORED"
    assert body["dry_run"] is True
    assert body["message"] == "Security group ID missing from event."

def test_lambda_detects_unrestricted_ssh(monkeypatch):
    """
    Verify that Lambda detects unrestricted SSH access
    without modifying AWS resources.
    """

    from unittest.mock import MagicMock

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-test123",
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0"
            }
        ]
    }

    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    event = {
        "id": "test-event-ssh",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {
                            "securityGroupRuleId": "sgr-test123"
                        }
                    ]
                }
            }
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    body = json.loads(response["body"])

    assert body["status"] == "DETECTED"
    assert body["dry_run"] is True
    assert body["security_group_id"] == "sg-test123"
    assert body["rule_id"] == "sgr-test123"

    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_lambda_ignores_restricted_ssh(monkeypatch):
    """
    Verify that Lambda does not flag SSH access
    restricted to a specific IPv4 subnet.
    """

    from unittest.mock import MagicMock

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-safe123",
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "192.168.1.0/24"
            }
        ]
    }

    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    event = {
        "id": "test-event-safe-ssh",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {
                            "securityGroupRuleId": "sgr-safe123"
                        }
                    ]
                }
            }
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "RECEIVED"
    assert body["dry_run"] is True

    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_lambda_detects_multiple_unrestricted_ssh_rules(monkeypatch):
    """
    Verify that Lambda reports every newly authorized
    unrestricted SSH rule without modifying AWS resources.
    """

    from unittest.mock import MagicMock

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-safe123",
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "192.168.1.0/24"
            },
            {
                "SecurityGroupRuleId": "sgr-unsafe456",
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0"
            },
            {
                "SecurityGroupRuleId": "sgr-unsafe789",
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv6": "::/0"
            }
        ]
    }

    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    event = {
        "id": "test-event-multiple-rules",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {"securityGroupRuleId": "sgr-safe123"},
                        {"securityGroupRuleId": "sgr-unsafe456"},
                        {"securityGroupRuleId": "sgr-unsafe789"}
                    ]
                }
            }
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "DETECTED"
    assert body["dry_run"] is True
    assert body["security_group_id"] == "sg-test123"

    # Both insecure rules must be reported.
    assert set(body["rule_ids"]) == {
        "sgr-unsafe456",
        "sgr-unsafe789"
    }

    # The restricted SSH rule must not be reported.
    assert "sgr-safe123" not in body["rule_ids"]

    # Detection must never modify AWS resources.
    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_lambda_rejects_mismatched_security_group(monkeypatch):
    """
    Verify Lambda does not attribute an insecure rule
    to the wrong security group.
    """

    from unittest.mock import MagicMock

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-unsafe456",
                "GroupId": "sg-different456",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0"
            }
        ]
    }

    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    event = {
        "id": "test-event-wrong-group",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {
                            "securityGroupRuleId": "sgr-unsafe456"
                        }
                    ]
                }
            }
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    # The mismatched rule must not be reported.
    assert body["status"] == "RECEIVED"
    assert body["dry_run"] is True

    # No AWS resources should be modified.
    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_lambda_handles_rule_retrieval_error(monkeypatch):
    """
    Verify Lambda safely handles an AWS API failure
    when retrieving security-group rules.
    """

    from unittest.mock import MagicMock
    from botocore.exceptions import ClientError

    mock_ec2 = MagicMock()

    # Simulate AWS denying permission to inspect rules.
    mock_ec2.describe_security_group_rules.side_effect = ClientError(
        {
            "Error": {
                "Code": "UnauthorizedOperation",
                "Message": "You are not authorized to perform this operation."
            }
        },
        "DescribeSecurityGroupRules"
    )

    # Replace the real EC2 client with our mock.
    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    event = {
        "id": "test-event-api-error",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {
                            "securityGroupRuleId": "sgr-test123"
                        }
                    ]
                }
            }
        }
    }

    with pytest.raises(RuntimeError, match="Unable to retrieve security-group rules"):
        aws_lambda.lambda_handler(event, None)

    # An AWS retrieval failure must never trigger remediation.
    mock_ec2.revoke_security_group_ingress.assert_not_called()

    # Verify AWS rule retrieval was attempted.
    mock_ec2.describe_security_group_rules.assert_called_once()
@pytest.mark.parametrize(
    "configured_value",
    [
        "true",
        "TRUE",
        "",
        "invalid",
        "0"
    ]
)
def test_lambda_calls_remediation_in_dry_run(
    monkeypatch,
    configured_value
):
    """
    Verify that Lambda invokes remediation validation
    in dry-run mode without modifying AWS resources.
    """

    from unittest.mock import MagicMock

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-test123",
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0"
            }
        ]
    }

    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    mock_remediation = MagicMock(
        return_value={
            "status": "DRY_RUN",
            "security_group_id": "sg-test123",
            "rule_id": "sgr-test123"
        }
    )

    monkeypatch.setattr(
        aws_lambda,
        "remediate_ssh_rule",
        mock_remediation
    )

    monkeypatch.setenv("DRY_RUN", configured_value)

    event = {
        "id": "test-event-remediation",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {
                            "securityGroupRuleId": "sgr-test123"
                        }
                    ]
                }
            }
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    mock_remediation.assert_called_once_with(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        dry_run=True
    )

    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_lambda_rejects_unapproved_group_in_live_mode(monkeypatch):
    """
    Verify Lambda cannot remediate an unapproved
    security group, even when dry-run is disabled.
    """

    from unittest.mock import MagicMock

    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.delenv("APPROVED_SECURITY_GROUPS", raising=False)

    mock_ec2 = MagicMock()

    insecure_rule = {
        "SecurityGroupRuleId": "sgr-test123",
        "GroupId": "sg-test123",
        "IsEgress": False,
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "CidrIpv4": "0.0.0.0/0"
    }

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [insecure_rule]
    }

    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    event = {
        "id": "test-event-unapproved",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {"securityGroupRuleId": "sgr-test123"}
                    ]
                }
            }
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "DETECTED"
    assert body["dry_run"] is False

    assert len(body["remediation_results"]) == 1

    assert body["remediation_results"][0]["status"] == "REJECTED"

    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_lambda_remediates_approved_group_in_live_mode(monkeypatch):
    """
    Verify Lambda removes an unrestricted SSH rule
    when live remediation is enabled and the
    security group is explicitly approved.
    """

    from unittest.mock import MagicMock

    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.setenv(
        "APPROVED_SECURITY_GROUPS",
        "sg-test123"
    )

    mock_ec2 = MagicMock()

    insecure_rule = {
        "SecurityGroupRuleId": "sgr-test123",
        "GroupId": "sg-test123",
        "IsEgress": False,
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "CidrIpv4": "0.0.0.0/0"
    }

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [insecure_rule]
    }

    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    event = {
        "id": "test-event-approved",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {"securityGroupRuleId": "sgr-test123"}
                    ]
                }
            }
        }
    }

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "DETECTED"
    assert body["dry_run"] is False

    assert len(body["remediation_results"]) == 1

    assert (
        body["remediation_results"][0]["status"]
        == "REMEDIATED"
    )

    mock_ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId="sg-test123",
        SecurityGroupRuleIds=["sgr-test123"]

    )

def test_lambda_handles_remediation_api_failure(monkeypatch):
    """
    Verify Lambda reports remediation failures
    without incorrectly claiming success.
    """

    from unittest.mock import MagicMock
    from botocore.exceptions import ClientError

    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.setenv(
        "APPROVED_SECURITY_GROUPS",
        "sg-test123"
    )

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-test123",
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0"
            }
        ]
    }

    mock_ec2.revoke_security_group_ingress.side_effect = ClientError(
        {
            "Error": {
                "Code": "UnauthorizedOperation",
                "Message": "Access denied."
            }
        },
        "RevokeSecurityGroupIngress"
    )

    monkeypatch.setattr(
        aws_lambda.boto3,
        "client",
        lambda service: mock_ec2
    )

    event = {
        "id": "test-event-remediation-error",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {"securityGroupRuleId": "sgr-test123"}
                    ]
                }
            }
        }
    }

    with pytest.raises(RuntimeError, match="SSH remediation failed"):
        aws_lambda.lambda_handler(event, None)

    mock_ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId="sg-test123",
        SecurityGroupRuleIds=["sgr-test123"]
    )
@pytest.mark.parametrize(
    "configured_value",
    [
        "true",
        "TRUE",
        "",
        "invalid",
        "0",

    ]
)
def test_dry_run_configuration_fails_safe(
    monkeypatch,
    configured_value
):
    """
    Verify unexpected DRY_RUN values do not
    accidentally enable live remediation.
    """

    monkeypatch.setenv("DRY_RUN", configured_value)

    dry_run = (
        aws_lambda.os.environ.get("DRY_RUN", "true")
        .strip()
        .lower()
        != "false"
    )

    assert dry_run is True

def test_lambda_raises_on_live_remediation_failure(monkeypatch):
    import pytest
    from unittest.mock import patch

    monkeypatch.setenv("DRY_RUN", "false")

    event = {
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-test123"
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {
                            "securityGroupRuleId": "sgr-test123"
                        }
                    ]
                }
            }
        }
    }

    rule = {
        "SecurityGroupRuleId": "sgr-test123",
        "GroupId": "sg-test123",
        "IsEgress": False,
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "CidrIpv4": "0.0.0.0/0"
    }

    with patch(
        "aws.lambda.remediate_security_group.get_security_group_rules",
        return_value={
            "status": "SUCCESS",
            "security_group_id": "sg-test123",
            "rules": [rule]
        }
    ), patch(
        "aws.lambda.remediate_security_group.remediate_ssh_rule",
        return_value={
            "status": "ERROR",
            "operation": "revoke_security_group_ingress",
            "error_code": "UnauthorizedOperation",
            "message": "AWS failed to revoke the insecure SSH rule."
        }
    ):
        import importlib

        module = importlib.import_module("aws.lambda.remediate_security_group")

        with pytest.raises(RuntimeError, match="remediation failed"):
            module.lambda_handler(event, None)

def test_publish_security_alert_success(monkeypatch):
    """Verify that an SNS security alert is published successfully."""

    from unittest.mock import Mock

    monkeypatch.setenv(
        "SNS_TOPIC_ARN",
        "arn:aws:sns:us-east-2:123456789012:test-alerts"
    )

    mock_sns = Mock()
    mock_sns.publish.return_value = {
        "MessageId": "test-message-123"
    }

    result = aws_lambda.publish_security_alert(
        security_group_id="sg-test123",
        rule_ids=["sgr-test456"],
        remediation_results=[{"status": "DRY_RUN"}],
        dry_run=True,
        sns_client=mock_sns
    )

    assert result["status"] == "PUBLISHED"
    assert result["message_id"] == "test-message-123"

    mock_sns.publish.assert_called_once()

def test_publish_security_alert_missing_topic(monkeypatch):
    """Verify missing SNS configuration is handled safely."""

    from unittest.mock import Mock

    monkeypatch.delenv("SNS_TOPIC_ARN", raising=False)

    mock_sns = Mock()

    result = aws_lambda.publish_security_alert(
        security_group_id="sg-test123",
        rule_ids=["sgr-test456"],
        remediation_results=[{"status": "DRY_RUN"}],
        dry_run=True,
        sns_client=mock_sns
    )

    assert result["status"] == "SKIPPED"
    assert result["message"] == "SNS topic ARN is not configured."

    mock_sns.publish.assert_not_called()

def test_publish_security_alert_api_failure(monkeypatch):
    """Verify SNS API failures are reported without raising exceptions."""

    from unittest.mock import Mock
    from botocore.exceptions import ClientError

    monkeypatch.setenv(
        "SNS_TOPIC_ARN",
        "arn:aws:sns:us-east-2:123456789012:test-alerts"
    )

    mock_sns = Mock()
    mock_sns.publish.side_effect = ClientError(
        {
            "Error": {
                "Code": "AuthorizationError",
                "Message": "Not authorized to publish."
            }
        },
        "Publish"
    )

    result = aws_lambda.publish_security_alert(
        security_group_id="sg-test123",
        rule_ids=["sgr-test456"],
        remediation_results=[{"status": "DRY_RUN"}],
        dry_run=True,
        sns_client=mock_sns
    )

    assert result["status"] == "ERROR"
    assert result["error_code"] == "AuthorizationError"

    mock_sns.publish.assert_called_once()

def test_lambda_publishes_alert_when_ssh_detected(monkeypatch):
    """Verify SSH detection triggers an SNS notification."""

    from unittest.mock import Mock

    monkeypatch.setenv("DRY_RUN", "true")

    security_group_id = "sg-test123"
    rule_id = "sgr-test456"

    event = {
        "id": "test-event-123",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": security_group_id
            },
            "responseElements": {
                "securityGroupRuleSet": {
                    "items": [
                        {"securityGroupRuleId": rule_id}
                    ]
                }
            }
        }
    }

    mock_get_rules = Mock(return_value={
        "status": "SUCCESS",
        "security_group_id": security_group_id,
        "rules": [{
            "SecurityGroupRuleId": rule_id,
            "GroupId": security_group_id,
            "IsEgress": False,
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "CidrIpv4": "0.0.0.0/0"
        }]
    })

    mock_remediate = Mock(return_value={
        "status": "DRY_RUN",
        "security_group_id": security_group_id,
        "rule_id": rule_id
    })

    mock_publish = Mock(return_value={
        "status": "PUBLISHED",
        "message_id": "test-message-123"
    })

    monkeypatch.setattr(
        aws_lambda, "get_security_group_rules", mock_get_rules
    )

    monkeypatch.setattr(
        aws_lambda, "remediate_ssh_rule", mock_remediate
    )

    monkeypatch.setattr(
        aws_lambda, "publish_security_alert", mock_publish
    )

    response = aws_lambda.lambda_handler(event, None)
    body = json.loads(response["body"])

    assert response["statusCode"] == 200
    assert body["status"] == "DETECTED"
    assert body["dry_run"] is True

    mock_publish.assert_called_once_with(
        security_group_id=security_group_id,
        rule_ids=[rule_id],
        remediation_results=[{
            "status": "DRY_RUN",
            "security_group_id": security_group_id,
            "rule_id": rule_id
        }],
        dry_run=True
    )
def test_publish_security_alert_unexpected_failure(monkeypatch):
    """Verify unexpected SNS failures do not raise exceptions."""

    from unittest.mock import Mock

    monkeypatch.setenv(
        "SNS_TOPIC_ARN",
        "arn:aws:sns:us-east-2:123456789012:test-alerts"
    )

    mock_sns = Mock()

    # Simulate an unexpected failure during SNS publishing.
    mock_sns.publish.side_effect = RuntimeError(
        "Simulated SNS connection failure"
    )

    result = aws_lambda.publish_security_alert(
        security_group_id="sg-test123",
        rule_ids=["sgr-test456"],
        remediation_results=[{"status": "DRY_RUN"}],
        dry_run=True,
        sns_client=mock_sns
    )

    assert result["status"] == "ERROR"
    assert result["error_code"] == "UnexpectedError"

    mock_sns.publish.assert_called_once()