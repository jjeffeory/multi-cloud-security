import importlib.util
import json
from pathlib import Path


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

    response = aws_lambda.lambda_handler(event, None)

    assert response["statusCode"] == 200

    body = json.loads(response["body"])

    assert body["status"] == "ERROR"
    assert body["dry_run"] is True

    # An AWS retrieval failure must never trigger remediation.
    mock_ec2.revoke_security_group_ingress.assert_not_called()

    # Verify AWS rule retrieval was attempted.
    mock_ec2.describe_security_group_rules.assert_called_once()