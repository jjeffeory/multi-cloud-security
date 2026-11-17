import importlib.util
from pathlib import Path
from unittest.mock import MagicMock
from botocore.exceptions import ClientError

import pytest


# ---------------------------------------------------------
# Import our AWS remediation module
# ---------------------------------------------------------

module_path = (
    Path(__file__).resolve().parents[1]
    / "aws"
    / "lambda"
    / "remediate_security_group.py"
)

spec = importlib.util.spec_from_file_location(
    "aws_security",
    module_path
)

aws_security = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aws_security)
remediate_ssh_rule = aws_security.remediate_ssh_rule

# ---------------------------------------------------------
# Test 1: Verify remediation defaults to dry-run mode
# ---------------------------------------------------------

def test_remediation_defaults_to_dry_run():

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

    result = aws_security.remediate_ssh_rule(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        ec2_client=mock_ec2
    )

    assert result["status"] == "DRY_RUN"
    assert result["security_group_id"] == "sg-test123"
    assert result["rule_id"] == "sgr-test123"

    # Confirm that no AWS deletion operation occurred.
    mock_ec2.revoke_security_group_ingress.assert_not_called()

    # Confirm that AWS rule inspection was requested.
    mock_ec2.describe_security_group_rules.assert_called_once_with(
        SecurityGroupRuleIds=["sgr-test123"]
    )


# ---------------------------------------------------------
# Tests 2-8: Validate individual security-group rules
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "rule, expected",
    [
        # Test 2: Unrestricted IPv4 SSH
        (
            {
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0",
            },
            True,
        ),

        # Test 3: Unrestricted IPv6 SSH
        (
            {
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv6": "::/0",
            },
            True,
        ),

        # Test 4: Restricted SSH
        (
            {
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "192.0.2.10/32",
            },
            False,
        ),

        # Test 5: Public HTTP
        (
            {
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "CidrIpv4": "0.0.0.0/0",
            },
            False,
        ),

        # Test 6: Outbound SSH
        (
            {
                "IsEgress": True,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0",
            },
            False,
        ),

        # Test 7: All protocols open inbound
        (
            {
                "IsEgress": False,
                "IpProtocol": "-1",
                "CidrIpv4": "0.0.0.0/0",
            },
            True,
        ),

        # Test 8: AWS EC2 Instance Connect prefix list
        (
            {
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "PrefixListId": "pl-example",
            },
            False,
        ),
    ],
)
def test_individual_rule_validation(rule, expected):

    result = aws_security.is_unrestricted_ssh_rule(rule)

    assert result == expected

@pytest.mark.parametrize(
        "rule",
        [
            # Authorized SSH from a specific IP
            {
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "192.0.2.10/32",
            },

            # Public HTTP traffic
            {
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "CidrIpv4": "0.0.0.0/0",
            },

            # Outbound SSH
            {
                "GroupId": "sg-test123",
                "IsEgress": True,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0",
            },

            # AWS EC2 Instance Connect prefix list
            {
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "PrefixListId": "pl-example",
            },
        ],
    )
def test_remediation_rejects_safe_rules(rule):
        mock_ec2 = MagicMock()

        mock_ec2.describe_security_group_rules.return_value = {
            "SecurityGroupRules": [rule]
        }

        result = aws_security.remediate_ssh_rule(
            security_group_id="sg-test123",
            rule_id="sgr-test123",
            dry_run=False,
            ec2_client=mock_ec2
        )

        assert result["status"] == "REJECTED"

        # Even with dry_run=False, safe rules must never be deleted.
        mock_ec2.revoke_security_group_ingress.assert_not_called()
def test_remediation_rejects_wrong_security_group():

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-test123",
                "GroupId": "sg-different",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0"
            }
        ]
    }

    result = aws_security.remediate_ssh_rule(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        dry_run=False,
        ec2_client=mock_ec2
    )

    assert result["status"] == "REJECTED"

    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_remediation_handles_missing_rule():

    mock_ec2 = MagicMock()

    # Simulate AWS returning no matching rules.
    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": []
    }

    result = aws_security.remediate_ssh_rule(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        dry_run=False,
        ec2_client=mock_ec2
    )

    assert result["status"] == "NOT_FOUND"

    # No deletion should occur.
    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_remediation_rejects_wrong_rule_id():

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-different",
                "GroupId": "sg-test123",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0"
            }
        ]
    }

    result = aws_security.remediate_ssh_rule(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        dry_run=False,
        ec2_client=mock_ec2
    )

    assert result["status"] == "REJECTED"

    mock_ec2.revoke_security_group_ingress.assert_not_called()

def test_remediation_removes_unrestricted_ssh(monkeypatch):

    monkeypatch.setenv(
        "APPROVED_SECURITY_GROUPS",
        "sg-test123"
    )

    mock_ec2 = MagicMock()

    # Simulate an insecure AWS security-group rule.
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

    result = aws_security.remediate_ssh_rule(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        dry_run=False,
        ec2_client=mock_ec2
    )

    assert result["status"] == "REMEDIATED"

    # Verify that the exact offending rule was targeted.
    mock_ec2.revoke_security_group_ingress.assert_called_once_with(
        GroupId="sg-test123",
        SecurityGroupRuleIds=["sgr-test123"]
    )

def test_approved_security_group(monkeypatch):

    monkeypatch.setenv(
        "APPROVED_SECURITY_GROUPS",
        "sg-test123,sg-test456"
    )

    assert aws_security.is_approved_security_group(
        "sg-test123"
    ) is True

    assert aws_security.is_approved_security_group(
        "sg-test456"
    ) is True


def test_unapproved_security_group(monkeypatch):

    monkeypatch.setenv(
        "APPROVED_SECURITY_GROUPS",
        "sg-test123"
    )

    assert aws_security.is_approved_security_group(
        "sg-unknown"
    ) is False


def test_empty_allowlist(monkeypatch):

    monkeypatch.delenv(
        "APPROVED_SECURITY_GROUPS",
        raising=False
    )

    assert aws_security.is_approved_security_group(
        "sg-test123"
    ) is False

def test_remediation_rejects_unapproved_group(monkeypatch):

    monkeypatch.delenv(
        "APPROVED_SECURITY_GROUPS",
        raising=False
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

    result = aws_security.remediate_ssh_rule(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        dry_run=False,
        ec2_client=mock_ec2
    )

    assert result["status"] == "REJECTED"
    assert result["message"] == (
        "Security group is not approved for remediation."
    )

    mock_ec2.revoke_security_group_ingress.assert_not_called()

from botocore.exceptions import ClientError


def test_remediation_handles_aws_api_error():

    mock_ec2 = MagicMock()

    # Simulate an AWS API failure during rule inspection.
    mock_ec2.describe_security_group_rules.side_effect = ClientError(
        {
            "Error": {
                "Code": "UnauthorizedOperation",
                "Message": "You are not authorized to perform this operation."
            }
        },
        "DescribeSecurityGroupRules"
    )

    result = aws_security.remediate_ssh_rule(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        dry_run=True,
        ec2_client=mock_ec2
    )

    assert result["status"] == "ERROR"
    assert result["error_code"] == "UnauthorizedOperation"

    mock_ec2.revoke_security_group_ingress.assert_not_called()


def test_remediation_handles_describe_api_error():
    from unittest.mock import Mock

    ec2_client = Mock()

    ec2_client.describe_security_group_rules.side_effect = ClientError(
        {
            "Error": {
                "Code": "UnauthorizedOperation",
                "Message": "You are not authorized to perform this operation."
            }
        },
        "DescribeSecurityGroupRules"
    )

    result = remediate_ssh_rule(
        security_group_id="sg-test123",
        rule_id="sgr-test123",
        dry_run=True,
        ec2_client=ec2_client
    )

    assert result["status"] == "ERROR"
    assert result["operation"] == "describe_security_group_rules"
    assert result["error_code"] == "UnauthorizedOperation"

    ec2_client.revoke_security_group_ingress.assert_not_called()

def test_remediation_handles_revoke_api_error(monkeypatch):
        from unittest.mock import Mock

        ec2_client = Mock()

        ec2_client.describe_security_group_rules.return_value = {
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

        # Approve this test security group without changing
        # the production allowlist.
        monkeypatch.setattr(
            aws_security,
            "is_approved_security_group",
            lambda group_id: group_id == "sg-test123"
        )

        ec2_client.revoke_security_group_ingress.side_effect = ClientError(
            {
                "Error": {
                    "Code": "UnauthorizedOperation",
                    "Message": "You are not authorized to perform this operation."
                }
            },
            "RevokeSecurityGroupIngress"
        )

        result = remediate_ssh_rule(
            security_group_id="sg-test123",
            rule_id="sgr-test123",
            dry_run=False,
            ec2_client=ec2_client
        )

        assert result["status"] == "ERROR"
        assert result["operation"] == "revoke_security_group_ingress"
        assert result["error_code"] == "UnauthorizedOperation"

        ec2_client.revoke_security_group_ingress.assert_called_once_with(
            GroupId="sg-test123",
            SecurityGroupRuleIds=["sgr-test123"]
        )
def test_get_security_group_rules_success():
    """
    Verify that security group rules can be retrieved
    without modifying AWS resources.
    """

    from unittest.mock import MagicMock

    mock_ec2 = MagicMock()

    mock_ec2.describe_security_group_rules.return_value = {
        "SecurityGroupRules": [
            {
                "SecurityGroupRuleId": "sgr-0123456789abcdef0",
                "GroupId": "sg-0123456789abcdef0",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0"
            }
        ]
    }

    result = aws_security.get_security_group_rules(
        security_group_id="sg-0123456789abcdef0",
        ec2_client=mock_ec2
    )

    assert result["status"] == "SUCCESS"
    assert result["security_group_id"] == "sg-0123456789abcdef0"
    assert len(result["rules"]) == 1

    assert (
        result["rules"][0]["SecurityGroupRuleId"]
        == "sgr-0123456789abcdef0"
    )

    mock_ec2.describe_security_group_rules.assert_called_once()
    mock_ec2.revoke_security_group_ingress.assert_not_called()