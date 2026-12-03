import importlib.util
from pathlib import Path


MODULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "azure"
    / "functions"
    / "azure_remediation.py"
)

spec = importlib.util.spec_from_file_location(
    "azure_remediation",
    MODULE_PATH
)

azure_remediation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(azure_remediation)


def test_detects_unrestricted_inbound_ssh():
    rule = {
        "name": "Allow-SSH-Internet",
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "sourceAddressPrefix": "0.0.0.0/0",
        "destinationPortRange": "22",
        "priority": 100,
    }

    assert azure_remediation.is_unrestricted_ssh_rule(rule) is True

import pytest


@pytest.mark.parametrize(
    "rule",
    [
        # SSH allowed only from a private subnet
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "192.168.1.0/24",
            "destinationPortRange": "22",
        },

        # HTTPS allowed from anywhere
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "0.0.0.0/0",
            "destinationPortRange": "443",
        },

        # Outbound SSH
        {
            "direction": "Outbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "0.0.0.0/0",
            "destinationPortRange": "22",
        },

        # Explicitly denied SSH
        {
            "direction": "Inbound",
            "access": "Deny",
            "protocol": "Tcp",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "22",
        },

        # UDP traffic on port 22
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Udp",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "22",
        },
    ],
)
def test_safe_rules_are_not_flagged(rule):
    assert azure_remediation.is_unrestricted_ssh_rule(rule) is False

@pytest.mark.parametrize(
    "rule",
    [
        # Wildcard source and protocol
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "*",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "22",
        },

        # SSH included in a destination port range
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "0.0.0.0/0",
            "destinationPortRange": "20-25",
        },

        # Multiple destination ports
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "0.0.0.0/0",
            "destinationPortRanges": ["80", "443", "22"],
        },

        # Multiple source addresses
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefixes": [
                "10.0.0.0/8",
                "0.0.0.0/0",
            ],
            "destinationPortRange": "22",
        },

        # Wildcard destination port
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "*",
        },
    ],
)
def test_detects_complex_unrestricted_ssh_rules(rule):
    assert azure_remediation.is_unrestricted_ssh_rule(rule) is True

@pytest.mark.parametrize(
    "rule",
    [
        # Empty rule
        {},

        # Missing direction
        {
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "22",
        },

        # Missing access
        {
            "direction": "Inbound",
            "protocol": "Tcp",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "22",
        },

        # Missing protocol
        {
            "direction": "Inbound",
            "access": "Allow",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "22",
        },

        # Missing source
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "destinationPortRange": "22",
        },

        # Missing destination port
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "*",
        },

        # Invalid destination port range
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "invalid-range",
        },

        # Reversed destination port range
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "100-20",
        },
    ],
)
def test_malformed_rules_are_not_flagged(rule):
    assert azure_remediation.is_unrestricted_ssh_rule(rule) is False

@pytest.mark.parametrize(
    "rule, expected",
    [
        (
            {
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Tcp",
                "sourceAddressPrefix": "0.0.0.0/0",
                "destinationPortRange": "22",
            },
            "UNSAFE",
        ),
        (
            {
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Tcp",
                "sourceAddressPrefix": "10.0.0.0/8",
                "destinationPortRange": "22",
            },
            "NOT_MATCHED",
        ),
        (
            {
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Tcp",
                "sourceAddressPrefix": "*",
                "destinationPortRange": "invalid-range",
            },
            "INVALID",
        ),
        (
            {},
            "INVALID",
        ),
    ],
)
def test_classify_ssh_rule(rule, expected):
    assert azure_remediation.classify_ssh_rule(rule) == expected

@pytest.mark.parametrize(
    "rule",
    [
        # Contradictory source fields
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "0.0.0.0/0",
            "sourceAddressPrefixes": ["10.0.0.0/8"],
            "destinationPortRange": "22",
        },

        # Contradictory destination port fields
        {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": "*",
            "destinationPortRange": "22",
            "destinationPortRanges": ["443"],
        },
    ],
)
def test_rejects_conflicting_rule_fields(rule):
    assert azure_remediation.classify_ssh_rule(rule) == "INVALID"

def test_accepts_normal_azure_cli_rule_format():
    """
    Azure CLI includes empty plural fields alongside
    populated singular fields.
    """

    rule = {
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "sourceAddressPrefix": "0.0.0.0/0",
        "sourceAddressPrefixes": [],
        "destinationPortRange": "22",
        "destinationPortRanges": [],
    }

    assert azure_remediation.classify_ssh_rule(rule) == "UNSAFE"

@pytest.mark.parametrize(
    "source",
    [
        "999.999.999.999/99",
        "192.168.1.0/33",
        "10.0.0.999",
        "192.168.1.0/not-a-prefix",
    ],
)
def test_rejects_invalid_ipv4_sources(source):
    rule = {
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "sourceAddressPrefix": source,
        "destinationPortRange": "22",
    }

    assert azure_remediation.classify_ssh_rule(rule) == "INVALID"

def test_internet_service_tag_not_equivalent_to_ipv4_anywhere():
    """
    Azure's Internet service tag is not identical
    to the IPv4 CIDR range 0.0.0.0/0.
    """

    rule = {
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "sourceAddressPrefix": "Internet",
        "destinationPortRange": "22",
    }

    assert azure_remediation.classify_ssh_rule(rule) == "NOT_MATCHED"

@pytest.mark.parametrize(
    "rule_id, expected",
    [
        (
            "/subscriptions/test/resourceGroups/rg/providers/"
            "Microsoft.Network/networkSecurityGroups/test-nsg/"
            "securityRules/AllowSSH",
            True,
        ),
        (
            "/subscriptions/test/resourceGroups/rg/providers/"
            "Microsoft.Network/networkSecurityGroups/test-nsg/"
            "defaultSecurityRules/AllowVnetInBound",
            False,
        ),
        (
            "",
            False,
        ),
        (
            None,
            False,
        ),
        (
            "/subscriptions/test/resourceGroups/rg/providers/"
            "Microsoft.Network/networkSecurityGroups/test-nsg",
            False,
        ),
    ],
)
def test_identifies_custom_nsg_rules(rule_id, expected):
    assert azure_remediation.is_custom_nsg_rule(rule_id) is expected

@pytest.mark.parametrize(
    "rule_id, expected",
    [
        (
            "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "multi-cloud-security-test-nsg/securityRules/AllowSSH",
            True,
        ),
        (
            "/subscriptions/test/resourceGroups/other-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "multi-cloud-security-test-nsg/securityRules/AllowSSH",
            False,
        ),
        (
            "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "other-nsg/securityRules/AllowSSH",
            False,
        ),
        (
            "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "multi-cloud-security-test-nsg/defaultSecurityRules/AllowVnetInBound",
            False,
        ),
        (
            "",
            False,
        ),
    ],
)
def test_rule_belongs_to_authorized_nsg(rule_id, expected):
    assert azure_remediation.is_authorized_nsg_rule(
        rule_id,
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
    ) is expected

def test_azure_remediation_defaults_to_dry_run():
    """
    Remediation must never modify Azure resources
    unless explicitly authorized.
    """

    result = azure_remediation.remediate_ssh_rule(
        rule_id=(
            "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "multi-cloud-security-test-nsg/securityRules/AllowSSH"
        ),
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
    )

    assert result["status"] == "DRY_RUN"

@pytest.mark.parametrize(
    "rule_id",
    [
        # Different NSG
        (
            "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "other-nsg/securityRules/AllowSSH"
        ),

        # Different resource group
        (
            "/subscriptions/test/resourceGroups/other-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "multi-cloud-security-test-nsg/securityRules/AllowSSH"
        ),

        # Azure-managed default rule
        (
            "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "multi-cloud-security-test-nsg/"
            "defaultSecurityRules/AllowVnetInBound"
        ),
    ],
)
def test_azure_remediation_rejects_unauthorized_rules(rule_id):
    result = azure_remediation.remediate_ssh_rule(
        rule_id=rule_id,
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
        dry_run=False,
    )

    assert result["status"] == "UNAUTHORIZED"

def test_azure_remediation_inspects_rule_before_action():
    """
    Remediation must inspect the current Azure NSG rule
    before deciding whether any action is appropriate.
    """

    from unittest.mock import Mock

    mock_client = Mock()

    mock_rule = {
        "name": "AllowSSH",
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "sourceAddressPrefix": "0.0.0.0/0",
        "destinationPortRange": "22",
    }

    mock_client.security_rules.get.return_value = mock_rule

    result = azure_remediation.remediate_ssh_rule(
        rule_id=(
            "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
            "providers/Microsoft.Network/networkSecurityGroups/"
            "multi-cloud-security-test-nsg/securityRules/AllowSSH"
        ),
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
        azure_client=mock_client,
    )

    mock_client.security_rules.get.assert_called_once_with(
        "multi-cloud-security-rg",
        "multi-cloud-security-test-nsg",
        "AllowSSH",
    )

    assert result["status"] == "DRY_RUN"

def test_normalizes_azure_sdk_rule():
    """
    Azure SDK model attributes should be converted
    into the dictionary format expected by our classifier.
    """

    from types import SimpleNamespace

    sdk_rule = SimpleNamespace(
        name="AllowSSH",
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix="0.0.0.0/0",
        source_address_prefixes=[],
        destination_port_range="22",
        destination_port_ranges=[],
    )

    normalized = azure_remediation.normalize_azure_rule(sdk_rule)

    assert normalized == {
        "name": "AllowSSH",
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "sourceAddressPrefix": "0.0.0.0/0",
        "sourceAddressPrefixes": [],
        "destinationPortRange": "22",
        "destinationPortRanges": [],
    }

    assert azure_remediation.classify_ssh_rule(normalized) == "UNSAFE"

def test_azure_remediation_classifies_retrieved_rule():
    """
    Remediation must classify the actual retrieved rule
    before considering any security changes.
    """

    from types import SimpleNamespace
    from unittest.mock import Mock

    mock_client = Mock()

    mock_client.security_rules.get.return_value = SimpleNamespace(
        name="AllowSSH",
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix="0.0.0.0/0",
        source_address_prefixes=[],
        destination_port_range="22",
        destination_port_ranges=[],
    )

    rule_id = (
        "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
        "providers/Microsoft.Network/networkSecurityGroups/"
        "multi-cloud-security-test-nsg/securityRules/AllowSSH"
    )

    result = azure_remediation.remediate_ssh_rule(
        rule_id=rule_id,
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
        azure_client=mock_client,
    )

    assert result["status"] == "DRY_RUN"
    assert result["classification"] == "UNSAFE"

    mock_client.security_rules.get.assert_called_once_with(
        "multi-cloud-security-rg",
        "multi-cloud-security-test-nsg",
        "AllowSSH",
    )

    mock_client.security_rules.begin_delete.assert_not_called()

@pytest.mark.parametrize(
    "source, expected",
    [
        ("10.0.0.0/8", "NOT_MATCHED"),
        ("999.999.999.999/99", "INVALID"),
    ],
)
def test_azure_remediation_classifies_non_unsafe_rules(source, expected):
    """
    Retrieved rules that are safe or invalid must not
    be classified as unrestricted SSH.
    """

    from types import SimpleNamespace
    from unittest.mock import Mock

    mock_client = Mock()

    rule_id = (
        "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
        "providers/Microsoft.Network/networkSecurityGroups/"
        "multi-cloud-security-test-nsg/securityRules/AllowSSH"
    )

    mock_client.security_rules.get.return_value = SimpleNamespace(
        id=rule_id,
        name="AllowSSH",
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix=source,
        source_address_prefixes=[],
        destination_port_range="22",
        destination_port_ranges=[],
    )



    result = azure_remediation.remediate_ssh_rule(
        rule_id=rule_id,
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
        azure_client=mock_client,
        dry_run=False,
    )

    assert result["status"] == "SKIPPED"
    assert result["classification"] == expected
    mock_client.security_rules.begin_delete.assert_not_called()
    assert result["classification"] == expected

    mock_client.security_rules.begin_delete.assert_not_called()

def test_azure_remediation_rejects_mismatched_rule_id():
    """
    A retrieved Azure rule must not be trusted when its
    resource ID differs from the requested resource ID.
    """

    from types import SimpleNamespace
    from unittest.mock import Mock

    mock_client = Mock()

    requested_rule_id = (
        "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
        "providers/Microsoft.Network/networkSecurityGroups/"
        "multi-cloud-security-test-nsg/securityRules/AllowSSH"
    )

    returned_rule_id = (
        "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
        "providers/Microsoft.Network/networkSecurityGroups/"
        "multi-cloud-security-test-nsg/securityRules/DifferentRule"
    )

    mock_client.security_rules.get.return_value = SimpleNamespace(
        id=returned_rule_id,
        name="DifferentRule",
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix="0.0.0.0/0",
        source_address_prefixes=[],
        destination_port_range="22",
        destination_port_ranges=[],
    )

    result = azure_remediation.remediate_ssh_rule(
        rule_id=requested_rule_id,
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
        azure_client=mock_client,
        dry_run=False,
    )

    assert result["status"] == "IDENTITY_MISMATCH"

    mock_client.security_rules.get.assert_called_once_with(
        "multi-cloud-security-rg",
        "multi-cloud-security-test-nsg",
        "AllowSSH",
    )

    mock_client.security_rules.begin_delete.assert_not_called()

def test_azure_remediation_rejects_missing_rule_id():
    """
    A retrieved rule without a resource ID must not
    be eligible for live remediation.
    """

    from types import SimpleNamespace
    from unittest.mock import Mock

    mock_client = Mock()

    mock_client.security_rules.get.return_value = SimpleNamespace(
        name="AllowSSH",
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix="0.0.0.0/0",
        source_address_prefixes=[],
        destination_port_range="22",
        destination_port_ranges=[],
    )

    rule_id = (
        "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
        "providers/Microsoft.Network/networkSecurityGroups/"
        "multi-cloud-security-test-nsg/securityRules/AllowSSH"
    )

    result = azure_remediation.remediate_ssh_rule(
        rule_id=rule_id,
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
        azure_client=mock_client,
        dry_run=False,
    )

    assert result["status"] == "IDENTITY_UNVERIFIED"

    mock_client.security_rules.begin_delete.assert_not_called()

def test_azure_remediation_accepts_case_insensitive_rule_id():
    """
    Azure resource ID comparisons should be case-insensitive.
    """

    from types import SimpleNamespace
    from unittest.mock import Mock

    mock_client = Mock()

    requested_rule_id = (
        "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
        "providers/Microsoft.Network/networkSecurityGroups/"
        "multi-cloud-security-test-nsg/securityRules/AllowSSH"
    )

    returned_rule_id = requested_rule_id.upper()

    mock_client.security_rules.get.return_value = SimpleNamespace(
        id=returned_rule_id,
        name="AllowSSH",
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix="0.0.0.0/0",
        source_address_prefixes=[],
        destination_port_range="22",
        destination_port_ranges=[],
    )

    result = azure_remediation.remediate_ssh_rule(
        rule_id=requested_rule_id,
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
        azure_client=mock_client,
        dry_run=False,
    )

    assert result["status"] == "REMEDIATED"
    mock_client.security_rules.begin_delete.assert_called_once_with(
        "multi-cloud-security-rg",
        "multi-cloud-security-test-nsg",
        "AllowSSH",
    )
    assert result["classification"] == "UNSAFE"

@pytest.mark.parametrize(
    "returned_id",
    [
        "",
        "not-an-azure-resource-id",
        12345,
        [],
        {},
    ],
)
def test_azure_remediation_rejects_malformed_returned_ids(returned_id):
    """
    Malformed Azure resource IDs must never authorize remediation.
    """

    from types import SimpleNamespace
    from unittest.mock import Mock

    mock_client = Mock()

    requested_rule_id = (
        "/subscriptions/test/resourceGroups/multi-cloud-security-rg/"
        "providers/Microsoft.Network/networkSecurityGroups/"
        "multi-cloud-security-test-nsg/securityRules/AllowSSH"
    )

    mock_client.security_rules.get.return_value = SimpleNamespace(
        id=returned_id,
        name="AllowSSH",
        direction="Inbound",
        access="Allow",
        protocol="Tcp",
        source_address_prefix="0.0.0.0/0",
        source_address_prefixes=[],
        destination_port_range="22",
        destination_port_ranges=[],
    )

    result = azure_remediation.remediate_ssh_rule(
        rule_id=requested_rule_id,
        resource_group="multi-cloud-security-rg",
        nsg_name="multi-cloud-security-test-nsg",
        subscription_id="test",
        azure_client=mock_client,
        dry_run=False,
    )

    assert result["status"] == "IDENTITY_MISMATCH"

    mock_client.security_rules.begin_delete.assert_not_called()

@pytest.mark.parametrize(
    "source, expected",
    [
        ("::/0", "UNSAFE"),
        ("0:0:0:0:0:0:0:0/0", "UNSAFE"),
        ("0000:0000:0000:0000:0000:0000:0000:0000/0", "UNSAFE"),
        ("0:0:0:0:0:0:0:1/128", "NOT_MATCHED"),
        ("2001:db8::/32", "NOT_MATCHED"),
        ("fd00::/8", "NOT_MATCHED"),
        ("::1", "NOT_MATCHED"),
        ("::/129", "INVALID"),
        ("2001:db8::xyz", "INVALID"),
    ],
)
def test_ipv6_source_classification(source, expected):
    """
    Detect unrestricted IPv6 SSH while distinguishing
    restricted IPv6 sources from malformed addresses.
    """

    rule = {
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "sourceAddressPrefix": source,
        "destinationPortRange": "22",
    }

    assert azure_remediation.classify_ssh_rule(rule) == expected