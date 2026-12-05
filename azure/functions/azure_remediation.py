import ipaddress

def is_unrestricted_ssh_rule(rule):
    """
    Determine whether an Azure NSG rule permits unrestricted
    inbound SSH access.

    Returns True when the rule:
      - Allows inbound traffic
      - Includes TCP
      - Includes destination port 22
      - Permits traffic from any IPv4 or IPv6 address

    This function does not modify Azure resources.
    """

    if rule.get("direction", "").lower() != "inbound":
        return False

    if rule.get("access", "").lower() != "allow":
        return False

    protocol = rule.get("protocol", "").lower()

    if protocol not in ("tcp", "*"):
        return False

    # Check destination ports.
    ports = rule.get("destinationPortRanges") or [
        rule.get("destinationPortRange", "")
    ]

    def includes_ssh(port):
        port = str(port).strip()

        if port == "*":
            return True

        if port.isdigit():
            return int(port) == 22

        if "-" in port:
            try:
                start, end = map(int, port.split("-", 1))
                return start <= 22 <= end
            except ValueError:
                return False

        return False

    if not any(includes_ssh(port) for port in ports):
        return False

    # Check source address ranges.
    sources = rule.get("sourceAddressPrefixes") or [
        rule.get("sourceAddressPrefix", "")
    ]

    def is_unrestricted_source(source):
        source = str(source).strip()

        if source == "*":
            return True

        try:
            network = ipaddress.ip_network(source, strict=False)
            return network.prefixlen == 0
        except ValueError:
            return False

    return any(
        is_unrestricted_source(source)
        for source in sources
    )
def is_valid_azure_source(source):
    """
    Validate an IPv4 or IPv6 address, CIDR range,
or recognized Azure NSG source token.

    This is a conservative allowlist, not an exhaustive
    Azure service-tag validator.
    """

    if not isinstance(source, str) or not source.strip():
        return False

    source = source.strip()

    allowed_tokens = {
        "*",
        "Internet",
        "VirtualNetwork",
        "AzureLoadBalancer",
    }

    if source.lower() in {
        token.lower() for token in allowed_tokens
    }:
        return True

    try:
        ipaddress.ip_network(source, strict=False)
        return True
    except ValueError:
        return False

def is_custom_nsg_rule(rule_id):
    """
    Determine whether an Azure resource ID identifies
    a custom NSG security rule.

    Returns True only for structurally valid custom
    security-rule resource paths.

    This function does not modify Azure resources.
    """

    if not isinstance(rule_id, str) or not rule_id.strip():
        return False

    parts = rule_id.strip("/").split("/")

    if len(parts) != 10:
        return False

    expected_segments = {
        0: "subscriptions",
        2: "resourceGroups",
        4: "providers",
        5: "Microsoft.Network",
        6: "networkSecurityGroups",
        8: "securityRules",
    }

    for index, expected in expected_segments.items():
        if parts[index].lower() != expected.lower():
            return False

    # Require nonempty identifiers.
    for index in (1, 3, 7, 9):
        if not parts[index].strip():
            return False

    return True

def is_authorized_nsg_rule(
    rule_id,
    resource_group,
    nsg_name,
    subscription_id,
):
    """
    Verify that a custom Azure NSG rule belongs to
    the explicitly authorized subscription, resource
    group, and network security group.

    This function does not modify Azure resources.
    """

    # Reject malformed or default-rule resource IDs.
    if not is_custom_nsg_rule(rule_id):
        return False

    # Require valid authorization parameters.
    parameters = (
        resource_group,
        nsg_name,
        subscription_id,
    )

    if any(
        not isinstance(value, str) or not value.strip()
        for value in parameters
    ):
        return False

    # Extract identifiers from the Azure resource ID.
    parts = rule_id.strip("/").split("/")

    actual_subscription = parts[1]
    actual_resource_group = parts[3]
    actual_nsg = parts[7]

    # Azure resource identifiers are case-insensitive.
    return (
        actual_subscription.casefold() == subscription_id.casefold()
        and actual_resource_group.casefold() == resource_group.casefold()
        and actual_nsg.casefold() == nsg_name.casefold()
    )
def normalize_azure_rule(rule):
    """
    Convert an Azure SDK security-rule object into
    the dictionary format used by our classifier.

    Supports SDK objects and dictionaries.
    Does not modify Azure resources.
    """

    field_mapping = {
        "name": "name",
        "direction": "direction",
        "access": "access",
        "protocol": "protocol",
        "sourceAddressPrefix": "source_address_prefix",
        "sourceAddressPrefixes": "source_address_prefixes",
        "destinationPortRange": "destination_port_range",
        "destinationPortRanges": "destination_port_ranges",
    }

    normalized = {}

    for json_field, sdk_field in field_mapping.items():

        if isinstance(rule, dict):
            if json_field in rule:
                normalized[json_field] = rule[json_field]

        else:
            if hasattr(rule, sdk_field):
                normalized[json_field] = getattr(rule, sdk_field)

    return normalized
def is_safe_to_delete_ssh_rule(rule):
    """
    Allow automatic deletion only for rules that
    exclusively permit unrestricted inbound TCP SSH.
    """

    if classify_ssh_rule(rule) != "UNSAFE":
        return False

    if rule.get("protocol", "").lower() != "tcp":
        return False

    # Accept exactly one destination port: TCP 22.
    singular_port = rule.get("destinationPortRange")
    plural_ports = rule.get("destinationPortRanges")

    if singular_port:
        return singular_port.strip() == "22" and not plural_ports

    return plural_ports == ["22"]

def remediate_ssh_rule(
    rule_id,
    resource_group,
    nsg_name,
    subscription_id,
    dry_run=True,
    azure_client=None,
):
    """
    Inspect and optionally remediate an Azure NSG rule.

    Dry-run is enabled by default. Active remediation
    requires an authorized resource, verified identity,
    and successful rule eligibility checks.
    """

    # Step 1: Verify authorization.
    if not is_authorized_nsg_rule(
        rule_id=rule_id,
        resource_group=resource_group,
        nsg_name=nsg_name,
        subscription_id=subscription_id,
    ):
        return {
            "status": "UNAUTHORIZED",
            "message": "Rule is outside the authorized NSG scope.",
        }

    # Step 2: Require a client for rule inspection.
    if azure_client is None:
        if dry_run:
            return {
                "status": "DRY_RUN",
                "rule_id": rule_id,
                "message": (
                    "No Azure client supplied. "
                    "Rule has not been inspected."
                ),
            }

        return {
            "status": "NOT_IMPLEMENTED",
            "rule_id": rule_id,
            "message": "Live remediation is not implemented.",
        }

    # Step 3: Extract the rule name from its resource ID.
    rule_name = rule_id.strip("/").split("/")[-1]

    # Step 4: Retrieve the rule from Azure.
    try:
        rule = azure_client.security_rules.get(
            resource_group,
            nsg_name,
            rule_name,
        )
    except Exception as error:
        return {
            "status": "ERROR",
            "rule_id": rule_id,
            "message": str(error),
        }

    # Step 5: Verify the identity of the retrieved rule.
    if isinstance(rule, dict):
        returned_rule_id = rule.get("id")
    else:
        returned_rule_id = getattr(rule, "id", None)

    # Reject missing identities when live remediation is requested.
    if returned_rule_id is None:
        if not dry_run:
            return {
                "status": "IDENTITY_UNVERIFIED",
                "rule_id": rule_id,
                "message": (
                    "Retrieved Azure rule has no resource ID. "
                    "Live remediation is prohibited."
                ),
            }

    # Reject mismatched or malformed resource IDs.
    else:
        if (
                not isinstance(returned_rule_id, str)
                or returned_rule_id.rstrip("/").casefold()
                != rule_id.rstrip("/").casefold()
        ):
            return {
                "status": "IDENTITY_MISMATCH",
                "rule_id": rule_id,
                "message": (
                    "Retrieved Azure rule ID does not match "
                    "the authorized resource ID. No changes made."
                ),
            }

    # Step 6: Normalize the retrieved Azure rule.
    normalized_rule = normalize_azure_rule(rule)

    # Step 7: Classify the rule.
    classification = classify_ssh_rule(normalized_rule)

    # Step 8: Determine whether deletion would be safe.
    eligible_for_deletion = is_safe_to_delete_ssh_rule(normalized_rule)

    # Step 9: Report the classification without modifying Azure.
    if dry_run:
        return {
            "status": "DRY_RUN",
            "rule_id": rule_id,
            "classification": classification,
            "eligible_for_deletion": eligible_for_deletion,
            "message": (
                "Rule inspected and classified. "
                "No changes made."
            ),
        }

    # Do not delete rules that fail our safety checks.
    if not eligible_for_deletion:
        return {
            "status": "SKIPPED",
            "rule_id": rule_id,
            "classification": classification,
            "message": "Rule is not eligible for automatic deletion.",
        }

    # Delete only the verified, eligible NSG rule.
    try:
        operation = azure_client.security_rules.begin_delete(
            resource_group,
            nsg_name,
            rule_name,
        )
        operation.result()

    except Exception as error:
        return {
            "status": "ERROR",
            "rule_id": rule_id,
            "message": str(error),
        }

    return {
        "status": "REMEDIATED",
        "rule_id": rule_id,
        "classification": classification,
        "message": "Insecure SSH rule deleted successfully.",
    }


def classify_ssh_rule(rule):
    """
    Classify an Azure NSG rule.

    Returns:
        UNSAFE: Unrestricted inbound SSH detected.
        NOT_MATCHED: Valid rule does not match detection criteria.
        INVALID: Rule cannot be evaluated reliably.

    This function does not modify Azure resources.
    """

    if not isinstance(rule, dict):
        return "INVALID"

    required_fields = [
        "direction",
        "access",
        "protocol",
    ]

    for field in required_fields:
        if not isinstance(rule.get(field), str):
            return "INVALID"

    if rule["direction"].lower() not in ("inbound", "outbound"):
        return "INVALID"

    if rule["access"].lower() not in ("allow", "deny"):
        return "INVALID"

    if rule["protocol"].lower() not in ("tcp", "udp", "*", "icmp"):
        return "INVALID"
    # Reject ambiguous source address definitions.
    singular_source = rule.get("sourceAddressPrefix")
    plural_sources = rule.get("sourceAddressPrefixes")

    # Reject only when both source representations contain values.

    if singular_source and plural_sources:
        return "INVALID"

    # Reject ambiguous destination port definitions.
    singular_port = rule.get("destinationPortRange")
    plural_ports = rule.get("destinationPortRanges")

    # Reject only when both destination port representations contain values.

    if singular_port and plural_ports:
        return "INVALID"

    # Validate source address fields.
    sources = rule.get("sourceAddressPrefixes")

    if not sources:
        sources = [rule.get("sourceAddressPrefix")]

    if not isinstance(sources, list):
        return "INVALID"

    if not sources or any(
            not is_valid_azure_source(source)
            for source in sources
    ):
        return "INVALID"

    # Validate destination port fields.
    ports = rule.get("destinationPortRanges")

    if not ports:
        ports = [rule.get("destinationPortRange")]

    if not isinstance(ports, list):
        return "INVALID"

    if not ports:
        return "INVALID"

    for port in ports:
        if not isinstance(port, str):
            return "INVALID"

        port = port.strip()

        if port == "*":
            continue

        if port.isdigit():
            if not 0 <= int(port) <= 65535:
                return "INVALID"
            continue

        if "-" in port:
            try:
                start, end = map(int, port.split("-", 1))
            except ValueError:
                return "INVALID"

            if not 0 <= start <= end <= 65535:
                return "INVALID"

            continue

        return "INVALID"

    # Classification only occurs after validation.
    if is_unrestricted_ssh_rule(rule):
        return "UNSAFE"

    return "NOT_MATCHED"