from botocore.exceptions import ClientError
import os
import json
import logging
import boto3

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

def publish_security_alert(
    security_group_id,
    rule_ids,
    remediation_results,
    dry_run,
    sns_client=None
):
    """
    Publish a security-detection alert to Amazon SNS.

    Notification failures are logged and returned without
    raising an exception or retrying security remediation.
    """

    topic_arn = os.environ.get("SNS_TOPIC_ARN")

    if not topic_arn:
        logger.warning("SNS_TOPIC_ARN is not configured.")
        return {
            "status": "SKIPPED",
            "message": "SNS topic ARN is not configured."
        }

    if sns_client is None:
        sns_client = boto3.client("sns")

    message = {
        "alert_type": "UNRESTRICTED_SSH_DETECTED",
        "severity": "HIGH",
        "security_group_id": security_group_id,
        "rule_ids": rule_ids,
        "dry_run": dry_run,
        "remediation_results": remediation_results
    }

    try:
        response = sns_client.publish(
            TopicArn=topic_arn,
            Subject="AWS Security Alert - Unrestricted SSH Detected",
            Message=json.dumps(message, indent=2)
        )

        logger.info(
            "SNS security alert published: message_id=%s",
            response.get("MessageId")
        )

        return {
            "status": "PUBLISHED",
            "message_id": response.get("MessageId")
        }

    except ClientError as error:
        error_code = error.response.get(
            "Error", {}
        ).get("Code", "Unknown")

        logger.error(
            "SNS security alert failed: error_code=%s",
            error_code
        )

        return {
            "status": "ERROR",
            "error_code": error_code
        }
    except Exception:
        logger.exception(
            "Unexpected failure while publishing SNS security alert."
        )

        return {
            "status": "ERROR",
            "error_code": "UnexpectedError"
        }
def has_unrestricted_ssh(ip_permissions):
    """
    Return True if an AWS security group allows
    unrestricted inbound SSH access over IPv4 or IPv6.
    """

    for permission in ip_permissions:
        if permission.get("IpProtocol") not in ("tcp", "6", "-1"):
            continue

        protocol = permission.get("IpProtocol")

        if protocol != "-1":
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")

            if from_port is None or to_port is None:
                continue

            if not (from_port <= 22 <= to_port):
                continue

        for ip_range in permission.get("IpRanges", []):
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                return True
        for ipv6_range in permission.get("Ipv6Ranges", []):
            if ipv6_range.get("CidrIpv6") == "::/0":
               return True

    return False



def is_approved_security_group(security_group_id):
    """
    Check whether a security group is explicitly
    approved for automated remediation.
    """

    approved_groups = os.environ.get(
        "APPROVED_SECURITY_GROUPS", ""
    )

    allowlist = {
        group.strip()
        for group in approved_groups.split(",")
        if group.strip()
    }

    return security_group_id in allowlist

def remediate_ssh_rule(
    security_group_id,
    rule_id,
    dry_run=True,
    ec2_client=None
):
    """
    Validate an AWS security-group rule before remediation.

    Dry-run is the default.
    Only unrestricted inbound SSH rules are eligible.
    """

    if ec2_client is None:
        ec2_client = boto3.client("ec2")

    try:
        response = ec2_client.describe_security_group_rules(
            SecurityGroupRuleIds=[rule_id]
        )

    except ClientError as error:
        return {
            "status": "ERROR",
            "operation": "describe_security_group_rules",
            "error_code": error.response.get("Error", {}).get("Code", "Unknown"),
            "message": "AWS failed to retrieve the security-group rule."
        }

    rules = response.get("SecurityGroupRules", [])

    if len(rules) != 1:
        return {
            "status": "NOT_FOUND",
            "message": "Expected exactly one security-group rule."
        }

    rule = rules[0]

    # Verify AWS returned the exact requested rule.
    if rule.get("SecurityGroupRuleId") != rule_id:
        return {
            "status": "REJECTED",
            "message": "Security-group rule ID mismatch."
        }

    # Verify that the rule belongs to the expected group.
    if rule.get("GroupId") != security_group_id:
        return {
            "status": "REJECTED",
            "message": "Security-group ID mismatch."
        }

    # Verify that the rule violates our SSH policy.
    if not is_unrestricted_ssh_rule(rule):
        return {
            "status": "REJECTED",
            "message": "Rule does not permit unrestricted inbound SSH."
        }

    if dry_run:
        return {
            "status": "DRY_RUN",
            "security_group_id": security_group_id,
            "rule_id": rule_id,
            "message": "Validated insecure SSH rule. No changes made."
        }

        # Refuse to modify unapproved security groups.

    if not is_approved_security_group(security_group_id):
        return {

            "status": "REJECTED",

            "message": "Security group is not approved for remediation."

        }

        # Actual remediation.

    try:
        ec2_client.revoke_security_group_ingress(
            GroupId=security_group_id,
            SecurityGroupRuleIds=[rule_id]
        )

    except ClientError as error:
        return {
            "status": "ERROR",
            "operation": "revoke_security_group_ingress",
            "error_code": error.response.get("Error", {}).get("Code", "Unknown"),
            "message": "AWS failed to revoke the insecure SSH rule."
        }

    return {
        "status": "REMEDIATED",
        "security_group_id": security_group_id,
        "rule_id": rule_id
    }

def is_unrestricted_ssh_rule(rule):
    """
    Determine whether an individual AWS security-group rule
    permits unrestricted inbound SSH access.

    Supports IPv4 and IPv6.
    """

    # Never remediate outbound rules.
    if rule.get("IsEgress", False):
        return False

    protocol = rule.get("IpProtocol")

    if protocol not in ("tcp", "6", "-1"):
        return False

    # All protocols implicitly include SSH.
    if protocol != "-1":
        from_port = rule.get("FromPort")
        to_port = rule.get("ToPort")

        if from_port is None or to_port is None:
            return False

        if not (from_port <= 22 <= to_port):
            return False

    return (
        rule.get("CidrIpv4") == "0.0.0.0/0"
        or rule.get("CidrIpv6") == "::/0"
    )
def get_security_group_rules(security_group_id, ec2_client=None):
    """
    Retrieve all rules belonging to an AWS security group.

    Read-only operation.
    Supports pagination.
    """

    if ec2_client is None:
        ec2_client = boto3.client("ec2")

    rules = []
    next_token = None

    try:
        while True:
            parameters = {
                "Filters": [
                    {
                        "Name": "group-id",
                        "Values": [security_group_id]
                    }
                ]
            }

            if next_token:
                parameters["NextToken"] = next_token

            response = ec2_client.describe_security_group_rules(
                **parameters
            )

            rules.extend(
                response.get("SecurityGroupRules", [])
            )

            next_token = response.get("NextToken")

            if not next_token:
                break

    except ClientError as error:
        return {
            "status": "ERROR",
            "operation": "describe_security_group_rules",
            "error_code": error.response.get(
                "Error", {}
            ).get("Code", "Unknown"),
            "message": "AWS failed to retrieve security-group rules."
        }

    return {
        "status": "SUCCESS",
        "security_group_id": security_group_id,
        "rules": rules
    }
def lambda_handler(event, context):
    """
    AWS Lambda entry point.

    Processes EC2 security-group change events received
    through EventBridge and CloudTrail.

    Detects unrestricted inbound SSH rules and invokes
    the remediation workflow.

    Remediation defaults to dry-run mode and requires
    explicit authorization before modifying AWS resources.
    """

    logger.info(
        "Received security event: id=%s, source=%s, type=%s",
        event.get("id"),
        event.get("source"),
        event.get("detail-type")
    )

    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    # Verify the event originated from the EC2 API.
    if detail.get("eventSource") != "ec2.amazonaws.com":
        return {
            "statusCode": 200,
            "body": json.dumps({
                "status": "IGNORED",
                "message": "Event did not originate from the EC2 API.",
                "dry_run": True
            })
        }

    # Ignore unsuccessful API operations.
    if detail.get("errorCode"):
        return {
            "statusCode": 200,
            "body": json.dumps({
                "status": "IGNORED",
                "message": "AWS API operation was unsuccessful.",
                "dry_run": True
            })
        }

    supported_events = {
        "AuthorizeSecurityGroupIngress",
        "RevokeSecurityGroupIngress"
    }

    if (
        event.get("source") != "aws.ec2"
        or event.get("detail-type") != "AWS API Call via CloudTrail"
        or event_name not in supported_events
    ):
        return {
            "statusCode": 200,
            "body": json.dumps({
                "status": "IGNORED",
                "message": "Event is not a supported security group change.",
                "dry_run": True
            })
        }

    # A revoked rule does not require remediation.
    if event_name == "RevokeSecurityGroupIngress":
        logger.info(
            "Security group ingress rule removed. No remediation required."
        )

        return {
            "statusCode": 200,
            "body": json.dumps({
                "status": "IGNORED",
                "event_name": event_name,
                "message": "Security group rule removal requires no remediation.",
                "dry_run": True
            })
        }

    logger.info(
        "Recognized security group event: %s",
        event_name
    )
    # Extract the security group ID from the CloudTrail event.
    request_parameters = detail.get("requestParameters") or {}

    security_group_id = request_parameters.get("groupId")

    if not security_group_id:
        return {
            "statusCode": 200,
            "body": json.dumps({
                "status": "IGNORED",
                "message": "Security group ID missing from event.",
                "dry_run": True
            })
        }

    logger.info(
        "Security group change detected: group_id=%s",
        security_group_id

    )
    # Identify the rules created by this authorization event.
    response_elements = detail.get("responseElements") or {}
    rule_set = response_elements.get("securityGroupRuleSet") or {}
    rule_items = rule_set.get("items") or []

    new_rule_ids = {
        item.get("securityGroupRuleId")
        for item in rule_items
        if item.get("securityGroupRuleId")
    }

    # Without rule IDs, we cannot safely attribute
    # a security-group rule to this event.
    if not new_rule_ids:
        logger.info(
            "No new security-group rule IDs found in event."
        )

    else:
        # Retrieve current rules using our existing function.
        result = get_security_group_rules(security_group_id)

        if result["status"] == "ERROR":
            logger.error(
                "Unable to retrieve security-group rules: %s",
                result.get("error_code", "Unknown")
            )

            raise RuntimeError(
                "Unable to retrieve security-group rules "
                f"for {security_group_id}: "
                f"{result.get('error_code', 'Unknown')}"
            )

        # Collect every insecure rule introduced by this event.
        detected_rule_ids = []

        for rule in result["rules"]:

            # Only inspect rules created by this event.
            rule_id = rule.get("SecurityGroupRuleId")

            if rule_id not in new_rule_ids:
                continue

            # Verify the rule belongs to the expected group.
            if rule.get("GroupId") != security_group_id:
                logger.warning(
                    "Security group mismatch: expected=%s, actual=%s",
                    security_group_id,
                    rule.get("GroupId")
                )
                continue

            if is_unrestricted_ssh_rule(rule):
                logger.warning(
                    "Unrestricted SSH detected: group=%s, rule=%s",
                    security_group_id,
                    rule_id
                )

                detected_rule_ids.append(rule_id)

        # Report and validate all detected insecure rules.
        if detected_rule_ids:

            # Remediation remains disabled unless explicitly enabled.
            dry_run = os.environ.get(
                "DRY_RUN", "true"
            ).strip().lower() != "false"

            remediation_results = []

            for rule_id in detected_rule_ids:
                result = remediate_ssh_rule(
                    security_group_id=security_group_id,
                    rule_id=rule_id,
                    dry_run=dry_run
                )

                remediation_results.append(result)

                logger.info(
                    "Remediation result: group=%s, rule=%s, status=%s",
                    security_group_id,
                    rule_id,
                    result.get("status")
                )
                if not dry_run and result.get("status") == "ERROR":
                    logger.error(
                        "Live SSH remediation failed: group=%s, rule=%s, error=%s",
                        security_group_id,
                        rule_id,
                        result.get("error_code", "Unknown")
                    )

                    raise RuntimeError(
                        "SSH remediation failed for security group "
                        f"{security_group_id}, rule {rule_id}"
                    )
            # Notify the administrator about detected unrestricted SSH access.
            notification_result = publish_security_alert(
                security_group_id=security_group_id,
                rule_ids=detected_rule_ids,
                remediation_results=remediation_results,
                dry_run=dry_run
            )

            logger.info(
                "Security alert notification: group=%s, status=%s",
                security_group_id,
                notification_result.get("status")
            )
            return {
                "statusCode": 200,
                "body": json.dumps({
                    "status": "DETECTED",
                    "security_group_id": security_group_id,
                    "rule_id": detected_rule_ids[0],
                    "rule_ids": detected_rule_ids,
                    "remediation_results": remediation_results,
                    "dry_run": dry_run
                })
            }
    # No unrestricted SSH rules were detected.
    # Return a valid response without modifying AWS resources.
    return {
        "statusCode": 200,
        "body": json.dumps({
            "status": "RECEIVED",
            "event_name": event_name,
            "message": "Security group change event recognized.",
            "dry_run": True
        })
    }