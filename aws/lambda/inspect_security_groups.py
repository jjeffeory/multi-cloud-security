import boto3
import importlib.util
from pathlib import Path


# Import our existing security detection function.
module_path = (
    Path(__file__).resolve().parent
    / "remediate_security_group.py"
)

spec = importlib.util.spec_from_file_location(
    "aws_security",
    module_path
)

aws_security = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aws_security)

has_unrestricted_ssh = aws_security.has_unrestricted_ssh


def inspect_security_groups():
    """
    Inspect AWS security groups for unrestricted SSH access.

    This function is read-only.
    """

    ec2 = boto3.client("ec2")

    paginator = ec2.get_paginator("describe_security_groups")

    total_groups = 0
    insecure_groups = 0

    for page in paginator.paginate():
        for group in page["SecurityGroups"]:

            total_groups += 1

            group_id = group["GroupId"]
            group_name = group["GroupName"]

            permissions = group.get("IpPermissions", [])

            if has_unrestricted_ssh(permissions):

                insecure_groups += 1

                print(
                    f"[WARNING] {group_name} ({group_id}) "
                    "allows unrestricted SSH access."
                )

            else:
                print(
                    f"[OK] {group_name} ({group_id}) "
                    "does not allow unrestricted SSH."
                )

    print("\nSecurity Scan Summary")
    print("---------------------")
    print(f"Security groups inspected: {total_groups}")
    print(f"Groups allowing unrestricted SSH: {insecure_groups}")


if __name__ == "__main__":
    inspect_security_groups()