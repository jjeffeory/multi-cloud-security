import importlib.util
from pathlib import Path

import pytest


# Load our AWS detection function.
module_path = (
    Path(__file__).resolve().parents[1]
    / "aws"
    / "lambda"
    / "remediate_security_group.py"
)

spec = importlib.util.spec_from_file_location("aws_security", module_path)
aws_security = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aws_security)

has_unrestricted_ssh = aws_security.has_unrestricted_ssh


@pytest.mark.parametrize(
    "permissions, expected",
    [
        # SSH open to the entire internet
        (
            [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
            True,
        ),

        # SSH restricted to a specific IP address
        (
            [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "192.0.2.10/32"}],
            }],
            False,
        ),

        # HTTP open to the internet (not SSH)
        (
            [{
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
            False,
        ),

        # All protocols open to the internet
        (
            [{
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
            True,
        ),

        # SSH included in a wider port range
        (
            [{
                "IpProtocol": "tcp",
                "FromPort": 20,
                "ToPort": 25,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
            True,
        ),
# SSH open to the entire IPv6 internet
(
    [{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
    }],
    True,
),

        # No inbound permissions
        (
            [],
            False,
        ),
    ],
)
def test_unrestricted_ssh_detection(permissions, expected):
    assert has_unrestricted_ssh(permissions) == expected