Multi-Cloud Security Automation

Event-driven detection and controlled remediation of unrestricted SSH access in Amazon Web Services (AWS) and Microsoft Azure.

CSCI E-90 Final Project | Harvard Extension School | Fall 2026

Project Overview

Cloud infrastructure misconfigurations can expose critical resources to unauthorized network access. One common example is permitting unrestricted inbound Secure Shell (SSH) access from any IPv4 or IPv6 address.

This project implements an event-driven security monitoring and controlled remediation solution across AWS and Azure. It detects insecure network security rules, validates affected resources, evaluates remediation eligibility, records security events, and notifies administrators.

Both implementations use Python-based serverless computing and Terraform-managed infrastructure. Dry-run mode is enabled by default to prevent unintended infrastructure modifications.

Project Objectives

* Detect unrestricted inbound SSH access in AWS and Azure.
* Support IPv4 and IPv6 security rule inspection.
* Respond automatically to supported cloud infrastructure change events.
* Validate resource identity before attempting remediation.
* Implement controlled remediation with explicit authorization safeguards.
* Notify administrators when security violations are detected.
* Apply least-privilege access controls.
* Manage supporting cloud infrastructure using Terraform.
* Validate application behavior through automated testing.
* Compare equivalent security and infrastructure services across cloud providers.

Architecture

The project implements independent, event-driven security workflows in AWS and Azure.

AWS Workflow
flowchart TD
    A[EC2 Security Group Change] --> B[AWS CloudTrail]
    B --> C[Amazon EventBridge]
    B --> D[Amazon S3]
    C --> E[AWS Lambda]
    E --> F[EC2 Rule Inspection and Validation]
    F --> G[Dry-Run or Authorized Remediation]
    G --> H[Amazon SNS]
    H --> I[Administrator Email]
    E --> J[Amazon CloudWatch Logs]
    E -->|Asynchronous Invocation Failure| K[Amazon SQS]
Azure Workflow
flowchart TD
    A[NSG Security Rule Change] --> B[Azure Activity Log]
    B --> C[Azure Monitor Activity Log Alert]
    C --> D[Function Action Group]
    D --> E[Azure Functions]
    E --> F[NSG Rule Inspection and Validation]
    F --> G[Classification and Remediation Evaluation]
    G -->|Security Violation| H[Application Insights]
    H --> I[Log Analytics Workspace]
    I --> J[Scheduled KQL Alert]
    J --> K[Email Action Group]
    K --> L[Administrator Email]

Technologies and Services

Category

AWS

Azure

Network security

EC2 Security Groups

Network Security Groups

Audit events

CloudTrail

Activity Log

Event routing

EventBridge

Azure Monitor Action Groups

Serverless computing

Lambda

Azure Functions

Programming language

Python 3.12

Python 3.12

Cloud SDK

Boto3

Azure SDK for Python

Identity

IAM execution role

System-assigned managed identity

Authorization

IAM

Azure RBAC

Monitoring

CloudWatch

Application Insights

Log storage and analysis

CloudWatch Logs and S3

Log Analytics

Notifications

Amazon SNS

Azure Monitor Action Groups

Failure handling

Amazon SQS failure destination

Application logging and responses

Infrastructure as code

Terraform

Terraform

Additional development tools include Git, GitHub, PyCharm, and pytest.

Security Detection Policy

The application identifies network security rules that permit unrestricted inbound SSH access.

Detection criteria include:

* Inbound traffic.
* TCP or all-protocol rules.
* Destination port 22 or a port range containing port 22.
* Unrestricted IPv4 or IPv6 source addresses.

Examples of unrestricted source definitions include:

Source

Description

0.0.0.0/0

All IPv4 addresses

::/0

All IPv6 addresses

*

Azure wildcard source

The Azure implementation additionally validates rule structure and classifies rules as:

Classification

Meaning

UNSAFE

Unrestricted inbound SSH detected

NOT_MATCHED

Valid rule does not match the detection policy

INVALID

Rule cannot be evaluated reliably

Detection identifies potentially insecure rule configurations rather than proving that a particular workload is reachable from the Internet.

AWS Implementation

The AWS implementation uses CloudTrail and EventBridge to identify successful EC2 security group ingress authorization events.

An AWS Lambda function processes the event and performs the following operations:

1. Validates the event source and operation.
2. Extracts the affected security group identifier.
3. Identifies rules introduced by the triggering event.
4. Retrieves current security group rules through the EC2 API.
5. Evaluates rules against the unrestricted SSH detection policy.
6. Validates resource identity and security group membership.
7. Evaluates remediation authorization.
8. Records remediation results.
9. Publishes security alerts through Amazon SNS.

A separate read-only inspection utility supports scanning security groups for existing unrestricted SSH rules.

AWS Security Safeguards

* Dry-run mode enabled by default.
* Explicit security group remediation allowlist.
* Resource-scoped IAM remediation permissions.
* Verification of security group and rule identifiers.
* Event-specific rule attribution.
* Rejection of unsupported and unsuccessful API events.
* SNS publishing permissions restricted to the designated topic.
* Asynchronous Lambda failure destination using Amazon SQS.
* Encrypted CloudTrail log storage.
* S3 public access blocking.
* Terraform destruction protection for designated resources.

The configured Lambda execution role permits active remediation only for the designated test security group. Active remediation remains disabled in the default configuration.

Azure Implementation

The Azure implementation uses Activity Log alerts to identify successful Network Security Group security rule write operations.

Azure Monitor invokes an HTTP-triggered Azure Function through an Action Group.

The Azure Function performs the following operations:

1. Validates the incoming Common Alert Schema payload.
2. Verifies the operation and alert status.
3. Extracts the affected custom NSG rule identifier.
4. Validates the subscription, resource group, and NSG authorization scope.
5. Retrieves the current security rule using the Azure SDK.
6. Normalizes the retrieved rule.
7. Validates and classifies the rule.
8. Evaluates remediation eligibility.
9. Emits structured security violation telemetry when unrestricted SSH is detected.

Application Insights and Log Analytics collect security violation telemetry. An Azure Monitor scheduled query evaluates this telemetry and triggers an email Action Group.

Azure Security Safeguards

* Dry-run mode enabled by default.
* System-assigned managed identity.
* Reader permissions scoped to the designated test NSG.
* Function-key authentication.
* HTTPS enforcement.
* Minimum TLS version of 1.2.
* Resource identity verification.
* Defensive alert payload validation.
* Manual testing restricted to dry-run mode.
* Conservative automatic deletion eligibility.
* Private deployment storage container.
* Explicit exclusion of requests and traces from Application Insights sampling.

Active remediation logic is implemented and tested. However, the configured Azure managed identity has only Reader permissions, providing an additional infrastructure-level safeguard against unintended modifications.

Controlled Remediation

Detection and remediation are intentionally separate operations.

Identifying an insecure rule does not automatically authorize its removal.

Security control

AWS

Azure

Dry-run enabled by default

Yes

Yes

Resource identity verification

Yes

Yes

Explicit authorization scope

Yes

Yes

Active remediation logic implemented

Yes

Yes

Active remediation permissions configured

Designated test group

No

Broad SSH-containing rules detected

Yes

Yes

Automatic deletion restricted to TCP port 22 exclusively

No

Yes

The Azure implementation restricts automatic deletion to rules that exclusively permit unrestricted inbound TCP port 22. Broader rules can be detected without being eligible for automatic deletion.

Repository Structure

multi-cloud-security/
├── aws/
│   └── lambda/
│       ├── inspect_security_groups.py
│       └── remediate_security_group.py
├── azure/
│   └── functions/
│       ├── azure_alert_parser.py
│       ├── azure_remediation.py
│       ├── function_app.py
│       ├── host.json
│       └── requirements.txt
├── terraform/
│   ├── aws/
│   │   ├── cloudtrail.tf
│   │   ├── eventbridge.tf
│   │   ├── iam.tf
│   │   ├── lambda.tf
│   │   ├── monitoring.tf
│   │   ├── notifications.tf
│   │   ├── queues.tf
│   │   ├── storage.tf
│   │   └── versions.tf
│   └── azure/
│       ├── alerting.tf
│       ├── data.tf
│       ├── function_app.tf
│       ├── monitoring.tf
│       ├── notifications.tf
│       ├── outputs.tf
│       ├── rbac.tf
│       ├── service_plan.tf
│       ├── storage.tf
│       └── versions.tf
├── tests/
│   ├── test_aws_lambda.py
│   ├── test_aws_remediation.py
│   ├── test_aws_security.py
│   ├── test_azure_alert_parser.py
│   ├── test_azure_function_app.py
│   └── test_azure_remediation.py
├── .gitignore
└── README.md

Deployment Prerequisites

The project uses the following tools and resources:

* Python 3.12
* Terraform 1.6 or later
* AWS CLI
* Azure CLI
* Azure Functions Core Tools
* Git
* AWS account with appropriate deployment permissions
* Azure subscription with appropriate deployment permissions
* Designated test security group in AWS
* Designated resource group and test NSG in Azure
* Email address for security notifications

The Terraform configurations were developed around designated cloud resources. Existing resource identifiers and globally unique resource names must be reviewed before deploying into another environment.

Infrastructure as Code

AWS and Azure infrastructure configurations are maintained independently.

Configuration

Location

AWS

terraform/aws/

Azure

terraform/azure/


The AWS configuration uses the HashiCorp AWS provider version 6.x.

The Azure configuration uses the HashiCorp AzureRM provider version 4.x.

Application deployment and infrastructure provisioning are separate concerns. The AWS Lambda deployment package must be built before Terraform can reference it. Azure Function application code must be published to the provisioned Function App.

Detailed deployment and infrastructure adoption procedures are provided in the final project documentation.

Automated Testing

The project uses pytest to validate application behavior without requiring modification of live cloud resources.

Test coverage includes:

* IPv4 and IPv6 detection.
* Port and protocol evaluation.
* Malformed security rule handling.
* Event and alert validation.
* Resource authorization.
* Resource identity verification.
* Dry-run behavior.
* Active remediation safeguards.
* AWS Lambda event processing.
* Azure Function request processing.
* Security notification behavior.

Run the automated test suite from the repository root:
python -m pytest -q

Verified Test Results

As of December 5, 2026:
181 passed in 0.49s

Monitoring and Notifications

AWS

AWS Lambda publishes detected security violations directly to an Amazon SNS topic.

CloudWatch Logs records application execution and remediation results.

CloudTrail audit records are stored in an encrypted S3 bucket.

An Amazon SQS queue receives asynchronous Lambda failure records and retains them for up to 14 days.

Azure

Azure Functions emits structured security violation telemetry to Application Insights.

The Log Analytics workspace retains logs for 30 days.

An Azure Monitor scheduled query evaluates security violation telemetry every five minutes using Kusto Query Language (KQL).

Matching events trigger an email notification through a dedicated Action Group.

Secrets and Configuration Management

Sensitive information and local deployment artifacts are excluded from source control.

Excluded files include:

* Environment variable files.
* Azure local settings.
* Terraform state files.
* Terraform variable files.
* Terraform execution plans.
* Python virtual environments.
* IDE configuration.
* Generated AWS Lambda deployment packages.

Terraform variables containing notification addresses and Azure Function authentication keys are marked sensitive.

Terraform state must still be protected because sensitive values may be stored within it.

Known Limitations

This project is an educational implementation focused on a specific cloud security policy.

Current limitations include:

* Detection is focused on unrestricted SSH rather than all potentially insecure network services.
* AWS event-driven detection monitors ingress authorization events, not every possible security group modification.
* AWS event attribution depends on newly created rule identifiers being available.
* AWS CloudTrail coverage is limited to the configured region.
* AWS remediation can revoke broader rules containing SSH access.
* Azure service tags are not comprehensively evaluated for public Internet exposure.
* Azure notifications depend on scheduled telemetry evaluation.
* Azure remediation errors are not always represented by unsuccessful HTTP response codes.
* Azure active remediation requires additional RBAC authorization.
* Resource names and identifiers require adaptation for other environments.
* The two cloud implementations provide different failure-handling guarantees.

Future Enhancements

Potential extensions include:

* Configurable security policies for additional ports and protocols.
* Broader cloud event coverage.
* Scheduled compliance scans.
* Centralized multi-cloud security dashboards.
* SIEM integration.
* Automated incident ticket creation.
* Improved notification retry and failure recovery.
* Consistent remediation eligibility policies across providers.
* Expanded infrastructure parameterization.
* Managed-identity-based Azure storage authentication.
* Enhanced audit log retention and integrity controls.

Project Results

The project implements independent AWS and Azure security monitoring workflows using equivalent cloud-native services.

It demonstrates event-driven security automation, infrastructure as code, least-privilege authorization, defensive input validation, controlled remediation, automated testing, and administrator notification.

The project emphasizes responsible automation by separating security violation detection from authorization to modify infrastructure.

Presentation Videos

* Short project summary: Pending recording.
* Full project presentation and demonstration: Pending recording.

Academic Context

Developed as an original final project for CSCI E-90 at Harvard Extension School during the Fall 2026 semester.

The project explores practical cloud security engineering concepts beyond the individual course assignments by implementing and comparing equivalent security automation workflows across two major cloud providers.



