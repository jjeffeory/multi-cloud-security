resource "aws_iam_role" "lambda_execution" {
  name                 = "multi-cloud-security-lambda-role"
  description          = "Execution role for multi-cloud security detection Lambda"
  path                 = "/"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Effect = "Allow"

        Principal = {
          Service = "lambda.amazonaws.com"
        }

        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy" "security_alert_publish" {
  name = "SecurityAlertSNSPublish"
  role = aws_iam_role.lambda_execution.name

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Sid      = "PublishSecurityAlerts"
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.security_alerts.arn
      }
    ]
  })
}

resource "aws_iam_role_policy" "security_group_read" {
  name = "SecurityGroupReadOnly"
  role = aws_iam_role.lambda_execution.name

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Sid      = "DescribeSecurityGroupRules"
        Effect   = "Allow"
        Action   = "ec2:DescribeSecurityGroupRules"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "security_group_remediation" {
  name = "SecurityGroupRemediationTestOnly"
  role = aws_iam_role.lambda_execution.name

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Sid      = "AllowRemediationOfTestSecurityGroup"
        Effect   = "Allow"
        Action   = "ec2:RevokeSecurityGroupIngress"
        Resource = "arn:aws:ec2:us-east-2:${data.aws_caller_identity.current.account_id}:security-group/sg-07b53e35812a252ef"
      }
    ]
  })
}

resource "aws_iam_policy" "lambda_failure_destination" {
  name = "AWSLambdaSQSQueueDestinationExecutionRole-eae1343b-05e3-48d8-b4b8-847bc34ec738"
  path = "/service-role/"

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Sid      = "AWSLambdaSQSQueueDestinationExecutionRole"
        Effect   = "Allow"
        Action   = "sqs:SendMessage"
        Resource = aws_sqs_queue.security_failures.arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_basic_execution" {
  role       = aws_iam_role.lambda_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "lambda_failure_destination" {
  role       = aws_iam_role.lambda_execution.name
  policy_arn = aws_iam_policy.lambda_failure_destination.arn
}
