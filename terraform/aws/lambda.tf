resource "aws_lambda_function" "security_detector" {
  function_name = "multi-cloud-security-detector"
  description   = "Detect unrestricted SSH security-group rules without remediation"
  role          = aws_iam_role.lambda_execution.arn

  filename         = "${path.module}/../../aws/lambda/lambda-deployment.zip"
  source_code_hash = filebase64sha256("${path.module}/../../aws/lambda/lambda-deployment.zip")

  runtime       = "python3.12"
  handler       = "remediate_security_group.lambda_handler"
  package_type  = "Zip"
  architectures = ["x86_64"]

  memory_size = 128
  timeout     = 30

  ephemeral_storage {
    size = 512
  }

  environment {
    variables = {
      DRY_RUN                  = "true"
      SNS_TOPIC_ARN            = aws_sns_topic.security_alerts.arn
      APPROVED_SECURITY_GROUPS = "sg-07b53e35812a252ef"
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.lambda_detector.name
  }

  depends_on = [
    aws_iam_role_policy_attachment.lambda_basic_execution,
    aws_iam_role_policy_attachment.lambda_failure_destination,
    aws_iam_role_policy.security_alert_publish,
    aws_iam_role_policy.security_group_read,
    aws_iam_role_policy.security_group_remediation
  ]

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_lambda_function_event_invoke_config" "security_detector" {
  function_name = aws_lambda_function.security_detector.function_name
  qualifier     = "$LATEST"

  destination_config {
    on_failure {
      destination = aws_sqs_queue.security_failures.arn
    }
  }

  depends_on = [
    aws_iam_role_policy_attachment.lambda_failure_destination
  ]
}
