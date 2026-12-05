resource "aws_sqs_queue" "security_failures" {
  name = "multi-cloud-security-failures"

  fifo_queue                 = false
  visibility_timeout_seconds = 30
  max_message_size           = 1048576
  message_retention_seconds  = 1209600
  delay_seconds              = 0
  receive_wait_time_seconds  = 0
  sqs_managed_sse_enabled    = true
}

resource "aws_sqs_queue_policy" "security_failures" {
  queue_url = aws_sqs_queue.security_failures.id

  policy = jsonencode({
    Version = "2012-10-17"
    Id      = "__default_policy_ID"

    Statement = [
      {
        Sid    = "__owner_statement"
        Effect = "Allow"

        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }

        Action   = "SQS:*"
        Resource = aws_sqs_queue.security_failures.arn
      }
    ]
  })
}
