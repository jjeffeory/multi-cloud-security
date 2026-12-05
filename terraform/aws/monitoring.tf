resource "aws_cloudwatch_log_group" "lambda_detector" {
  name              = "/aws/lambda/multi-cloud-security-detector"
  retention_in_days = 0
  log_group_class   = "STANDARD"

  lifecycle {
    prevent_destroy = true
  }
}
