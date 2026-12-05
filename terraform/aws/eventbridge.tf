resource "aws_cloudwatch_event_rule" "ssh_detection" {
  name           = "multi-cloud-security-ssh-detection"
  description    = "Detect AWS security group ingress authorization events"
  event_bus_name = "default"
  state          = "ENABLED"

  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]

    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
    }
  })
}

resource "aws_cloudwatch_event_target" "security_detector" {
  rule           = aws_cloudwatch_event_rule.ssh_detection.name
  event_bus_name = "default"
  target_id      = "SecurityDetectionLambda"
  arn            = aws_lambda_function.security_detector.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowEventBridgeSecurityDetection"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security_detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.ssh_detection.arn
}
