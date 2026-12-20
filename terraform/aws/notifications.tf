resource "aws_sns_topic" "security_alerts" {
  name              = "multi-cloud-security-alerts"
  kms_master_key_id = "alias/aws/sns"
}

variable "security_alert_email" {
  description = "Email address for security alert notifications"
  type        = string
  sensitive   = true
}

resource "aws_sns_topic_subscription" "security_alert_email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.security_alert_email
}
