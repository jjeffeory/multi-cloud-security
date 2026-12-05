resource "aws_cloudtrail" "security" {
  name           = "multi-cloud-security-trail"
  s3_bucket_name = aws_s3_bucket.cloudtrail.id

  enable_logging                = true
  include_global_service_events = true
  is_multi_region_trail         = false
  is_organization_trail         = false
  enable_log_file_validation    = false

  # Uses CloudTrail's default event selectors:
  # All read/write management events.
  # Verified against the live AWS API during Terraform adoption.
  depends_on = [
    aws_s3_bucket_policy.cloudtrail
  ]
}
