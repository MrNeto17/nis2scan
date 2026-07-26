resource "aws_cloudtrail" "org_trail" {
  name           = "org-trail"
  s3_bucket_name = "company-audit-logs"
  enable_logging = false
}
