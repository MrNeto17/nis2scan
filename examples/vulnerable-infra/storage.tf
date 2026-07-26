resource "aws_s3_bucket" "logs" {
  bucket = "company-audit-logs"
  acl    = "public-read"
}
