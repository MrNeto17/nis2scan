"""Each check needs a triggering snippet and a clean snippet — see CLAUDE.md."""

from pathlib import Path

import pytest

from nis2scan.engine import run_checks
from nis2scan.loader import load_check_file
from nis2scan.parsers.terraform import parse_file

CHECKS_DIR = Path(__file__).resolve().parents[1] / "checks"

TLS_001_BAD = """
resource "aws_lb_listener" "syslog_forwarder" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:123:loadbalancer/syslog/abc"
  port              = 514
  protocol          = "HTTP"
}
"""

TLS_001_GOOD = """
resource "aws_lb_listener" "syslog_forwarder" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:123:loadbalancer/syslog/abc"
  port              = 514
  protocol          = "HTTPS"
}
"""

IAM_001_BAD = """
resource "aws_iam_policy" "admin_everything" {
  name = "admin-everything"
  policy = <<EOF
{
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOF
}
"""

IAM_001_GOOD = """
resource "aws_iam_policy" "readonly" {
  name = "readonly"
  policy = <<EOF
{
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "*"
    }
  ]
}
EOF
}
"""

STORAGE_001_BAD = """
resource "aws_s3_bucket" "logs" {
  bucket = "company-audit-logs"
  acl    = "public-read"
}
"""

STORAGE_001_GOOD = """
resource "aws_s3_bucket" "logs" {
  bucket = "company-audit-logs"
  acl    = "private"
}
"""

CRYPTO_002_BAD = """
resource "aws_db_instance" "main" {
  storage_encrypted = false
}
"""

CRYPTO_002_GOOD = """
resource "aws_db_instance" "main" {
  storage_encrypted = true
}
"""

CRYPTO_003_BAD = """
resource "aws_ebs_volume" "data" {
  encrypted = false
}
"""

CRYPTO_003_GOOD = """
resource "aws_ebs_volume" "data" {
  encrypted = true
}
"""

ACCESS_002_BAD = """
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""

ACCESS_002_GOOD = """
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["10.0.0.0/16"]
  }
}
"""

ACCESS_003_BAD = """
resource "aws_db_instance" "main" {
  publicly_accessible = true
}
"""

ACCESS_003_GOOD = """
resource "aws_db_instance" "main" {
  publicly_accessible = false
}
"""

SUPPLY_001_BAD = """
resource "docker_container" "app" {
  image = "myapp:latest"
}
"""

SUPPLY_001_GOOD = """
resource "docker_container" "app" {
  image = "myapp:1.4.2"
}
"""

SUPPLY_002_BAD = """
module "vpc" {
  source = "github.com/example/terraform-vpc"
}
"""

SUPPLY_002_GOOD = """
module "vpc" {
  source = "github.com/example/terraform-vpc?ref=v1.2.0"
}
"""

VULN_001_BAD = """
resource "aws_db_instance" "main" {
  auto_minor_version_upgrade = false
}
"""

VULN_001_GOOD = """
resource "aws_db_instance" "main" {
  auto_minor_version_upgrade = true
}
"""

VULN_002_BAD = """
resource "aws_lambda_function" "handler" {
  runtime = "nodejs12.x"
}
"""

VULN_002_GOOD = """
resource "aws_lambda_function" "handler" {
  runtime = "nodejs20.x"
}
"""

BACKUP_001_BAD = """
resource "aws_db_instance" "main" {
  backup_retention_period = 0
}
"""

BACKUP_001_GOOD = """
resource "aws_db_instance" "main" {
  backup_retention_period = 7
}
"""

BACKUP_002_BAD = """
resource "aws_db_instance" "main" {
  deletion_protection = false
}
"""

BACKUP_002_GOOD = """
resource "aws_db_instance" "main" {
  deletion_protection = true
}
"""

INCIDENT_001_BAD = """
resource "aws_cloudtrail" "org_trail" {
  enable_logging = false
}
"""

INCIDENT_001_GOOD = """
resource "aws_cloudtrail" "org_trail" {
  enable_logging = true
}
"""

INCIDENT_002_BAD = """
resource "aws_guardduty_detector" "main" {
  enable = false
}
"""

INCIDENT_002_GOOD = """
resource "aws_guardduty_detector" "main" {
  enable = true
}
"""


@pytest.mark.parametrize(
    ("check_file", "bad_snippet", "good_snippet"),
    [
        ("tls-001-lb-listener-plaintext.yaml", TLS_001_BAD, TLS_001_GOOD),
        ("iam-001-wildcard-policy.yaml", IAM_001_BAD, IAM_001_GOOD),
        ("storage-001-public-s3-bucket.yaml", STORAGE_001_BAD, STORAGE_001_GOOD),
        ("crypto-002-rds-storage-not-encrypted.yaml", CRYPTO_002_BAD, CRYPTO_002_GOOD),
        ("crypto-003-ebs-volume-not-encrypted.yaml", CRYPTO_003_BAD, CRYPTO_003_GOOD),
        ("access-002-security-group-open-to-world.yaml", ACCESS_002_BAD, ACCESS_002_GOOD),
        ("access-003-rds-publicly-accessible.yaml", ACCESS_003_BAD, ACCESS_003_GOOD),
        ("supply-001-unpinned-container-image.yaml", SUPPLY_001_BAD, SUPPLY_001_GOOD),
        ("supply-002-unpinned-module-source.yaml", SUPPLY_002_BAD, SUPPLY_002_GOOD),
        ("vuln-001-rds-auto-minor-upgrade-disabled.yaml", VULN_001_BAD, VULN_001_GOOD),
        ("vuln-002-lambda-deprecated-runtime.yaml", VULN_002_BAD, VULN_002_GOOD),
        ("backup-001-rds-backups-disabled.yaml", BACKUP_001_BAD, BACKUP_001_GOOD),
        ("backup-002-rds-deletion-protection-disabled.yaml", BACKUP_002_BAD, BACKUP_002_GOOD),
        ("incident-001-cloudtrail-logging-disabled.yaml", INCIDENT_001_BAD, INCIDENT_001_GOOD),
        ("incident-002-guardduty-disabled.yaml", INCIDENT_002_BAD, INCIDENT_002_GOOD),
    ],
)
def test_check_triggers_on_bad_and_not_on_good(
    tmp_path: Path, check_file: str, bad_snippet: str, good_snippet: str
) -> None:
    check = load_check_file(CHECKS_DIR / check_file)

    bad_tf = tmp_path / "bad.tf"
    bad_tf.write_text(bad_snippet)
    assert len(run_checks([check], parse_file(bad_tf))) == 1

    good_tf = tmp_path / "good.tf"
    good_tf.write_text(good_snippet)
    assert len(run_checks([check], parse_file(good_tf))) == 0
