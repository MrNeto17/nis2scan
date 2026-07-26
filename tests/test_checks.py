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


@pytest.mark.parametrize(
    ("check_file", "bad_snippet", "good_snippet"),
    [
        ("tls-001-lb-listener-plaintext.yaml", TLS_001_BAD, TLS_001_GOOD),
        ("iam-001-wildcard-policy.yaml", IAM_001_BAD, IAM_001_GOOD),
        ("storage-001-public-s3-bucket.yaml", STORAGE_001_BAD, STORAGE_001_GOOD),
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
