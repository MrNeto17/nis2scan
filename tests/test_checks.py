"""Each check needs a triggering snippet and a clean snippet (see "Writing checks" in README)."""

from pathlib import Path

import pytest

from nis2scan.engine import run_checks
from nis2scan.loader import load_check_file
from nis2scan.parsers.ansible import parse_file as parse_ansible_file
from nis2scan.parsers.terraform import parse_file

CHECKS_DIR = Path(__file__).resolve().parents[1] / "checks"


def _playbook(task_yaml: str) -> str:
    return "- hosts: all\n  tasks:\n" + task_yaml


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


ACCESS_004_BAD = """
resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  cidr_blocks = ["0.0.0.0/0"]
}
"""

ACCESS_004_GOOD = """
resource "aws_security_group_rule" "egress_all" {
  type        = "egress"
  from_port   = 0
  to_port     = 0
  cidr_blocks = ["0.0.0.0/0"]
}
"""

ACCESS_005_BAD = """
resource "aws_vpc_security_group_ingress_rule" "rdp" {
  from_port = 3389
  cidr_ipv6 = "::/0"
}
"""

ACCESS_005_GOOD = """
resource "aws_vpc_security_group_ingress_rule" "rdp" {
  from_port = 3389
  cidr_ipv4 = "10.8.0.0/16"
}
"""

STORAGE_002_BAD = """
resource "aws_s3_bucket_public_access_block" "logs" {
  bucket            = "company-audit-logs"
  block_public_acls = true
}
"""

STORAGE_002_GOOD = """
resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = "company-audit-logs"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
"""


@pytest.mark.parametrize(
    ("check_file", "bad_snippet", "good_snippet"),
    [
        ("tls-001-lb-listener-plaintext.yaml", TLS_001_BAD, TLS_001_GOOD),
        ("access-004-security-group-rule-open-to-world.yaml", ACCESS_004_BAD, ACCESS_004_GOOD),
        ("access-005-vpc-ingress-rule-open-to-world.yaml", ACCESS_005_BAD, ACCESS_005_GOOD),
        ("storage-002-s3-public-access-block-disabled.yaml", STORAGE_002_BAD, STORAGE_002_GOOD),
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


# Variants that the basic bad/good pair doesn't cover: insecure provider defaults
# (attribute omitted), IPv6, values coming from variables, and the newer resource types.
@pytest.mark.parametrize(
    ("check_file", "snippet"),
    [
        ("crypto-002-rds-storage-not-encrypted.yaml", 'resource "aws_db_instance" "m" {}'),
        ("crypto-003-ebs-volume-not-encrypted.yaml", 'resource "aws_ebs_volume" "d" {}'),
        ("backup-002-rds-deletion-protection-disabled.yaml", 'resource "aws_db_instance" "m" {}'),
        (
            "access-002-security-group-open-to-world.yaml",
            'resource "aws_security_group" "w" {\n  ingress {\n'
            '    ipv6_cidr_blocks = ["::/0"]\n  }\n}\n',
        ),
        (
            "access-002-security-group-open-to-world.yaml",
            'variable "open" { default = ["0.0.0.0/0"] }\n'
            'resource "aws_security_group" "w" {\n  ingress {\n'
            "    cidr_blocks = var.open\n  }\n}\n",
        ),
        (
            "storage-001-public-s3-bucket.yaml",
            'resource "aws_s3_bucket_acl" "b" {\n  acl = "public-read-write"\n}\n',
        ),
        (
            "storage-002-s3-public-access-block-disabled.yaml",
            'resource "aws_s3_account_public_access_block" "acct" {}',
        ),
        (
            "access-004-security-group-rule-open-to-world.yaml",
            'resource "aws_security_group_rule" "r" {\n  type = "ingress"\n'
            '  ipv6_cidr_blocks = ["::/0"]\n}\n',
        ),
    ],
)
def test_check_triggers_on_variant(tmp_path: Path, check_file: str, snippet: str) -> None:
    check = load_check_file(CHECKS_DIR / check_file)
    tf = tmp_path / "variant.tf"
    tf.write_text(snippet)
    assert len(run_checks([check], parse_file(tf))) == 1


def test_access_002_ignores_private_ipv6_range(tmp_path: Path) -> None:
    check = load_check_file(CHECKS_DIR / "access-002-security-group-open-to-world.yaml")
    tf = tmp_path / "sg.tf"
    tf.write_text(
        'resource "aws_security_group" "w" {\n  ingress {\n'
        '    ipv6_cidr_blocks = ["fd00::/8"]\n  }\n}\n'
    )
    assert run_checks([check], parse_file(tf)) == []


def test_every_check_file_has_a_test() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    untested = [p.name for p in sorted(CHECKS_DIR.glob("*.yaml")) if p.name not in source]
    assert untested == []


SSH_001_BAD = _playbook(
    "    - name: t\n      lineinfile:\n        path: /etc/ssh/sshd_config\n"
    '        line: "PermitRootLogin yes"\n'
)
SSH_001_GOOD = _playbook(
    "    - name: t\n      lineinfile:\n        path: /etc/ssh/sshd_config\n"
    '        line: "PermitRootLogin no"\n'
)

SSH_002_BAD = _playbook(
    "    - name: t\n      lineinfile:\n        path: /etc/ssh/sshd_config\n"
    '        line: "PasswordAuthentication yes"\n'
)
SSH_002_GOOD = _playbook(
    "    - name: t\n      lineinfile:\n        path: /etc/ssh/sshd_config\n"
    '        line: "PasswordAuthentication no"\n'
)

SSH_003_BAD = _playbook(
    "    - name: t\n      lineinfile:\n        path: /etc/ssh/sshd_config\n"
    '        line: "PermitEmptyPasswords yes"\n'
)
SSH_003_GOOD = _playbook(
    "    - name: t\n      lineinfile:\n        path: /etc/ssh/sshd_config\n"
    '        line: "PermitEmptyPasswords no"\n'
)

SECRET_001_BAD = _playbook(
    '    - name: t\n      user:\n        name: deploy\n        password: "hunter2"\n'
)
SECRET_001_GOOD = _playbook(
    "    - name: t\n      user:\n        name: deploy\n"
    '        password: "{{ vault_deploy_password }}"\n'
)

PATCH_001_BAD = _playbook(
    "    - name: t\n      apt:\n        name: nginx\n        allow_unauthenticated: true\n"
)
PATCH_001_GOOD = _playbook("    - name: t\n      apt:\n        name: nginx\n")

PATCH_002_BAD = _playbook(
    "    - name: t\n      service:\n        name: unattended-upgrades\n        state: stopped\n"
)
PATCH_002_GOOD = _playbook(
    "    - name: t\n      service:\n        name: unattended-upgrades\n        state: started\n"
)

LOG_001_BAD = _playbook(
    "    - name: t\n      lineinfile:\n        path: /etc/systemd/journald.conf\n"
    '        line: "Storage=volatile"\n'
)
LOG_001_GOOD = _playbook(
    "    - name: t\n      lineinfile:\n        path: /etc/systemd/journald.conf\n"
    '        line: "Storage=persistent"\n'
)

LOG_002_BAD = _playbook(
    "    - name: t\n      service:\n        name: rsyslog\n        state: stopped\n"
)
LOG_002_GOOD = _playbook(
    "    - name: t\n      service:\n        name: rsyslog\n        state: started\n"
)

GETURL_001_BAD = _playbook(
    '    - name: t\n      get_url:\n        url: "http://example.com/x.sh"\n'
    "        dest: /tmp/x.sh\n"
)
GETURL_001_GOOD = _playbook(
    '    - name: t\n      get_url:\n        url: "https://example.com/x.sh"\n'
    "        dest: /tmp/x.sh\n"
)

GETURL_002_BAD = _playbook(
    '    - name: t\n      get_url:\n        url: "https://example.com/x.sh"\n'
    "        dest: /tmp/x.sh\n"
)
GETURL_002_GOOD = _playbook(
    '    - name: t\n      get_url:\n        url: "https://example.com/x.sh"\n'
    '        dest: /tmp/x.sh\n        checksum: "sha256:abc123"\n'
)


@pytest.mark.parametrize(
    ("check_file", "bad_snippet", "good_snippet"),
    [
        ("ssh-001-root-login-allowed.yaml", SSH_001_BAD, SSH_001_GOOD),
        ("ssh-002-password-authentication-allowed.yaml", SSH_002_BAD, SSH_002_GOOD),
        ("ssh-003-empty-passwords-allowed.yaml", SSH_003_BAD, SSH_003_GOOD),
        ("secret-001-plaintext-user-password.yaml", SECRET_001_BAD, SECRET_001_GOOD),
        ("patch-001-apt-unauthenticated.yaml", PATCH_001_BAD, PATCH_001_GOOD),
        ("patch-002-automatic-updates-disabled.yaml", PATCH_002_BAD, PATCH_002_GOOD),
        ("log-001-journald-volatile-storage.yaml", LOG_001_BAD, LOG_001_GOOD),
        ("log-002-rsyslog-disabled.yaml", LOG_002_BAD, LOG_002_GOOD),
        ("geturl-001-plaintext-download.yaml", GETURL_001_BAD, GETURL_001_GOOD),
        ("geturl-002-missing-checksum.yaml", GETURL_002_BAD, GETURL_002_GOOD),
    ],
)
def test_ansible_check_triggers_on_bad_and_not_on_good(
    tmp_path: Path, check_file: str, bad_snippet: str, good_snippet: str
) -> None:
    check = load_check_file(CHECKS_DIR / check_file)

    bad_yml = tmp_path / "bad.yml"
    bad_yml.write_text(bad_snippet)
    assert len(run_checks([check], parse_ansible_file(bad_yml))) == 1

    good_yml = tmp_path / "good.yml"
    good_yml.write_text(good_snippet)
    assert len(run_checks([check], parse_ansible_file(good_yml))) == 0
