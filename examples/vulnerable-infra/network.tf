variable "admin_cidrs" {
  description = "Who may reach the admin port"
  default     = ["0.0.0.0/0"]
}

resource "aws_security_group_rule" "admin_ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = var.admin_cidrs
  security_group_id = "sg-0123456789abcdef0"
}

resource "aws_vpc_security_group_ingress_rule" "rdp_v6" {
  security_group_id = "sg-0123456789abcdef0"
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
  cidr_ipv6         = "::/0"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket            = "company-audit-logs"
  block_public_acls = true
}
