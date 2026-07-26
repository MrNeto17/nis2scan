resource "aws_db_instance" "customers" {
  identifier                  = "customers-db"
  engine                      = "postgres"
  storage_encrypted           = false
  publicly_accessible         = true
  auto_minor_version_upgrade  = false
  backup_retention_period     = 0
  deletion_protection         = false
}
