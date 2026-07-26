resource "aws_ebs_volume" "app_data" {
  availability_zone = "eu-west-1a"
  size              = 100
  encrypted         = false
}
