resource "aws_lb_listener" "syslog_forwarder" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/syslog/abc123"
  port              = 514
  protocol          = "HTTP"
}
