locals {
  https = var.certificate_arn != null
  # The listener ports clients may reach: 443 and the redirecting 80 with a certificate, plain 80 without one.
  alb_ingress = {
    for p in setproduct(local.https ? [80, 443] : [80], var.alb_ingress_cidrs) :
    "${p[0]}-${p[1]}" => { port = p[0], cidr = p[1] }
  }
}

resource "aws_security_group" "alb" {
  name_prefix = "${var.name}-alb-"
  description = "Vulngraph load balancer"
  vpc_id      = var.vpc_id
  tags        = var.tags
  lifecycle { create_before_destroy = true }
}

resource "aws_vpc_security_group_ingress_rule" "alb_in" {
  for_each          = local.alb_ingress
  security_group_id = aws_security_group.alb.id
  cidr_ipv4         = each.value.cidr
  description       = "Clients"
  ip_protocol       = "tcp"
  from_port         = each.value.port
  to_port           = each.value.port
}

resource "aws_vpc_security_group_egress_rule" "alb_to_serve" {
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = aws_security_group.serve.id
  description                  = "To serve tasks"
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
}

resource "aws_lb" "this" {
  name               = var.name
  internal           = var.alb_internal
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = var.alb_subnet_ids
  tags               = var.tags

  drop_invalid_header_fields = true
  # The default "append": serve takes the last X-Forwarded-For entry (CLIENT_IP_HEADER), which is the address the
  # ALB itself saw, so a client cannot forge its own.
  xff_header_processing_mode = "append"

  lifecycle {
    precondition {
      condition     = var.alb_internal || var.certificate_arn != null
      error_message = "An internet-facing load balancer (alb_internal = false) needs certificate_arn: serve must not be reached over plain HTTP."
    }
  }
}

resource "aws_lb_target_group" "serve" {
  name_prefix = "vg-"
  port        = 8080
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = var.vpc_id
  tags        = var.tags

  # serve's own request deadline is 45s; only chat and the long LLM and scan routes run longer.
  deregistration_delay = 20

  health_check {
    path                = var.health_check_path
    matcher             = "200-299"
    interval            = 10
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  lifecycle { create_before_destroy = true }
}

resource "aws_lb_listener" "https" {
  count             = local.https ? 1 : 0
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = var.ssl_policy
  certificate_arn   = var.certificate_arn
  tags              = var.tags

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.serve.arn
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"
  tags              = var.tags

  default_action {
    type             = local.https ? "redirect" : "forward"
    target_group_arn = local.https ? null : aws_lb_target_group.serve.arn

    dynamic "redirect" {
      for_each = local.https ? [1] : []
      content {
        port        = "443"
        protocol    = "HTTPS"
        status_code = "HTTP_301"
      }
    }
  }
}
