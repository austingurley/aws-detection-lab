data "aws_caller_identity" "current" {}

data "aws_cloudwatch_log_group" "cloudtrail" {
  name = var.cloudtrail_log_group_name
}

locals {
  account_id    = data.aws_caller_identity.current.account_id
  function_name = "soc-lab-detections"

  # Must cover every event that src/detections.py can match. Filtering here
  # keeps Lambda from running on routine activity.
  watched_events = [
    "CreateAccessKey",
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
    "AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules",
    "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
    "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
  ]

  filter_pattern = format("{ %s }", join(" || ", concat(
    ["($.userIdentity.type = \"Root\")"],
    [for name in local.watched_events : "($.eventName = \"${name}\")"],
  )))
}

resource "aws_cloudwatch_log_subscription_filter" "detections" {
  name            = "soc-lab-detections"
  log_group_name  = data.aws_cloudwatch_log_group.cloudtrail.name
  filter_pattern  = local.filter_pattern
  destination_arn = aws_lambda_function.detections.arn

  depends_on = [aws_lambda_permission.logs]
}
