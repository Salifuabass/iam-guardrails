# checkov:skip=CKV_AWS_26: SNS key policy for aws/sns blocks EventBridge publishing; use a CMK in production
resource "aws_sns_topic" "alerts" {
  name = "${var.project_name}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid       = "AllowEventBridgePublish"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

# ---------- Real-time: risky IAM changes ----------
resource "aws_cloudwatch_event_rule" "iam_changes" {
  name        = "${var.project_name}-risky-iam-changes"
  description = "Privilege-sensitive IAM API calls"
  event_pattern = jsonencode({
    source        = ["aws.iam"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["iam.amazonaws.com"]
      eventName = [
        "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
        "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
        "CreatePolicyVersion", "SetDefaultPolicyVersion",
        "CreateAccessKey", "CreateLoginProfile", "UpdateAssumeRolePolicy",
        "DeleteUserPermissionsBoundary", "DeleteRolePermissionsBoundary",
        "DeactivateMFADevice", "DeleteVirtualMFADevice",
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "iam_changes" {
  rule = aws_cloudwatch_event_rule.iam_changes.name
  arn  = aws_sns_topic.alerts.arn
}

# ---------- Real-time: root console sign-in ----------
resource "aws_cloudwatch_event_rule" "root_login" {
  name = "${var.project_name}-root-console-login"
  event_pattern = jsonencode({
    source        = ["aws.signin"]
    "detail-type" = ["AWS Console Sign In via CloudTrail"]
    detail        = { userIdentity = { type = ["Root"] } }
  })
}

resource "aws_cloudwatch_event_target" "root_login" {
  rule = aws_cloudwatch_event_rule.root_login.name
  arn  = aws_sns_topic.alerts.arn
}
