# Opt-in auto-remediation: deactivates (never deletes) stale access keys.
locals {
  remediation = var.enable_remediation ? 1 : 0
}

data "archive_file" "remediate" {
  count       = local.remediation
  type        = "zip"
  source_file = "${path.module}/../lambda/iam_remediate/handler.py"
  output_path = "${path.module}/build/iam_remediate.zip"
}

resource "aws_iam_role" "remediate" {
  count              = local.remediation
  name               = "${var.project_name}-remediate-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_cloudwatch_log_group" "remediate" {
  count             = local.remediation
  name              = "/aws/lambda/${var.project_name}-remediate"
  retention_in_days = 30
}

data "aws_iam_policy_document" "remediate" {
  count = local.remediation

  statement {
    sid       = "ListAndInspectKeys"
    actions   = ["iam:ListUsers", "iam:GetAccessKeyLastUsed"]
    resources = ["*"]
  }

  statement {
    sid = "PerUserActions"
    actions = [
      "iam:ListAccessKeys",
      "iam:ListUserTags",
      "iam:UpdateAccessKey",
    ]
    resources = ["arn:${local.partition}:iam::${local.account_id}:user/*"]
  }

  statement {
    sid       = "PublishSummary"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.remediate[0].arn}:*"]
  }
}

resource "aws_iam_role_policy" "remediate" {
  count  = local.remediation
  name   = "least-privilege-remediate"
  role   = aws_iam_role.remediate[0].id
  policy = data.aws_iam_policy_document.remediate[0].json
}

resource "aws_lambda_function" "remediate" {
  count            = local.remediation
  function_name    = "${var.project_name}-remediate"
  role             = aws_iam_role.remediate[0].arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.remediate[0].output_path
  source_code_hash = data.archive_file.remediate[0].output_base64sha256
  timeout          = 120
  memory_size      = 256

  environment {
    variables = {
      TOPIC_ARN               = aws_sns_topic.alerts.arn
      REMEDIATE_KEY_AGE_DAYS  = tostring(var.remediate_key_age_days)
      REMEDIATE_INACTIVE_DAYS = tostring(var.inactive_days)
      DRY_RUN                 = tostring(var.remediation_dry_run)
    }
  }

  depends_on = [aws_cloudwatch_log_group.remediate]
}

resource "aws_cloudwatch_event_rule" "remediate_schedule" {
  count               = local.remediation
  name                = "${var.project_name}-remediate-schedule"
  schedule_expression = var.audit_schedule
}

resource "aws_cloudwatch_event_target" "remediate_schedule" {
  count = local.remediation
  rule  = aws_cloudwatch_event_rule.remediate_schedule[0].name
  arn   = aws_lambda_function.remediate[0].arn
}

resource "aws_lambda_permission" "remediate_schedule" {
  count         = local.remediation
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.remediate_schedule[0].arn
}
