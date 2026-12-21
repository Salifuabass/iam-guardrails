data "archive_file" "audit" {
  type        = "zip"
  source_file = "${path.module}/../lambda/iam_audit/handler.py"
  output_path = "${path.module}/build/iam_audit.zip"
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "audit" {
  name               = "${var.project_name}-audit-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_cloudwatch_log_group" "audit" {
  name              = "/aws/lambda/${var.project_name}-audit"
  retention_in_days = 30
}

data "aws_iam_policy_document" "audit" {
  statement {
    sid = "CredentialReportAndPolicyListing"
    actions = [
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "iam:ListPolicies",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ReadCustomerManagedPolicies"
    actions   = ["iam:GetPolicyVersion"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:policy/*"]
  }

  statement {
    sid       = "PublishFindings"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.audit.arn}:*"]
  }
}

resource "aws_iam_role_policy" "audit" {
  name   = "least-privilege-audit"
  role   = aws_iam_role.audit.id
  policy = data.aws_iam_policy_document.audit.json
}

resource "aws_lambda_function" "audit" {
  function_name    = "${var.project_name}-audit"
  role             = aws_iam_role.audit.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.audit.output_path
  source_code_hash = data.archive_file.audit.output_base64sha256
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      TOPIC_ARN        = aws_sns_topic.alerts.arn
      MAX_KEY_AGE_DAYS = tostring(var.max_key_age_days)
      INACTIVE_DAYS    = tostring(var.inactive_days)
    }
  }

  depends_on = [aws_cloudwatch_log_group.audit]
}

resource "aws_cloudwatch_event_rule" "audit_schedule" {
  name                = "${var.project_name}-audit-schedule"
  schedule_expression = var.audit_schedule
}

resource "aws_cloudwatch_event_target" "audit_schedule" {
  rule = aws_cloudwatch_event_rule.audit_schedule.name
  arn  = aws_lambda_function.audit.arn
}

resource "aws_lambda_permission" "audit_schedule" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.audit.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.audit_schedule.arn
}
