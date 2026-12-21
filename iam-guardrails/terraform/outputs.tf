output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "permissions_boundary_arn" {
  value = aws_iam_policy.boundary.arn
}

output "developer_role_arn" {
  value = aws_iam_role.developer.arn
}

output "audit_function_name" {
  value = aws_lambda_function.audit.function_name
}

output "github_ci_role_arn" {
  value = try(aws_iam_role.github_ci[0].arn, null)
}

output "remediate_function_name" {
  value = try(aws_lambda_function.remediate[0].function_name, null)
}
