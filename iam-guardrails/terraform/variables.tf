variable "region" {
  description = "Deploy in us-east-1: IAM and root sign-in events are only delivered to EventBridge there."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  type    = string
  default = "iam-guardrails"
}

variable "alert_email" {
  description = "Email subscribed to security alerts (must confirm the SNS subscription)."
  type        = string
}

variable "max_key_age_days" {
  type    = number
  default = 90
}

variable "inactive_days" {
  type    = number
  default = 90
}

variable "audit_schedule" {
  type    = string
  default = "rate(1 day)"
}

variable "github_repo" {
  description = "owner/repo allowed to assume the read-only CI role via OIDC. Leave empty to skip."
  type        = string
  default     = ""
}

variable "enable_unused_access_analyzer" {
  description = "IAM Access Analyzer unused-access findings are a paid feature."
  type        = bool
  default     = false
}

variable "enable_remediation" {
  description = "Deploy the access-key auto-remediation Lambda."
  type        = bool
  default     = false
}

variable "remediation_dry_run" {
  description = "When true, remediation only reports what it would deactivate."
  type        = bool
  default     = true
}

variable "remediate_key_age_days" {
  description = "Deactivate active keys older than this. Keep above max_key_age_days so alerts come first."
  type        = number
  default     = 120
}
