# ---------- Account password policy ----------
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 24
}

# ---------- Permissions boundary ----------
data "aws_iam_policy_document" "boundary" {
  statement {
    sid       = "AllowWithinBoundary"
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }

  statement {
    sid    = "DenyBoundaryRemoval"
    effect = "Deny"
    actions = [
      "iam:DeleteUserPermissionsBoundary",
      "iam:DeleteRolePermissionsBoundary",
      "iam:PutUserPermissionsBoundary",
      "iam:PutRolePermissionsBoundary",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyEditingBoundaryPolicy"
    effect = "Deny"
    actions = [
      "iam:CreatePolicyVersion",
      "iam:DeletePolicy",
      "iam:DeletePolicyVersion",
      "iam:SetDefaultPolicyVersion",
    ]
    resources = [local.boundary_arn]
  }

  statement {
    sid       = "DenyIdentityCreationWithoutBoundary"
    effect    = "Deny"
    actions   = ["iam:CreateUser", "iam:CreateRole"]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_arn]
    }
  }

  statement {
    sid    = "DenyAttachingAdministratorAccess"
    effect = "Deny"
    actions = [
      "iam:AttachUserPolicy",
      "iam:AttachGroupPolicy",
      "iam:AttachRolePolicy",
    ]
    resources = ["*"]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["arn:${local.partition}:iam::aws:policy/AdministratorAccess"]
    }
  }

  statement {
    sid    = "DenyDisablingSecurityTooling"
    effect = "Deny"
    actions = [
      "cloudtrail:StopLogging",
      "cloudtrail:DeleteTrail",
      "guardduty:DeleteDetector",
      "access-analyzer:DeleteAnalyzer",
      "config:StopConfigurationRecorder",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "boundary" {
  name        = "${var.project_name}-boundary"
  description = "Permissions boundary: blocks privilege escalation and tampering with security tooling"
  policy      = data.aws_iam_policy_document.boundary.json
}

# ---------- Example developer role (MFA-gated, boundary-capped) ----------
data "aws_iam_policy_document" "developer_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }
}

resource "aws_iam_role" "developer" {
  name                 = "${var.project_name}-developer"
  assume_role_policy   = data.aws_iam_policy_document.developer_trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "developer_poweruser" {
  role       = aws_iam_role.developer.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/PowerUserAccess"
}

# PowerUserAccess excludes IAM. Allow only boundary-attached roles under app-*.
data "aws_iam_policy_document" "developer_iam" {
  statement {
    sid       = "CreateBoundedAppRoles"
    actions   = ["iam:CreateRole"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:role/app-*"]
    condition {
      test     = "StringEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_arn]
    }
  }

  statement {
    sid = "ManageAppRoles"
    actions = [
      "iam:DeleteRole",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:PassRole",
      "iam:GetRole",
    ]
    resources = ["arn:${local.partition}:iam::${local.account_id}:role/app-*"]
  }
}

resource "aws_iam_role_policy" "developer_iam" {
  name   = "bounded-iam-for-app-roles"
  role   = aws_iam_role.developer.id
  policy = data.aws_iam_policy_document.developer_iam.json
}

# ---------- IAM Access Analyzer ----------
resource "aws_accessanalyzer_analyzer" "external" {
  analyzer_name = "${var.project_name}-external"
  type          = "ACCOUNT"
}

resource "aws_accessanalyzer_analyzer" "unused" {
  count         = var.enable_unused_access_analyzer ? 1 : 0
  analyzer_name = "${var.project_name}-unused"
  type          = "ACCOUNT_UNUSED_ACCESS"

  configuration {
    unused_access {
      unused_access_age = var.inactive_days
    }
  }
}
