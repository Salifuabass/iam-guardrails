# iam-guardrails

Opinionated AWS IAM security baseline in Terraform, with an automated auditor and keyless GitHub Actions CI.

## What it deploys

| Area | Resources |
|---|---|
| Preventive | Permissions boundary (anti privilege-escalation, no boundary removal, no disabling CloudTrail/GuardDuty), strong account password policy |
| Access model | MFA-gated, 1-hour developer role capped by the boundary; can only create `app-*` roles that carry the boundary |
| Detective (real-time) | EventBridge rules to SNS for risky IAM API calls and root console sign-ins |
| Detective (scheduled) | Python Lambda: credential-report audit (root MFA/keys, console users without MFA, stale keys/passwords) plus customer-managed policies allowing `*:*` |
| Remediation (opt-in) | Lambda that **deactivates** (never deletes) access keys older than 120 days or idle 90+ days; dry-run by default; users tagged `iam-guardrails:exempt=true` are skipped |
| Visibility | IAM Access Analyzer (external access; optional unused access) |
| CI/CD | GitHub Actions with OIDC (no long-lived keys), read-only role, fmt/validate/pytest/Checkov/plan |

## Deploy

```bash
cd terraform
cp example.tfvars terraform.tfvars   # edit values
terraform init
terraform apply
```

Confirm the SNS email subscription, then invoke the auditor once:

```bash
aws lambda invoke --function-name iam-guardrails-audit --region us-east-1 /dev/stdout
```

Deploy in `us-east-1`: IAM and root sign-in events are only delivered to EventBridge there.

## Enable the CI plan job

After the first apply, add repository variables `AWS_ROLE_ARN` (output `github_ci_role_arn`) and `ALERT_EMAIL`. The role trusts only `main` and pull requests from this repo, and is read-only: apply is deliberately manual.

## Auto-remediation

Off by default. Roll it out in stages:

```bash
# 1. Dry run: reports what it would deactivate, changes nothing
terraform apply -var enable_remediation=true
aws lambda invoke --function-name iam-guardrails-remediate --region us-east-1 /dev/stdout

# 2. After reviewing the SNS report, enforce
terraform apply -var enable_remediation=true -var remediation_dry_run=false
```

Safety: keys are set to `Inactive`, so they can be re-enabled instantly; the remediation threshold (120d) sits above the alert threshold (90d) so owners are warned first; the Lambda role has no `DeleteAccessKey`.

## Design decisions

- Boundary uses an allow-all-then-deny pattern so it caps rather than grants.
- The auditor Lambda's own role is least privilege; `GetPolicyVersion` is scoped to customer-managed policies.
- Local state for simplicity. Next step: S3 backend with native locking.
- Checkov runs in soft-fail mode; the SNS topic isn't CMK-encrypted because EventBridge needs publish access.

## Roadmap

- AWS Organizations SCPs for multi-account guardrails
- IAM Identity Center permission sets
- Security Hub integration
