"""Access-key auto-remediation.

Deactivates (never deletes) active IAM user access keys that are too old or
unused for too long. Defaults to DRY_RUN. Users tagged iam-guardrails:exempt=true
are skipped. Decision logic is pure so it can be unit tested.
"""
import json
import logging
import os
from datetime import datetime, timezone

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

EXEMPT_TAG = "iam-guardrails:exempt"


def key_violation(create_date, last_used, now, max_age_days, inactive_days):
    """Return a human-readable reason if the key should be deactivated, else None."""
    age = (now - create_date).days
    if age > max_age_days:
        return f"key is {age} days old (limit {max_age_days})"
    idle = (now - (last_used or create_date)).days
    if idle > inactive_days:
        state = "unused" if last_used else "never used"
        return f"key {state} for {idle} days (limit {inactive_days})"
    return None


def is_exempt(tags):
    return any(t["Key"] == EXEMPT_TAG and t["Value"].lower() == "true" for t in tags)


def lambda_handler(event, context):
    iam = boto3.client("iam")
    sns = boto3.client("sns")
    now = datetime.now(timezone.utc)

    max_age = int(os.environ.get("REMEDIATE_KEY_AGE_DAYS", "120"))
    inactive = int(os.environ.get("REMEDIATE_INACTIVE_DAYS", "90"))
    dry_run = os.environ.get("DRY_RUN", "true").lower() != "false"

    actions = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            if is_exempt(iam.list_user_tags(UserName=name)["Tags"]):
                log.info(json.dumps({"skipped_exempt": name}))
                continue
            for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                if key["Status"] != "Active":
                    continue
                last = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
                reason = key_violation(
                    key["CreateDate"],
                    last["AccessKeyLastUsed"].get("LastUsedDate"),
                    now, max_age, inactive,
                )
                if not reason:
                    continue
                if not dry_run:
                    iam.update_access_key(
                        UserName=name, AccessKeyId=key["AccessKeyId"], Status="Inactive"
                    )
                actions.append(
                    {"user": name, "key": key["AccessKeyId"], "reason": reason,
                     "deactivated": not dry_run}
                )

    log.info(json.dumps({"dry_run": dry_run, "actions": actions}))

    if actions:
        mode = "DRY RUN - would deactivate" if dry_run else "Deactivated"
        body = "\n".join(f"{mode}: {a['user']} / {a['key']} - {a['reason']}" for a in actions)
        sns.publish(
            TopicArn=os.environ["TOPIC_ARN"],
            Subject=f"IAM remediation: {len(actions)} key(s)"[:100],
            Message=body,
        )

    return {"dry_run": dry_run, "count": len(actions)}
