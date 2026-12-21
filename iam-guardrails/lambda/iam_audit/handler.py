"""IAM hygiene auditor.

Reads the IAM credential report and customer-managed policies, then publishes
findings to SNS. Analysis functions are pure so they can be unit tested.
"""
import csv
import io
import json
import logging
import os
import time
from datetime import datetime, timezone

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)


def _parse(ts):
    if not ts or ts in ("N/A", "no_information"):
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _age_days(ts, now):
    parsed = _parse(ts)
    return None if parsed is None else (now - parsed).days


def analyze_report(rows, now, max_key_age, inactive_days):
    findings = []

    def add(severity, who, msg):
        findings.append({"severity": severity, "principal": who, "finding": msg})

    for r in rows:
        user = r["user"]

        if user == "<root_account>":
            if r["mfa_active"] != "true":
                add("CRITICAL", user, "Root account has no MFA")
            for n in ("1", "2"):
                if r[f"access_key_{n}_active"] == "true":
                    add("CRITICAL", user, f"Root account has active access key {n}")
            continue

        if r["password_enabled"] == "true":
            if r["mfa_active"] != "true":
                add("HIGH", user, "Console access without MFA")
            idle = _age_days(r["password_last_used"], now)
            if idle is not None and idle > inactive_days:
                add("MEDIUM", user, f"Console password unused for {idle} days")

        for n in ("1", "2"):
            if r[f"access_key_{n}_active"] != "true":
                continue
            rotated = _age_days(r[f"access_key_{n}_last_rotated"], now)
            if rotated is not None and rotated > max_key_age:
                add("MEDIUM", user, f"Access key {n} is {rotated} days old")
            used_raw = r[f"access_key_{n}_last_used_date"]
            if _parse(used_raw) is None:
                add("LOW", user, f"Access key {n} has never been used")
            else:
                idle = _age_days(used_raw, now)
                if idle > inactive_days:
                    add("MEDIUM", user, f"Access key {n} unused for {idle} days")

    return findings


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def policy_allows_everything(document):
    for stmt in _as_list(document.get("Statement")):
        if stmt.get("Effect") != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        if any(a in ("*", "*:*") for a in actions) and "*" in resources:
            return True
    return False


def _credential_rows(iam):
    for _ in range(15):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        time.sleep(2)
    content = iam.get_credential_report()["Content"].decode("utf-8")
    return list(csv.DictReader(io.StringIO(content)))


def _wildcard_policy_findings(iam):
    findings = []
    pages = iam.get_paginator("list_policies").paginate(Scope="Local", OnlyAttached=True)
    for page in pages:
        for pol in page["Policies"]:
            version = iam.get_policy_version(
                PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"]
            )
            if policy_allows_everything(version["PolicyVersion"]["Document"]):
                findings.append(
                    {
                        "severity": "HIGH",
                        "principal": pol["PolicyName"],
                        "finding": "Attached customer-managed policy allows Action * on Resource *",
                    }
                )
    return findings


def lambda_handler(event, context):
    iam = boto3.client("iam")
    sns = boto3.client("sns")
    now = datetime.now(timezone.utc)

    findings = analyze_report(
        _credential_rows(iam),
        now,
        int(os.environ.get("MAX_KEY_AGE_DAYS", "90")),
        int(os.environ.get("INACTIVE_DAYS", "90")),
    )
    findings += _wildcard_policy_findings(iam)

    log.info(json.dumps({"finding_count": len(findings), "findings": findings}))

    if findings:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda f: order[f["severity"]])
        body = "\n".join(
            f"[{f['severity']}] {f['principal']}: {f['finding']}" for f in findings
        )
        sns.publish(
            TopicArn=os.environ["TOPIC_ARN"],
            Subject=f"IAM audit: {len(findings)} finding(s)"[:100],
            Message=body,
        )

    return {"finding_count": len(findings)}
