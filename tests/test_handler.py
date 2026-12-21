import sys
from datetime import datetime, timezone
from pathlib import Path

import importlib.util
_spec = importlib.util.spec_from_file_location("audit_handler", Path(__file__).resolve().parents[1] / "lambda" / "iam_audit" / "handler.py")
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
analyze_report, policy_allows_everything = _mod.analyze_report, _mod.policy_allows_everything

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def row(**kw):
    base = {
        "user": "alice", "password_enabled": "false", "password_last_used": "N/A",
        "mfa_active": "false",
        "access_key_1_active": "false", "access_key_1_last_rotated": "N/A",
        "access_key_1_last_used_date": "N/A",
        "access_key_2_active": "false", "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
    }
    base.update(kw)
    return base


def test_root_without_mfa_and_with_key_is_critical():
    rows = [row(user="<root_account>", access_key_1_active="true")]
    sev = [f["severity"] for f in analyze_report(rows, NOW, 90, 90)]
    assert sev == ["CRITICAL", "CRITICAL"]


def test_console_user_without_mfa():
    rows = [row(password_enabled="true", password_last_used="2026-12-01T00:00:00+00:00")]
    assert analyze_report(rows, NOW, 90, 90)[0]["finding"] == "Console access without MFA"


def test_old_key_flagged():
    rows = [row(access_key_1_active="true",
                access_key_1_last_rotated="2026-01-01T00:00:00+00:00",
                access_key_1_last_used_date="2026-12-10T00:00:00+00:00")]
    assert any("days old" in f["finding"] for f in analyze_report(rows, NOW, 90, 90))


def test_clean_user_has_no_findings():
    rows = [row(password_enabled="true", mfa_active="true",
                password_last_used="2026-12-10T00:00:00+00:00")]
    assert analyze_report(rows, NOW, 90, 90) == []


def test_wildcard_policy_detection():
    assert policy_allows_everything(
        {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}})
    assert not policy_allows_everything(
        {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})
