import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import importlib.util
_spec = importlib.util.spec_from_file_location("remediate_handler", Path(__file__).resolve().parents[1] / "lambda" / "iam_remediate" / "handler.py")
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
is_exempt, key_violation = _mod.is_exempt, _mod.key_violation

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def days_ago(n):
    return NOW - timedelta(days=n)


def test_old_key_flagged():
    assert "days old" in key_violation(days_ago(200), days_ago(1), NOW, 120, 90)


def test_idle_key_flagged():
    assert "unused" in key_violation(days_ago(100), days_ago(95), NOW, 120, 90)


def test_never_used_old_enough_flagged():
    assert "never used" in key_violation(days_ago(100), None, NOW, 120, 90)


def test_fresh_key_ok():
    assert key_violation(days_ago(10), None, NOW, 120, 90) is None


def test_exempt_tag():
    assert is_exempt([{"Key": "iam-guardrails:exempt", "Value": "True"}])
    assert not is_exempt([{"Key": "team", "Value": "x"}])
