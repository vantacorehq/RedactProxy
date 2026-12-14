"""Regression tests for the RedactProxy maintenance CLI."""
import contextlib
import io
import json
import tempfile
from pathlib import Path

from tools import check_policy, main


def _policy_file(data):
    directory = tempfile.TemporaryDirectory()
    path = Path(directory.name) / "policy.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return directory, path


def test_policy_check_uses_runtime_regex_safety_rules():
    directory, path = _policy_file({
        "custom": [{"name": "unsafe", "pattern": "(a+)+$"}]
    })
    try:
        errors = check_policy(path)
        assert errors
        assert "nested quantified groups" in errors[0]
    finally:
        directory.cleanup()


def test_policy_check_rejects_unknown_detector_names():
    directory, path = _policy_file({
        "actions": {"EMAL": "redact"},
        "disabled": ["PH0NE"],
    })
    try:
        errors = check_policy(path)
        assert any("actions: неизвестный тип EMAL" in error for error in errors)
        assert any("disabled: неизвестный тип PH0NE" in error for error in errors)
    finally:
        directory.cleanup()


def test_policy_check_rejects_duplicate_custom_detector_names():
    directory, path = _policy_file({
        "custom": [
            {"name": "employee", "pattern": r"EMP-\d+"},
            {"name": "EMPLOYEE", "pattern": r"STAFF-\d+"},
        ]
    })
    try:
        errors = check_policy(path)
        assert any("повторяющееся имя детектора EMPLOYEE" in error for error in errors)
    finally:
        directory.cleanup()


def test_policy_check_accepts_valid_custom_detector():
    directory, path = _policy_file({
        "custom": [{"name": "employee", "pattern": r"\bEMP-\d{5}\b"}],
        "actions": {"EMPLOYEE": "redact"},
    })
    try:
        assert check_policy(path) == []
    finally:
        directory.cleanup()


def test_benchmark_rejects_zero_iterations():
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        result = main(["bench", "-n", "0"])
    assert result == 2
    assert "1..10000000" in stderr.getvalue()


def test_policy_check_rejects_empty_action_names():
    directory, path = _policy_file({
        "actions": {"": "mask"},
    })
    try:
        errors = check_policy(path)
        assert errors
        assert any("имена типов должны быть непустыми строками" in error for error in errors)
    finally:
        directory.cleanup()


def test_policy_check_rejects_unknown_top_level_keys():
    directory, path = _policy_file({"unmask_response": False})
    try:
        errors = check_policy(path)
        assert errors
        assert "unknown policy key" in errors[0]
    finally:
        directory.cleanup()


def test_policy_check_rejects_unknown_custom_detector_fields():
    directory, path = _policy_file({
        "custom": [{
            "name": "employee",
            "pattern": r"EMP-\\d+",
            "ignore_csae": True,
        }]
    })
    try:
        errors = check_policy(path)
        assert errors
        assert "unknown custom detector field" in errors[0]
    finally:
        directory.cleanup()
