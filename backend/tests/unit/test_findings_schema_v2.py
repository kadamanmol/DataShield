"""Schema version 2 of the device findings upload: the on-device AI fields."""

import json
import uuid

import pytest
from pydantic import ValidationError

from app.devices.findings_schemas import FindingsUpload

FP = "a" * 64


def body(version: int, **extra: object) -> dict:
    finding = {
        "path": "/Users/a/Documents/offer.pdf",
        "line": 1,
        "rule_id": "confidential-payroll",
        "fingerprint": FP,
        "severity": "high",
    }
    finding.update(extra.pop("finding", {}))
    return {
        "schema_version": version,
        "batch_id": str(uuid.uuid4()),
        "scan_started_at": "2027-01-01T10:00:00+05:30",
        "scan_finished_at": "2027-01-01T10:01:00+05:30",
        "tools": [],
        "findings": [finding],
        "complete": True,
        **extra,
    }


def parse(b: dict) -> FindingsUpload:
    return FindingsUpload.model_validate_json(json.dumps(b))


def test_version_1_still_accepted() -> None:
    up = parse(body(1))
    assert up.ai_checks is None and up.findings[0].ai_note is None


def test_version_2_carries_ai_fields() -> None:
    up = parse(body(2, ai_checks="on", finding={"ai_note": "ai-label"}))
    assert up.ai_checks == "on"
    assert up.findings[0].ai_note == "ai-label"
    assert parse(body(2)).ai_checks is None


@pytest.mark.parametrize(
    "b",
    [
        body(1, ai_checks="on"),
        body(1, finding={"ai_note": "likely-example"}),
        body(2, ai_checks="maybe"),
        body(2, finding={"ai_note": "the value is hunter2"}),
        body(2, finding={"ai_reason": "placeholder"}),
        body(3),
    ],
)
def test_rejected(b: dict) -> None:
    with pytest.raises(ValidationError):
        parse(b)
