"""The effective-access engine and rules v2 against the synthetic account's answer sheet v2.

The engine (app.cloud.access), the rules (app.rules.cloud_aws) and the answer sheet were
written independently from docs/product/features/wave-2-contract.md; this test keeps them
agreeing, field by field.
"""

import sys
from datetime import datetime
from pathlib import Path

import pytest

pytest.importorskip("moto")

SYNTH = Path(__file__).resolve().parents[4] / "synthetic-environment" / "aws"
sys.path.insert(0, str(SYNTH))

from build_account import resolved_answer_sheet, synthetic_inventory  # noqa: E402

from app.cloud.access import effective_reach  # noqa: E402
from app.rules.cloud_aws import evaluate  # noqa: E402

FIELDS = (
    "principal_kind",
    "can_read",
    "can_write",
    "decision",
    "via",
    "policy_keys",
    "limits",
    "confidence",
)


@pytest.fixture(scope="module")
def inventory_and_sheet():
    inv = synthetic_inventory(2)
    return inv, resolved_answer_sheet(inv)


def test_reach_rows_match_the_answer_sheet(inventory_and_sheet):
    inv, sheet = inventory_and_sheet
    got = {
        (r["principal_arn"], r["bucket_arn"]): r
        for r in map(lambda x: x.to_dict(), effective_reach(inv))
    }
    exp = {(r["principal_arn"], r["bucket_arn"]): r for r in sheet["reach"]}
    assert sorted(got) == sorted(exp)
    for key, want in exp.items():
        assert {f: got[key][f] for f in FIELDS} == {f: want[f] for f in FIELDS}, key


def test_findings_match_the_answer_sheet(inventory_and_sheet):
    inv, sheet = inventory_and_sheet
    now = datetime.fromisoformat(inv["scanned_at"].replace("Z", "+00:00"))
    found = evaluate(inv, now=now, reach=effective_reach(inv))
    got = {(f.rule_id, f.subject_arn, f.severity) for f in found}
    want = {(f["rule_id"], f["subject_arn"], f["severity"]) for f in sheet["findings"]}
    assert got == want
    fired = {(f.rule_id, f.subject_arn) for f in found}
    for m in sheet["must_not_fire"]:
        assert (m.get("rule_id"), m.get("subject_arn")) not in fired, m
