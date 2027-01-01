"""A frozen schema_version 1 inventory of the synthetic AWS account and its answer sheet
(tests/fixtures/aws_inventory_v1.json, aws_answer_sheet_v1.json).

The live synthetic account (synthetic-environment/aws/) moves to inventory schema 2 in wave 2
(no scanner `reach`, more resources). The backend keeps ingesting v1 inventories unchanged, so
its v1 tests read this copy instead of scanning moto: they keep testing exactly the v1 path
whatever the scanner produces now. Its dates are consistent with its own `scanned_at`, which
is what the rules measure key ages against.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


@cache
def _text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def inventory_v1() -> dict[str, Any]:
    """A fresh copy of the frozen v1 inventory."""
    return json.loads(_text("aws_inventory_v1.json"))


def answer_sheet_v1() -> dict[str, Any]:
    return json.loads(_text("aws_answer_sheet_v1.json"))
