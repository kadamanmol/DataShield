"""The AI device rules file (ai_device_v1.json): ids, titles, fix texts and severity logic.

Loaded once at import. The engine (app.rules.ai_device) decides when a rule fires; this module
only says what each rule is called and how to fix it.
"""

import json
from dataclasses import dataclass
from pathlib import Path

RULES_FILE = Path(__file__).with_name("ai_device_v1.json")
RISK_PREFIX = "AI-"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    subject: str  # "file" | "folder"
    severity: str  # name of the severity logic in the engine
    fix: str


def _load() -> tuple[str, dict[str, Rule]]:
    raw = json.loads(RULES_FILE.read_text(encoding="utf-8"))
    rules = {r["id"]: Rule(**r) for r in raw["rules"]}
    return str(raw["version"]), rules


VERSION, RULES = _load()


def is_risk(rule_id: str) -> bool:
    """Risk findings (AI-*) live in the findings table next to secret findings."""
    return rule_id.startswith(RISK_PREFIX)
