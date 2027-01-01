"""The rules files: ids, titles, fix texts and severity logic.

- ai_device_v1.json: AI device risk rules. AI-001 to AI-004 (engine app.rules.ai_device) run
  on a device's scan; AI-005 and AI-006 (app.rules.ai_mcp, app.rules.ai_mcp_engine) run on the
  local MCP proxy's events. RULES and VERSION below are this ruleset.
- cloud_aws_v1.json: AWS account rules (AWS-S3-*, AWS-IAM-*, AWS-ROOT-*), engine
  app.rules.cloud_aws. CLOUD_AWS_RULES and CLOUD_AWS_VERSION below are this ruleset.

Loaded once at import. The engines decide when a rule fires; this module only says what each
rule is called and how to fix it.
"""

import json
from dataclasses import dataclass
from pathlib import Path

RULES_FILE = Path(__file__).with_name("ai_device_v1.json")
CLOUD_AWS_RULES_FILE = Path(__file__).with_name("cloud_aws_v1.json")
RISK_PREFIX = "AI-"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    subject: str  # "file" | "folder" | "server"
    severity: str  # name of the severity logic in the engine
    fix: str


def _load() -> tuple[str, dict[str, Rule]]:
    raw = json.loads(RULES_FILE.read_text(encoding="utf-8"))
    rules = {r["id"]: Rule(**r) for r in raw["rules"]}
    return str(raw["version"]), rules


VERSION, RULES = _load()


@dataclass(frozen=True)
class CloudRule:
    id: str
    version: str
    title: str
    subject: str  # "bucket" | "identity" | "role" | "access_key" | "user" | "account"
    severity: str  # name of the severity logic in the engine
    maps_to: str | None  # DS-00x control, if any
    description: str
    fix: str


def _load_cloud_aws() -> tuple[str, dict[str, CloudRule]]:
    raw = json.loads(CLOUD_AWS_RULES_FILE.read_text(encoding="utf-8"))
    rules = {r["id"]: CloudRule(**r) for r in raw["rules"]}
    return str(raw["version"]), rules


CLOUD_AWS_VERSION, CLOUD_AWS_RULES = _load_cloud_aws()


def is_risk(rule_id: str) -> bool:
    """Risk findings (AI-*) live in the findings table next to secret findings."""
    return rule_id.startswith(RISK_PREFIX)
