"""The rules files: ids, titles, fix texts and severity logic.

- ai_device_v1.json: AI device risk rules. AI-001 to AI-004 (engine app.rules.ai_device) run
  on a device's scan; AI-005 and AI-006 (app.rules.ai_mcp, app.rules.ai_mcp_engine) run on the
  local MCP proxy's events. RULES and VERSION below are this ruleset.
- cloud_aws_v1.json: AWS account rules (AWS-S3-*, AWS-IAM-*, AWS-ROOT-*), engine
  app.rules.cloud_aws. CLOUD_AWS_RULES and CLOUD_AWS_VERSION below are this ruleset.
- cloud_aws_v2.json: every v1 rule unchanged (rule version "1") plus AWS-RDS-*, AWS-KMS-*,
  AWS-CT-* and AWS-ACCESS-* (rule version "2"). CLOUD_AWS_V2_RULES and CLOUD_AWS_V2_VERSION
  below are this ruleset; the engine looks titles and fixes up here.

Loaded once at import. The engines decide when a rule fires; this module only says what each
rule is called and how to fix it.
"""

import json
from dataclasses import dataclass
from pathlib import Path

RULES_FILE = Path(__file__).with_name("ai_device_v1.json")
CLOUD_AWS_RULES_FILE = Path(__file__).with_name("cloud_aws_v1.json")
CLOUD_AWS_V2_RULES_FILE = Path(__file__).with_name("cloud_aws_v2.json")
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
    # "bucket" | "identity" | "role" | "access_key" | "user" | "account" | "database" |
    # "key" | "trail"
    subject: str
    severity: str  # name of the severity logic in the engine
    maps_to: str | None  # DS-00x control, if any
    description: str
    fix: str


def _load_cloud_aws(path: Path = CLOUD_AWS_RULES_FILE) -> tuple[str, dict[str, CloudRule]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    rules = {r["id"]: CloudRule(**r) for r in raw["rules"]}
    return str(raw["version"]), rules


CLOUD_AWS_VERSION, CLOUD_AWS_RULES = _load_cloud_aws()
CLOUD_AWS_V2_VERSION, CLOUD_AWS_V2_RULES = _load_cloud_aws(CLOUD_AWS_V2_RULES_FILE)
if any(CLOUD_AWS_V2_RULES.get(rule_id) != rule for rule_id, rule in CLOUD_AWS_RULES.items()):
    raise RuntimeError("cloud_aws_v2.json must keep every v1 rule unchanged")


def is_risk(rule_id: str) -> bool:
    """Risk findings (AI-*) live in the findings table next to secret findings."""
    return rule_id.startswith(RISK_PREFIX)
