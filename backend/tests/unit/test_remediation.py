"""Fix-it pieces that need no database: the fix catalogue and its coverage of every rule,
filling commands in per finding, the remediation state machine and permissions, and the
finding summaries the fix API returns."""

import hashlib
import json
import shlex
import uuid
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.exposure.schemas import FindingOut, RiskOut
from app.remediation import catalog, states
from app.remediation.schemas import RemediationUpdate
from app.remediation.states import ChangeError
from app.remediation.subjects import FindingFacts, summarize
from app.rules.catalog import (
    CLOUD_AWS_RULES_FILE,
    CLOUD_AWS_V2_RULES_FILE,
    RULES_FILE,
)

REPO = Path(__file__).resolve().parents[3]
AGENT_RULES = REPO / "data-plane" / "agent" / "internal" / "secrets" / "rules.json"
# The on-device AI's labels (data-plane/agent/internal/secrets/aicheck.go).
AI_LABELS = [
    "confidential-payroll",
    "confidential-medical",
    "confidential-personal-data",
    "confidential-legal",
    "confidential-hr",
    "confidential-financial",
    "confidential-business",
]
DEVICE = uuid.UUID(int=7)


def rule_ids(path: Path) -> list[str]:
    return [r["id"] for r in json.loads(path.read_text(encoding="utf-8"))["rules"]]


def agent_rule_ids() -> list[str]:
    if not AGENT_RULES.exists():  # the backend alone, without the agent's tree
        return ["aws-access-key-id", "private-key", "card-number", "sensitive-file-name"]
    return rule_ids(AGENT_RULES)


# ---------------------------------------------------------------- coverage


@pytest.mark.parametrize("path", [RULES_FILE, CLOUD_AWS_RULES_FILE, CLOUD_AWS_V2_RULES_FILE])
def test_every_rule_in_the_rule_files_has_its_own_entry(path):
    missing = [r for r in rule_ids(path) if r not in catalog.ENTRIES]
    assert missing == [], f"{path.name}: no fix catalogue entry for {missing}"


def test_every_device_secret_rule_has_a_fix():
    for rule_id in agent_rule_ids() + AI_LABELS:
        entry = catalog.entry_for(rule_id)
        assert entry is not None, rule_id
        assert entry.steps


def test_wildcards():
    assert catalog.entry_for("github-token").rule_id == catalog.SECRET_KEY
    assert catalog.entry_for("some-future-secret").rule_id == catalog.SECRET_KEY
    assert catalog.entry_for("confidential-hr").rule_id == catalog.CONFIDENTIAL_KEY
    assert catalog.entry_for("card-number").rule_id == "card-number"
    # Risk and AWS rules never fall back to the secret entry.
    assert catalog.entry_for("AI-999") is None
    assert catalog.entry_for("AWS-NEW-001") is None


def test_no_stray_entries():
    known = (
        set(rule_ids(RULES_FILE))
        | set(rule_ids(CLOUD_AWS_V2_RULES_FILE))
        | set(agent_rule_ids())
        | {catalog.SECRET_KEY, catalog.CONFIDENTIAL_KEY}
    )
    assert set(catalog.ENTRIES) <= known


@pytest.mark.parametrize("entry", list(catalog.ENTRIES.values()), ids=lambda e: e.rule_id)
def test_entries_are_well_formed(entry):
    assert entry.title and entry.steps and all(s.strip() for s in entry.steps)
    assert entry.verify in catalog.VERIFY_KINDS
    cloud = entry.rule_id.startswith("AWS-")
    if entry.agent_fix is not None:
        assert not cloud
        assert entry.agent_fix.command in catalog.AGENT_COMMANDS
        assert set(entry.agent_fix.args_from) <= set(catalog.AGENT_ARGS)
        assert entry.agent_fix.args_from[:2] == ("tool", "server")
        assert ("keep" in entry.agent_fix.args_from) == (
            entry.agent_fix.command == "narrow-folders"
        )
    if entry.cloud_commands:
        assert cloud
    for template in entry.cloud_commands:
        assert template.startswith("aws ")
        for hole in catalog.HOLE.findall(template):
            assert hole in catalog.CLOUD_VARS, (entry.rule_id, hole)


def test_catalogue_file_shape():
    raw = json.loads(catalog.CATALOG_FILE.read_text(encoding="utf-8"))
    assert raw["version"] == catalog.VERSION == "1"
    for item in raw["entries"]:
        assert set(item) <= {"rule_id", "title", "steps", "agent_fix", "cloud_fix", "verify"}
        if "cloud_fix" in item:
            assert item["cloud_fix"]["run_it_yourself"] is True


# ---------------------------------------------------------------- agent commands


def test_narrow_folders_command():
    ctx = catalog.device_context(
        "AI-002", {}, tool_id="cursor", server="fs-home", folder="/Users/alice"
    )
    fix = catalog.fix_for("AI-002", ctx)
    assert fix.agent_command == (
        "datashield-agent fix narrow-folders --tool cursor --server fs-home "
        "--keep /Users/alice/YOUR-PROJECT-FOLDER"
    )
    assert fix.cloud_commands == [] and fix.verify == "next_scan"


def test_values_are_shell_quoted():
    ctx = {"tool": "claude-desktop", "server": "my files; rm -rf ~", "folder": "/Users/a b/c"}
    cmd = catalog.agent_command(catalog.ENTRIES["AI-003"].agent_fix, ctx)
    assert shlex.split(cmd) == [
        "datashield-agent",
        "fix",
        "narrow-folders",
        "--tool",
        "claude-desktop",
        "--server",
        "my files; rm -rf ~",
        "--keep",
        "/Users/a b/c/YOUR-PROJECT-FOLDER",
    ]


def test_windows_folder():
    ctx = {"tool": "cursor", "server": "fs", "folder": "C:\\Users\\alice"}
    cmd = catalog.agent_command(catalog.ENTRIES["AI-002"].agent_fix, ctx)
    assert shlex.split(cmd)[-1] == "C:\\Users\\alice\\YOUR-PROJECT-FOLDER"


def test_missing_values_give_no_command():
    fix = catalog.ENTRIES["AI-002"].agent_fix
    assert catalog.agent_command(fix, {"tool": "cursor", "server": "fs", "folder": None}) is None
    assert catalog.agent_command(fix, {"tool": None, "server": "fs", "folder": "/x"}) is None
    assert catalog.agent_command(None, {"tool": "a", "server": "b"}) is None


def test_file_risk_wraps_the_server_that_can_send_out():
    details = {
        "secrets": [{"rule_id": "github-token", "line": 2, "severity": "high"}],
        "reachable_by": [
            {"tool_id": "claude-desktop", "server": "filesystem", "write": False,
             "egress": False, "tool_egress": True},
            {"tool_id": "cursor", "server": "web", "write": False, "egress": True,
             "tool_egress": True},
        ],
    }  # fmt: skip
    fix = catalog.fix_for("AI-004", catalog.device_context("AI-004", details))
    assert fix.agent_command == "datashield-agent fix wrap-server --tool cursor --server web"


def test_secret_findings_have_steps_but_no_command():
    fix = catalog.fix_for("github-token", catalog.device_context("github-token", {}))
    assert fix.steps and fix.agent_command is None and fix.cloud_commands == []


def test_unknown_rule_gets_an_empty_fix():
    fix = catalog.fix_for("AI-999", {})
    assert fix.steps == [] and fix.agent_command is None and fix.cloud_commands == []


# ---------------------------------------------------------------- AWS commands


def cloud_details(rule_id, arn, kind, **extra):
    return {
        "title": "t",
        "fix": "f",
        "subject_arn": arn,
        "subject_kind": kind,
        "key_last4": extra.pop("key_last4", None),
        "cloud_account_id": str(uuid.UUID(int=9)),
        **extra,
    }


def test_bucket_commands():
    d = cloud_details("AWS-S3-001", "arn:aws:s3:::acme-public", "bucket")
    fix = catalog.fix_for("AWS-S3-001", catalog.cloud_context(d))
    assert fix.cloud_commands == [
        "aws s3api put-public-access-block --bucket acme-public --public-access-block-"
        "configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,"
        "RestrictPublicBuckets=true"
    ]
    logging = catalog.fix_for("AWS-S3-004", catalog.cloud_context(d)).cloud_commands
    assert logging == [
        "aws s3api put-bucket-logging --bucket acme-public --bucket-logging-status "
        "'LoggingEnabled={TargetBucket=YOUR-LOG-BUCKET,TargetPrefix=acme-public/}'"
    ]


def test_user_and_role_commands_pick_their_kind():
    user = cloud_details("AWS-IAM-001", "arn:aws:iam::123456789012:user/ops/alice", "user")
    cmds = catalog.fix_for("AWS-IAM-001", catalog.cloud_context(user)).cloud_commands
    assert cmds and all("--user-name alice" in c for c in cmds)
    role = cloud_details("AWS-IAM-001", "arn:aws:iam::123456789012:role/Deploy", "role")
    cmds = catalog.fix_for("AWS-IAM-001", catalog.cloud_context(role)).cloud_commands
    assert cmds and all("--role-name Deploy" in c for c in cmds)


def test_access_key_is_named_by_its_last_4_only():
    d = cloud_details("AWS-IAM-003", "arn:aws:iam::123456789012:user/ci", "user", key_last4="WXYZ")
    cmds = catalog.fix_for("AWS-IAM-003", catalog.cloud_context(d)).cloud_commands
    assert cmds[-1] == (
        "aws iam update-access-key --user-name ci --access-key-id KEY-ID-ENDING-IN-WXYZ "
        "--status Inactive"
    )


def test_database_key_and_trail_commands():
    db = cloud_details(
        "AWS-RDS-001",
        "arn:aws:rds:eu-west-1:123456789012:db:orders",
        "database",
        db_id="orders",
        region="eu-west-1",
    )
    assert catalog.fix_for("AWS-RDS-001", catalog.cloud_context(db)).cloud_commands == [
        "aws rds modify-db-instance --db-instance-identifier orders --no-publicly-accessible "
        "--apply-immediately --region eu-west-1"
    ]
    key_id = "1234abcd-12ab-34cd-56ef-1234567890ab"
    key = cloud_details(
        "AWS-KMS-001",
        f"arn:aws:kms:us-east-1:123456789012:key/{key_id}",
        "key",
        key_id=key_id,
        region="us-east-1",
    )
    assert catalog.fix_for("AWS-KMS-001", catalog.cloud_context(key)).cloud_commands == [
        f"aws kms enable-key-rotation --key-id {key_id} --region us-east-1"
    ]
    trail = cloud_details(
        "AWS-CT-002",
        "arn:aws:cloudtrail:us-east-1:123456789012:trail/main",
        "trail",
        name="main",
        home_region="us-east-1",
    )
    assert catalog.fix_for("AWS-CT-002", catalog.cloud_context(trail)).cloud_commands == [
        "aws cloudtrail update-trail --name main --enable-log-file-validation --region us-east-1"
    ]


def test_root_has_steps_and_no_command():
    d = cloud_details("AWS-ROOT-001", "arn:aws:iam::123456789012:root", "account")
    fix = catalog.fix_for("AWS-ROOT-001", catalog.cloud_context(d))
    assert fix.steps and fix.cloud_commands == [] and fix.agent_command is None


@pytest.mark.parametrize(
    "bad",
    ["Bad_Bucket", "a;rm -rf /", "x$(id)", "acme bucket", "a'b", "a"],
)
def test_values_that_could_break_a_command_leave_it_out(bad):
    assert catalog.fill_template("aws s3api x --bucket {bucket}", {"bucket": bad}) is None
    assert catalog.fill_template("aws s3api x --bucket {bucket}", {}) is None
    assert catalog.fill_template("aws x {nope}", {"nope": "a"}) is None


def test_odd_iam_names_are_left_out():
    d = cloud_details("AWS-IAM-005", "arn:aws:iam::123456789012:user/a b", "user")
    assert catalog.fix_for("AWS-IAM-005", catalog.cloud_context(d)).cloud_commands == []


# ---------------------------------------------------------------- state machine


def test_people_move_between_active_states_and_dismiss():
    assert states.transition(None, None, None) == states.Outcome("open", None, None)
    assert states.transition("open", "in_progress", None).state == "in_progress"
    assert states.transition("in_progress", "fixed_pending_verify", None).state == (
        "fixed_pending_verify"
    )
    assert states.transition("fixed_pending_verify", "open", None).state == "open"
    out = states.transition("open", "dismissed", "false_positive")
    assert out == states.Outcome("dismissed", "false_positive", "suppressed")


def test_dismiss_needs_a_reason_and_only_dismiss_takes_one():
    with pytest.raises(ChangeError) as e:
        states.transition("open", "dismissed", None)
    assert e.value.status == 422
    with pytest.raises(ChangeError):
        states.transition("open", "in_progress", "accepted_risk")
    with pytest.raises(ChangeError):
        states.transition("open", "dismissed", "because")


def test_reopening_a_dismissed_one_reopens_the_finding():
    assert states.transition("dismissed", "open", None) == states.Outcome("open", None, "open")
    assert states.transition("dismissed", "in_progress", None).finding_status == "open"
    # Staying dismissed keeps the reason, or takes a new one; the finding is left alone.
    assert states.transition("dismissed", None, None, "other") == states.Outcome(
        "dismissed", "other", None
    )
    assert states.transition("dismissed", "dismissed", "accepted_risk", "other") == (
        states.Outcome("dismissed", "accepted_risk", None)
    )


def test_only_a_scan_verifies():
    for start in ("open", "in_progress", "fixed_pending_verify", "dismissed", None):
        with pytest.raises(ChangeError):
            states.transition(start, "verified", None)
    assert states.transition("verified", "open", None).state == "open"
    assert states.transition("verified", None, None).state == "verified"
    with pytest.raises(ChangeError):
        states.transition("verified", "in_progress", None)
    with pytest.raises(ChangeError):
        states.transition("dismissed", "fixed_pending_verify", None)


def test_create_straight_into_a_state():
    assert states.transition(None, "in_progress", None).state == "in_progress"
    assert states.transition(None, "dismissed", "other").finding_status == "suppressed"


def test_permissions():
    me, other = uuid.uuid4(), uuid.uuid4()
    for role in ("owner", "admin"):
        assert states.may_change(role, me, None) and states.may_assign(role)
    for role in ("analyst", "viewer"):
        assert not states.may_assign(role)
        assert not states.may_change(role, me, None)
        assert not states.may_change(role, me, other)
        assert states.may_change(role, me, me)


def test_notes():
    assert states.clean_note(None) is None
    assert states.clean_note("   ") is None
    assert states.clean_note("line one\nline two\t<b>kept as text</b>") == (
        "line one\nline two\t<b>kept as text</b>"
    )
    assert states.clean_note("x" * 2000) == "x" * 2000
    with pytest.raises(ChangeError):
        states.clean_note("x" * 2001)
    with pytest.raises(ChangeError):
        states.clean_note("bell\x07")


def test_update_body():
    body = RemediationUpdate.model_validate({"assignee_user_id": None})
    assert body.model_fields_set == {"assignee_user_id"}
    with pytest.raises(ValidationError):
        RemediationUpdate.model_validate({"state": "done"})
    with pytest.raises(ValidationError):
        RemediationUpdate.model_validate({"finding_id": str(uuid.uuid4())})
    with pytest.raises(ValidationError):
        RemediationUpdate.model_validate({"note": "x" * 2001})


# ---------------------------------------------------------------- summaries


def fp(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def test_device_secret_summary_has_no_fingerprint():
    facts = FindingFacts(
        id=uuid.uuid4(),
        rule_id="github-token",
        severity="critical",
        status="open",
        details={},
        asset_path="/Users/alice/app/.env",
        asset_display_path="/Users/alice/app/.env",
        asset_source_kind="device",
        asset_source_id=DEVICE,
    )
    finding, fix = summarize(facts)
    assert finding.severity == "high" and finding.source == "device"
    assert finding.device_id == DEVICE and finding.cloud_account_id is None
    assert finding.subject.kind == "file" and finding.subject.label == "/Users/alice/app/.env"
    assert finding.title == "Secret in a file"
    assert fix.agent_command is None and fix.cloud_commands == [] and fix.steps
    assert fp("x") not in finding.model_dump_json() + fix.model_dump_json()


def test_folder_risk_summary():
    facts = FindingFacts(
        id=uuid.uuid4(),
        rule_id="AI-002",
        severity="high",
        status="open",
        details={"tool_id": "cursor", "server": "fs-home", "folder_path": "/Users/alice"},
        asset_path="/Users/alice",
        asset_display_path="/Users/alice",
        asset_source_kind="device",
        asset_source_id=DEVICE,
        accessor_name="fs-home",
        accessor_product="cursor",
        accessor_source_kind="device",
        accessor_source_id=DEVICE,
    )
    finding, fix = summarize(facts)
    assert finding.title == "AI tool can read your whole home folder"
    assert finding.subject.model_dump() == {
        "kind": "folder",
        "label": "/Users/alice",
        "path": "/Users/alice",
        "tool_id": "cursor",
        "server": "fs-home",
        "arn": None,
    }
    assert fix.agent_command.startswith("datashield-agent fix narrow-folders --tool cursor")


def test_hashed_folder_gives_no_command():
    facts = FindingFacts(
        id=uuid.uuid4(),
        rule_id="AI-003",
        severity="medium",
        status="open",
        details={"tool_id": "cursor", "server": "fs", "folder_path": "ab" * 32},
        asset_path="ab" * 32,
        asset_display_path=None,
        asset_source_kind="device",
        asset_source_id=DEVICE,
        accessor_name="fs",
        accessor_product="cursor",
        accessor_source_kind="device",
        accessor_source_id=DEVICE,
    )
    _, fix = summarize(facts)
    assert fix.agent_command is None and fix.steps


def test_server_risk_summary():
    facts = FindingFacts(
        id=uuid.uuid4(),
        rule_id="AI-005",
        severity="high",
        status="resolved",
        details={"tool_id": "claude-desktop", "server": "fetch"},
        accessor_name="fetch",
        accessor_product="claude-desktop",
        accessor_source_kind="device",
        accessor_source_id=DEVICE,
    )
    finding, fix = summarize(facts)
    assert finding.subject.kind == "server"
    assert finding.subject.label == "claude-desktop/fetch"
    assert finding.device_id == DEVICE and finding.status == "resolved"
    assert fix.agent_command is None and fix.steps


def test_cloud_summary():
    account = uuid.UUID(int=9)
    facts = FindingFacts(
        id=uuid.uuid4(),
        rule_id="AWS-S3-003",
        severity="low",
        status="suppressed",
        details=cloud_details("AWS-S3-003", "arn:aws:s3:::logs-bucket", "bucket")
        | {"title": "Versioning off"},
        asset_path="logs-bucket",
        asset_source_kind="cloud_account",
        asset_source_id=account,
    )
    finding, fix = summarize(facts)
    assert finding.source == "cloud" and finding.cloud_account_id == account
    assert finding.device_id is None and finding.title == "Versioning off"
    assert finding.subject.kind == "bucket" and finding.subject.arn == "arn:aws:s3:::logs-bucket"
    assert fix.agent_command is None
    assert fix.cloud_commands == [
        "aws s3api put-bucket-versioning --bucket logs-bucket "
        "--versioning-configuration Status=Enabled"
    ]


def test_exposure_rows_carry_a_remediation_state():
    assert FindingOut.model_fields["remediation_state"].default is None
    assert RiskOut.model_fields["remediation_state"].default is None
