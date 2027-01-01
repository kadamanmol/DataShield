"""AI-005 / AI-006 grouping logic (app.rules.ai_mcp), the rules file and the risk response
model, without a database."""

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

from app.exposure.schemas import McpEvidence, RiskOut
from app.rules.ai_mcp import (
    MCP_RULES,
    SEVERITY_LOGIC,
    WINDOW,
    EventGroup,
    ServerInfo,
    compute_mcp_risks,
    mcp_risk_key,
    rule_for,
)
from app.rules.catalog import RULES

T0 = datetime(2027, 1, 1, 10, 0, tzinfo=UTC)
FETCH = ServerInfo(uuid.UUID(int=1), "claude-desktop", "fetch", True)
LOCAL = ServerInfo(uuid.UUID(int=2), "claude-desktop", "filesystem", False)
OLD = ServerInfo(uuid.UUID(int=3), "cursor", "legacy", None)
SERVERS = {(s.tool_id, s.name): s for s in (FETCH, LOCAL, OLD)}


def group(
    server: ServerInfo | tuple[str, str] = FETCH,
    rule: str = "aws-access-key-id",
    severity: str = "high",
    action: str = "logged",
    tool_name: str = "fetch",
    events: int = 1,
    matches: int = 1,
    first: int = 0,
    last: int = 0,
) -> EventGroup:
    tool_id, name = (server.tool_id, server.name) if isinstance(server, ServerInfo) else server
    return EventGroup(
        tool_id=tool_id,
        server_name=name,
        rule_id=rule,
        severity=severity,
        action=action,
        tool_name=tool_name,
        events=events,
        matches=matches,
        first_at=T0 + timedelta(hours=first),
        last_at=T0 + timedelta(hours=last),
    )


def brief(risks) -> list[tuple]:
    return [(r.rule_id, r.severity, r.accessor_id, r.secret_rule_id) for r in risks]


def test_rules_file_and_catalog_agree() -> None:
    assert set(MCP_RULES) <= set(RULES)
    for rule_id in MCP_RULES:
        assert RULES[rule_id].subject == "server"
        assert RULES[rule_id].severity == SEVERITY_LOGIC[rule_id]
        assert RULES[rule_id].title and RULES[rule_id].fix
    assert RULES["AI-005"].title == "Secret sent to an AI tool that can send data out"
    assert RULES["AI-006"].title == "Secret blocked before reaching an AI tool"
    assert WINDOW == timedelta(days=30)


def test_which_rule_an_action_feeds() -> None:
    assert rule_for("logged", True) == "AI-005"
    assert rule_for("redacted", True) == "AI-005"
    assert rule_for("logged", False) is None
    assert rule_for("redacted", None) is None  # unknown egress never fires
    assert rule_for("blocked", True) == "AI-006"
    assert rule_for("blocked", False) == "AI-006"
    assert rule_for("too_large", True) is None


def test_ai005_only_for_servers_that_can_send_out() -> None:
    risks = compute_mcp_risks(
        [
            group(FETCH),
            group(LOCAL),
            group(OLD),
            group(("claude-desktop", "unknown-server")),  # no accessor: no risk
        ],
        SERVERS,
    )
    assert brief(risks) == [("AI-005", "high", FETCH.id, "aws-access-key-id")]


def test_one_risk_per_server_and_secret_rule_with_summed_details() -> None:
    risks = compute_mcp_risks(
        [
            group(action="logged", tool_name="fetch", events=2, matches=3, first=1, last=5),
            group(action="redacted", tool_name="post", events=1, matches=4, first=0, last=9),
            group(severity="medium", action="logged", tool_name="fetch", events=1, last=2),
            group(rule="github-token", severity="low", events=1, matches=1),
        ],
        SERVERS,
    )
    assert brief(risks) == [
        ("AI-005", "high", FETCH.id, "aws-access-key-id"),
        ("AI-005", "low", FETCH.id, "github-token"),
    ]
    d = risks[0].details
    assert d == {
        "tool_id": "claude-desktop",
        "server": "fetch",
        "secret_rule_id": "aws-access-key-id",
        "secret_severity": "high",
        "events": 4,
        "matches": 8,
        "by_action": {"logged": 3, "redacted": 1},
        "first_event_at": T0.isoformat(),
        "last_event_at": (T0 + timedelta(hours=9)).isoformat(),
        "tool_name": "post",
        "action": "redacted",
        "tool_names": ["fetch", "post"],
        "window_days": 30,
    }
    # The risk's severity is the secret rule's: low stays low.
    assert risks[1].severity == "low" and risks[1].details["secret_severity"] == "low"


def test_ai006_is_low_and_grouped_apart_from_ai005() -> None:
    risks = compute_mcp_risks(
        [
            group(action="blocked", events=2, last=3),
            group(action="logged", events=1, last=1),
            group(LOCAL, action="blocked", severity="medium"),
        ],
        SERVERS,
    )
    assert sorted(brief(risks), key=str) == sorted(
        [
            ("AI-005", "high", FETCH.id, "aws-access-key-id"),
            ("AI-006", "low", FETCH.id, "aws-access-key-id"),
            ("AI-006", "low", LOCAL.id, "aws-access-key-id"),
        ],
        key=str,
    )
    blocked = next(r for r in risks if r.rule_id == "AI-006" and r.accessor_id == FETCH.id)
    assert blocked.details["by_action"] == {"blocked": 2}
    assert blocked.details["secret_severity"] == "high"
    assert blocked.details["action"] == "blocked"
    local = next(r for r in risks if r.accessor_id == LOCAL.id)
    assert local.details["secret_severity"] == "medium"


def test_nothing_to_group() -> None:
    assert compute_mcp_risks([], SERVERS) == []
    assert compute_mcp_risks([group()], {}) == []
    odd = [
        group(severity="critical"),
        group(severity=""),
        group(action="too_large"),
        group(events=0),
    ]
    assert compute_mcp_risks(odd, SERVERS) == []


def test_tool_names_are_bounded_and_empty_names_left_out() -> None:
    groups = [group(tool_name=f"t{i:02d}", last=i) for i in range(30)] + [group(tool_name="")]
    (risk,) = compute_mcp_risks(groups, SERVERS)
    assert len(risk.details["tool_names"]) == 20
    assert "" not in risk.details["tool_names"]
    assert risk.details["tool_name"] == "t29"  # the latest event's
    assert risk.details["events"] == 31


def test_risk_key_recipe() -> None:
    """Same recipe as app.rules.ai_device.risk_key, so both engines share one key space."""
    device = uuid.UUID(int=9)
    (risk,) = compute_mcp_risks([group()], SERVERS)
    assert risk.subject == f"{FETCH.id}\x00aws-access-key-id"
    expected = hashlib.sha256(f"device:{device}\x00AI-005\x00{risk.subject}".encode()).hexdigest()
    assert mcp_risk_key(device, "AI-005", risk.subject) == expected
    assert mcp_risk_key(device, "AI-006", risk.subject) != expected


def test_details_hold_no_text_beyond_names_and_counts() -> None:
    (risk,) = compute_mcp_risks([group()], SERVERS)
    dumped = json.dumps(risk.details)
    for word in ("argument", "result", "value", "fingerprint", "content"):
        assert word not in dumped


def test_risk_response_keeps_mcp_evidence_through_revalidation() -> None:
    """FastAPI dumps the response and validates it again: the evidence union must keep the
    MCP evidence (not fall back to an empty file evidence)."""
    (risk,) = compute_mcp_risks([group(events=2, matches=5)], SERVERS)
    out = RiskOut(
        id=uuid.uuid4(),
        rule_id="AI-005",
        title=RULES["AI-005"].title,
        severity="high",
        status="open",
        fix=RULES["AI-005"].fix,
        first_seen_at=T0,
        last_seen_at=T0,
        subject={
            "kind": "server",
            "path": "claude-desktop/fetch",
            "tool_id": "claude-desktop",
            "server": "fetch",
        },
        evidence=McpEvidence.model_validate(risk.details),
    )
    again = RiskOut.model_validate(out.model_dump())
    assert isinstance(again.evidence, McpEvidence)
    assert again.evidence.events == 2 and again.evidence.matches == 5
    assert again.model_dump(mode="json")["evidence"]["secret_rule_id"] == "aws-access-key-id"
