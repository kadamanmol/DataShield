"""The MCP events upload schema: strict, bounded, and unable to carry text from a tool call."""

import copy
import json
import uuid

import pytest
from pydantic import ValidationError

from app.devices.findings_schemas import FindingsUpload
from app.devices.mcp_events_schemas import MAX_EVENTS, McpEventsUpload


def event(**over) -> dict:
    e = {
        "id": str(uuid.uuid4()),
        "at": "2027-01-01T10:00:00Z",
        "tool_id": "claude-desktop",
        "server_name": "fetch",
        "direction": "to_server",
        "method": "tools/call",
        "tool_name": "fetch",
        "action": "logged",
        "rules": [{"rule_id": "aws-access-key-id", "severity": "high", "count": 1}],
    }
    e.update(over)
    return e


def body(events=None, **over) -> dict:
    b = {
        "schema_version": 1,
        "device_time": "2027-01-01T10:05:00+05:30",
        "wrapped_servers": [{"tool_id": "claude-desktop", "server_name": "fetch"}],
        "events": [event()] if events is None else events,
    }
    b.update(over)
    return b


def parse(b: dict) -> McpEventsUpload:
    return McpEventsUpload.model_validate_json(json.dumps(b))


def test_contract_example_parses() -> None:
    up = parse(body())
    assert up.schema_version == 1
    assert [(w.tool_id, w.server_name) for w in up.wrapped_servers] == [("claude-desktop", "fetch")]
    e = up.events[0]
    assert (e.direction, e.method, e.tool_name, e.action) == (
        "to_server",
        "tools/call",
        "fetch",
        "logged",
    )
    assert [(h.rule_id, h.severity, h.count) for h in e.rules] == [("aws-access-key-id", "high", 1)]


def test_empty_batch_and_too_large_without_rules() -> None:
    assert parse(body(events=[], wrapped_servers=[])).events == []
    up = parse(body(events=[event(action="too_large", rules=[], tool_name="", method="")]))
    assert up.events[0].rules == []


def test_all_actions_and_directions() -> None:
    for action in ("logged", "redacted", "blocked"):
        assert parse(body(events=[event(action=action)])).events[0].action == action
    for action in ("logged", "redacted", "too_large"):
        up = parse(body(events=[event(action=action, direction="from_server")]))
        assert up.events[0].direction == "from_server"


def test_repeated_rules_are_merged() -> None:
    rules = [
        {"rule_id": "github-token", "severity": "medium", "count": 2},
        {"rule_id": "aws-access-key-id", "severity": "medium", "count": 1},
        {"rule_id": "github-token", "severity": "high", "count": 3},
    ]
    up = parse(body(events=[event(rules=rules)]))
    assert [(h.rule_id, h.severity, h.count) for h in up.events[0].rules] == [
        ("aws-access-key-id", "medium", 1),
        ("github-token", "high", 5),
    ]


def test_server_names_match_the_findings_upload() -> None:
    """Any name the findings upload accepts for a server is accepted here too, so events land
    on the same accessor."""
    name = "My Server (prod) ünïcode/ok"
    up = parse(body(events=[event(server_name=name)]))
    assert up.events[0].server_name == name
    scan = {
        "schema_version": 2,
        "batch_id": str(uuid.uuid4()),
        "scan_started_at": "2027-01-01T10:00:00Z",
        "scan_finished_at": "2027-01-01T10:01:00Z",
        "tools": [
            {
                "id": "claude-desktop",
                "name": "Claude Desktop",
                "config_path": "/Users/a/config.json",
                "servers": [{"name": name, "command": "npx", "egress": True}],
            }
        ],
        "findings": [],
        "complete": True,
    }
    assert FindingsUpload.model_validate_json(json.dumps(scan)).tools[0].servers[0].name == name


def test_findings_upload_accepts_an_optional_wrapped_flag() -> None:
    scan = {
        "schema_version": 1,
        "batch_id": str(uuid.uuid4()),
        "scan_started_at": "2027-01-01T10:00:00Z",
        "scan_finished_at": "2027-01-01T10:01:00Z",
        "tools": [
            {
                "id": "cursor",
                "name": "Cursor",
                "config_path": "/Users/a/.cursor/mcp.json",
                "servers": [
                    {"name": "a", "command": "npx", "egress": True, "wrapped": True},
                    {"name": "b", "command": "npx", "egress": True},
                ],
            }
        ],
        "findings": [],
        "complete": True,
    }
    up = FindingsUpload.model_validate_json(json.dumps(scan))
    assert [s.wrapped for s in up.tools[0].servers] == [True, None]
    scan["tools"][0]["servers"][0]["wrapped"] = "yes"
    with pytest.raises(ValidationError):
        FindingsUpload.model_validate_json(json.dumps(scan))


def _with(path: list, value) -> dict:
    """body() with one nested field replaced (or added)."""
    b = copy.deepcopy(body())
    target = b
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return b


SECRET_LIKE = "AKIA" + "Q" * 16


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(_with(["pad"], "x"), id="extra-top-level"),
        pytest.param(_with(["events", 0, "arguments"], {"url": "x"}), id="arguments"),
        pytest.param(_with(["events", 0, "result"], "text"), id="result-text"),
        pytest.param(_with(["events", 0, "rules", 0, "value"], SECRET_LIKE), id="rule-value"),
        pytest.param(_with(["events", 0, "rules", 0, "match"], SECRET_LIKE), id="rule-match"),
        pytest.param(_with(["wrapped_servers", 0, "command"], "npx x"), id="wrapped-extra"),
        pytest.param(_with(["schema_version"], 2), id="schema-version"),
        pytest.param(_with(["device_time"], "2027-01-01T10:00:00"), id="naive-device-time"),
        pytest.param(_with(["events", 0, "at"], "2027-01-01T10:00:00"), id="naive-at"),
        pytest.param(_with(["events", 0, "at"], 1767261600), id="numeric-at"),
        pytest.param(_with(["events", 0, "id"], "not-a-uuid"), id="event-id"),
        pytest.param(_with(["events", 0, "id"], SECRET_LIKE), id="secret-as-id"),
        pytest.param(_with(["events", 0, "tool_id"], "Claude Desktop"), id="tool-id"),
        pytest.param(_with(["events", 0, "tool_id"], "a" * 65), id="tool-id-long"),
        pytest.param(_with(["events", 0, "server_name"], ""), id="server-empty"),
        pytest.param(_with(["events", 0, "server_name"], "s" * 101), id="server-long"),
        pytest.param(_with(["events", 0, "server_name"], "a\nb"), id="server-newline"),
        pytest.param(_with(["events", 0, "tool_name"], "fetch the page"), id="tool-name-text"),
        pytest.param(_with(["events", 0, "tool_name"], "t" * 129), id="tool-name-long"),
        pytest.param(_with(["events", 0, "tool_name"], "a/b"), id="tool-name-slash"),
        pytest.param(_with(["events", 0, "method"], "Tools/Call"), id="method-case"),
        pytest.param(_with(["events", 0, "method"], "tools/call x"), id="method-text"),
        pytest.param(_with(["events", 0, "method"], "m" * 65), id="method-long"),
        pytest.param(_with(["events", 0, "direction"], "both"), id="direction"),
        pytest.param(_with(["events", 0, "action"], "allowed"), id="action"),
        pytest.param(_with(["events", 0, "action"], None), id="action-null"),
        pytest.param(_with(["events", 0, "rules", 0, "rule_id"], "AWS-Key"), id="rule-upper"),
        pytest.param(_with(["events", 0, "rules", 0, "rule_id"], "r" * 65), id="rule-long"),
        pytest.param(_with(["events", 0, "rules", 0, "rule_id"], SECRET_LIKE), id="rule-secret"),
        pytest.param(
            _with(["events", 0, "rules", 0, "rule_id"], "sk_live_" + "x" * 20), id="rule-sk"
        ),
        pytest.param(_with(["events", 0, "rules", 0, "severity"], "critical"), id="severity"),
        pytest.param(_with(["events", 0, "rules", 0, "count"], 0), id="count-zero"),
        pytest.param(_with(["events", 0, "rules", 0, "count"], 1_000_001), id="count-big"),
        pytest.param(_with(["events", 0, "rules", 0, "count"], "1"), id="count-string"),
        pytest.param(_with(["events", 0, "rules", 0, "count"], 1.5), id="count-float"),
        pytest.param(_with(["events", 0, "rules"], []), id="logged-without-rules"),
        pytest.param(
            _with(["events", 0, "rules"], [{"rule_id": "a", "severity": "low", "count": 1}] * 51),
            id="51-rules",
        ),
        pytest.param(
            body(events=[event(direction="from_server", action="blocked")]),
            id="blocked-result",
        ),
    ],
)
def test_invalid_uploads_are_refused(bad: dict) -> None:
    with pytest.raises(ValidationError):
        parse(bad)


def test_batch_limits() -> None:
    parse(body(events=[event() for _ in range(MAX_EVENTS)]))
    with pytest.raises(ValidationError):
        parse(body(events=[event() for _ in range(MAX_EVENTS + 1)]))
    with pytest.raises(ValidationError):
        parse(body(wrapped_servers=[{"tool_id": "cursor", "server_name": "x"}] * 1001))


def test_errors_never_echo_the_input() -> None:
    bad = _with(["events", 0, "tool_name"], SECRET_LIKE + " secret text")
    with pytest.raises(ValidationError) as e:
        parse(bad)
    errors = e.value.errors(include_input=False, include_url=False, include_context=False)
    assert SECRET_LIKE not in json.dumps(errors, default=str)
