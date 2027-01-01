"""Explanations (app.explain): facts, built-in wording, the hosted model's guard rails, the
cache and the device summary. No database or network: runs with `pytest --noconftest`."""

import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.explain import standard
from app.explain.cache import ExplanationCache
from app.explain.facts import RULE_FAMILY, facts_for, file_kind, folder_kind
from app.explain.hosted import HostedExplainer
from app.explain.service import explain_device
from app.exposure.schemas import (
    DeviceExposure,
    DeviceInfo,
    ExposureSummary,
    FindingOut,
    ReachableBy,
    SeverityCounts,
)

NOW = datetime(2027, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("/Users/anmol/.codex/auth.json", "ai-tool-settings"),
        ("/Users/anmol/.ssh/id_ed25519", "key-folder"),
        ("/Users/anmol/Desktop/notes/bank.txt", "desktop"),
        ("/Users/anmol/Documents/ids/kyc.docx", "documents"),
        ("/Users/anmol/code/webapp/.env", "code-project"),
        ("/Users/anmol/Library/Application Support/X/config.json", "app-data"),
        ("/Users/anmol/todo.md", "home-folder"),
        ("/Users/desktop/todo.md", "home-folder"),  # a person named "desktop" is not the Desktop
        ("/opt/things/file.txt", "other-folder"),
        ("C:\\Users\\a\\Documents\\x.pdf", "documents"),
    ],
)
def test_folder_kind(path, kind):
    assert folder_kind(path) == kind


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("/u/.env", "env-file"),
        ("/u/.env.local", "env-file"),
        ("/u/deploy_key.pem", "key-file"),
        ("/u/a.JSON", "settings-file"),
        ("/u/statement.pdf", "pdf"),
        ("/u/cards.xlsx", "spreadsheet"),
        ("/u/Aadhaar card front.jpg", "image"),
        ("/u/main.go", "code-file"),
        ("/u/.aws/credentials", "settings-file"),
        ("/u/README", "other-file"),
    ],
)
def test_file_kind(path, kind):
    assert file_kind(path) == kind


def test_facts_never_hold_names_or_paths():
    f = facts_for(
        "card-number",
        "high",
        "/Users/anmol/Desktop/Salary Anmol Kadam.xlsx",
        ["claude-desktop", "some-new-tool"],
        True,
        True,
    )
    blob = json.dumps(f.as_dict()) + f.key()
    for word in ("anmol", "Anmol", "Salary", "Kadam", "/Users", "some-new-tool"):
        assert word not in blob
    assert f.tools == ("claude-desktop",)


def test_every_rule_has_wording():
    for rule in RULE_FAMILY:
        why, fixes = standard.explain(
            facts_for(rule, "high", "/Users/a/Desktop/x.txt", ["cursor"], False, True)
        )
        assert why and 1 <= len(fixes) <= 4
        assert "Cursor can read this file and can send data off this Mac" in why


def test_wording_follows_reach():
    no_reach = standard.explain(
        facts_for("github-token", "high", "/Users/a/x/.env", [], False, False)
    )[0]
    assert "No AI tool reaches this file" in no_reach
    write = standard.explain(
        facts_for("github-token", "high", "/Users/a/x/.env", ["claude-code"], True, False)
    )[0]
    assert "Claude Code can read this file and change it." in write
    # a key pasted into notes gets the "move it to a password manager" fix
    _, fixes = standard.explain(
        facts_for("openai-api-key", "high", "/Users/a/Desktop/todo.md", ["cursor"], False, False)
    )
    assert any("password manager" in x for x in fixes)


class FakeBeta:
    def __init__(self, reply=None, stop="end_turn", raises=None):
        self.calls = []
        self.reply, self.stop, self.raises = reply, stop, raises
        self.messages = self

    def create(self, **kw):
        self.calls.append(kw)
        if self.raises:
            raise self.raises
        text = self.reply if isinstance(self.reply, str) else json.dumps(self.reply)
        return SimpleNamespace(
            stop_reason=self.stop, content=[SimpleNamespace(type="text", text=text)]
        )


def model(**kw) -> tuple[HostedExplainer, FakeBeta]:
    fake = FakeBeta(**kw)
    return HostedExplainer(SimpleNamespace(beta=fake), model="test-model"), fake


FACTS = facts_for(
    "slack-token", "high", "/Users/anmol/Desktop/notes.md", ["claude-desktop"], True, True
)


def test_hosted_request_sends_only_facts_and_draft():
    m, fake = model(
        reply={
            "why": "A Slack token lets someone read your messages.",
            "fixes": ["Revoke it in Slack"],
        }
    )
    assert m.write(FACTS, "draft why", ["draft fix"]) == (
        "A Slack token lets someone read your messages.",
        ["Revoke it in Slack"],
    )
    call = fake.calls[0]
    assert call["model"] == "test-model"
    assert call["fallbacks"] == "default"
    assert call["output_config"]["format"]["type"] == "json_schema"
    sent = json.dumps(call["messages"])
    assert "anmol" not in sent and "notes.md" not in sent and "Desktop/" not in sent


@pytest.mark.parametrize(
    "kw",
    [
        {"raises": RuntimeError("network")},
        {"reply": {"why": "ok but cut", "fixes": ["x"]}, "stop": "max_tokens"},
        {"reply": {"why": "refused"}, "stop": "refusal"},
        {"reply": "not json"},
        {"reply": {"why": "too short", "fixes": []}},
        {"reply": {"why": "See https://evil.example for details please", "fixes": ["Click it"]}},
        {"reply": {"why": "Fine explanation here.", "fixes": ["x" * 300]}},
        {"reply": {"why": "Fine explanation here.", "fixes": ["a", "b", "c", "d", "e"]}},
    ],
)
def test_hosted_bad_answers_fall_back(kw):
    m, _ = model(**kw)
    assert m.write(FACTS, "draft", ["fix"]) is None


def test_cache_in_memory_and_redis():
    class FakeRedis:
        def __init__(self):
            self.d = {}

        def get(self, k):
            return self.d.get(k)

        def set(self, k, v, ex=None):
            self.d[k] = v

    r = FakeRedis()
    c = ExplanationCache(r, max_items=2)
    c.put("ns", "a", "why a", ["fix"], "ai")
    assert c.get("ns", "a") == ("why a", ["fix"], "ai")
    c.put("ns", "b", "why b", ["fix"], "ai")
    c.put("ns", "c", "why c", ["fix"], "ai")  # pushes "a" out of memory
    assert ExplanationCache(r).get("ns", "a") == ("why a", ["fix"], "ai")  # still in Redis
    assert c.get("other", "a") is None


def finding(rule, severity, path, reach=(), status="open"):
    return FindingOut(
        id=uuid.uuid4(),
        rule_id=rule,
        severity=severity,
        path=path,
        line=1,
        folder_path=None,
        status=status,
        first_seen_at=NOW,
        last_seen_at=NOW,
        reachable_by=[ReachableBy(tool_id=t, server="s", write=w, egress=o) for t, w, o in reach],
    )


def exposure(findings):
    return DeviceExposure(
        device=DeviceInfo(
            id=uuid.uuid4(),
            name="mac",
            platform="macos",
            status="active",
            last_seen_at=NOW,
            last_upload_at=NOW,
        ),
        summary=ExposureSummary(
            tools=1, folders=1, open_findings=len(findings), by_severity=SeverityCounts()
        ),
        tools=[],
        findings=findings,
    )


def test_device_summary_ranks_and_skips_low():
    fs = [
        finding(
            "generic-secret-assignment",
            "medium",
            "/Users/a/code/x/config.json",
            [("cursor", False, False)],
        ),
        finding(
            "card-number", "high", "/Users/a/Desktop/bank.txt", [("claude-desktop", True, False)]
        ),
        finding(
            "aws-secret-access-key",
            "high",
            "/Users/a/Documents/acme/.env",
            [("claude-desktop", False, True)],
        ),
        finding("slack-token", "low", "/Users/a/code/x/tests/t.py", [("cursor", False, True)]),
        finding("private-key", "high", "/Users/a/Desktop/old.pem", status="resolved"),
    ]
    out = explain_device(exposure(fs), ExplanationCache())
    assert not out.ai_enabled
    assert [x.title for x in out.fix_first] == [
        "Cloud account key",
        "Payment card number",
        "Password or token",
    ]
    assert len(out.findings) == 4  # resolved findings are not explained
    assert {e.source for e in out.findings} == {"standard"}


def test_device_uses_model_once_per_kind_then_cache():
    m, fake = model(reply={"why": "Written by the model for this case.", "fixes": ["Do the thing"]})
    cache = ExplanationCache()
    fs = [
        finding("github-token", "high", f"/Users/a/code/p{i}/.env", [("claude-code", False, False)])
        for i in range(5)
    ]
    out = explain_device(exposure(fs), cache, m)
    assert out.ai_enabled and {e.source for e in out.findings} == {"ai"}
    assert len(fake.calls) == 1  # same facts: one request
    explain_device(exposure(fs), cache, m)
    assert len(fake.calls) == 1


def test_device_caps_model_calls_per_request():
    m, fake = model(reply={"why": "Written by the model for this case.", "fixes": ["Do the thing"]})
    rules = list(RULE_FAMILY)[:12]
    fs = [finding(r, "high", "/Users/a/Desktop/x.txt", [("cursor", False, False)]) for r in rules]
    out = explain_device(exposure(fs), ExplanationCache(), m)
    assert len(fake.calls) == 8
    assert [e.source for e in out.findings].count("standard") == 4


def test_model_failure_is_not_cached():
    m, fake = model(raises=RuntimeError("down"))
    cache = ExplanationCache()
    fs = [finding("github-token", "high", "/Users/a/code/p/.env")]
    assert explain_device(exposure(fs), cache, m).findings[0].source == "standard"
    explain_device(exposure(fs), cache, m)
    assert len(fake.calls) == 2  # tried again next time
