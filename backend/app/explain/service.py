"""Builds the explanations for one device from its exposure (open findings only)."""

import logging

from app.explain import standard
from app.explain.cache import ExplanationCache
from app.explain.facts import Facts, facts_for
from app.explain.hosted import PROMPT_VERSION, HostedExplainer
from app.explain.schemas import DeviceExplanations, FindingExplanation, FixFirstItem
from app.exposure.schemas import DeviceExposure, FindingOut

log = logging.getLogger(__name__)

FIX_FIRST = 3
MAX_MODEL_CALLS_PER_REQUEST = 8  # the rest use the built-in wording until cached
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


def finding_facts(f: FindingOut) -> Facts:
    tools = [r.tool_id for r in f.reachable_by]
    return facts_for(
        rule_id=f.rule_id,
        severity=f.severity,
        path=f.path,
        tools=tools,
        can_write=any(r.write for r in f.reachable_by),
        can_send_out=any(r.egress or r.tool_egress for r in f.reachable_by),
        ai_marked=getattr(f, "ai_marked", False),
    )


def _rank(f: FindingOut, facts: Facts) -> tuple:
    return (
        SEVERITY_RANK.get(f.severity, 3),
        not facts.can_send_out,
        not facts.tools,
        not facts.can_write,
        f.path,
    )


def explain_device(
    exposure: DeviceExposure,
    cache: ExplanationCache,
    model: HostedExplainer | None = None,
) -> DeviceExplanations:
    namespace = f"v{PROMPT_VERSION}|{model.model if model else 'standard'}"
    open_findings = [f for f in exposure.findings if f.status == "open"]
    calls = 0
    out: list[FindingExplanation] = []
    facts_by_id: dict = {}
    for f in open_findings:
        facts = finding_facts(f)
        facts_by_id[f.id] = facts
        cached = cache.get(namespace, facts.key())
        if cached is None and model is not None and calls < MAX_MODEL_CALLS_PER_REQUEST:
            calls += 1
            draft_why, draft_fixes = standard.explain(facts)
            written = model.write(facts, draft_why, draft_fixes)
            if written is not None:
                cache.put(namespace, facts.key(), written[0], written[1], "ai")
                cached = (written[0], written[1], "ai")
        if cached is None:
            why, fixes = standard.explain(facts)
            cached = (why, fixes, "standard")
            if model is None:
                cache.put(namespace, facts.key(), why, fixes, "standard")
        why, fixes, source = cached
        out.append(FindingExplanation(finding_id=f.id, why=why, fixes=fixes, source=source))

    by_id = {e.finding_id: e for e in out}
    ranked = sorted(
        (f for f in open_findings if f.severity != "low"),
        key=lambda f: _rank(f, facts_by_id[f.id]),
    )
    fix_first = [
        FixFirstItem(
            finding_id=f.id,
            title=standard.fix_first_title(facts_by_id[f.id]),
            action=by_id[f.id].fixes[0] if by_id[f.id].fixes else "Review this finding",
            severity=f.severity,
        )
        for f in ranked[:FIX_FIRST]
    ]
    return DeviceExplanations(ai_enabled=model is not None, fix_first=fix_first, findings=out)
