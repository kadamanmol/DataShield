"""Organization-wide reads: the Overview, one AI tool's reach over every device, and the list of
findings of all devices and cloud accounts.

They read the same rows as app.exposure.queries (see there how an upload is stored) and keep its
rules: a tool is current when the device's latest complete scan saw it, a reach is an open edge,
"critical" counts as high and dismissed (suppressed) findings are not open.

Every function takes a session whose tenant context is already set (RLS) and also filters by
organization id explicitly. Each runs a fixed number of queries, whatever the size.
"""

import uuid
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import Response
from sqlalchemy import BigInteger, Integer, and_, bindparam, case, cast, func, select, text
from sqlalchemy.orm import Session

from app.cloud.models import CloudAccount
from app.common.pagination import Page, keyset
from app.devices.mcp_activity import COUNTED, COUNTS_WINDOW
from app.devices.mcp_events_models import McpEvent
from app.devices.models import Device
from app.devices.upload_models import DeviceUploadBatch
from app.exposure.models import Accessor, Asset, Finding
from app.exposure.queries import list_device_exposure, severity_of
from app.exposure.schemas import SeverityCounts
from app.overview.schemas import (
    CloudAccountSummary,
    McpDeviceEvents,
    McpSummary,
    OrgFinding,
    OrgTool,
    Overview,
    ReachFile,
    ReachFolder,
    ReachRisk,
    ReachSecret,
    ToolReach,
)
from app.remediation.service import (
    _facts,
    _facts_columns,
    _risk_details,
    _with_subjects,
    list_remediations,
    states_for,
)
from app.remediation.subjects import CLOUD_PREFIX, summarize
from app.rules.catalog import RISK_PREFIX, RULES

Kind = Literal["risk", "secret", "cloud"]
Status = Literal["open", "resolved", "dismissed"]
DB_STATUS = {"open": "open", "resolved": "resolved", "dismissed": "suppressed"}
AI_NOTES = ("likely-example", "ai-label")
FILES_PER_FOLDER = 20
FIX_FIRST = 5
TOP = 6

_is_risk = Finding.rule_id.startswith(RISK_PREFIX, autoescape=True)
_is_cloud = Finding.rule_id.startswith(CLOUD_PREFIX, autoescape=True)
_kind = case((_is_risk, "risk"), (_is_cloud, "cloud"), else_="secret")
_rank = case(
    (Finding.severity.in_(("critical", "high")), 0), (Finding.severity == "medium", 1), else_=2
)


def _note(raw: Any) -> Any:
    return raw if raw in AI_NOTES else None


# ---------------------------------------------------------------- SQL shared by the reach reads

# Every piece below is a constant; values are always bound parameters.
# The folders AI tools reach now, one row per (folder, tool), with the prefix of every path below.
_REACHED = """
  reached AS (
    SELECT a.id AS folder_id, a.source_id AS device_id, ac.product AS tool_id,
           coalesce(a.display_path, a.external_key) AS path,
           CASE WHEN a.display_path IS NULL THEN NULL
                WHEN a.display_path LIKE '/%' THEN rtrim(a.display_path, '/') || '/'
                ELSE rtrim(a.display_path, E'\\\\/') || E'\\\\' END AS prefix,
           bool_or(e.can_write) AS can_write,
           array_agg(DISTINCT ac.name) AS servers
      FROM access_edges e
      JOIN accessors ac ON ac.id = e.accessor_id AND ac.organization_id = :org
      JOIN assets a ON a.id = e.asset_id AND a.organization_id = :org
     WHERE e.organization_id = :org AND e.resolved_at IS NULL
       AND ac.source_kind = 'device' AND a.source_kind = 'device' AND {where}
     GROUP BY a.id, ac.product
  )"""

_BELOW = """r.device_id = f.source_id
        AND (f.parent_asset_id = r.folder_id OR starts_with(f.display_path, r.prefix))"""

# Files with open findings, each under the deepest reached folder; the folder's own risks; and
# the folders in the order the page shows them.
_TOOL_REACH = (
    "WITH"  # noqa: S608  # nosec B608
    + _REACHED.format(where="ac.product = :tool")
    + f""",
  hits AS (
    SELECT DISTINCT ON (fi.id) fi.id AS finding_id, fi.asset_id AS file_id, r.folder_id,
           {{rank}} AS rank
      FROM findings fi
      JOIN assets f ON f.id = fi.asset_id AND f.organization_id = :org
      JOIN reached r ON {_BELOW}
     WHERE fi.organization_id = :org AND fi.status = 'open' AND f.asset_type = 'file'
     ORDER BY fi.id, length(r.path) DESC, r.folder_id
  ),
  own AS (
    SELECT fi.id AS finding_id, fi.asset_id AS folder_id, {{rank}} AS rank
      FROM findings fi
      JOIN accessors ac ON ac.id = fi.accessor_id AND ac.organization_id = :org
      JOIN reached r ON r.folder_id = fi.asset_id
     WHERE fi.organization_id = :org AND fi.status = 'open' AND ac.product = :tool
  ),
  ranked AS (
    SELECT folder_id, min(rank) AS rank, count(DISTINCT file_id) AS files
      FROM (SELECT folder_id, rank, file_id FROM hits
            UNION ALL SELECT folder_id, rank, NULL FROM own) x
     GROUP BY folder_id
  )""".format(  # noqa: S608  # nosec B608
        rank="CASE WHEN fi.severity IN ('critical','high') THEN 0 "
        "WHEN fi.severity = 'medium' THEN 1 ELSE 2 END"
    )
)

_FOLDER_PAGE = text(
    _TOOL_REACH  # noqa: S608  # nosec B608
    + """
  SELECT r.folder_id, r.device_id, d.name AS device_name, r.path, r.can_write, r.servers,
         k.rank, coalesce(k.files, 0) AS files, count(*) OVER () AS total
    FROM reached r
    JOIN devices d ON d.id = r.device_id AND d.organization_id = :org
    LEFT JOIN ranked k ON k.folder_id = r.folder_id
   WHERE k.rank IS NOT NULL OR NOT :only_risks
   ORDER BY k.rank NULLS LAST, k.files DESC NULLS LAST, r.path, r.folder_id
   LIMIT :limit OFFSET :offset"""
)

_FOLDER_FINDINGS = text(
    _TOOL_REACH  # noqa: S608  # nosec B608
    + """
  SELECT x.folder_id, x.file_id, f.display_path, f.external_key, fi.id, fi.rule_id, fi.severity,
         CASE WHEN fi.rule_id LIKE 'AI-%' THEN NULL ELSE fi.details ->> 'line' END AS line,
         CASE WHEN fi.rule_id LIKE 'AI-%' THEN NULL ELSE fi.details ->> 'ai_note' END AS ai_note
    FROM (SELECT finding_id, folder_id, file_id FROM hits
          UNION ALL SELECT finding_id, folder_id, NULL FROM own) x
    JOIN findings fi ON fi.id = x.finding_id AND fi.organization_id = :org
    LEFT JOIN assets f ON f.id = x.file_id AND f.organization_id = :org
   WHERE x.folder_id IN :folders"""
).bindparams(bindparam("folders", expanding=True))

# Which tools reach each of these files.
_FILE_TOOLS = text(
    "WITH"  # noqa: S608  # nosec B608
    + _REACHED.format(
        where="a.source_id IN (SELECT source_id FROM assets "
        "WHERE organization_id = :org AND id IN :files)"
    )
    + f"""
  SELECT DISTINCT f.id, r.tool_id
    FROM assets f JOIN reached r ON {_BELOW}
   WHERE f.organization_id = :org AND f.id IN :files AND r.tool_id IS NOT NULL"""  # noqa: S608  # nosec B608
).bindparams(bindparam("files", expanding=True))


# ---------------------------------------------------------------- one tool's reach


def _egress_devices(
    db: Session, org_id: uuid.UUID, tool_id: str, device_ids: Sequence[uuid.UUID]
) -> set[uuid.UUID]:
    cut = _cutoffs(org_id)
    return set(
        db.execute(
            select(Accessor.source_id)
            .outerjoin(cut, cut.c.device_id == Accessor.source_id)
            .where(
                Accessor.organization_id == org_id,
                Accessor.source_kind == "device",
                Accessor.source_id.in_(device_ids),
                Accessor.product == tool_id,
                Accessor.accessor_type == "mcp_server",
                Accessor.can_send_out.is_(True),
                (cut.c.at.is_(None)) | (Accessor.last_seen_at >= cut.c.at),
            )
        ).scalars()
    )


def tool_reach(
    db: Session, org_id: uuid.UUID, tool_id: str, *, only_risks: bool, limit: int, offset: int
) -> ToolReach:
    """The folders the tool reaches on every device, the worst first. Unknown tools have none."""
    params = {"org": org_id, "tool": tool_id}
    rows = db.execute(
        _FOLDER_PAGE, {**params, "only_risks": only_risks, "limit": limit, "offset": offset}
    ).all()
    out = ToolReach(
        tool_id=tool_id, folders_total=rows[0].total if rows else 0, offset=offset, folders=[]
    )
    if not rows:
        return out
    hits = db.execute(_FOLDER_FINDINGS, {**params, "folders": [r.folder_id for r in rows]}).all()
    states = states_for(db, org_id, [h.id for h in hits if h.rule_id.startswith(RISK_PREFIX)])
    egress = _egress_devices(db, org_id, tool_id, sorted({r.device_id for r in rows}))

    files: dict[uuid.UUID, dict[uuid.UUID, ReachFile]] = defaultdict(dict)
    own: dict[uuid.UUID, list[ReachRisk]] = defaultdict(list)
    for h in hits:
        severity: Any = severity_of(h.severity)
        risk = None
        if h.rule_id.startswith(RISK_PREFIX):
            rule = RULES.get(h.rule_id)
            risk = ReachRisk(
                finding_id=h.id,
                rule_id=h.rule_id,
                title=rule.title if rule else h.rule_id,
                severity=severity,
                remediation_state=states.get(h.id),
            )
        if h.file_id is None:
            if risk:
                own[h.folder_id].append(risk)
            continue
        f = files[h.folder_id].setdefault(
            h.file_id,
            ReachFile(asset_id=h.file_id, path=h.display_path or h.external_key, severity=severity),
        )
        f.severity = min(f.severity, severity, key=_order)
        if risk:
            f.risks.append(risk)
        else:
            line = int(h.line) if h.line and h.line.isdigit() else None
            f.secrets.append(
                ReachSecret(
                    finding_id=h.id,
                    rule_id=h.rule_id,
                    severity=severity,
                    line=line,
                    ai_note=_note(h.ai_note),
                )
            )

    for r in rows:
        mine = sorted(
            files[r.folder_id].values(), key=lambda f: (_order(f.severity), -len(f.secrets), f.path)
        )
        for f in mine:
            f.risks.sort(key=_worst_risk)
            f.secrets.sort(key=lambda s: (_order(s.severity), s.line or 0, s.rule_id))
        out.folders.append(
            ReachFolder(
                asset_id=r.folder_id,
                device_id=r.device_id,
                device_name=r.device_name,
                path=r.path,
                write=r.can_write,
                egress=r.device_id in egress,
                servers=sorted(r.servers),
                severity=None if r.rank is None else ("high", "medium", "low")[r.rank],
                risks=sorted(own[r.folder_id], key=_worst_risk),
                files_total=r.files,
                files=mine[:FILES_PER_FOLDER],
            )
        )
    return out


def _order(severity: str) -> int:
    return {"high": 0, "medium": 1, "low": 2}.get(severity, 2)


def _worst_risk(r: ReachRisk) -> tuple[int, int, str]:
    # AI-004 (can be sent out) says more about a file than AI-001 (can be read).
    return _order(r.severity), 0 if r.rule_id == "AI-004" else 1, r.rule_id


# ---------------------------------------------------------------- findings of every source


def _findings_out(db: Session, org_id: uuid.UUID, rows: Sequence[Any]) -> list[OrgFinding]:
    """Rows of _findings_stmt as the API shows them: four lookups, whatever the number."""
    found = [(r, summarize(_facts(r))[0]) for r in rows]
    devices = _names(db, Device, org_id, [f.device_id for _, f in found])
    accounts = _names(db, CloudAccount, org_id, [f.cloud_account_id for _, f in found])
    states = states_for(db, org_id, [f.id for _, f in found])
    tools: dict[uuid.UUID, set[str]] = defaultdict(set)
    secret_files = sorted({r.asset_id for r, _ in found if r.kind == "secret" and r.asset_id})
    if secret_files:
        for file_id, tool_id in db.execute(_FILE_TOOLS, {"org": org_id, "files": secret_files}):
            tools[file_id].add(tool_id)

    out = []
    for r, f in found:
        if r.kind == "secret":
            reach = tools[r.asset_id]
        elif r.kind == "risk":
            by = (r.details or {}).get("reachable_by")
            reach = {
                b["tool_id"]
                for b in (by if isinstance(by, list) else [])
                if isinstance(b, dict) and isinstance(b.get("tool_id"), str)
            } or ({f.subject.tool_id} if f.subject.tool_id else set())
        else:
            reach = set()
        out.append(
            OrgFinding(
                **f.model_dump(),
                device_name=devices.get(f.device_id),
                cloud_account_name=accounts.get(f.cloud_account_id),
                tools=sorted(reach),
                line=r.line,
                ai_note=_note(r.ai_note),
                first_seen_at=r.first_seen_at,
                last_seen_at=r.last_seen_at,
                remediation_state=states.get(f.id),
            )
        )
    return out


def _names(db: Session, model: Any, org_id: uuid.UUID, ids: Sequence[uuid.UUID | None]) -> dict:
    wanted = sorted({i for i in ids if i is not None})
    if not wanted:
        return {}
    return dict(
        db.execute(
            select(model.id, model.name).where(
                model.organization_id == org_id, model.id.in_(wanted)
            )
        ).all()
    )


def _findings_stmt(org_id: uuid.UUID) -> Any:
    secret = _kind == "secret"
    line = Finding.details["line"].astext
    return _with_subjects(
        select(
            *_facts_columns(),
            _risk_details(),
            Finding.asset_id,
            Finding.first_seen_at,
            Finding.last_seen_at,
            _kind.label("kind"),
            case((and_(secret, line.regexp_match("^[0-9]{1,9}$")), cast(line, Integer))).label(
                "line"
            ),
            case((secret, Finding.details["ai_note"].astext)).label("ai_note"),
        ).select_from(Finding),
        org_id,
    ).where(Finding.organization_id == org_id)


def list_findings(
    db: Session,
    org_id: uuid.UUID,
    page: Page,
    *,
    kind: Kind,
    status: Status,
    severity: str | None,
    device_id: uuid.UUID | None,
) -> list[OrgFinding]:
    """One page: the worst first, then the newest. Both are fixed for a finding, so a scan
    between two pages moves nothing."""
    newest = -cast(func.extract("epoch", Finding.first_seen_at) * 1_000_000, BigInteger)
    stmt = _findings_stmt(org_id).where(_kind == kind, Finding.status == DB_STATUS[status])
    if severity is not None:
        stmt = stmt.where(_rank == _order(severity))
    if device_id is not None:
        stmt = stmt.where(
            case((Finding.asset_id.is_(None), Accessor.source_id), else_=Asset.source_id)
            == device_id
        )
    stmt = stmt.add_columns(_rank.label("rank"), newest.label("newest"))
    # The filters are part of the scope: a cursor only continues the list it came from.
    scope = f"findings:{org_id}:{kind}:{status}:{severity}:{device_id}"
    after = page.after(scope, (int, int, uuid.UUID))
    rows = db.execute(keyset(stmt, (_rank, newest, Finding.id), after).limit(page.limit + 1)).all()
    return _findings_out(db, org_id, page.cut(scope, rows, lambda r: (r.rank, r.newest, r.id)))


# ---------------------------------------------------------------- overview


def _cutoffs(org_id: uuid.UUID) -> Any:
    return (
        select(
            DeviceUploadBatch.device_id,
            func.max(DeviceUploadBatch.received_at).filter(DeviceUploadBatch.complete).label("at"),
            func.max(DeviceUploadBatch.received_at).label("last"),
        )
        .where(DeviceUploadBatch.organization_id == org_id)
        .group_by(DeviceUploadBatch.device_id)
        .subquery()
    )


def _tools(db: Session, org_id: uuid.UUID) -> list[OrgTool]:
    cut = _cutoffs(org_id)
    tools = {
        r.product: OrgTool(tool_id=r.product, name=r.name, devices=r.devices)
        for r in db.execute(
            select(
                Accessor.product,
                func.max(Accessor.name).label("name"),
                func.count(Accessor.source_id.distinct()).label("devices"),
            )
            .outerjoin(cut, cut.c.device_id == Accessor.source_id)
            .where(
                Accessor.organization_id == org_id,
                Accessor.source_kind == "device",
                Accessor.accessor_type == "ai_tool",
                Accessor.product.is_not(None),
                (cut.c.at.is_(None)) | (Accessor.last_seen_at >= cut.c.at),
            )
            .group_by(Accessor.product)
        )
    }
    # A risk about a folder or server names its tool through the accessor; one about a file
    # lists every tool that reaches the file in its evidence.
    for tool_id, total, high in db.execute(
        text("""
          SELECT tool_id, count(DISTINCT id),
                 count(DISTINCT id) FILTER (WHERE severity IN ('critical','high'))
            FROM (SELECT f.id, f.severity, a.product AS tool_id
                    FROM findings f
                    JOIN accessors a ON a.id = f.accessor_id AND a.organization_id = :org
                   WHERE f.organization_id = :org AND f.status = 'open' AND f.rule_id LIKE 'AI-%'
                  UNION ALL
                  SELECT f.id, f.severity, r.value ->> 'tool_id'
                    FROM findings f
                   CROSS JOIN LATERAL jsonb_array_elements(
                         CASE WHEN jsonb_typeof(f.details -> 'reachable_by') = 'array'
                              THEN f.details -> 'reachable_by' ELSE '[]'::jsonb END) AS r(value)
                   WHERE f.organization_id = :org AND f.status = 'open' AND f.rule_id LIKE 'AI-%'
                     AND f.accessor_id IS NULL) x
           GROUP BY tool_id"""),
        {"org": org_id},
    ):
        if tool_id in tools:
            tools[tool_id].open_risks, tools[tool_id].high_risks = total, high
    return sorted(tools.values(), key=lambda t: (-t.high_risks, -t.open_risks, t.name, t.tool_id))


def _mcp(db: Session, org_id: uuid.UUID, now: datetime) -> McpSummary:
    rows = db.execute(
        select(McpEvent.device_id, McpEvent.action, func.count())
        .where(
            McpEvent.organization_id == org_id,
            McpEvent.at >= now - COUNTS_WINDOW,
            McpEvent.action.in_(COUNTED),
        )
        .group_by(McpEvent.device_id, McpEvent.action)
    ).all()
    actions: dict[str, int] = defaultdict(int)
    devices: dict[uuid.UUID, int] = defaultdict(int)
    for device_id, action, n in rows:
        actions[action] += n
        devices[device_id] += n
    top = sorted(devices, key=lambda d: (-devices[d], str(d)))[: TOP - 1]
    names = _names(db, Device, org_id, top)
    return McpSummary(
        window_days=COUNTS_WINDOW.days,
        events=actions,
        top_devices=[
            McpDeviceEvents(device_id=d, name=names.get(d, ""), events=devices[d]) for d in top
        ],
    )


def overview(db: Session, org_id: uuid.UUID, *, now: datetime | None = None) -> Overview:
    now = now or datetime.now(UTC)
    cut = _cutoffs(org_id)
    devices = db.execute(
        select(func.count(), func.count(cut.c.last), func.max(cut.c.last))
        .select_from(Device)
        .outerjoin(cut, cut.c.device_id == Device.id)
        .where(Device.organization_id == org_id, Device.status == "active")
    ).one()

    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for kind, severity, n in db.execute(
        select(_kind, Finding.severity, func.count())
        .where(Finding.organization_id == org_id, Finding.status == "open")
        .group_by(_kind, Finding.severity)
    ):
        counts[kind][severity_of(severity)] += n
    reached = db.execute(
        text("""
          SELECT (SELECT count(DISTINCT e.asset_id) FROM access_edges e
                    JOIN assets a ON a.id = e.asset_id AND a.organization_id = :org
                   WHERE e.organization_id = :org AND e.resolved_at IS NULL
                     AND a.source_kind = 'device') AS folders,
                 (SELECT count(DISTINCT f.asset_id) FROM findings f
                   WHERE f.organization_id = :org AND f.status = 'open'
                     AND f.rule_id NOT LIKE 'AI-%' AND f.rule_id NOT LIKE 'AWS-%') AS files"""),
        {"org": org_id},
    ).one()

    # Fix first: open high risks and cloud findings nobody has marked as fixed yet; a secret that
    # already went out, then one that can go out, then public buckets, then the rest.
    urgency = case({"AI-005": 0, "AI-004": 1, "AWS-S3-001": 2}, value=Finding.rule_id, else_=3)
    waiting = text(
        "NOT EXISTS (SELECT 1 FROM remediations r WHERE r.organization_id = :org "
        "AND r.finding_id = findings.id AND r.state = 'fixed_pending_verify')"
    ).bindparams(org=org_id)
    first = db.execute(
        _findings_stmt(org_id)
        .where(Finding.status == "open", _kind != "secret", _rank == 0, waiting)
        .order_by(urgency, Finding.first_seen_at, Finding.id)
        .limit(FIX_FIRST)
    ).all()

    worst = list_device_exposure(db, org_id, Page(Response(), limit=TOP, cursor=None))

    account = Finding.details["cloud_account_id"].astext
    by_account: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for account_id, severity, n in db.execute(
        select(account, Finding.severity, func.count())
        .where(Finding.organization_id == org_id, Finding.status == "open", _is_cloud)
        .group_by(account, Finding.severity)
    ):
        by_account[account_id][severity_of(severity)] += n
    accounts = [
        CloudAccountSummary(id=i, name=name, open_findings=SeverityCounts(**by_account[str(i)]))
        for i, name in db.execute(
            select(CloudAccount.id, CloudAccount.name)
            .where(CloudAccount.organization_id == org_id)
            .order_by(CloudAccount.created_at, CloudAccount.id)
        )
    ]
    accounts.sort(key=lambda a: (-a.open_findings.high, -a.open_findings.medium))

    return Overview(
        devices=devices[0],
        devices_scanned=devices[1],
        last_upload_at=devices[2],
        open_risks=SeverityCounts(**counts["risk"]),
        open_secrets=SeverityCounts(**counts["secret"]),
        open_cloud=SeverityCounts(**counts["cloud"]),
        folders=reached.folders,
        files_with_secrets=reached.files,
        tools=_tools(db, org_id),
        fix_first=_findings_out(db, org_id, first),
        fixes=list_remediations(db, org_id, limit=1).counts,
        top_devices=[d for d in worst if d.open_risks],
        cloud_accounts=accounts[:TOP],
        mcp=_mcp(db, org_id, now),
    )
