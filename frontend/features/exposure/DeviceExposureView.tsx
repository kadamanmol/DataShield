"use client";

import Link from "next/link";
import { type ReactNode, useCallback, useEffect, useId, useState } from "react";

import { FixButton, type FixPanelControls, RemediationBadge, useFixPanel } from "@/features/fixes/useFixPanel";
import { ApiError, getDeviceExplanations, getDeviceExposure } from "@/lib/api";
import {
  aiChecksOffReason,
  aiNoteLabel,
  canSendOut,
  fixFirstRisks,
  howLabel,
  isFileEvidence,
  isFolderEvidence,
  isMcpEvidence,
  isPersonalDocument,
  isWorstCase,
  lineLabel,
  mcpActionLabel,
  mcpEvidenceCounts,
  normalizeExplanations,
  normalizeExposure,
  pluralize,
  ruleName,
  serverLabel,
  severityLabel,
  toolName,
  uniqueKeys,
} from "@/lib/exposure";
import { SECRET_FALLBACK_FIX, canOpenFix, findingAnchor } from "@/lib/fixes";
import { formatDateTime, formatRelative, platformLabel } from "@/lib/format";
import type {
  DeviceExplanations,
  DeviceExposure,
  ExposureAccess,
  ExposureFinding,
  ExposureRisk,
  ExposureTool,
  FileRiskEvidence,
  FindingExplanation,
  FindingStatusFilter,
  FolderRiskEvidence,
  McpRiskEvidence,
} from "@/lib/types";

import {
  AccessBadge,
  DeviceStatusBadge,
  EgressBadge,
  SeverityBadge,
  SeverityBreakdown,
  ToolCanSendOutBadge,
  ToolEgressBadge,
} from "./badges";
import { messageFor } from "./ExposureOverview";
import { McpActivitySection } from "./McpActivitySection";
import { ScanHint } from "./ScanHint";

const STATUS_OPTIONS: { value: FindingStatusFilter; label: string }[] = [
  { value: "open", label: "Open" },
  { value: "resolved", label: "Resolved" },
  { value: "all", label: "All" },
];

type LoadState =
  | { kind: "loading" }
  | { kind: "not-found" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: DeviceExposure };

function Time({ iso, relative = false, empty = "never" }: { iso: string | null; relative?: boolean; empty?: string }) {
  if (!iso) return <>{empty}</>;
  // An unparseable date is shown as a dash, never put in the machine-readable attribute.
  if (Number.isNaN(new Date(iso).getTime())) return <>—</>;
  return (
    <time dateTime={iso} title={formatDateTime(iso)}>
      {relative ? formatRelative(iso) : formatDateTime(iso)}
    </time>
  );
}

/** One device: its AI tools, the folders they reach and the secrets in those folders. */
export function DeviceExposureView({ orgId, deviceId }: { orgId: string; deviceId: string }) {
  const [status, setStatus] = useState<FindingStatusFilter>("open");
  const [reloadKey, setReloadKey] = useState(0);
  // The outcome of the latest finished request, tagged with the request it answers.
  const [result, setResult] = useState<{ key: string; outcome: LoadState } | null>(null);
  // Last good response, kept while another status filter loads so the page doesn't jump.
  const [data, setData] = useState<DeviceExposure | null>(null);

  const requestKey = `${orgId}|${deviceId}|${status}|${reloadKey}`;

  useEffect(() => {
    const controller = new AbortController();
    getDeviceExposure(orgId, deviceId, status, controller.signal)
      .then((raw) => {
        // A newer request (another status filter, a reload) replaced this one: drop the stale answer,
        // or it would overwrite the newer data and leave the page stuck on "Loading…".
        if (controller.signal.aborted) return;
        const exposure = normalizeExposure(raw);
        setData(exposure);
        setResult({ key: requestKey, outcome: { kind: "ready", data: exposure } });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        const outcome: LoadState =
          err instanceof ApiError && err.status === 404
            ? { kind: "not-found" }
            : { kind: "error", message: messageFor(err) };
        setResult({ key: requestKey, outcome });
      });
    return () => controller.abort();
  }, [orgId, deviceId, status, requestKey]);

  const reload = useCallback(() => setReloadKey((k) => k + 1), []);
  const fixes = useFixPanel(orgId);

  // Explanations load after the exposure and never block the page: on any error they are
  // simply not shown.
  const [explained, setExplained] = useState<{ key: string; data: DeviceExplanations } | null>(null);
  const explainKey = `${orgId}|${deviceId}|${reloadKey}|${data?.device.last_upload_at ?? ""}`;
  const scannedOnce = data?.device.id === deviceId && data.device.last_upload_at != null;
  useEffect(() => {
    if (!scannedOnce) return;
    const controller = new AbortController();
    getDeviceExplanations(orgId, deviceId, controller.signal)
      .then((raw) => {
        if (controller.signal.aborted) return; // a newer request replaced this one
        const e = normalizeExplanations(raw);
        if (e) setExplained({ key: explainKey, data: e });
      })
      .catch(() => undefined);
    return () => controller.abort();
  }, [orgId, deviceId, explainKey, scannedOnce]);
  const explanations = explained?.key === explainKey ? explained.data : null;

  const state: LoadState = result?.key === requestKey ? result.outcome : { kind: "loading" };
  const busy = state.kind === "loading";

  const overviewHref = `/orgs/${encodeURIComponent(orgId)}/exposure`;
  const backLink = (
    <p className="small breadcrumb">
      <Link href={overviewHref}>← All devices</Link>
    </p>
  );

  if (state.kind === "not-found") {
    return (
      <section className="narrow">
        <h1>Device not found</h1>
        <p>
          It isn&apos;t in this organization, or it was removed. <Link href={overviewHref}>See all devices</Link>.
        </p>
      </section>
    );
  }
  if (state.kind === "error") {
    return (
      <div>
        {backLink}
        <div className="alert alert-error" role="alert">
          <p>Couldn&apos;t load this device: {state.message}</p>
          <button type="button" className="button button-small" onClick={reload}>
            Try again
          </button>
        </div>
      </div>
    );
  }
  if (!data || data.device.id !== deviceId) {
    return (
      <p className="muted" role="status">
        Loading…
      </p>
    );
  }

  const { device, summary, tools, findings, risks } = data;
  const scanned = device.last_upload_at != null;
  // A backend with the AI rules sends `risks`: then "Fix these first" lists its open AI-004 risks.
  // An older backend doesn't, and the page falls back to working out the worst case itself.
  const fixFirst = risks ? fixFirstRisks(risks) : null;
  const fixFirstPaths = new Set(fixFirst?.map((r) => r.subject.path));
  const isFlagged = (f: ExposureFinding) =>
    fixFirst ? f.status === "open" && fixFirstPaths.has(f.path) : isWorstCase(f);
  const worst = fixFirst ? [] : findings.filter(isWorstCase);

  const filter = <StatusFilter status={status} onStatusChange={setStatus} />;

  return (
    <div>
      {backLink}
      <div className="page-header">
        <h1>What AI can reach on {device.name}</h1>
      </div>
      <p className="muted small device-meta">
        {platformLabel(device.platform)} · <DeviceStatusBadge status={device.status} /> · Last seen{" "}
        <Time iso={device.last_seen_at} relative /> · Last scan uploaded{" "}
        {scanned ? <Time iso={device.last_upload_at} relative /> : "never"}
      </p>
      {aiChecksOffReason(data.ai_checks) && (
        <p className="muted small ai-off" role="note">
          AI checks were off on this Mac for the last scan: {aiChecksOffReason(data.ai_checks)} Confidential
          documents were not looked for, and unclear passwords were not double-checked.
        </p>
      )}

      <p className="lead">
        This page lists the AI tools on this device, the folders each one can open (by itself or through the MCP
        servers added to it), and the secrets DataShield found in those folders. Whatever an AI tool can read can
        end up in its conversations, and a server marked <strong>can send data out</strong> can also send it off
        the device. DataShield never uploads the secret values, only where they are.
      </p>

      {!scanned ? (
        <section className="panel empty-state" aria-labelledby="no-scan-heading">
          <h2 id="no-scan-heading">This device hasn&apos;t uploaded a scan yet</h2>
          <ScanHint />
        </section>
      ) : (
        <>
          {fixFirst && fixFirst.length > 0 ? (
            <FixFirstRisks risks={fixFirst} tools={tools} />
          ) : worst.length > 0 ? (
            <WorstCase findings={worst} tools={tools} explanations={explanations} />
          ) : (
            explanations &&
            explanations.fix_first.length > 0 && <FixFirst explanations={explanations} findings={findings} />
          )}
          <SummaryCards summary={summary} />
        </>
      )}

      {risks && (
        <RisksSection
          risks={risks}
          tools={tools}
          status={status}
          filter={filter}
          busy={busy}
          scanned={scanned}
          fixes={fixes}
        />
      )}

      {scanned && <ToolsSection tools={tools} />}

      <McpActivitySection orgId={orgId} deviceId={deviceId} tools={tools} refreshKey={String(reloadKey)} />

      <FindingsSection
        findings={findings}
        tools={tools}
        status={status}
        filter={risks ? null : filter}
        busy={busy}
        scanned={scanned}
        isFlagged={isFlagged}
        explanations={explanations}
        fixes={fixes}
      />
      {fixes.panel}
    </div>
  );
}

/** The few findings to fix first, with one step each (shown when none is in the worst case). */
function FixFirst({ explanations, findings }: { explanations: DeviceExplanations; findings: ExposureFinding[] }) {
  const byId = new Map(findings.map((f) => [f.id, f]));
  const keys = uniqueKeys(explanations.fix_first, (item) => item.finding_id);
  return (
    <section className="panel" aria-labelledby="fix-first-heading">
      <h2 id="fix-first-heading">Fix these first</h2>
      <ol className="fix-first">
        {explanations.fix_first.map((item, i) => {
          const f = byId.get(item.finding_id);
          return (
            <li key={keys[i]}>
              <SeverityBadge severity={item.severity} /> <strong>{item.title}</strong>
              {f && (
                <>
                  {" "}
                  in <code className="path">{f.path}</code>
                </>
              )}
              : {item.action}.
            </li>
          );
        })}
      </ol>
    </section>
  );
}

/** Why a finding matters and how to fix it, folded under the finding's name. */
function WhyItMatters({ explanation }: { explanation: FindingExplanation }) {
  return (
    <details className="why">
      <summary>
        Why it matters
        {explanation.source === "ai" && (
          <>
            {" "}
            <span className="badge" title="Written by an AI model from this finding's details">
              AI
            </span>
          </>
        )}
      </summary>
      <p>{explanation.why}</p>
      {explanation.fixes.length > 0 && (
        <ul>
          {explanation.fixes.map((fix) => (
            <li key={fix}>{fix}</li>
          ))}
        </ul>
      )}
    </details>
  );
}

function WorstCase({
  findings,
  tools,
  explanations = null,
}: {
  findings: ExposureFinding[];
  tools: ExposureTool[];
  explanations?: DeviceExplanations | null;
}) {
  const shown = findings.slice(0, 5);
  const keys = uniqueKeys(shown, (f) => f.id);
  const firstStep = new Map((explanations?.findings ?? []).map((e) => [e.finding_id, e.fixes[0]]));
  return (
    <section className="panel panel-danger" aria-labelledby="worst-case-heading">
      <h2 id="worst-case-heading">Fix these first</h2>
      <p>
        {findings.length === 1
          ? "1 high-severity secret is"
          : `${findings.length} high-severity secrets are`}{" "}
        in a folder that an AI tool can read, and that tool can also send data off this device.
      </p>
      <ul className="plain-list">
        {shown.map((f, i) => (
          <li key={keys[i]}>
            <strong>{ruleName(f.rule_id)}</strong> in <code className="path">{location(f)}</code>, reachable by{" "}
            {f.reachable_by
              .filter(canSendOut)
              .map(
                (a) =>
                  `${toolName(a.tool_id, tools)} (${serverLabel(a.server)}${
                    a.egress ? "" : ", sends out through another server"
                  })`,
              )
              .join(", ")}
            {firstStep.get(f.id) && <>. First step: {firstStep.get(f.id)}.</>}
          </li>
        ))}
      </ul>
      {findings.length > shown.length && (
        <p className="small">And {findings.length - shown.length} more, marked in the table below.</p>
      )}
    </section>
  );
}

/** "Fix these first" from the API's open AI-004 risks (high first). */
function FixFirstRisks({ risks, tools }: { risks: ExposureRisk[]; tools: ExposureTool[] }) {
  const shown = risks.slice(0, 5);
  const keys = uniqueKeys(shown, (r) => r.id);
  return (
    <section className="panel panel-danger" aria-labelledby="worst-case-heading">
      <h2 id="worst-case-heading">Fix these first</h2>
      <p>
        {risks.length === 1 ? "1 file with secrets is" : `${risks.length} files with secrets are`} in a folder that an
        AI tool can read, and that tool can also send data off this device.
      </p>
      <ul className="plain-list">
        {shown.map((r, i) => {
          const evidence = isFileEvidence(r.evidence) ? r.evidence : null;
          const senders = evidence?.reachable_by.filter(canSendOut) ?? [];
          return (
            <li key={keys[i]}>
              <SeverityBadge severity={r.severity} />{" "}
              <strong>{evidence ? secretNames(evidence) : r.title}</strong> in{" "}
              <code className="path">{riskFileLocation(r)}</code>
              {senders.length > 0 && <>, reachable by {senders.map((a) => sendOutLabel(a, tools)).join(", ")}</>}
            </li>
          );
        })}
      </ul>
      {risks.length > shown.length && (
        <p className="small">And {risks.length - shown.length} more, listed under Risks below.</p>
      )}
    </section>
  );
}

function sendOutLabel(a: ExposureAccess, tools: ExposureTool[]): string {
  return `${toolName(a.tool_id, tools)} (${serverLabel(a.server)}${a.egress ? "" : ", sends out through another server"})`;
}

/** The secret types in a file, in plain words, without repeats. */
function secretNames(evidence: FileRiskEvidence): string {
  const names = [...new Set(evidence.secrets.map((s) => ruleName(s.rule_id)))];
  return names.length > 0 ? names.join(", ") : "Secret";
}

/** The file, with ":line" when it holds exactly one secret on a known line. */
function riskFileLocation(r: ExposureRisk): string {
  const secrets = isFileEvidence(r.evidence) ? r.evidence.secrets : [];
  return secrets.length === 1 && secrets[0].line != null ? `${r.subject.path}:${secrets[0].line}` : r.subject.path;
}

function StatusFilter({
  status,
  onStatusChange,
}: {
  status: FindingStatusFilter;
  onStatusChange: (s: FindingStatusFilter) => void;
}) {
  const selectId = useId();
  return (
    <div className="filter">
      <label htmlFor={selectId}>Show</label>
      <select id={selectId} value={status} onChange={(e) => onStatusChange(e.target.value as FindingStatusFilter)}>
        {STATUS_OPTIONS.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </div>
  );
}

const EMPTY_RISKS: Record<FindingStatusFilter, string> = {
  open: "No risks found in the last scan.",
  resolved: "No resolved risks yet.",
  all: "No risks yet.",
};

function statusLabel(status: string): string {
  if (status === "suppressed") return "Dismissed";
  return status === "resolved" ? "Resolved" : status === "open" ? "Open" : status;
}

/** The AI rules' findings (AI-001 to AI-006): what is risky, why, and how to fix it. */
function RisksSection({
  risks,
  tools,
  status,
  filter,
  busy,
  scanned,
  fixes,
}: {
  risks: ExposureRisk[];
  tools: ExposureTool[];
  status: FindingStatusFilter;
  filter: ReactNode;
  busy: boolean;
  scanned: boolean;
  fixes: FixPanelControls;
}) {
  const keys = uniqueKeys(risks, (r) => r.id);
  return (
    <section aria-labelledby="risks-heading" className="section" aria-busy={busy}>
      <div className="section-header">
        <h2 id="risks-heading">Risks</h2>
        {filter}
      </div>
      <p className="muted small">The filter applies to risks and to the secrets list below.</p>
      {busy && (
        <p className="muted small" role="status">
          Loading…
        </p>
      )}
      {risks.length === 0 ? (
        <p className="muted">{scanned ? EMPTY_RISKS[status] : "Nothing yet: no scan has been uploaded."}</p>
      ) : (
        <ul className="plain-list risk-list" aria-label={`${STATUS_OPTIONS.find((o) => o.value === status)?.label} risks`}>
          {risks.map((r, i) => (
            <RiskItem
              key={keys[i]}
              anchor={findingAnchor(keys[i])}
              risk={r}
              tools={tools}
              // Under "Open" a risk with another status (e.g. a dismissed one) says so.
              showStatus={status !== "open" || r.status !== "open"}
              fixes={fixes}
            />
          ))}
        </ul>
      )}
    </section>
  );
}

function RiskItem({
  anchor,
  risk,
  tools,
  showStatus,
  fixes,
}: {
  anchor: string; // the DOM id that links from the Fix queue jump to
  risk: ExposureRisk;
  tools: ExposureTool[];
  showStatus: boolean;
  fixes: FixPanelControls;
}) {
  const headingId = useId();
  const { subject, evidence } = risk;
  const remediation = fixes.stateOf(risk.id, risk.remediation_state);
  return (
    <li className="panel risk" aria-labelledby={headingId} id={anchor}>
      <h3 id={headingId} className="risk-title">
        <SeverityBadge severity={risk.severity} /> {risk.title}{" "}
        <span className="muted small rule-id">{risk.rule_id}</span>
        {showStatus && (
          <>
            {" "}
            <span className={risk.status === "resolved" ? "badge badge-ok" : "badge"}>{statusLabel(risk.status)}</span>
          </>
        )}
        {remediation && remediation !== "open" && (
          <>
            {" "}
            <RemediationBadge state={remediation} />
          </>
        )}
      </h3>
      <dl className="risk-details">
        <div>
          <dt>Where</dt>
          <dd>
            {subject.kind === "folder" || (subject.kind !== "file" && (subject.tool_id || subject.server)) ? (
              <>
                {subject.tool_id ? toolName(subject.tool_id, tools) : "AI tool"}
                {subject.server ? ` · ${serverLabel(subject.server)}` : ""}
                {subject.path && subject.kind !== "server" && (
                  <>
                    {" "}
                    · <code className="path">{subject.path}</code>
                  </>
                )}
              </>
            ) : (
              <code className="path">{subject.path}</code>
            )}
          </dd>
        </div>
        <div>
          <dt>Why</dt>
          <dd>
            {isFileEvidence(evidence) ? (
              <FileEvidence evidence={evidence} tools={tools} />
            ) : isFolderEvidence(evidence) ? (
              <FolderEvidence evidence={evidence} />
            ) : isMcpEvidence(evidence) && Object.keys(evidence).length > 0 ? (
              <McpEvidence evidence={evidence} />
            ) : (
              <span className="muted">No details.</span>
            )}
          </dd>
        </div>
        <div>
          <dt>Fix</dt>
          <dd>{risk.fix}</dd>
        </div>
      </dl>
      <p className="muted small">
        First seen <Time iso={risk.first_seen_at} empty="—" /> · Last seen <Time iso={risk.last_seen_at} empty="—" />
      </p>
      {canOpenFix(risk.status) && (
        <p className="fix-actions">
          <FixButton
            label={`Fix: ${risk.title}${subject.path ? ` (${subject.path})` : ""}`}
            onClick={() =>
              fixes.openFix({
                findingId: risk.id,
                title: risk.title,
                where: subject.path || undefined,
                fallbackFix: [risk.fix],
                source: "device",
              })
            }
          />
        </p>
      )}
    </li>
  );
}

function FileEvidence({ evidence, tools }: { evidence: FileRiskEvidence; tools: ExposureTool[] }) {
  const secrets = evidence.secrets;
  const accessKeys = uniqueKeys(evidence.reachable_by, (a) => `${a.tool_id}/${a.server}`);
  return (
    <>
      <p className="risk-line">
        {pluralize(secrets.length, "secret")} in this file
        {secrets.length > 0 && (
          <>
            :{" "}
            {secrets
              .map(
                (s) =>
                  `${ruleName(s.rule_id)} (${s.line != null ? `line ${s.line}, ` : ""}${severityLabel(s.severity).toLowerCase()})`,
              )
              .join(", ")}
          </>
        )}
        .
      </p>
      {evidence.reachable_by.length === 0 ? (
        <p className="muted risk-line">No AI tool can read it now.</p>
      ) : (
        <>
          <p className="risk-line">Readable by:</p>
          <ul className="plain-list access-list" aria-label="AI tools that can read this file">
            {evidence.reachable_by.map((a, i) => (
              <li key={accessKeys[i]}>
                {toolName(a.tool_id, tools)} · {serverLabel(a.server)}
                {a.write ? " · can change files" : ""}
                {a.egress ? (
                  <>
                    {" "}
                    <EgressBadge />
                  </>
                ) : (
                  a.tool_egress && (
                    <>
                      {" "}
                      <ToolEgressBadge />
                    </>
                  )
                )}
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

/** AI-005 and AI-006: what the MCP proxy saw, as counts and times only. */
function McpEvidence({ evidence }: { evidence: McpRiskEvidence }) {
  const counts = mcpEvidenceCounts(evidence);
  const parts = (["logged", "redacted", "blocked"] as const)
    .filter((a) => (counts[a] ?? 0) > 0)
    .map((a) => `${counts[a]} ${mcpActionLabel(a).toLowerCase()}`);
  const total = (counts.logged ?? 0) + (counts.redacted ?? 0) + (counts.blocked ?? 0);
  const secret = evidence.secret_rule_id ? ruleName(evidence.secret_rule_id) : "A secret";
  return (
    <>
      <p className="risk-line">
        {secret}
        {evidence.secret_severity && <> ({severityLabel(evidence.secret_severity).toLowerCase()})</>} found in what the AI tool sent
        to this server{total > 0 && <>, {pluralize(total, "time")}</>}
        {parts.length > 0 && <>: {parts.join(", ")}</>}.
        {evidence.tool_name && (
          <>
            {" "}
            MCP tool: <code>{evidence.tool_name}</code>.
          </>
        )}
      </p>
      {(evidence.first_event_at || evidence.last_event_at) && (
        <p className="muted small risk-line">
          First seen in traffic <Time iso={evidence.first_event_at ?? null} empty="—" /> · last{" "}
          <Time iso={evidence.last_event_at ?? null} empty="—" />
        </p>
      )}
    </>
  );
}

function FolderEvidence({ evidence }: { evidence: FolderRiskEvidence }) {
  return (
    <p className="risk-line">
      <span className="badge-row">
        <AccessBadge write={evidence.write} />
        {evidence.egress && <ToolCanSendOutBadge />}
        {evidence.open_secrets > 0 ? (
          <span className="badge badge-high">{pluralize(evidence.open_secrets, "open secret")} under it</span>
        ) : (
          <span className="badge badge-ok">no open secrets under it</span>
        )}
      </span>{" "}
      <span className="muted small">{howLabel(evidence.how)}</span>
    </p>
  );
}

function location(f: ExposureFinding): string {
  const where = lineLabel(f);
  if (f.line == null || where === "name only") return f.path;
  return /^\d+$/.test(where) ? `${f.path}:${where}` : `${f.path}, ${where}`;
}

function SummaryCards({ summary }: { summary: DeviceExposure["summary"] }) {
  return (
    <section aria-labelledby="summary-heading">
      <h2 id="summary-heading" className="visually-hidden">
        Summary
      </h2>
      <dl className="cards">
        <div className="card">
          <dt>AI tools</dt>
          <dd className="card-value">{summary.tools}</dd>
        </div>
        <div className="card">
          <dt>Folders reached</dt>
          <dd className="card-value">{summary.folders}</dd>
        </div>
        <div className="card">
          <dt>Open findings</dt>
          <dd className="card-value">{summary.open_findings}</dd>
          <dd>
            <SeverityBreakdown counts={summary.by_severity} />
          </dd>
        </div>
        {summary.open_risks != null && (
          <div className="card">
            <dt>Open risks</dt>
            <dd className="card-value">{summary.open_risks}</dd>
            {/* Without the breakdown, show none rather than a "None" that contradicts the count. */}
            {summary.risks_by_severity && (
              <dd>
                <SeverityBreakdown counts={summary.risks_by_severity} />
              </dd>
            )}
          </div>
        )}
      </dl>
    </section>
  );
}

function ToolsSection({ tools }: { tools: ExposureTool[] }) {
  const keys = uniqueKeys(tools, (t) => t.tool_id);
  return (
    <section aria-labelledby="tools-heading" className="section">
      <h2 id="tools-heading">AI tools and what they can reach</h2>
      {tools.length === 0 ? (
        <p className="muted">The last scan found no AI tools on this device.</p>
      ) : (
        tools.map((tool, i) => <ToolPanel key={keys[i]} tool={tool} />)
      )}
    </section>
  );
}

function ToolPanel({ tool }: { tool: ExposureTool }) {
  // A generated id: a tool id may hold spaces or repeat, which would break aria-labelledby.
  const headingId = useId();
  const serverKeys = uniqueKeys(tool.servers, (s) => s.name);
  return (
    <article className="panel tool" aria-labelledby={headingId}>
      <h3 id={headingId}>
        {tool.name}
        {tool.egress && (
          <>
            {" "}
            <EgressBadge />
          </>
        )}
      </h3>
      {tool.servers.length === 0 ? (
        <p className="muted small">No servers or folders found for this tool.</p>
      ) : (
        <ul className="plain-list servers">
          {tool.servers.map((server, i) => {
            const reachKeys = uniqueKeys(server.reaches, (r) => r.folder_path);
            return (
              <li key={serverKeys[i]} className="server">
                <h4>
                  {serverLabel(server.name)} {server.egress && <EgressBadge />}
                </h4>
                {server.reaches.length === 0 ? (
                  <p className="muted small">No folders found.</p>
                ) : (
                  <ul className="plain-list reaches" aria-label={`Folders ${serverLabel(server.name)} can reach`}>
                    {server.reaches.map((reach, j) => (
                      <li key={reachKeys[j]} className="reach">
                        <code className="path">{reach.folder_path}</code>{" "}
                        <span className="badge-row">
                          <AccessBadge write={reach.write} />
                          {reach.open_findings > 0 ? (
                            <span className="badge badge-high">{pluralize(reach.open_findings, "open finding")}</span>
                          ) : (
                            <span className="badge badge-ok">no open findings</span>
                          )}
                        </span>
                        <span className="muted small reach-how">{howLabel(reach.how)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </article>
  );
}

const EMPTY_FINDINGS: Record<FindingStatusFilter, string> = {
  open: "No open secrets in the folders AI tools can reach.",
  resolved: "No resolved findings yet.",
  all: "No findings yet.",
};

function FindingsSection({
  findings,
  tools,
  status,
  filter,
  busy,
  scanned,
  isFlagged,
  explanations = null,
  fixes,
}: {
  findings: ExposureFinding[];
  tools: ExposureTool[];
  status: FindingStatusFilter;
  filter: ReactNode; // null when the filter is shown above, with the risks
  busy: boolean;
  scanned: boolean;
  isFlagged: (f: ExposureFinding) => boolean;
  explanations?: DeviceExplanations | null;
  fixes: FixPanelControls;
}) {
  const rowKeys = uniqueKeys(findings, (f) => f.id);
  const explainById = new Map((explanations?.findings ?? []).map((e) => [e.finding_id, e]));
  return (
    <section aria-labelledby="findings-heading" className="section" aria-busy={busy}>
      <div className="section-header">
        <h2 id="findings-heading">Secrets AI can reach</h2>
        {filter}
      </div>
      {busy && (
        <p className="muted small" role="status">
          Loading…
        </p>
      )}
      {findings.length === 0 ? (
        <p className="muted">{scanned ? EMPTY_FINDINGS[status] : "Nothing yet: no scan has been uploaded."}</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <caption className="visually-hidden">
              {STATUS_OPTIONS.find((o) => o.value === status)?.label} secrets in folders AI tools can reach
            </caption>
            <thead>
              <tr>
                <th scope="col">Severity</th>
                <th scope="col">Secret</th>
                <th scope="col">File</th>
                <th scope="col">Where in file</th>
                <th scope="col">Reachable by</th>
                {status !== "open" && <th scope="col">Status</th>}
                <th scope="col">First seen</th>
                <th scope="col">Last seen</th>
                <th scope="col">Fix</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f, i) => {
                const worst = isFlagged(f);
                const accessKeys = uniqueKeys(f.reachable_by, (a) => `${a.tool_id}/${a.server}`);
                const remediation = fixes.stateOf(f.id, f.remediation_state);
                return (
                  <tr key={rowKeys[i]} id={findingAnchor(rowKeys[i])} className={worst ? "row-danger" : undefined}>
                    <td>
                      <span className="badge-row">
                        <SeverityBadge severity={f.severity} />
                        {worst && <span className="badge badge-high-solid">Fix first</span>}
                      </span>
                    </td>
                    <th scope="row">
                      {ruleName(f.rule_id)}
                      {isPersonalDocument(f.rule_id) && (
                        <>
                          {" "}
                          <span className="badge">Personal document</span>
                        </>
                      )}
                      {aiNoteLabel(f.ai_note) && (
                        <>
                          {" "}
                          <span className="badge badge-ai">{aiNoteLabel(f.ai_note)}</span>
                        </>
                      )}
                      {remediation && remediation !== "open" && (
                        <>
                          {" "}
                          <RemediationBadge state={remediation} />
                        </>
                      )}
                      {explainById.has(f.id) && <WhyItMatters explanation={explainById.get(f.id)!} />}
                    </th>
                    <td className="wrap">
                      <code className="path">{f.path}</code>
                    </td>
                    <td>{lineLabel(f)}</td>
                    <td className="wrap">
                      {f.reachable_by.length === 0 ? (
                        <span className="muted">No AI tool now</span>
                      ) : (
                        <ul className="plain-list access-list">
                          {f.reachable_by.map((a, j) => (
                            <li key={accessKeys[j]}>
                              {toolName(a.tool_id, tools)} · {serverLabel(a.server)}
                              {a.write ? " · can change files" : ""}
                              {a.egress ? (
                                <>
                                  {" "}
                                  <EgressBadge />
                                </>
                              ) : (
                                a.tool_egress && (
                                  <>
                                    {" "}
                                    <ToolEgressBadge />
                                  </>
                                )
                              )}
                            </li>
                          ))}
                        </ul>
                      )}
                    </td>
                    {status !== "open" && <td>{statusLabel(f.status)}</td>}
                    <td>
                      <Time iso={f.first_seen_at} empty="—" />
                    </td>
                    <td>
                      <Time iso={f.last_seen_at} empty="—" />
                    </td>
                    <td>
                      {canOpenFix(f.status) && (
                        <FixButton
                          label={`Fix: ${ruleName(f.rule_id)} in ${f.path}`}
                          onClick={() =>
                            fixes.openFix({
                              findingId: f.id,
                              title: ruleName(f.rule_id),
                              where: location(f),
                              fallbackFix: explainById.get(f.id)?.fixes.length
                                ? explainById.get(f.id)!.fixes
                                : [SECRET_FALLBACK_FIX],
                              source: "device",
                            })
                          }
                        />
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
