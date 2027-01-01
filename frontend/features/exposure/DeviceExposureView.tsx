"use client";

import Link from "next/link";
import { useCallback, useEffect, useId, useState } from "react";

import { ApiError, getDeviceExplanations, getDeviceExposure } from "@/lib/api";
import {
  aiChecksOffReason,
  aiNoteLabel,
  canSendOut,
  howLabel,
  lineLabel,
  isPersonalDocument,
  isWorstCase,
  pluralize,
  ruleName,
  serverLabel,
  toolName,
} from "@/lib/exposure";
import { formatDateTime, formatRelative, platformLabel } from "@/lib/format";
import type {
  DeviceExplanations,
  DeviceExposure,
  ExposureFinding,
  ExposureTool,
  FindingExplanation,
  FindingStatusFilter,
} from "@/lib/types";

import { AccessBadge, DeviceStatusBadge, EgressBadge, SeverityBadge, SeverityBreakdown, ToolEgressBadge } from "./badges";
import { messageFor } from "./ExposureOverview";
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

function Time({ iso, relative = false }: { iso: string | null; relative?: boolean }) {
  if (!iso) return <>never</>;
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
      .then((exposure) => {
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

  // Explanations load after the exposure and never block the page: on any error they are
  // simply not shown.
  const [explained, setExplained] = useState<{ key: string; data: DeviceExplanations } | null>(null);
  const explainKey = `${orgId}|${deviceId}|${reloadKey}|${data?.device.last_upload_at ?? ""}`;
  const scannedOnce = data?.device.id === deviceId && data.device.last_upload_at !== null;
  useEffect(() => {
    if (!scannedOnce) return;
    const controller = new AbortController();
    getDeviceExplanations(orgId, deviceId, controller.signal)
      .then((e) => setExplained({ key: explainKey, data: e }))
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

  const { device, summary, tools, findings } = data;
  const scanned = device.last_upload_at !== null;
  const worst = findings.filter(isWorstCase);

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
          {worst.length > 0 ? (
            <WorstCase findings={worst} tools={tools} explanations={explanations} />
          ) : (
            explanations &&
            explanations.fix_first.length > 0 && <FixFirst explanations={explanations} findings={findings} />
          )}
          <SummaryCards summary={summary} />
          <ToolsSection tools={tools} />
        </>
      )}

      <FindingsSection
        findings={findings}
        tools={tools}
        status={status}
        onStatusChange={setStatus}
        busy={busy}
        scanned={scanned}
        explanations={explanations}
      />
    </div>
  );
}

/** The few findings to fix first, with one step each (shown when none is in the worst case). */
function FixFirst({ explanations, findings }: { explanations: DeviceExplanations; findings: ExposureFinding[] }) {
  const byId = new Map(findings.map((f) => [f.id, f]));
  return (
    <section className="panel" aria-labelledby="fix-first-heading">
      <h2 id="fix-first-heading">Fix these first</h2>
      <ol className="fix-first">
        {explanations.fix_first.map((item) => {
          const f = byId.get(item.finding_id);
          return (
            <li key={item.finding_id}>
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
        {shown.map((f) => (
          <li key={f.id}>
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
      </dl>
    </section>
  );
}

function ToolsSection({ tools }: { tools: ExposureTool[] }) {
  return (
    <section aria-labelledby="tools-heading" className="section">
      <h2 id="tools-heading">AI tools and what they can reach</h2>
      {tools.length === 0 ? (
        <p className="muted">The last scan found no AI tools on this device.</p>
      ) : (
        tools.map((tool) => (
          <article key={tool.tool_id} className="panel tool" aria-labelledby={`tool-${tool.tool_id}`}>
            <h3 id={`tool-${tool.tool_id}`}>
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
                {tool.servers.map((server) => (
                  <li key={server.name} className="server">
                    <h4>
                      {serverLabel(server.name)} {server.egress && <EgressBadge />}
                    </h4>
                    {server.reaches.length === 0 ? (
                      <p className="muted small">No folders found.</p>
                    ) : (
                      <ul className="plain-list reaches" aria-label={`Folders ${serverLabel(server.name)} can reach`}>
                        {server.reaches.map((reach) => (
                          <li key={reach.folder_path} className="reach">
                            <code className="path">{reach.folder_path}</code>{" "}
                            <span className="badge-row">
                              <AccessBadge write={reach.write} />
                              {reach.open_findings > 0 ? (
                                <span className="badge badge-high">
                                  {pluralize(reach.open_findings, "open finding")}
                                </span>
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
                ))}
              </ul>
            )}
          </article>
        ))
      )}
    </section>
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
  onStatusChange,
  busy,
  scanned,
  explanations = null,
}: {
  findings: ExposureFinding[];
  tools: ExposureTool[];
  status: FindingStatusFilter;
  onStatusChange: (s: FindingStatusFilter) => void;
  busy: boolean;
  scanned: boolean;
  explanations?: DeviceExplanations | null;
}) {
  const selectId = useId();
  const explainById = new Map((explanations?.findings ?? []).map((e) => [e.finding_id, e]));
  return (
    <section aria-labelledby="findings-heading" className="section" aria-busy={busy}>
      <div className="section-header">
        <h2 id="findings-heading">Secrets AI can reach</h2>
        <div className="filter">
          <label htmlFor={selectId}>Show</label>
          <select
            id={selectId}
            value={status}
            onChange={(e) => onStatusChange(e.target.value as FindingStatusFilter)}
          >
            {STATUS_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </div>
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
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => {
                const worst = isWorstCase(f);
                return (
                  <tr key={f.id} className={worst ? "row-danger" : undefined}>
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
                          {f.reachable_by.map((a) => (
                            <li key={`${a.tool_id}/${a.server}`}>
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
                    {status !== "open" && <td>{f.status === "resolved" ? "Resolved" : f.status === "open" ? "Open" : f.status}</td>}
                    <td>
                      <Time iso={f.first_seen_at} />
                    </td>
                    <td>
                      <Time iso={f.last_seen_at} />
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
