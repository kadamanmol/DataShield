"use client";

import Link from "next/link";
import { useCallback, useEffect, useId, useState } from "react";

import { SeverityBadge } from "@/features/exposure/badges";
import { ApiError, listRemediations } from "@/lib/api";
import {
  ALL_STATES,
  dismissReasonLabel,
  findingHref,
  fixSource,
  fixSubjectText,
  remediationStateLabel,
} from "@/lib/fixes";
import { formatDateTime, formatRelative } from "@/lib/format";
import type { RemediationList, RemediationListItem, RemediationSource, RemediationState } from "@/lib/types";

type Filters = { state: RemediationState | ""; assignee: "me" | ""; source: RemediationSource | "" };

type LoadState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: RemediationList };

const SOURCE_OPTIONS: { value: Filters["source"]; label: string }[] = [
  { value: "", label: "Devices and cloud" },
  { value: "device", label: "Devices" },
  { value: "cloud", label: "Cloud" },
];

const STATE_BADGES: Record<string, string> = {
  open: "badge badge-high",
  in_progress: "badge badge-warn",
  fixed_pending_verify: "badge",
  verified: "badge badge-ok",
  dismissed: "badge badge-muted",
};

/** Every fix in the organization: who is fixing what, and what the next scan still has to confirm. */
export function FixQueueView({ orgId }: { orgId: string }) {
  const [filters, setFilters] = useState<Filters>({ state: "", assignee: "", source: "" });
  const [reloadKey, setReloadKey] = useState(0);
  const [result, setResult] = useState<{ key: string; state: LoadState } | null>(null);
  // Last good list, kept while another filter loads so the page doesn't jump.
  const [last, setLast] = useState<RemediationList | null>(null);
  const requestKey = `${orgId}|${filters.state}|${filters.assignee}|${filters.source}|${reloadKey}`;

  useEffect(() => {
    const controller = new AbortController();
    listRemediations(orgId, filters, controller.signal)
      .then((data) => {
        setLast(data);
        setResult({ key: requestKey, state: { kind: "ready", data } });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        const state: LoadState =
          err instanceof ApiError && err.status === 404
            ? { kind: "unavailable" }
            : { kind: "error", message: err instanceof ApiError ? err.message : "Couldn't load the fix queue." };
        setResult({ key: requestKey, state });
      });
    return () => controller.abort();
  }, [orgId, filters, requestKey]);

  const reload = useCallback(() => setReloadKey((k) => k + 1), []);
  const state: LoadState = result?.key === requestKey ? result.state : { kind: "loading" };
  const data = state.kind === "ready" ? state.data : last;

  return (
    <div>
      <div className="page-header">
        <h1>Fix queue</h1>
      </div>
      <p className="lead">
        Every finding someone has started to fix, on devices and in cloud accounts. A fix counts as verified only when
        the next scan no longer finds the problem. Open a finding and press <strong>Fix</strong> to add one.
      </p>

      {state.kind === "unavailable" ? (
        <section className="panel empty-state">
          <p>The fix queue isn&apos;t available on this DataShield server yet.</p>
        </section>
      ) : state.kind === "error" ? (
        <div className="alert alert-error" role="alert">
          <p>Couldn&apos;t load the fix queue: {state.message}</p>
          <button type="button" className="button button-small" onClick={reload}>
            Try again
          </button>
        </div>
      ) : (
        <>
          {data && <Counts data={data} current={filters.state} onPick={(s) => setFilters({ ...filters, state: s })} />}
          <Filters filters={filters} onChange={setFilters} />
          <section aria-labelledby="fix-queue-heading" className="section" aria-busy={state.kind === "loading"}>
            <h2 id="fix-queue-heading" className="visually-hidden">
              Fixes
            </h2>
            {state.kind === "loading" && (
              <p className="muted small" role="status">
                Loading…
              </p>
            )}
            {data && <QueueTable orgId={orgId} items={data.items} filtered={filtersOn(filters)} />}
          </section>
        </>
      )}
    </div>
  );
}

function filtersOn(f: Filters): boolean {
  return Boolean(f.state || f.assignee || f.source);
}

/** The count for each state; pressing one filters the list to it. */
function Counts({
  data,
  current,
  onPick,
}: {
  data: RemediationList;
  current: Filters["state"];
  onPick: (s: Filters["state"]) => void;
}) {
  return (
    <section aria-labelledby="fix-counts-heading">
      <h2 id="fix-counts-heading" className="visually-hidden">
        Fixes by state
      </h2>
      <dl className="cards fix-counts">
        {ALL_STATES.map((s) => (
          <div key={s} className={current === s ? "card card-current" : "card"}>
            <dt>{remediationStateLabel(s)}</dt>
            <dd className="card-value">
              <button
                type="button"
                className="link-button"
                aria-label={`Show ${remediationStateLabel(s).toLowerCase()} fixes (${data.counts[s] ?? 0})`}
                aria-pressed={current === s}
                onClick={() => onPick(current === s ? "" : s)}
              >
                {data.counts[s] ?? 0}
              </button>
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

function Filters({ filters, onChange }: { filters: Filters; onChange: (f: Filters) => void }) {
  const stateId = useId();
  const sourceId = useId();
  return (
    <div className="fix-filters" role="group" aria-label="Filters">
      <div className="filter">
        <label htmlFor={stateId}>State</label>
        <select
          id={stateId}
          value={filters.state}
          onChange={(e) => onChange({ ...filters, state: e.target.value as Filters["state"] })}
        >
          <option value="">Any state</option>
          {ALL_STATES.map((s) => (
            <option key={s} value={s}>
              {remediationStateLabel(s)}
            </option>
          ))}
        </select>
      </div>
      <div className="filter">
        <label htmlFor={sourceId}>Where</label>
        <select
          id={sourceId}
          value={filters.source}
          onChange={(e) => onChange({ ...filters, source: e.target.value as Filters["source"] })}
        >
          {SOURCE_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </div>
      <label className="filter">
        <input
          type="checkbox"
          checked={filters.assignee === "me"}
          onChange={(e) => onChange({ ...filters, assignee: e.target.checked ? "me" : "" })}
        />
        Assigned to me
      </label>
    </div>
  );
}

function where(item: RemediationListItem): string {
  const f = item.finding;
  const place = fixSource(item) === "cloud" ? f.cloud_account_name : f.device_name;
  const subject = fixSubjectText(f.subject);
  return [place, subject].filter(Boolean).join(" · ");
}

function QueueTable({ orgId, items, filtered }: { orgId: string; items: RemediationListItem[]; filtered: boolean }) {
  if (items.length === 0) {
    return (
      <p className="muted">
        {filtered
          ? "No fixes match these filters."
          : "No fixes yet. Press Fix on a finding on a device or cloud account page to start one."}
      </p>
    );
  }
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">Fixes</caption>
        <thead>
          <tr>
            <th scope="col">State</th>
            <th scope="col">Severity</th>
            <th scope="col">Finding</th>
            <th scope="col">Where</th>
            <th scope="col">Assigned to</th>
            <th scope="col">Updated</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => {
            const f = item.finding;
            const href = findingHref(orgId, item);
            const source = fixSource(item);
            return (
              <tr key={item.id}>
                <td>
                  <span className={STATE_BADGES[item.state] ?? "badge"}>{remediationStateLabel(item.state)}</span>
                  {item.state === "dismissed" && item.dismissed_reason && (
                    <div className="muted small">{dismissReasonLabel(item.dismissed_reason)}</div>
                  )}
                </td>
                <td>
                  <SeverityBadge severity={f.severity} />
                </td>
                <th scope="row">
                  {href ? <Link href={href}>{f.title || f.rule_id}</Link> : f.title || f.rule_id}{" "}
                  <span className="muted small rule-id">{f.rule_id}</span>
                  {item.note && <div className="muted small fix-note">{item.note}</div>}
                </th>
                <td className="wrap">
                  {source && <span className="badge">{source === "cloud" ? "Cloud" : "Device"}</span>}{" "}
                  <code className="path">{where(item)}</code>
                </td>
                <td>{item.assignee?.email ?? <span className="muted">Nobody</span>}</td>
                <td>
                  <time dateTime={item.updated_at} title={formatDateTime(item.updated_at)}>
                    {formatRelative(item.updated_at)}
                  </time>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
