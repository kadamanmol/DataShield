"use client";

import Link from "next/link";
import { useCallback, useId, useMemo, useState } from "react";

import { SeverityTag } from "@/components/Icon";
import { LoadMore } from "@/components/LoadMore";
import { LoadState } from "@/components/LoadState";
import { FixButton, RemediationBadge, useFixPanel } from "@/features/fixes/useFixPanel";
import { loadErrorText, useLoad } from "@/hooks/useLoad";
import { usePagedList } from "@/hooks/usePagedList";
import { type FindingFilter, listExposureDevices, listFindings } from "@/lib/api";
import { cloudAccountHref } from "@/lib/cloud";
import { aiNoteLabel, deviceExposureHref, lineLabel, severityLabel, toolName } from "@/lib/exposure";
import { findingAnchor } from "@/lib/fixes";
import { formatDateTime, formatRelative } from "@/lib/format";
import { findingPlace, findingTitle, fixTarget } from "@/lib/reach";
import type { OrgFinding } from "@/lib/types";

const KINDS: { value: FindingFilter["kind"]; label: string; noun: string }[] = [
  { value: "risk", label: "AI risks", noun: "risks" },
  { value: "secret", label: "Secrets AI can reach", noun: "secrets" },
  { value: "cloud", label: "Cloud", noun: "cloud findings" },
];
const STATUSES: { value: FindingFilter["status"]; label: string }[] = [
  { value: "open", label: "Open" },
  { value: "resolved", label: "Resolved" },
  { value: "dismissed", label: "Dismissed" },
];

const findingId = (f: OrgFinding) => f.id;

function Pills<T extends string>({
  label,
  options,
  value,
  onPick,
}: {
  label: string;
  options: { value: T; label: string }[];
  value: T;
  onPick: (value: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="pills">
      {options.map((o) => (
        <button key={o.value} type="button" className="pill" aria-pressed={o.value === value} onClick={() => onPick(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** Every risk, secret and cloud finding of the organization, in one list. */
export function FindingsView({ orgId }: { orgId: string }) {
  const [kind, setKind] = useState<FindingFilter["kind"]>("risk");
  const [status, setStatus] = useState<FindingFilter["status"]>("open");
  const [deviceId, setDeviceId] = useState("");
  const devices = useLoad(useCallback((signal: AbortSignal) => listExposureDevices(orgId, signal), [orgId]));
  const selectId = useId();
  const device = kind === "cloud" ? "" : deviceId; // cloud findings have no device

  return (
    <div className="stack">
      <div className="page-header">
        <h1>Findings</h1>
      </div>
      <div className="spread">
        <Pills label="List" options={KINDS} value={kind} onPick={setKind} />
        <Pills label="Status" options={STATUSES} value={status} onPick={setStatus} />
        {kind !== "cloud" && (devices.data?.items.length ?? 0) > 0 && (
          <div className="filter">
            <label htmlFor={selectId}>Device</label>
            <select id={selectId} value={deviceId} onChange={(e) => setDeviceId(e.target.value)}>
              <option value="">All devices</option>
              {devices.data?.items.map((d) => (
                <option key={d.device_id} value={d.device_id}>
                  {d.name}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>
      {devices.data?.nextCursor && kind !== "cloud" && (
        <p className="muted small">
          The device filter lists the {devices.data.items.length} devices with the most high risks. Open another one from
          AI access.
        </p>
      )}
      {/* A new filter is a new list: nothing of the old one may stay under it. */}
      <FindingsList key={`${orgId}|${kind}|${status}|${device}`} orgId={orgId} kind={kind} status={status} deviceId={device} />
    </div>
  );
}

function FindingsList({ orgId, kind, status, deviceId }: { orgId: string; deviceId: string } & FindingFilter) {
  const fetchPage = useMemo(
    () => (org: string, signal?: AbortSignal, cursor?: string | null) =>
      listFindings(org, { kind, status, deviceId: deviceId || undefined }, signal, cursor),
    [kind, status, deviceId],
  );
  const list = usePagedList(orgId, fetchPage, findingId, loadErrorText);
  const { openFix, stateOf, panel } = useFixPanel(orgId);
  const noun = KINDS.find((k) => k.value === kind)?.noun ?? "findings";

  if (list.items === null) return <LoadState what={noun} error={list.loadError} onRetry={list.reload} />;
  return (
    <>
      {list.items.length === 0 ? (
        <p className="card">
          No {status} {noun}
          {deviceId ? " on this device" : ""}.
        </p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <caption className="visually-hidden">
              {status} {noun}, the worst first
            </caption>
            <thead>
              <tr>
                <th scope="col">Severity</th>
                <th scope="col">{kind === "secret" ? "Secret" : "Finding"}</th>
                <th scope="col">Where</th>
                {kind !== "cloud" && <th scope="col">Reachable by</th>}
                <th scope="col">First seen</th>
                <th scope="col">Fix</th>
              </tr>
            </thead>
            <tbody>
              {list.items.map((f) => (
                <Row key={f.id} orgId={orgId} finding={f} kind={kind} state={stateOf(f.id, f.remediation_state)} onFix={() => openFix(fixTarget(f))} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      <LoadMore
        noun={noun}
        count={list.items.length}
        hasMore={list.hasMore}
        loading={list.loadingMore}
        error={list.moreError}
        onLoadMore={list.loadMore}
      />
      {kind === "secret" && (
        <p className="muted small">Secret values never leave the device. DataShield only uploads where they are.</p>
      )}
      {panel}
    </>
  );
}

function Row({
  orgId,
  finding: f,
  kind,
  state,
  onFix,
}: {
  orgId: string;
  finding: OrgFinding;
  kind: FindingFilter["kind"];
  state: string | null;
  onFix: () => void;
}) {
  const title = findingTitle(f);
  const note = aiNoteLabel(f.ai_note);
  const line = kind === "secret" && f.subject.path ? lineLabel({ rule_id: f.rule_id, path: f.subject.path, line: f.line }) : null;
  return (
    <tr>
      <td>
        <SeverityTag severity={f.severity} label={severityLabel(f.severity)} />
      </td>
      <td className="wrap">
        <strong>{title}</strong>
        <div className="muted small">{f.rule_id}</div>
        {note && <span className="badge badge-ai">{note}</span>}
      </td>
      <td className="wrap path">
        {findingPlace(f)}
        <div className="muted small">
          {line && line !== "—" && <>{/^\d+$/.test(line) ? `line ${line}` : line}, </>}
          {f.device_id ? (
            <Link href={`${deviceExposureHref(orgId, f.device_id)}#${findingAnchor(f.id)}`}>{f.device_name ?? "device"}</Link>
          ) : f.cloud_account_id ? (
            <Link href={`${cloudAccountHref(orgId, f.cloud_account_id)}#${findingAnchor(f.id)}`}>
              {f.cloud_account_name ?? "account"}
            </Link>
          ) : null}
        </div>
      </td>
      {kind !== "cloud" && <td>{f.tools.length > 0 ? f.tools.map((t) => <div key={t}>{toolName(t)}</div>) : "—"}</td>}
      <td>
        <time dateTime={f.first_seen_at} title={formatDateTime(f.first_seen_at)}>
          {formatRelative(f.first_seen_at)}
        </time>
      </td>
      <td>
        <RemediationBadge state={state} /> {f.status !== "resolved" && <FixButton label={`Fix: ${title}, ${f.subject.label}`} onClick={onFix} />}
      </td>
    </tr>
  );
}
