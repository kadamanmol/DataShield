"use client";

import Link from "next/link";
import { useCallback } from "react";

import { Icon, type IconName, SeverityTag } from "@/components/Icon";
import { LoadState } from "@/components/LoadState";
import { OrbStage } from "@/components/OrbStage";
import { FixButton, RemediationBadge, useFixPanel } from "@/features/fixes/useFixPanel";
import { useLoad } from "@/hooks/useLoad";
import { getOverview } from "@/lib/api";
import { cloudAccountHref } from "@/lib/cloud";
import { deviceExposureHref, pluralize, severityLabel, toolName } from "@/lib/exposure";
import { ALL_STATES, remediationStateLabel } from "@/lib/fixes";
import { formatRelative } from "@/lib/format";
import { type Box, fromOrb, link, side } from "@/lib/orb";
import { findingPlace, findingTitle, fixTarget } from "@/lib/reach";
import type { OrgFinding, Overview, RemediationState, SeverityCounts } from "@/lib/types";

const MAP_TOOLS = 4;

const total = (c: SeverityCounts) => c.high + c.medium + c.low;

function split(c: SeverityCounts): string {
  const parts = (["high", "medium", "low"] as const).filter((s) => c[s] > 0).map((s) => `${c[s]} ${s}`);
  return parts.join(", ") || "None open";
}

/** One string from the orb to each tool. */
function connect(nodes: Record<string, Box>, radius: number) {
  return Object.keys(nodes)
    .filter((k) => k.startsWith("tool:"))
    .map((k, i) => {
      const end = side(nodes[k], "l", 3);
      return link(fromOrb(nodes.orb, end, radius), end, { amp: 3, alpha: 0.85, fade: true, seed: i * 1.7 + 0.5, dot: 8 });
    });
}

/** The first page: what needs attention over every device and cloud account. */
export function OverviewView({ orgId }: { orgId: string }) {
  const load = useLoad(useCallback((signal: AbortSignal) => getOverview(orgId, signal), [orgId]));
  const { openFix, stateOf, panel } = useFixPanel(orgId);
  const base = `/orgs/${encodeURIComponent(orgId)}`;
  const o = load.data;

  return (
    <div className="stack">
      <div className="page-header">
        <h1>Overview</h1>
        {o && (
          <p className="muted">
            {o.last_upload_at ? `Last scan ${formatRelative(o.last_upload_at)}` : "No device has uploaded a scan yet"}
          </p>
        )}
      </div>
      {o === null ? (
        <LoadState what="the overview" error={load.error} onRetry={load.reload} />
      ) : o.devices === 0 && o.cloud_accounts.length === 0 ? (
        <GetStarted base={base} />
      ) : (
        <>
          <div className="ov-stats">
            <Stat label="Open AI risks" value={total(o.open_risks)} note={split(o.open_risks)} />
            <Stat label="Secrets AI can reach" value={total(o.open_secrets)} note={split(o.open_secrets)} />
            <Stat label="Cloud findings" value={total(o.open_cloud)} note={split(o.open_cloud)} />
            <Stat
              label="Devices"
              value={o.devices}
              note={o.devices_scanned === o.devices ? "All scanned" : `${o.devices_scanned} scanned so far`}
            />
          </div>

          <div className="ov-top">
            <section className="card" aria-labelledby="first-h">
              <h2 id="first-h">Fix these first</h2>
              {o.fix_first.length === 0 ? (
                <p className="muted">No high risks are open.</p>
              ) : (
                <ul className="row-list">
                  {o.fix_first.map((f) => (
                    <FirstRow
                      key={f.id}
                      finding={f}
                      state={stateOf(f.id, f.remediation_state)}
                      onFix={() => openFix(fixTarget(f))}
                    />
                  ))}
                </ul>
              )}
              <p>
                <Link href={`${base}/findings`} className="button button-small">
                  See all findings
                </Link>
              </p>
            </section>
            <ToolMap overview={o} base={base} />
          </div>

          <div className="ov-low">
            <section className="card" aria-labelledby="dev-h">
              <h2 id="dev-h">Devices with risks</h2>
              {o.top_devices.length === 0 ? (
                <p className="muted">No device has an open risk.</p>
              ) : (
                <ul className="row-list">
                  {o.top_devices.map((d) => (
                    <DeviceRow key={d.device_id} device={d} most={total(worst(o))} orgId={orgId} />
                  ))}
                </ul>
              )}
              <Link href={`${base}/devices`} className="button button-small">
                All devices
              </Link>
            </section>
            <FixCounts fixes={o.fixes} base={base} />
            <section className="card" aria-labelledby="cloud-h">
              <h2 id="cloud-h">Cloud</h2>
              {o.cloud_accounts.length === 0 ? (
                <p className="muted">No AWS account is connected.</p>
              ) : (
                <ul className="row-list">
                  {o.cloud_accounts.map((a) => (
                    <li key={a.id}>
                      <Link href={cloudAccountHref(orgId, a.id)}>{a.name}</Link>
                      <div className="muted small">{split(a.open_findings)}</div>
                    </li>
                  ))}
                </ul>
              )}
              <Link href={`${base}/cloud`} className="button button-small">
                See AWS accounts
              </Link>
            </section>
            <McpCard mcp={o.mcp} base={base} />
          </div>
        </>
      )}
      {panel}
    </div>
  );
}

function worst(o: Overview): SeverityCounts {
  const zero = { high: 0, medium: 0, low: 0 };
  return o.top_devices
    .map((d) => d.risks_by_severity ?? zero)
    .reduce((a, b) => (total(b) > total(a) ? b : a), { ...zero, low: 1 });
}

function Stat({ label, value, note }: { label: string; value: number; note: string }) {
  return (
    <div className="card">
      <p>{label}</p>
      <p className="stat">{value}</p>
      <p className="muted small">{note}</p>
    </div>
  );
}

function FirstRow({ finding: f, state, onFix }: { finding: OrgFinding; state: string | null; onFix: () => void }) {
  const title = findingTitle(f);
  const where = f.device_name ?? f.cloud_account_name;
  return (
    <li className="first-row">
      <SeverityTag severity={f.severity} label={severityLabel(f.severity)} />
      <div>
        <h3>{title}</h3>
        <p className="muted small path">
          {findingPlace(f)}
          {where && ` on ${where}`}
          {f.tools.length > 0 && `, reachable by ${f.tools.map((t) => toolName(t)).join(", ")}`}
        </p>
      </div>
      <span>
        <RemediationBadge state={state} />
      </span>
      <FixButton label={`Fix: ${title}, ${f.subject.label}`} onClick={onFix} />
    </li>
  );
}

function ToolMap({ overview: o, base }: { overview: Overview; base: string }) {
  const shown = o.tools.slice(0, MAP_TOOLS);
  return (
    <OrbStage connect={connect} className="ov-map" labelledBy="map-h">
      <h2 id="map-h">Your AI tools</h2>
      <div className="ov-tools">
        <div data-node="orb" className="orb-box" />
        {shown.length === 0 ? (
          <p className="small">No AI tools found in the last scans. The agent scans every 6 hours.</p>
        ) : (
          <ul>
            {shown.map((t) => (
              <li key={t.tool_id}>
                <Link
                  href={`${base}/exposure?tool=${encodeURIComponent(t.tool_id)}`}
                  className="tool-link"
                  data-node={`tool:${t.tool_id}`}
                >
                  <strong>{t.name}</strong>
                  <span className="muted small">
                    {pluralize(t.devices, "device")}, {pluralize(t.open_risks, "open risk")}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </div>
      <p className="muted small">
        {o.folders > 0
          ? `They can reach ${pluralize(o.folders, "folder")}. ${pluralize(o.files_with_secrets, "file")} in them ${o.files_with_secrets === 1 ? "holds" : "hold"} secrets.`
          : "No folders found for AI tools yet."}
        {o.tools.length > MAP_TOOLS && (
          <>
            {" "}
            <Link href={`${base}/exposure`}>See all {o.tools.length} tools</Link>
          </>
        )}
      </p>
    </OrbStage>
  );
}

function DeviceRow({ device: d, most, orgId }: { device: Overview["top_devices"][number]; most: number; orgId: string }) {
  const c = d.risks_by_severity ?? { high: 0, medium: 0, low: 0 };
  return (
    <li>
      <div className="spread">
        <Link href={deviceExposureHref(orgId, d.device_id)} className="path">
          {d.name}
        </Link>
        <span className="muted small">{split(c)}</span>
      </div>
      <div className="meter" aria-hidden="true">
        {(["high", "medium", "low"] as const).map((s) => (
          <i key={s} className={`m-${s}`} style={{ width: `${(c[s] / most) * 100}%` }} />
        ))}
      </div>
    </li>
  );
}

const STATE_ICON: Record<RemediationState, [IconName, string]> = {
  open: ["low", ""],
  in_progress: ["medium", "tag-medium"],
  fixed_pending_verify: ["waiting", "tag-waiting"],
  verified: ["done", "tag-done"],
  dismissed: ["low", ""],
};

function FixCounts({ fixes, base }: { fixes: Overview["fixes"]; base: string }) {
  return (
    <section className="card" aria-labelledby="fix-h">
      <h2 id="fix-h">Fixes</h2>
      <ul className="row-list">
        {ALL_STATES.map((s) => (
          <li key={s} className="spread">
            <span className={`tag ${STATE_ICON[s][1]}`}>
              <Icon name={STATE_ICON[s][0]} size={16} />
              {remediationStateLabel(s)}
            </span>
            <strong>{fixes[s]}</strong>
          </li>
        ))}
      </ul>
      <Link href={`${base}/fixes`} className="button button-small">
        Open the fix queue
      </Link>
    </section>
  );
}

function McpCard({ mcp, base }: { mcp: Overview["mcp"]; base: string }) {
  const e = mcp.events;
  const most = Math.max(1, ...mcp.top_devices.map((d) => d.events));
  return (
    <section className="card" aria-labelledby="mcp-h">
      <h2 id="mcp-h">MCP proxy</h2>
      <p className="muted small">Messages with a secret in them, last {mcp.window_days} days</p>
      <p>
        {e.redacted} redacted, {e.logged} logged, {e.blocked} blocked
      </p>
      {mcp.top_devices.length > 0 && (
        <ul className="row-list">
          {mcp.top_devices.map((d) => (
            <li key={d.device_id}>
              <div className="spread">
                <span className="path">{d.name}</span>
                <strong>{d.events}</strong>
              </div>
              <div className="meter" aria-hidden="true">
                <i style={{ width: `${(d.events / most) * 100}%` }} />
              </div>
            </li>
          ))}
        </ul>
      )}
      <Link href={`${base}/activity`} className="button button-small">
        See AI activity
      </Link>
    </section>
  );
}

function GetStarted({ base }: { base: string }) {
  return (
    <section className="panel empty-state" aria-labelledby="start-h">
      <h2 id="start-h">Nothing connected yet</h2>
      <p>Connect a computer to see what its AI tools can reach, or an AWS account to check who can reach your data.</p>
      <p>
        <Link href={`${base}/devices`} className="button button-primary">
          Add a device
        </Link>{" "}
        <Link href={`${base}/cloud`} className="button">
          Connect AWS
        </Link>
      </p>
    </section>
  );
}
