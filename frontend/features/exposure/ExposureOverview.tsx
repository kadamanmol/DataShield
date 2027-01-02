"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { ApiError, listExposureDevices } from "@/lib/api";
import { deviceExposureHref, pluralize, severityCounts, uniqueKeys } from "@/lib/exposure";
import { formatDateTime, formatRelative, platformLabel } from "@/lib/format";
import type { ExposureDeviceSummary } from "@/lib/types";

import { DeviceStatusBadge, SeverityBreakdown } from "./badges";
import { ScanHint } from "./ScanHint";

export function messageFor(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return "You don't have permission to see this organization's exposure.";
    return err.message;
  }
  return "Something went wrong. Please try again.";
}

/** Organization overview: every device with what its AI tools can reach. */
export function ExposureOverview({ orgId }: { orgId: string }) {
  const [devices, setDevices] = useState<ExposureDeviceSummary[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    listExposureDevices(orgId, controller.signal)
      .then((list) => {
        if (controller.signal.aborted) return; // another organization's request replaced this one
        if (!Array.isArray(list)) {
          setLoadError("The server sent an answer this page can't read. Please try again.");
          return;
        }
        setDevices(list.filter((d) => typeof d === "object" && d !== null));
        setLoadError(null);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        setLoadError(messageFor(err));
      });
    return () => controller.abort();
  }, [orgId, reloadKey]);

  const reload = useCallback(() => {
    setLoadError(null);
    setDevices(null);
    setReloadKey((k) => k + 1);
  }, []);

  const scanned = devices?.filter((d) => d.last_upload_at != null) ?? [];

  return (
    <div>
      <div className="page-header">
        <h1>What your AI can reach</h1>
      </div>
      <p className="lead">
        AI tools such as Claude Desktop, Cursor and Claude Code can open folders on your devices, directly or
        through the MCP servers added to them. Each device&apos;s DataShield agent checks which folders that is
        and looks there for secrets such as API keys, tokens and private keys. Secret values never leave the
        device: only where they are.
      </p>

      {loadError ? (
        <div className="alert alert-error" role="alert">
          <p>Couldn&apos;t load exposure: {loadError}</p>
          <button type="button" className="button button-small" onClick={reload}>
            Try again
          </button>
        </div>
      ) : devices === null ? (
        <p className="muted" role="status">
          Loading…
        </p>
      ) : scanned.length === 0 ? (
        <EmptyState orgId={orgId} waiting={devices.length} />
      ) : (
        <ExposureTable orgId={orgId} devices={devices} />
      )}
    </div>
  );
}

function EmptyState({ orgId, waiting }: { orgId: string; waiting: number }) {
  return (
    <section className="panel empty-state" aria-labelledby="empty-exposure-heading">
      <h2 id="empty-exposure-heading">No device has uploaded a scan yet</h2>
      <p>
        {waiting > 0 ? (
          <>
            {pluralize(waiting, "device")} {waiting === 1 ? "is" : "are"} enrolled but{" "}
            {waiting === 1 ? "hasn't" : "haven't"} sent a scan.{" "}
          </>
        ) : (
          <>
            No devices are enrolled yet. Start on the{" "}
            <Link href={`/orgs/${encodeURIComponent(orgId)}/devices`}>Devices</Link> page.{" "}
          </>
        )}
        Results show up here after a device&apos;s first scan.
      </p>
      <ScanHint />
    </section>
  );
}

/** Open risks (AI rules) with their high/medium/low counts. */
function RiskCell({ device }: { device: ExposureDeviceSummary }) {
  const open = device.open_risks ?? 0;
  if (open === 0) return <span className="muted">None</span>;
  const counts = severityCounts(device.risks_by_severity);
  // No breakdown (or one that adds up to nothing): show the count itself, never a contradicting "None".
  if (!counts || counts.high + counts.medium + counts.low === 0) return <>{pluralize(open, "open risk")}</>;
  return (
    <>
      <span className="visually-hidden">{pluralize(open, "open risk")}: </span>
      <SeverityBreakdown counts={counts} />
    </>
  );
}

function ExposureTable({ orgId, devices }: { orgId: string; devices: ExposureDeviceSummary[] }) {
  const keys = uniqueKeys(devices, (d) => d.device_id);
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">Devices and what their AI tools can reach</caption>
        <thead>
          <tr>
            <th scope="col">Device</th>
            <th scope="col">Status</th>
            <th scope="col">AI tools</th>
            <th scope="col">Folders reached</th>
            <th scope="col">Risks</th>
            <th scope="col">Open findings</th>
            <th scope="col">By severity</th>
            <th scope="col">Last upload</th>
          </tr>
        </thead>
        <tbody>
          {devices.map((d, i) => {
            const scanned = d.last_upload_at != null;
            return (
              <tr key={keys[i]}>
                <th scope="row">
                  <Link href={deviceExposureHref(orgId, d.device_id)}>{d.name}</Link>
                  <div className="muted small">{platformLabel(d.platform)}</div>
                </th>
                <td>
                  <DeviceStatusBadge status={d.status} />
                </td>
                <td>{scanned ? d.tools : "—"}</td>
                <td>{scanned ? d.folders : "—"}</td>
                <td>{scanned && typeof d.open_risks === "number" ? <RiskCell device={d} /> : "—"}</td>
                <td>{scanned ? d.open_findings : "—"}</td>
                <td>{scanned ? <SeverityBreakdown counts={d.by_severity} /> : "—"}</td>
                <td>
                  {d.last_upload_at ? (
                    <time dateTime={d.last_upload_at} title={formatDateTime(d.last_upload_at)}>
                      {formatRelative(d.last_upload_at)}
                    </time>
                  ) : (
                    "No scan yet"
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
