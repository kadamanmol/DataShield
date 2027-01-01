"use client";

import { useEffect, useState } from "react";

import { SeverityBreakdown } from "@/features/exposure/badges";
import { ApiError, listCloudScans } from "@/lib/api";
import { diffSummary, isScanActive, triggerLabel } from "@/lib/cloud";
import type { ScanJobOut } from "@/lib/types";

import { ScanStatusBadge, Time } from "./badges";

const SHOWN = 10;

type State = { key: string; scans: ScanJobOut[] } | { key: string; error: true };

/**
 * The account's recent scans: when, how it ended, whether someone started it or the schedule did and what
 * changed since the scan before. Loaded on its own, so the page never waits for it.
 */
export function ScanHistory({ orgId, accountId, refreshKey }: { orgId: string; accountId: string; refreshKey: string }) {
  const [state, setState] = useState<State | null>(null);
  const key = `${orgId}|${accountId}|${refreshKey}`;

  useEffect(() => {
    const controller = new AbortController();
    listCloudScans(orgId, accountId, controller.signal)
      .then((scans) => setState({ key, scans }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        setState({ key, error: true });
      });
    return () => controller.abort();
  }, [orgId, accountId, key]);

  const current = state?.key === key ? state : null;
  let body;
  if (!current) {
    body = <p className="muted small">Loading…</p>;
  } else if ("error" in current) {
    body = <p className="muted small">Couldn&apos;t load the scan history.</p>;
  } else if (current.scans.length === 0) {
    body = <p className="muted small">No scans yet.</p>;
  } else {
    const scans = [...current.scans]
      .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
      .slice(0, SHOWN);
    body = (
      <div className="table-wrap">
        <table className="table">
          <caption className="visually-hidden">Recent scans</caption>
          <thead>
            <tr>
              <th scope="col">When</th>
              <th scope="col">Result</th>
              <th scope="col">Started</th>
              <th scope="col">Changes since the scan before</th>
              <th scope="col">Open findings</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.id}>
                <td>
                  <Time iso={s.finished_at ?? s.started_at ?? s.created_at} relative />
                </td>
                <td>
                  <ScanStatusBadge status={s.status} />
                </td>
                <td>{triggerLabel(s.trigger) ?? "—"}</td>
                <td>{isScanActive(s.status) ? "—" : (diffSummary(s.diff) ?? "—")}</td>
                <td>
                  {s.summary?.findings && s.status !== "failed" ? <SeverityBreakdown counts={s.summary.findings} /> : "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <section className="section" aria-labelledby="scan-history-heading">
      <h2 id="scan-history-heading">Scan history</h2>
      {body}
    </section>
  );
}
