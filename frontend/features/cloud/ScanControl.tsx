"use client";

import { SeverityBreakdown } from "@/features/exposure/badges";
import { diffSummary, isScanActive, triggerLabel } from "@/lib/cloud";
import type { ScanJobOut } from "@/lib/types";

import { ScanStatusBadge, Time } from "./badges";
import { useScanJob } from "./useScanJob";

interface Props {
  orgId: string;
  accountId: string;
  /** The account's last scan, if any. A queued or running one is followed right away. */
  initialJob: ScanJobOut | null;
  /** Owners and admins of a verified account see the Scan now button. */
  canScan: boolean;
  onFinished?: (job: ScanJobOut) => void;
}

/** Scan now, then the scan's progress until it finishes. */
export function ScanControl({ orgId, accountId, initialJob, canScan, onFinished }: Props) {
  const { job, start, starting, error, active } = useScanJob(orgId, accountId, initialJob, onFinished);

  return (
    <div className="scan-control">
      {canScan && (
        <button type="button" className="button button-primary" onClick={start} disabled={starting || active}>
          {starting ? "Starting scan…" : active ? "Scanning…" : "Scan now"}
        </button>
      )}
      <div role="status" aria-live="polite" className="scan-status">
        {job && <ScanJobLine job={job} />}
      </div>
      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

function ScanJobLine({ job }: { job: ScanJobOut }) {
  const step = job.progress?.stage ?? job.progress?.message;
  if (isScanActive(job.status)) {
    return (
      <p className="small">
        <ScanStatusBadge status={job.status} />{" "}
        {job.status === "queued" ? "Waiting for the scanner to pick it up." : "Reading bucket and IAM settings."}
        {typeof step === "string" && step && <> Now: {step}.</>} This page updates by itself.
      </p>
    );
  }
  const counts = job.summary;
  return (
    <p className="small">
      Last scan <ScanStatusBadge status={job.status} /> <Time iso={job.finished_at ?? job.created_at} relative />
      {job.trigger === "schedule" && <> ({triggerLabel(job.trigger)?.toLowerCase()})</>}
      {job.status === "failed" && job.error && <>: {job.error}</>}
      {counts && job.status !== "failed" && (
        <>
          {" "}
          · {counts.buckets ?? 0} buckets, {(counts.users ?? 0) + (counts.roles ?? 0)} identities · Open findings:{" "}
          {counts.findings ? <SeverityBreakdown counts={counts.findings} /> : "—"}
        </>
      )}
      {job.status !== "failed" && diffSummary(job.diff) && <> · Since the scan before: {diffSummary(job.diff)}</>}
      {job.status === "partial" && <> Some settings couldn&apos;t be read, so a few checks were skipped.</>}
    </p>
  );
}
