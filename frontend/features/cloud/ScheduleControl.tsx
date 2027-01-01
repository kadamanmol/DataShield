"use client";

import { useId, useState } from "react";

import { ApiError, updateCloudAccount } from "@/lib/api";
import { SCHEDULE_OPTIONS, scheduleLabel } from "@/lib/cloud";
import type { CloudAccountOut, ScanSchedule } from "@/lib/types";

import { Time } from "./badges";

interface Props {
  orgId: string;
  account: CloudAccountOut;
  /** Owners and admins may change the schedule; members see it. */
  canManage: boolean;
  onChanged: (account: CloudAccountOut) => void;
}

/**
 * Automatic scans: off, daily or weekly, and when the next one runs. Hidden for an older
 * backend that doesn't send `scan_schedule`.
 */
export function ScheduleControl({ orgId, account, canManage, onChanged }: Props) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const selectId = useId();
  const schedule = account.scan_schedule;
  if (schedule === undefined) return null;

  async function change(next: ScanSchedule) {
    setBusy(true);
    setError(null);
    try {
      onChanged(await updateCloudAccount(orgId, account.id, { scan_schedule: next }));
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.status === 403
            ? "Only organization admins and owners can change automatic scans."
            : err.message
          : "Something went wrong. Please try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="schedule-control">
      {canManage ? (
        <div className="filter">
          <label htmlFor={selectId}>Automatic scans</label>
          <select
            id={selectId}
            value={schedule}
            disabled={busy}
            onChange={(e) => void change(e.target.value as ScanSchedule)}
          >
            {SCHEDULE_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
          {busy && <span className="muted small">Saving…</span>}
        </div>
      ) : (
        <p className="small schedule-text">Automatic scans: {scheduleLabel(schedule)}</p>
      )}
      <p className="muted small schedule-text" data-testid="next-scan">
        <NextScan account={account} />
      </p>
      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

function NextScan({ account }: { account: CloudAccountOut }) {
  if (account.scan_schedule === "off") return <>Automatic scans are off. Use Scan now to scan.</>;
  if (account.status === "disabled") return <>This account is disabled, so it isn&apos;t scanned.</>;
  if (account.status !== "verified") return <>Automatic scans start once the role is verified.</>;
  if (!account.next_scan_at) return <>The next scan time isn&apos;t set yet.</>;
  return (
    <>
      Next scan <Time iso={account.next_scan_at} relative />
    </>
  );
}
