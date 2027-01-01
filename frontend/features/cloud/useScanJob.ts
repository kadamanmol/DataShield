"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, getScanJob, listCloudScans, startCloudScan } from "@/lib/api";
import { SCAN_POLL_MS, isScanActive } from "@/lib/cloud";
import type { ScanJobOut } from "@/lib/types";

export function scanErrorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return "Only organization admins and owners can start a scan.";
    if (err.status === 409) return "A scan is already queued or running for this account.";
    return err.message;
  }
  return "Something went wrong. Please try again.";
}

/**
 * A cloud account's latest scan job. While it is queued or running, GET /scans/{id} is polled
 * every 3 seconds; polling stops on a final status and when the component unmounts.
 */
export function useScanJob(
  orgId: string,
  accountId: string,
  initial: ScanJobOut | null,
  onFinished?: (job: ScanJobOut) => void,
) {
  const [job, setJob] = useState<ScanJobOut | null>(initial);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);

  const onFinishedRef = useRef(onFinished);
  useEffect(() => {
    onFinishedRef.current = onFinished;
  }, [onFinished]);

  useEffect(() => {
    if (!job || !isScanActive(job.status)) return;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      getScanJob(orgId, job.id, controller.signal)
        .then((next) => {
          setError(null);
          setJob(next);
          if (!isScanActive(next.status)) onFinishedRef.current?.(next);
        })
        .catch((err: unknown) => {
          if (controller.signal.aborted) return;
          if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
          setError(`Couldn't check the scan's progress: ${scanErrorMessage(err)} Trying again…`);
          setRetry((n) => n + 1); // poll again after the next interval
        });
    }, SCAN_POLL_MS);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [orgId, job, retry]);

  const start = useCallback(async () => {
    setStarting(true);
    setError(null);
    try {
      setJob(await startCloudScan(orgId, accountId));
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        // Follow the scan that is already queued or running instead.
        const running = await listCloudScans(orgId, accountId)
          .then((list) => list.find((s) => isScanActive(s.status)) ?? null)
          .catch(() => null);
        if (running) {
          setJob(running);
        } else {
          setError(scanErrorMessage(err));
        }
      } else {
        setError(scanErrorMessage(err));
      }
    } finally {
      setStarting(false);
    }
  }, [orgId, accountId]);

  return { job, start, starting, error, active: job !== null && isScanActive(job.status) };
}
