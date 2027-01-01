"use client";

import { type ReactNode, useCallback, useState } from "react";

import { remediationBadge } from "@/lib/fixes";

import { FixPanel, type FixTarget } from "./FixPanel";

export interface FixPanelControls {
  /** Open the fix panel for a finding. */
  openFix: (target: FixTarget) => void;
  /** The row's remediation state: the one saved in the panel since the page loaded, else the API's. */
  stateOf: (findingId: string, fromApi: string | null | undefined) => string | null;
  /** The open panel, or null. Render it once, anywhere on the page. */
  panel: ReactNode;
}

/** One fix panel per page, opened from any finding row, with the rows' badges kept up to date. */
export function useFixPanel(orgId: string): FixPanelControls {
  const [target, setTarget] = useState<FixTarget | null>(null);
  const [saved, setSaved] = useState<Record<string, string | null>>({});

  const stateOf = useCallback(
    (findingId: string, fromApi: string | null | undefined) =>
      findingId in saved ? saved[findingId] : (fromApi ?? null),
    [saved],
  );
  const onStateChange = useCallback(
    (findingId: string, state: string | null) => setSaved((prev) => ({ ...prev, [findingId]: state })),
    [],
  );
  const close = useCallback(() => setTarget(null), []);

  const panel = target ? (
    <FixPanel key={target.findingId} orgId={orgId} target={target} onClose={close} onStateChange={onStateChange} />
  ) : null;
  return { openFix: setTarget, stateOf, panel };
}

/** In progress, Waiting for next scan, Verified or Dismissed; nothing for no fix or an open one. */
export function RemediationBadge({ state }: { state: string | null | undefined }) {
  const badge = remediationBadge(state);
  if (!badge) return null;
  return <span className={`${badge.className} remediation-badge`}>{badge.label}</span>;
}

/** The "Fix" button on a finding or risk row. */
export function FixButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button type="button" className="button button-small fix-button" aria-haspopup="dialog" aria-label={label} onClick={onClick}>
      Fix
    </button>
  );
}
