import { severityCounts, severityLabel } from "@/lib/exposure";
import type { SeverityCounts } from "@/lib/types";

const SEVERITY_CLASS: Record<string, string> = {
  high: "badge badge-high",
  medium: "badge badge-warn",
  low: "badge badge-muted",
};

/** Severity as a badge whose text carries the meaning (colour is only a second cue). */
export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={SEVERITY_CLASS[severity] ?? "badge"}>{severityLabel(severity)}</span>;
}

/** "2 high · 1 medium" style counts; "None" when all are zero or missing. */
export function SeverityBreakdown({ counts: raw }: { counts: SeverityCounts | Partial<SeverityCounts> | null | undefined }) {
  const counts = severityCounts(raw) ?? { high: 0, medium: 0, low: 0 };
  const parts = (["high", "medium", "low"] as const).filter((s) => counts[s] > 0);
  if (parts.length === 0) return <span className="muted">None</span>;
  return (
    <span className="badge-row">
      {parts.map((s) => (
        <span key={s} className={SEVERITY_CLASS[s]}>
          {counts[s]} {s}
        </span>
      ))}
    </span>
  );
}

export function EgressBadge() {
  return (
    <span className="badge badge-high" title="This server can send data off the device">
      can send data out
    </span>
  );
}

export function ToolEgressBadge() {
  return (
    <span
      className="badge badge-high"
      title="This server is local, but the same AI tool has another server that can send data off the device"
    >
      tool can send it out
    </span>
  );
}

export function AccessBadge({ write }: { write: boolean }) {
  return write ? (
    <span className="badge badge-warn">can change files</span>
  ) : (
    <span className="badge badge-muted">read only</span>
  );
}

export function DeviceStatusBadge({ status }: { status: string }) {
  const cls = status === "active" ? "badge badge-ok" : status === "revoked" ? "badge badge-muted" : "badge";
  return <span className={cls}>{status === "active" ? "Active" : status === "revoked" ? "Revoked" : status}</span>;
}

/** On a folder risk: the tool that reaches the folder can send data off the device. */
export function ToolCanSendOutBadge() {
  return (
    <span className="badge badge-high" title="This AI tool has a server that can send data off the device">
      tool can send data out
    </span>
  );
}
