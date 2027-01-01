// Plain-language labels for the fix-it workflow (wave 3): fix panel, row badges and the Fix queue.

import { cloudAccountHref } from "./cloud";
import { deviceExposureHref } from "./exposure";
import {
  ADMIN_ROLES,
  type DismissedReason,
  type FixFinding,
  type RemediationListItem,
  type RemediationOut,
  type RemediationSource,
  type RemediationState,
  type Role,
} from "./types";

export const NOTE_MAX = 2000;

/** Shown beside every cloud command: the scanner is read-only. */
export const CLOUD_NOTE = "DataShield never changes your AWS account; run these yourself.";

/** The fix for a device secret when the backend has none: the catalogue's generic `secret:*` entry in words. */
export const SECRET_FALLBACK_FIX =
  "Move the secret out of this file, for example into the Keychain or a secret manager, then rotate it.";

const STATE_LABELS: Record<RemediationState, string> = {
  open: "Open",
  in_progress: "In progress",
  fixed_pending_verify: "Waiting for next scan",
  verified: "Verified",
  dismissed: "Dismissed",
};

export function remediationStateLabel(state: string): string {
  return STATE_LABELS[state as RemediationState] ?? state;
}

/** The states a person can pick. "Verified" is set by the next scan, never by hand. */
export const PICKABLE_STATES: RemediationState[] = ["open", "in_progress", "fixed_pending_verify", "dismissed"];

/** Every state, in workflow order (the Fix queue's filter and counts). */
export const ALL_STATES: RemediationState[] = ["open", "in_progress", "fixed_pending_verify", "verified", "dismissed"];

const BADGES: Record<string, string> = {
  in_progress: "badge badge-warn",
  fixed_pending_verify: "badge",
  verified: "badge badge-ok",
  dismissed: "badge badge-muted",
};

/** The badge on a finding row; null for no fix started or an open one (the row already says open). */
export function remediationBadge(state: string | null | undefined): { label: string; className: string } | null {
  if (!state || state === "open") return null;
  return { label: remediationStateLabel(state), className: BADGES[state] ?? "badge" };
}

export const DISMISS_REASONS: { value: DismissedReason; label: string }[] = [
  { value: "accepted_risk", label: "We accept the risk" },
  { value: "false_positive", label: "Not a real problem (false positive)" },
  { value: "other", label: "Other reason" },
];

export function dismissReasonLabel(reason: string | null | undefined): string | null {
  if (!reason) return null;
  return DISMISS_REASONS.find((r) => r.value === reason)?.label ?? reason;
}

export function verifyLabel(verify: string | null | undefined): string {
  if (!verify || verify === "next_scan") {
    return "DataShield marks this fix verified when the next scan no longer finds the problem.";
  }
  return verify;
}

/**
 * Owners and admins may change any fix; anyone else only the fixes assigned to them. With no
 * role known (the page isn't inside an organization), the server decides.
 */
export function canChangeFix(
  role: Role | null | undefined,
  remediation: RemediationOut | null,
  meId: string | null,
): boolean {
  if (role == null) return true;
  if (ADMIN_ROLES.includes(role)) return true;
  return meId != null && remediation?.assignee?.id === meId;
}

/** Where a finding is, in a few words: a path, an ARN or a risk's subject. */
export function fixSubjectText(subject: FixFinding["subject"]): string {
  if (subject == null) return "";
  if (typeof subject === "string") return subject;
  const s = subject as Record<string, unknown>;
  // The backend sends a ready-made label for every subject; use it when present.
  if (typeof s.label === "string" && s.label.length > 0) return s.label;
  const parts = [s.tool_id, s.server, s.path, s.arn, s.name].filter(
    (v): v is string => typeof v === "string" && v.length > 0,
  );
  return parts.join(" · ");
}

/** "device" or "cloud": the backend's field, else worked out from where the finding lives. */
export function fixSource(item: RemediationListItem): RemediationSource | null {
  const f = item.finding;
  if (f.source === "device" || f.source === "cloud") return f.source;
  if (f.device_id) return "device";
  if (f.cloud_account_id) return "cloud";
  if (/^AWS-/.test(f.rule_id)) return "cloud";
  return f.rule_id ? "device" : null;
}

/** The DOM id of a finding's row, so a link can jump to it. */
export function findingAnchor(findingId: string): string {
  return `finding-${findingId}`;
}

/** The page that lists the finding, at its row; null when the backend doesn't say where it is. */
export function findingHref(orgId: string, item: RemediationListItem): string | null {
  const f = item.finding;
  const anchor = `#${findingAnchor(f.id)}`;
  if (f.device_id) return `${deviceExposureHref(orgId, f.device_id)}${anchor}`;
  if (f.cloud_account_id) return `${cloudAccountHref(orgId, f.cloud_account_id)}${anchor}`;
  return null;
}

export function fixesHref(orgId: string): string {
  return `/orgs/${encodeURIComponent(orgId)}/fixes`;
}

/** Findings and risks that can get a fix: open ones, and dismissed ones so they can be reopened. */
export function canOpenFix(status: string): boolean {
  return status === "open" || status === "suppressed";
}
