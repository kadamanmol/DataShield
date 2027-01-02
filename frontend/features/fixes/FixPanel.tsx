"use client";

import { type KeyboardEvent, useCallback, useEffect, useId, useRef, useState } from "react";

import { CopyButton } from "@/components/CopyButton";
import { Overlay } from "@/components/Overlay";
import { useCurrentOrg } from "@/features/orgs/OrgShell";
import {
  ApiError,
  getCurrentUser,
  getFindingFix,
  getRemediationEvents,
  listAllMembers,
  updateRemediation,
} from "@/lib/api";
import {
  CLOUD_NOTE,
  DISMISS_REASONS,
  NOTE_MAX,
  PICKABLE_STATES,
  canChangeFix,
  dismissReasonLabel,
  fixSubjectText,
  remediationStateLabel,
  verifyLabel,
} from "@/lib/fixes";
import { formatDateTime } from "@/lib/format";
import type {
  CurrentUser,
  DismissedReason,
  FindingFix,
  Member,
  RemediationEvent,
  RemediationOut,
  RemediationState,
  RemediationUpdate,
} from "@/lib/types";

import { SeverityBadge } from "@/features/exposure/badges";

/** What a row hands the panel: which finding, and the fix text the page already has. */
export interface FixTarget {
  findingId: string;
  title: string;
  /** Where the finding is (a path, a tool and server, an ARN), shown under the title. */
  where?: string;
  /** The finding's own fix text, shown when the backend has no guided fix. */
  fallbackFix: string[];
  source: "device" | "cloud";
}

type LoadState =
  | { kind: "loading" }
  | { kind: "unavailable" } // 404: an older backend, or no fix for this finding
  | { kind: "error"; message: string }
  | { kind: "ready"; data: FindingFix };

function errorText(err: unknown): string {
  return err instanceof ApiError ? err.message : "Something went wrong. Please try again.";
}

const FOCUSABLE = "button:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], summary";

/**
 * The fix for one finding: plain steps, the agent command (device) or the AWS CLI commands the
 * user runs themselves (cloud), and who is fixing it, in a modal dialog.
 */
export function FixPanel({
  orgId,
  target,
  onClose,
  onStateChange,
}: {
  orgId: string;
  target: FixTarget;
  onClose: () => void;
  /** Called after a save, so the row's badge changes without reloading the page. */
  onStateChange?: (findingId: string, state: string | null) => void;
}) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const requestKey = `${orgId}|${target.findingId}|${reloadKey}`;
  const [result, setResult] = useState<{ key: string; state: LoadState } | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    getFindingFix(orgId, target.findingId, controller.signal)
      .then((data) => setResult({ key: requestKey, state: { kind: "ready", data } }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        const state: LoadState =
          err instanceof ApiError && err.status === 404
            ? { kind: "unavailable" }
            : { kind: "error", message: errorText(err) };
        setResult({ key: requestKey, state });
      });
    return () => controller.abort();
  }, [orgId, target.findingId, requestKey]);

  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    return () => previouslyFocused?.focus?.();
  }, []);

  const state: LoadState = result?.key === requestKey ? result.state : { kind: "loading" };

  const onSaved = useCallback(
    (remediation: RemediationOut) => {
      setResult((prev) =>
        prev && prev.state.kind === "ready"
          ? { key: prev.key, state: { kind: "ready", data: { ...prev.state.data, remediation } } }
          : prev,
      );
      setSaved(true);
      // The form is drawn anew after a save: keep the focus inside, or Escape would stop working.
      dialogRef.current?.focus();
      onStateChange?.(target.findingId, remediation.state);
    },
    [onStateChange, target.findingId],
  );

  function onKeyDown(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key === "Tab" && dialogRef.current) {
      const focusable = dialogRef.current.querySelectorAll<HTMLElement>(FOCUSABLE);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  }

  const finding = state.kind === "ready" ? state.data.finding : null;
  const where = target.where ?? (finding ? fixSubjectText(finding.subject) : "");

  return (
    <Overlay>
      <div
        ref={dialogRef}
        className="dialog dialog-wide fix-panel"
        role="dialog"
        aria-modal="true"
        tabIndex={-1}
        aria-labelledby={titleId}
        onKeyDown={onKeyDown}
      >
        <div className="fix-panel-header">
          <h2 id={titleId}>Fix: {finding?.title || target.title}</h2>
          <button ref={closeRef} type="button" className="button button-small" onClick={onClose}>
            Close
          </button>
        </div>
        <p className="muted small">
          {finding && (
            <>
              <SeverityBadge severity={finding.severity} /> <span className="rule-id">{finding.rule_id}</span>
              {where && " · "}
            </>
          )}
          {where && <code className="path">{where}</code>}
        </p>

        {state.kind === "loading" && (
          <p className="muted" role="status">
            Loading…
          </p>
        )}
        {state.kind === "error" && (
          <>
            <div className="alert alert-error" role="alert">
              <p>Couldn&apos;t load the fix: {state.message}</p>
              <button type="button" className="button button-small" onClick={() => setReloadKey((k) => k + 1)}>
                Try again
              </button>
            </div>
            <PlainFix lines={target.fallbackFix} heading="How to fix it" />
          </>
        )}
        {state.kind === "unavailable" && <NoGuidedFix lines={target.fallbackFix} />}
        {state.kind === "ready" && (
          <>
            <Guide data={state.data} target={target} />
            <Tracking
              key={state.data.remediation?.updated_at ?? "new"}
              orgId={orgId}
              findingId={target.findingId}
              remediation={state.data.remediation}
              onSaved={onSaved}
              saved={saved}
              onEdit={() => setSaved(false)}
            />
            {state.data.remediation && (
              <Timeline
                orgId={orgId}
                remediationId={state.data.remediation.id}
                refreshKey={state.data.remediation.updated_at}
              />
            )}
          </>
        )}
      </div>
    </Overlay>
  );
}

function PlainFix({ lines, heading }: { lines: string[]; heading: string }) {
  const shown = lines.filter((l) => l.trim());
  if (shown.length === 0) return null;
  return (
    <section className="fix-section" aria-label={heading}>
      <h3>{heading}</h3>
      {shown.length === 1 ? (
        <p>{shown[0]}</p>
      ) : (
        <ul>
          {shown.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

function NoGuidedFix({ lines }: { lines: string[] }) {
  return (
    <>
      <p className="no-guided-fix">No guided fix yet.</p>
      <PlainFix lines={lines} heading="How to fix it" />
    </>
  );
}

/** Steps, then the agent command (device) or the cloud commands (cloud), then how it is verified. */
function Guide({ data, target }: { data: FindingFix; target: FixTarget }) {
  const fix = data.fix;
  const steps = fix?.steps?.filter((s) => s.trim()) ?? [];
  const agentCommand = fix?.agent_command || null;
  const cloudCommands = fix?.cloud_commands?.filter((c) => c.trim()) ?? [];
  if (!fix || (steps.length === 0 && !agentCommand && cloudCommands.length === 0)) {
    return <NoGuidedFix lines={target.fallbackFix} />;
  }
  return (
    <>
      {steps.length > 0 && (
        <section className="fix-section" aria-label="Steps">
          <h3>Steps</h3>
          <ol className="fix-steps">
            {steps.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ol>
        </section>
      )}
      {agentCommand && (
        <section className="fix-section" aria-label="Agent command">
          <h3>Let the agent do it</h3>
          <p className="small">
            Run this in Terminal on the device. The agent changes only the AI tool&apos;s settings, never a file with a
            secret in it, and saves a backup first; it prints how to undo the change.
          </p>
          <div className="command-row">
            <pre className="code-block code-scroll" data-testid="agent-command">
              <code>{agentCommand}</code>
            </pre>
            <CopyButton value={agentCommand} label="Copy agent command" />
          </div>
        </section>
      )}
      {cloudCommands.length > 0 && (
        <section className="fix-section" aria-label="AWS commands">
          <h3>AWS commands</h3>
          <p className="alert alert-warn cloud-note" role="note">
            {CLOUD_NOTE}
          </p>
          <ol className="plain-list">
            {cloudCommands.map((c, i) => (
              <li key={i} className="command-row">
                <pre className="code-block code-scroll" data-testid={`cloud-command-${i + 1}`}>
                  <code>{c}</code>
                </pre>
                <CopyButton value={c} label={`Copy AWS command ${i + 1}`} />
              </li>
            ))}
          </ol>
        </section>
      )}
      <p className="muted small">{verifyLabel(fix.verify)}</p>
    </>
  );
}

function memberLabel(m: { email: string; full_name?: string | null }, meId: string | null, id: string): string {
  const name = m.full_name ? `${m.full_name} (${m.email})` : m.email;
  return id === meId ? `${name}, me` : name;
}

/** State, assignee, note and the dismiss reason; saved with one PUT. */
function Tracking({
  orgId,
  findingId,
  remediation,
  onSaved,
  saved,
  onEdit,
}: {
  orgId: string;
  findingId: string;
  remediation: RemediationOut | null;
  onSaved: (r: RemediationOut) => void;
  /** The last save went through (kept by the panel, since a save remounts this form). */
  saved: boolean;
  onEdit: () => void;
}) {
  const org = useCurrentOrg();
  const stateId = useId();
  const assigneeId = useId();
  const reasonId = useId();
  const noteId = useId();
  const reasonErrorId = useId();

  const initialState = (remediation?.state ?? "open") as string;
  const initialAssignee = remediation?.assignee?.id ?? "";
  const initialNote = remediation?.note ?? "";
  const initialReason = (remediation?.dismissed_reason ?? "") as string;

  const [state, setState] = useState(initialState);
  const [assignee, setAssignee] = useState(initialAssignee);
  const [note, setNote] = useState(initialNote);
  const [reason, setReason] = useState(initialReason);
  const [reasonMissing, setReasonMissing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [members, setMembers] = useState<Member[] | null>(null);
  const [membersFailed, setMembersFailed] = useState(false);
  const [membersCut, setMembersCut] = useState(false);
  const [me, setMe] = useState<CurrentUser | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    listAllMembers(orgId, controller.signal)
      .then((list) => {
        if (controller.signal.aborted) return;
        setMembers(list.members);
        setMembersCut(!list.complete);
      })
      .catch(() => {
        if (!controller.signal.aborted) setMembersFailed(true);
      });
    getCurrentUser(controller.signal)
      .then(setMe)
      .catch(() => undefined);
    return () => controller.abort();
  }, [orgId]);

  const meId = me?.id ?? null;
  const editable = canChangeFix(org?.role, remediation, meId);

  // Nobody, then the org's members; the current assignee is kept even if they left the org.
  const options: { id: string; label: string }[] = [];
  for (const m of members ?? []) options.push({ id: m.user_id, label: memberLabel(m, meId, m.user_id) });
  if (me && !options.some((o) => o.id === me.id)) options.push({ id: me.id, label: "Me" });
  const current = remediation?.assignee;
  if (current && !options.some((o) => o.id === current.id)) {
    options.push({ id: current.id, label: memberLabel(current, meId, current.id) });
  }

  const dirty =
    state !== initialState ||
    assignee !== initialAssignee ||
    note !== initialNote ||
    (state === "dismissed" && reason !== initialReason);

  async function save() {
    onEdit();
    setError(null);
    if (state === "dismissed" && !reason) {
      setReasonMissing(true);
      return;
    }
    const body: RemediationUpdate = {};
    if (state !== initialState) body.state = state as RemediationState;
    if (assignee !== initialAssignee) body.assignee_user_id = assignee || null;
    if (note !== initialNote) body.note = note;
    if (state === "dismissed") body.dismissed_reason = reason as DismissedReason;
    setSaving(true);
    try {
      const out = await updateRemediation(orgId, findingId, body);
      onSaved(out); // remounts this form (keyed by updated_at) with the saved values
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setError("You can't change this fix. Owners, admins and the person it's assigned to can.");
      } else {
        setError(errorText(err));
      }
    } finally {
      setSaving(false);
    }
  }

  if (!editable) {
    return (
      <section className="fix-section fix-tracking" aria-label="Who is fixing it">
        <h3>Who is fixing it</h3>
        <dl className="risk-details">
          <div>
            <dt>State</dt>
            <dd>{remediationStateLabel(initialState)}</dd>
          </div>
          <div>
            <dt>Assigned to</dt>
            <dd>{current ? memberLabel(current, meId, current.id) : "Nobody"}</dd>
          </div>
          {remediation?.dismissed_reason && (
            <div>
              <dt>Why dismissed</dt>
              <dd>{dismissReasonLabel(remediation.dismissed_reason)}</dd>
            </div>
          )}
          {initialNote && (
            <div>
              <dt>Note</dt>
              <dd className="fix-note">{initialNote}</dd>
            </div>
          )}
        </dl>
        <p className="muted small">Only owners, admins and the person it&apos;s assigned to can change this fix.</p>
      </section>
    );
  }

  return (
    <section className="fix-section fix-tracking" aria-label="Who is fixing it">
      <h3>Who is fixing it</h3>
      {initialState === "verified" && (
        <p className="alert alert-success" role="note">
          Verified{remediation?.verified_at && <> {formatDateTime(remediation.verified_at)}</>}: the last scan no
          longer found this problem.
        </p>
      )}
      <div className="fix-form">
        <div className="form-field">
          <label htmlFor={stateId}>State</label>
          <select
            id={stateId}
            value={state}
            onChange={(e) => {
              setState(e.target.value);
              setReasonMissing(false);
              onEdit();
            }}
          >
            {initialState === "verified" && <option value="verified">{remediationStateLabel("verified")}</option>}
            {PICKABLE_STATES.map((s) => (
              <option key={s} value={s}>
                {s === "open" && initialState === "dismissed" ? "Open (reopen)" : remediationStateLabel(s)}
              </option>
            ))}
          </select>
        </div>
        {state === "dismissed" && (
          <div className="form-field">
            <label htmlFor={reasonId}>Why dismiss it?</label>
            <select
              id={reasonId}
              value={reason}
              required
              aria-invalid={reasonMissing || undefined}
              aria-describedby={reasonMissing ? reasonErrorId : undefined}
              onChange={(e) => {
                setReason(e.target.value);
                setReasonMissing(false);
              }}
            >
              <option value="">Choose a reason</option>
              {DISMISS_REASONS.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
            </select>
            {reasonMissing && (
              <p id={reasonErrorId} className="field-error" role="alert">
                Choose why you&apos;re dismissing this fix.
              </p>
            )}
            <p className="muted small">Dismissing hides the finding from the open list until someone reopens it.</p>
          </div>
        )}
        <div className="form-field">
          <label htmlFor={assigneeId}>Assigned to</label>
          <select id={assigneeId} value={assignee} onChange={(e) => setAssignee(e.target.value)}>
            <option value="">Nobody</option>
            {options.map((o) => (
              <option key={o.id} value={o.id}>
                {o.label}
              </option>
            ))}
          </select>
          {membersFailed && (
            <p className="muted small">Couldn&apos;t load the member list.</p>
          )}
          {membersCut && members && (
            <p className="muted small">Only the first {members.length} members are listed here, not everyone.</p>
          )}
        </div>
        <div className="form-field">
          <label htmlFor={noteId}>Note</label>
          <textarea
            id={noteId}
            value={note}
            maxLength={NOTE_MAX}
            rows={3}
            onChange={(e) => setNote(e.target.value.slice(0, NOTE_MAX))}
          />
          <p className="muted small">
            {note.length} of {NOTE_MAX} characters. Plain text; don&apos;t paste a secret here.
          </p>
        </div>
      </div>
      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}
      <div className="dialog-actions">
        <span role="status" className="muted small">
          {saved ? "Saved." : ""}
        </span>
        <button type="button" className="button button-primary" onClick={save} disabled={saving || !dirty}>
          {saving ? "Saving…" : state === "dismissed" && initialState !== "dismissed" ? "Dismiss" : "Save"}
        </button>
      </div>
    </section>
  );
}

/** Every change to this fix, oldest first. Quietly left out when it can't be loaded. */
function Timeline({ orgId, remediationId, refreshKey }: { orgId: string; remediationId: string; refreshKey: string }) {
  const key = `${orgId}|${remediationId}|${refreshKey}`;
  const [result, setResult] = useState<{ key: string; events: RemediationEvent[] | null } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    getRemediationEvents(orgId, remediationId, controller.signal)
      .then((events) => setResult({ key, events }))
      .catch(() => {
        if (!controller.signal.aborted) setResult({ key, events: null });
      });
    return () => controller.abort();
  }, [orgId, remediationId, key]);

  const events = result?.key === key ? result.events : undefined;
  if (events === null) return null;
  return (
    <section className="fix-section" aria-label="History">
      <h3>History</h3>
      {events === undefined ? (
        <p className="muted small">Loading…</p>
      ) : events.length === 0 ? (
        <p className="muted small">No changes yet.</p>
      ) : (
        <ol className="plain-list fix-timeline">
          {events.map((e) => (
            <li key={e.id}>
              <span className="muted small">
                {e.at ? (
                  <time dateTime={e.at} title={formatDateTime(e.at)}>
                    {formatDateTime(e.at)}
                  </time>
                ) : (
                  "—"
                )}
                {" · "}
                {e.actor?.email ?? "DataShield"}
              </span>{" "}
              {e.from_state && e.from_state !== e.to_state
                ? `${remediationStateLabel(e.from_state)} → ${remediationStateLabel(e.to_state)}`
                : remediationStateLabel(e.to_state)}
              {e.note && <span className="fix-note">: {e.note}</span>}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
