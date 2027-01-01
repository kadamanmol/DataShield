"use client";

import Link from "next/link";
import { type KeyboardEvent, useCallback, useEffect, useId, useState } from "react";

import { SeverityBadge, SeverityBreakdown } from "@/features/exposure/badges";
import { ApiError, getCloudAccount, getCloudInventory } from "@/lib/api";
import {
  PUBLIC_LABELS,
  REACH_NOTE,
  ageInDays,
  canManageCloud,
  cloudHref,
  daysLabel,
  encryptionLabel,
  evidenceSummary,
  fixFirstFindings,
  identityLastUsed,
  identityTypeLabel,
  isScanActive,
  keyLabel,
  loggingLabel,
  publicState,
  scanHasResults,
  subjectLabel,
  versioningLabel,
} from "@/lib/cloud";
import { pluralize } from "@/lib/exposure";
import type {
  BucketReachEntry,
  CloudAccountOut,
  CloudBucket,
  CloudFinding,
  CloudIdentity,
  CloudInventory,
  IdentityAttributes,
  Role,
} from "@/lib/types";

import { AccountStatusBadge, Time } from "./badges";
import { cloudMessageFor } from "./CloudAccountsView";
import { ScanControl } from "./ScanControl";

type LoadState =
  | { kind: "loading" }
  | { kind: "not-found" }
  | { kind: "error"; message: string }
  | { kind: "ready"; account: CloudAccountOut; inventory: CloudInventory | null };

/** One AWS account: what to fix first, then its buckets and IAM identities. */
export function CloudAccountView({ orgId, accountId, role }: { orgId: string; accountId: string; role: Role | null }) {
  const [reloadKey, setReloadKey] = useState(0);
  const [result, setResult] = useState<{ key: string; state: LoadState } | null>(null);
  const requestKey = `${orgId}|${accountId}|${reloadKey}`;

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    // The inventory may not exist before the first scan; only the account has to load.
    const inventory = getCloudInventory(orgId, accountId, signal).catch((err: unknown) => err);
    getCloudAccount(orgId, accountId, signal)
      .then(async (account) => {
        const inv = await inventory;
        if (inv instanceof Error) {
          if (account.last_scan && scanHasResults(account.last_scan.status)) throw inv;
          return { account, inventory: null };
        }
        return { account, inventory: inv as CloudInventory };
      })
      .then(({ account, inventory: inv }) =>
        setResult({ key: requestKey, state: { kind: "ready", account, inventory: inv } }),
      )
      .catch((err: unknown) => {
        if (signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        const state: LoadState =
          err instanceof ApiError && err.status === 404
            ? { kind: "not-found" }
            : { kind: "error", message: cloudMessageFor(err) };
        setResult({ key: requestKey, state });
      });
    return () => controller.abort();
  }, [orgId, accountId, requestKey]);

  const reload = useCallback(() => setReloadKey((k) => k + 1), []);
  // While reloading (after a scan finishes), keep showing this account's last good result.
  const stale = result?.state.kind === "ready" && result.state.account.id === accountId ? result.state : null;
  const state: LoadState = result?.key === requestKey ? result.state : (stale ?? { kind: "loading" });

  const backLink = (
    <p className="small breadcrumb">
      <Link href={cloudHref(orgId)}>← All cloud accounts</Link>
    </p>
  );

  if (state.kind === "not-found") {
    return (
      <section className="narrow">
        <h1>Cloud account not found</h1>
        <p>
          It isn&apos;t in this organization, or it was removed. <Link href={cloudHref(orgId)}>See all cloud accounts</Link>.
        </p>
      </section>
    );
  }
  if (state.kind === "error") {
    return (
      <div>
        {backLink}
        <div className="alert alert-error" role="alert">
          <p>Couldn&apos;t load this cloud account: {state.message}</p>
          <button type="button" className="button button-small" onClick={reload}>
            Try again
          </button>
        </div>
      </div>
    );
  }
  if (state.kind === "loading") {
    return (
      <p className="muted" role="status">
        Loading…
      </p>
    );
  }

  const { account, inventory } = state;
  const lastScan = account.last_scan;
  const hasResults =
    inventory !== null &&
    (inventory.buckets.length > 0 ||
      inventory.identities.length > 0 ||
      inventory.findings.length > 0 ||
      (lastScan !== null && scanHasResults(lastScan.status)));
  const canScan = canManageCloud(role) && account.status === "verified";

  return (
    <div>
      {backLink}
      <div className="page-header">
        <h1>{account.name}</h1>
      </div>
      <p className="muted small device-meta">
        AWS account <code>{account.account_id}</code> · <AccountStatusBadge status={account.status} />
        {!lastScan && <> · Never scanned</>}
      </p>

      <ScanControl
        key={lastScan?.id ?? "none"}
        orgId={orgId}
        accountId={account.id}
        initialJob={lastScan}
        canScan={canScan}
        onFinished={reload}
      />

      {account.status !== "verified" && (
        <p className="alert alert-warn" role="note">
          {account.status === "disabled"
            ? "This account is disabled. DataShield no longer scans it; the results below are from before."
            : "This account's role isn't verified yet, so it can't be scanned. "}
          {account.status !== "disabled" && <Link href={cloudHref(orgId)}>Finish the setup on the Cloud page</Link>}
        </p>
      )}

      {!hasResults || !inventory ? (
        <section className="panel empty-state" aria-labelledby="no-scan-heading">
          <h2 id="no-scan-heading">No scan results yet</h2>
          <p>
            {lastScan && isScanActive(lastScan.status)
              ? "The first scan is running. Results show here when it finishes."
              : canScan
                ? "Press Scan now to read this account's bucket and IAM settings."
                : "Results show here after the first scan of this account."}
          </p>
        </section>
      ) : (
        <Inventory inventory={inventory} partial={lastScan?.status === "partial"} />
      )}
    </div>
  );
}

function Inventory({ inventory, partial }: { inventory: CloudInventory; partial: boolean }) {
  const { buckets, identities, findings } = inventory;
  const fixFirst = fixFirstFindings(findings);
  const openCount = findings.filter((f) => f.status === "open").length;
  return (
    <>
      {partial && (
        <p className="alert alert-warn" role="note">
          The last scan couldn&apos;t read some settings because the role is missing permissions, so some checks were
          skipped. Nothing was marked as removed.
        </p>
      )}
      <FixFirst findings={fixFirst} openCount={openCount} buckets={buckets} identities={identities} />
      <p className="muted small reach-note" role="note">
        {REACH_NOTE}
      </p>
      <Tabs buckets={buckets} identities={identities} findings={findings} />
    </>
  );
}

function FixFirst({
  findings,
  openCount,
  buckets,
  identities,
}: {
  findings: CloudFinding[];
  openCount: number;
  buckets: CloudBucket[];
  identities: CloudIdentity[];
}) {
  const anyHigh = findings.some((f) => f.severity === "high");
  return (
    <section className={anyHigh ? "panel panel-danger" : "panel"} aria-labelledby="cloud-fix-first-heading">
      <h2 id="cloud-fix-first-heading">Fix these first</h2>
      {findings.length === 0 ? (
        <p>
          {openCount === 0
            ? "No open findings in the last scan."
            : `No high or medium findings are open. ${pluralize(openCount, "low finding")} ${
                openCount === 1 ? "is" : "are"
              } listed with the buckets and identities below.`}
        </p>
      ) : (
        <ol className="fix-first cloud-findings">
          {findings.map((f) => {
            const subject = subjectLabel(f.subject_arn, buckets, identities);
            const evidence = evidenceSummary(f.details);
            return (
              <li key={f.id}>
                <SeverityBadge severity={f.severity} /> <strong>{f.title}</strong>{" "}
                <span className="rule-id small">{f.rule_id}</span>
                <div>
                  {subject.kind && <>{subject.kind} </>}
                  <code className="path">{subject.name}</code>
                </div>
                {evidence && <div className="muted small">{evidence}</div>}
                {f.fix && (
                  <div>
                    <strong>Fix:</strong> {f.fix}
                  </div>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

type TabId = "buckets" | "identities";

function Tabs({
  buckets,
  identities,
  findings,
}: {
  buckets: CloudBucket[];
  identities: CloudIdentity[];
  findings: CloudFinding[];
}) {
  const [tab, setTab] = useState<TabId>("buckets");
  const base = useId();
  const tabs: { id: TabId; label: string }[] = [
    { id: "buckets", label: `Buckets (${buckets.length})` },
    { id: "identities", label: `Identities (${identities.length})` },
  ];

  function onKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    e.preventDefault();
    const next: TabId = tab === "buckets" ? "identities" : "buckets";
    setTab(next);
    document.getElementById(`${base}-${next}-tab`)?.focus();
  }

  return (
    <section className="section">
      <div role="tablist" aria-label="Inventory" className="tabs">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            id={`${base}-${t.id}-tab`}
            aria-selected={tab === t.id}
            aria-controls={`${base}-${t.id}-panel`}
            tabIndex={tab === t.id ? 0 : -1}
            className="tab"
            onClick={() => setTab(t.id)}
            onKeyDown={onKeyDown}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`${base}-${tab}-panel`} aria-labelledby={`${base}-${tab}-tab`} tabIndex={0}>
        {tab === "buckets" ? (
          <BucketTable buckets={buckets} findings={findings} />
        ) : (
          <IdentityTable identities={identities} />
        )}
      </div>
    </section>
  );
}

function BucketTable({ buckets, findings }: { buckets: CloudBucket[]; findings: CloudFinding[] }) {
  if (buckets.length === 0) return <p className="muted">No S3 buckets in this account.</p>;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">S3 buckets</caption>
        <thead>
          <tr>
            <th scope="col">Bucket</th>
            <th scope="col">Region</th>
            <th scope="col">Public access</th>
            <th scope="col">Encryption</th>
            <th scope="col">Versioning</th>
            <th scope="col">Access logging</th>
            <th scope="col">Open findings</th>
            <th scope="col">Who can reach it</th>
          </tr>
        </thead>
        <tbody>
          {buckets.map((b) => {
            const pub = PUBLIC_LABELS[publicState(b, findings)];
            return (
              <tr key={b.id}>
                <th scope="row">
                  <code className="path">{b.name}</code>
                </th>
                <td>{b.region ?? b.attributes?.region ?? "—"}</td>
                <td>
                  <span className={pub.className}>{pub.label}</span>
                </td>
                <td>{encryptionLabel(b.attributes)}</td>
                <td>{versioningLabel(b.attributes)}</td>
                <td>{loggingLabel(b.attributes)}</td>
                <td>
                  <SeverityBreakdown counts={b.open_findings} />
                </td>
                <td className="wrap">
                  <Reach entries={b.reachable_by} bucket={b.name} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Reach({ entries, bucket }: { entries: BucketReachEntry[]; bucket: string }) {
  if (entries.length === 0) return <span className="muted">No user or role found</span>;
  return (
    <>
      <span>{pluralize(entries.length, "identity", "identities")}</span>
      <ul className="plain-list access-list" aria-label={`Identities that can reach ${bucket}`}>
        {entries.map((e) => (
          <li key={e.accessor_id}>
            {e.name} <span className="muted small">({identityTypeLabel(e.type).toLowerCase()})</span>{" "}
            <span className="badge-row">
              {e.can_read && <span className="badge badge-muted">read</span>}
              {e.can_write && <span className="badge badge-warn">write</span>}
              {e.conditional && (
                <span
                  className="badge"
                  title="The policy that grants this has conditions DataShield doesn't check yet, so the access may be narrower"
                >
                  conditional
                </span>
              )}
            </span>
          </li>
        ))}
      </ul>
    </>
  );
}

function IdentityTable({ identities }: { identities: CloudIdentity[] }) {
  if (identities.length === 0) return <p className="muted">No IAM users or roles in this account.</p>;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">IAM users and roles</caption>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Type</th>
            <th scope="col">MFA</th>
            <th scope="col">Admin</th>
            <th scope="col">Access keys</th>
            <th scope="col">Last used</th>
            <th scope="col">Buckets it can reach</th>
            <th scope="col">Open findings</th>
          </tr>
        </thead>
        <tbody>
          {identities.map((i) => {
            const isUser = i.type === "aws_iam_user";
            const attrs = i.attributes;
            return (
              <tr key={i.id}>
                <th scope="row">{i.name}</th>
                <td>{identityTypeLabel(i.type)}</td>
                <td>{isUser ? <Mfa attrs={attrs} /> : "—"}</td>
                <td>
                  <Admin value={attrs?.is_admin} />
                </td>
                <td className="wrap">{isUser ? <Keys attrs={attrs} /> : "—"}</td>
                <td>
                  <Time iso={identityLastUsed(attrs)} relative />
                </td>
                <td>{i.can_reach_buckets}</td>
                <td>
                  <SeverityBreakdown counts={i.open_findings} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Mfa({ attrs }: { attrs: IdentityAttributes | null }) {
  const mfa = attrs?.mfa_active;
  if (mfa === true) return <span className="badge badge-ok">On</span>;
  if (mfa === false) return <span className="badge badge-warn">Off</span>;
  return <>Unknown</>;
}

function Admin({ value }: { value: boolean | null | undefined }) {
  if (value === true) return <span className="badge badge-high">Full admin</span>;
  if (value === false) return <>No</>;
  return <>—</>;
}

function Keys({ attrs }: { attrs: IdentityAttributes | null }) {
  const keys = attrs?.access_keys;
  if (keys == null) return <>Unknown</>;
  if (keys.length === 0) return <>None</>;
  return (
    <ul className="plain-list access-list">
      {keys.map((k) => {
        const age = ageInDays(k.created_at);
        return (
          <li key={k.key_id_last4}>
            <code>{keyLabel(k.key_id_last4)}</code> {k.status === "Active" ? "active" : k.status.toLowerCase()}
            {age !== null && <>, {daysLabel(age)}</>}
            {k.last_used_at ? (
              <>
                , used <Time iso={k.last_used_at} relative />
              </>
            ) : (
              <>, never used</>
            )}
          </li>
        );
      })}
    </ul>
  );
}
