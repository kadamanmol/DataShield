"use client";

import Link from "next/link";
import { type KeyboardEvent, useCallback, useEffect, useId, useState } from "react";

import { SeverityBadge, SeverityBreakdown } from "@/features/exposure/badges";
import { FixButton, type FixPanelControls, RemediationBadge, useFixPanel } from "@/features/fixes/useFixPanel";
import { ApiError, getCloudAccount, getCloudInventory } from "@/lib/api";
import {
  PUBLIC_LABELS,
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
  needsPolicyUpdate,
  policyText,
  publicState,
  reachNote,
  scanHasResults,
  subjectLabel,
  versioningLabel,
} from "@/lib/cloud";
import { pluralize } from "@/lib/exposure";
import { canOpenFix, findingAnchor } from "@/lib/fixes";
import type {
  CloudAccountOut,
  CloudBucket,
  CloudFinding,
  CloudIdentity,
  CloudInventory,
  IdentityAttributes,
  Role,
} from "@/lib/types";

import { AccountStatusBadge, Time } from "./badges";
import { BucketAccessPanel, ReachCell } from "./BucketAccess";
import { cloudMessageFor } from "./CloudAccountsView";
import { CopyBlock } from "./ConnectAwsPanel";
import { DatabaseTable, KeyTable, TrailTable } from "./ResourceTables";
import { ScanControl } from "./ScanControl";
import { ScanHistory } from "./ScanHistory";
import { ScheduleControl } from "./ScheduleControl";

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
  // A PATCH (the scan schedule) returns the updated account; keep the inventory as it is.
  const onAccountChanged = useCallback(
    (account: CloudAccountOut) =>
      setResult((prev) =>
        prev && prev.state.kind === "ready" ? { key: prev.key, state: { ...prev.state, account } } : prev,
      ),
    [],
  );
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
  const canManage = canManageCloud(role);
  const canScan = canManage && account.status === "verified";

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
      <ScheduleControl orgId={orgId} account={account} canManage={canManage} onChanged={onAccountChanged} />

      {needsPolicyUpdate(account) && account.status !== "disabled" && <PolicyUpdate account={account} />}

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
        <Inventory
          orgId={orgId}
          accountId={account.id}
          inventory={inventory}
          partial={lastScan?.status === "partial"}
          needsUpdate={needsPolicyUpdate(account)}
        />
      )}

      <ScanHistory orgId={orgId} accountId={account.id} refreshKey={`${reloadKey}|${lastScan?.id ?? ""}`} />
    </div>
  );
}

/**
 * The role still has the v1 policy (buckets and IAM only): show the v2 permissions policy and
 * CloudFormation template that `setup` now returns.
 */
function PolicyUpdate({ account }: { account: CloudAccountOut }) {
  const { setup } = account;
  return (
    <section className="panel panel-highlight" aria-labelledby="policy-update-heading">
      <h2 id="policy-update-heading">Update the role to scan databases, keys and trails</h2>
      <p>
        The role <code>{setup.role_name}</code> in this account has DataShield&apos;s first permissions policy, which
        only reads bucket and IAM settings. Replace its permissions policy with the one below, or update the stack
        with the CloudFormation template, to also check RDS databases, KMS keys and CloudTrail trails. The new
        permissions still only list and read settings. Then press Verify on the Cloud page and scan again.
      </p>
      <details>
        <summary>Show the new policy and template</summary>
        <CopyBlock
          id="permissions-policy-v2"
          label="Permissions policy (JSON)"
          value={policyText(setup.permissions_policy)}
          copyLabel="Copy permissions policy"
        />
        <CopyBlock
          id="cloudformation-template-v2"
          label="CloudFormation template (YAML)"
          value={setup.cloudformation_yaml}
          copyLabel="Copy CloudFormation template"
        />
      </details>
    </section>
  );
}

function Inventory({
  orgId,
  accountId,
  inventory,
  partial,
  needsUpdate,
}: {
  orgId: string;
  accountId: string;
  inventory: CloudInventory;
  partial: boolean;
  needsUpdate: boolean;
}) {
  const { buckets, findings } = inventory;
  const fixFirst = fixFirstFindings(findings);
  const openCount = findings.filter((f) => f.status === "open").length;
  const fixes = useFixPanel(orgId);
  return (
    <>
      {partial && (
        <p className="alert alert-warn" role="note">
          The last scan couldn&apos;t read some settings because the role is missing permissions, so some checks were
          skipped. Nothing was marked as removed.
        </p>
      )}
      <FixFirst findings={fixFirst} openCount={openCount} inventory={inventory} fixes={fixes} />
      <OtherFindings listed={fixFirst} inventory={inventory} fixes={fixes} />
      {fixes.panel}
      <p className="muted small reach-note" role="note">
        {reachNote(buckets)}
      </p>
      <Tabs orgId={orgId} accountId={accountId} inventory={inventory} needsUpdate={needsUpdate} />
    </>
  );
}

function FixFirst({
  findings,
  openCount,
  inventory,
  fixes,
}: {
  findings: CloudFinding[];
  openCount: number;
  inventory: CloudInventory;
  fixes: FixPanelControls;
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
              } listed under Other findings below.`}
        </p>
      ) : (
        <ol className="fix-first cloud-findings">
          {findings.map((f) => (
            <CloudFindingItem key={f.id} finding={f} inventory={inventory} fixes={fixes} />
          ))}
        </ol>
      )}
    </section>
  );
}

/**
 * Open low findings, and dismissed findings of any severity: not in "Fix these first", but each
 * still gets a Fix button (a dismissed one can be reopened there).
 */
function OtherFindings({
  listed,
  inventory,
  fixes,
}: {
  listed: CloudFinding[];
  inventory: CloudInventory;
  fixes: FixPanelControls;
}) {
  const ids = new Set(listed.map((f) => f.id));
  const others = inventory.findings.filter((f) => !ids.has(f.id) && canOpenFix(f.status));
  if (others.length === 0) return null;
  return (
    <details className="panel other-findings">
      <summary>Other findings you can fix ({others.length})</summary>
      <ol className="fix-first cloud-findings" aria-label="Other findings you can fix">
        {others.map((f) => (
          <CloudFindingItem key={f.id} finding={f} inventory={inventory} fixes={fixes} />
        ))}
      </ol>
    </details>
  );
}

function CloudFindingItem({
  finding: f,
  inventory,
  fixes,
}: {
  finding: CloudFinding;
  inventory: CloudInventory;
  fixes: FixPanelControls;
}) {
  const subject = subjectLabel(f.subject_arn, inventory.buckets, inventory.identities, inventory, f.rule_id);
  const evidence = evidenceSummary(f.details);
  const where = `${subject.kind ? `${subject.kind} ` : ""}${subject.name}`;
  return (
    <li id={findingAnchor(f.id)}>
      <SeverityBadge severity={f.severity} /> <strong>{f.title}</strong>{" "}
      <span className="rule-id small">{f.rule_id}</span>
      <RemediationSuffix
        state={fixes.stateOf(f.id, f.remediation_state) ?? (f.status === "suppressed" ? "dismissed" : null)}
      />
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
      {canOpenFix(f.status) && (
        <div className="fix-actions">
          <FixButton
            label={`Fix: ${f.title} (${subject.name})`}
            onClick={() =>
              fixes.openFix({
                findingId: f.id,
                title: f.title,
                where,
                fallbackFix: f.fix ? [f.fix] : [],
                source: "cloud",
              })
            }
          />
        </div>
      )}
    </li>
  );
}

/** " In progress" and the like after a finding's title; nothing when no fix has started. */
function RemediationSuffix({ state }: { state: string | null }) {
  if (!state || state === "open") return null;
  return (
    <>
      {" "}
      <RemediationBadge state={state} />
    </>
  );
}

type TabId = "buckets" | "identities" | "databases" | "keys" | "trails";

function Tabs({
  orgId,
  accountId,
  inventory,
  needsUpdate,
}: {
  orgId: string;
  accountId: string;
  inventory: CloudInventory;
  needsUpdate: boolean;
}) {
  const { buckets, identities, findings, databases, keys, trails } = inventory;
  const [tab, setTab] = useState<TabId>("buckets");
  const base = useId();
  const tabs: { id: TabId; label: string }[] = [
    { id: "buckets", label: `Buckets (${buckets.length})` },
    { id: "identities", label: `Identities (${identities.length})` },
  ];
  // Wave 2 lists; an older backend doesn't send them, and then the tabs aren't shown.
  if (databases) tabs.push({ id: "databases", label: `Databases (${databases.length})` });
  if (keys) tabs.push({ id: "keys", label: `Keys (${keys.length})` });
  if (trails) tabs.push({ id: "trails", label: `Trails (${trails.length})` });

  function onKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    e.preventDefault();
    const i = tabs.findIndex((t) => t.id === tab);
    const step = e.key === "ArrowRight" ? 1 : -1;
    const next = tabs[(i + step + tabs.length) % tabs.length].id;
    setTab(next);
    document.getElementById(`${base}-${next}-tab`)?.focus();
  }

  let panel;
  switch (tab) {
    case "identities":
      panel = <IdentityTable identities={identities} />;
      break;
    case "databases":
      panel = <DatabaseTable databases={databases ?? []} needsUpdate={needsUpdate} />;
      break;
    case "keys":
      panel = <KeyTable keys={keys ?? []} needsUpdate={needsUpdate} />;
      break;
    case "trails":
      panel = <TrailTable trails={trails ?? []} needsUpdate={needsUpdate} />;
      break;
    default:
      panel = <BucketTable orgId={orgId} accountId={accountId} buckets={buckets} findings={findings} />;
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
        {panel}
      </div>
    </section>
  );
}

function BucketTable({
  orgId,
  accountId,
  buckets,
  findings,
}: {
  orgId: string;
  accountId: string;
  buckets: CloudBucket[];
  findings: CloudFinding[];
}) {
  const [openArn, setOpenArn] = useState<string | null>(null);
  if (buckets.length === 0) return <p className="muted">No S3 buckets in this account.</p>;
  const open = buckets.find((b) => b.arn === openArn) ?? null;
  return (
    <>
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
                    <ReachCell entries={b.reachable_by} bucket={b.name} />
                    <div>
                      <button
                        type="button"
                        className="button button-small"
                        aria-label={`Access details for ${b.name}`}
                        aria-expanded={openArn === b.arn}
                        onClick={() => setOpenArn(openArn === b.arn ? null : b.arn)}
                      >
                        Access details
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {open && (
        <BucketAccessPanel orgId={orgId} accountId={accountId} bucket={open} onClose={() => setOpenArn(null)} />
      )}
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
