"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { SeverityBreakdown } from "@/features/exposure/badges";
import { ApiError, listCloudAccounts } from "@/lib/api";
import { canManageCloud, cloudAccountHref } from "@/lib/cloud";
import type { CloudAccountOut, Role } from "@/lib/types";

import { AccountStatusBadge, ScanStatusBadge, Time } from "./badges";
import { ConnectAwsPanel } from "./ConnectAwsPanel";

export function cloudMessageFor(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return "You don't have permission to see this organization's cloud accounts.";
    return err.message;
  }
  return "Something went wrong. Please try again.";
}

/** The organization's cloud accounts, and the Connect AWS account flow for admins. */
export function CloudAccountsView({ orgId, role }: { orgId: string; role: Role | null }) {
  const [accounts, setAccounts] = useState<CloudAccountOut[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  // undefined: no panel; null: connecting a new account; an account: finishing its setup.
  const [connecting, setConnecting] = useState<CloudAccountOut | null | undefined>(undefined);
  const isAdmin = canManageCloud(role);

  useEffect(() => {
    const controller = new AbortController();
    listCloudAccounts(orgId, controller.signal)
      .then((list) => {
        setAccounts(list);
        setLoadError(null);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        setLoadError(cloudMessageFor(err));
      });
    return () => controller.abort();
  }, [orgId, reloadKey]);

  const reload = useCallback(() => {
    setLoadError(null);
    setAccounts(null);
    setReloadKey((k) => k + 1);
  }, []);

  const upsert = useCallback((account: CloudAccountOut) => {
    setAccounts((list) => {
      if (!list) return list;
      return list.some((a) => a.id === account.id)
        ? list.map((a) => (a.id === account.id ? account : a))
        : [...list, account];
    });
  }, []);

  function closePanel() {
    setConnecting(undefined);
    reload(); // pick up the last scan started from the panel
  }

  return (
    <div>
      <div className="page-header">
        <h1>Cloud</h1>
        {isAdmin && connecting === undefined && (
          <button type="button" className="button button-primary" onClick={() => setConnecting(null)}>
            Connect AWS account
          </button>
        )}
      </div>
      <p className="lead">
        DataShield checks your AWS accounts for public buckets, admin access that is too broad, old access keys and
        sign-ins without MFA, and shows which IAM users and roles can read or change each S3 bucket. It reads
        settings only, never the files in your buckets.
      </p>

      {connecting !== undefined && (
        <ConnectAwsPanel
          key={connecting?.id ?? "new"}
          orgId={orgId}
          account={connecting}
          onChanged={upsert}
          onClose={closePanel}
        />
      )}

      {loadError ? (
        <div className="alert alert-error" role="alert">
          <p>Couldn&apos;t load cloud accounts: {loadError}</p>
          <button type="button" className="button button-small" onClick={reload}>
            Try again
          </button>
        </div>
      ) : accounts === null ? (
        <p className="muted" role="status">
          Loading cloud accounts…
        </p>
      ) : accounts.length === 0 ? (
        connecting === undefined && <EmptyState isAdmin={isAdmin} />
      ) : (
        <AccountTable
          orgId={orgId}
          accounts={accounts}
          isAdmin={isAdmin}
          onFinishSetup={connecting === undefined ? setConnecting : undefined}
        />
      )}
    </div>
  );
}

function EmptyState({ isAdmin }: { isAdmin: boolean }) {
  return (
    <section className="panel empty-state" aria-labelledby="empty-cloud-heading">
      <h2 id="empty-cloud-heading">No cloud accounts yet</h2>
      <p>Connect an AWS account to see its S3 buckets, its IAM users and roles, and what to fix first.</p>
      <ol>
        <li>
          {isAdmin ? (
            <>
              Click <strong>Connect AWS account</strong> and enter the 12-digit account ID.
            </>
          ) : (
            <>Ask an organization admin or owner to connect your AWS account.</>
          )}
        </li>
        <li>Create the read-only role DataShield shows you, in that account, and paste its ARN.</li>
        <li>Verify the role, then start the first scan.</li>
      </ol>
    </section>
  );
}

function AccountTable({
  orgId,
  accounts,
  isAdmin,
  onFinishSetup,
}: {
  orgId: string;
  accounts: CloudAccountOut[];
  isAdmin: boolean;
  onFinishSetup?: (a: CloudAccountOut) => void;
}) {
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">Connected cloud accounts</caption>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Account ID</th>
            <th scope="col">Status</th>
            <th scope="col">Last scan</th>
            <th scope="col">Open findings</th>
            {isAdmin && (
              <th scope="col">
                <span className="visually-hidden">Actions</span>
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {accounts.map((a) => {
            const scan = a.last_scan;
            const needsSetup = a.status === "pending" || a.status === "failed";
            return (
              <tr key={a.id}>
                <th scope="row">
                  <Link href={cloudAccountHref(orgId, a.id)}>{a.name}</Link>
                </th>
                <td>
                  <code>{a.account_id}</code>
                </td>
                <td>
                  <AccountStatusBadge status={a.status} />
                </td>
                <td>
                  {scan ? (
                    <>
                      <Time iso={scan.finished_at ?? scan.created_at} relative /> <ScanStatusBadge status={scan.status} />
                    </>
                  ) : (
                    "never"
                  )}
                </td>
                <td>
                  {scan?.summary?.findings ? <SeverityBreakdown counts={scan.summary.findings} /> : "—"}
                </td>
                {isAdmin && (
                  <td className="actions">
                    {needsSetup && onFinishSetup && (
                      <button
                        type="button"
                        className="button button-small"
                        onClick={() => onFinishSetup(a)}
                        aria-label={`Finish setup of ${a.name}`}
                      >
                        Finish setup
                      </button>
                    )}
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
