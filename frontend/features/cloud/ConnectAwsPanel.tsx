"use client";

import Link from "next/link";
import { type FormEvent, useEffect, useId, useRef, useState } from "react";

import { CopyButton } from "@/components/CopyButton";
import { ApiError, createCloudAccount, updateCloudAccount, verifyCloudAccount } from "@/lib/api";
import {
  accountIdError,
  accountNameError,
  cloudAccountHref,
  normalizeAccountId,
  policyText,
  roleArnError,
} from "@/lib/cloud";
import type { CloudAccountOut, CoverageItem } from "@/lib/types";

import { AccountStatusBadge, Time } from "./badges";
import { ScanControl } from "./ScanControl";

interface Props {
  orgId: string;
  /** An account whose setup isn't finished; null to connect a new one. */
  account: CloudAccountOut | null;
  onChanged: (account: CloudAccountOut) => void;
  onClose: () => void;
}

function messageFor(err: unknown, forbidden: string): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return forbidden;
    return err.message;
  }
  return "Something went wrong. Please try again.";
}

/** Connect AWS: 1 account ID and name, 2 create the role and verify it, 3 scan. */
export function ConnectAwsPanel({ orgId, account: initial, onChanged, onClose }: Props) {
  const [account, setAccount] = useState<CloudAccountOut | null>(initial);
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  function update(next: CloudAccountOut) {
    setAccount(next);
    onChanged(next);
  }

  return (
    <section className="panel panel-highlight" aria-labelledby="connect-aws-heading">
      <h2 id="connect-aws-heading" ref={headingRef} tabIndex={-1}>
        {account ? `Connect ${account.name}` : "Connect an AWS account"}
      </h2>
      <p className="muted small">
        DataShield reads bucket and IAM settings through a read-only role that you create in your account. It never
        reads the files in your buckets and asks for no write permission.
      </p>

      {account === null ? (
        <AccountDetailsStep orgId={orgId} onCreated={update} />
      ) : (
        <>
          <RoleSetupStep orgId={orgId} account={account} onChanged={update} />
          {account.status === "verified" && (
            <section className="connect-step" aria-labelledby="scan-step-heading">
              <h3 id="scan-step-heading">Step 3 of 3: Scan</h3>
              <p>The first scan takes a few minutes on a large account. You can leave this page while it runs.</p>
              <ScanControl orgId={orgId} accountId={account.id} initialJob={account.last_scan} canScan />
              <p className="small">
                <Link href={cloudAccountHref(orgId, account.id)}>See what DataShield found in {account.name}</Link>
              </p>
            </section>
          )}
        </>
      )}

      <button type="button" className="button" onClick={onClose}>
        {account?.status === "verified" ? "Done" : "Close"}
      </button>
    </section>
  );
}

function AccountDetailsStep({ orgId, onCreated }: { orgId: string; onCreated: (a: CloudAccountOut) => void }) {
  const [accountId, setAccountId] = useState("");
  const [name, setName] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const idField = useId();
  const nameField = useId();

  const idError = accountIdError(accountId);
  const nameError = accountNameError(name);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (idError || nameError) return;
    setBusy(true);
    setError(null);
    try {
      onCreated(await createCloudAccount(orgId, { account_id: normalizeAccountId(accountId), name: name.trim() }));
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 409
          ? "This AWS account is already connected to this organization."
          : messageFor(err, "Only organization admins and owners can connect cloud accounts."),
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="connect-step" onSubmit={submit} noValidate aria-labelledby="details-step-heading">
      <h3 id="details-step-heading">Step 1 of 3: Which account</h3>
      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}
      <div className="form-field">
        <label htmlFor={idField}>AWS account ID</label>
        <input
          id={idField}
          inputMode="numeric"
          autoComplete="off"
          value={accountId}
          onChange={(e) => setAccountId(e.target.value)}
          aria-invalid={touched && idError !== null}
          aria-describedby={touched && idError ? `${idField}-error` : undefined}
        />
        {touched && idError && (
          <span id={`${idField}-error`} className="field-error">
            {idError}
          </span>
        )}
      </div>
      <div className="form-field">
        <label htmlFor={nameField}>Name in DataShield</label>
        <input
          id={nameField}
          autoComplete="off"
          placeholder="Production"
          value={name}
          onChange={(e) => setName(e.target.value)}
          aria-invalid={touched && nameError !== null}
          aria-describedby={touched && nameError ? `${nameField}-error` : undefined}
        />
        {touched && nameError && (
          <span id={`${nameField}-error`} className="field-error">
            {nameError}
          </span>
        )}
      </div>
      <button type="submit" className="button button-primary" disabled={busy}>
        {busy ? "Saving…" : "Continue"}
      </button>
    </form>
  );
}

function RoleSetupStep({
  orgId,
  account,
  onChanged,
}: {
  orgId: string;
  account: CloudAccountOut;
  onChanged: (a: CloudAccountOut) => void;
}) {
  const [roleArn, setRoleArn] = useState(account.role_arn ?? "");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const arnField = useId();
  const { setup } = account;
  const trust = policyText(setup.trust_policy);
  const permissions = policyText(setup.permissions_policy);
  const arnError = roleArnError(roleArn, account.account_id);

  async function verify(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (arnError) return;
    setBusy(true);
    setError(null);
    const forbidden = "Only organization admins and owners can change or verify cloud accounts.";
    try {
      const arn = roleArn.trim();
      if (arn !== account.role_arn) onChanged(await updateCloudAccount(orgId, account.id, { role_arn: arn }));
      onChanged(await verifyCloudAccount(orgId, account.id));
    } catch (err) {
      setError(messageFor(err, forbidden));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <section className="connect-step" aria-labelledby="role-step-heading">
        <h3 id="role-step-heading">Step 2 of 3: Create the read-only role</h3>
        <p>
          In AWS account <strong>{account.account_id}</strong>, create an IAM role named{" "}
          <code>{setup.role_name}</code> with the trust policy and permissions policy below, or create both at once
          with the CloudFormation template. The permissions only list and read settings.
        </p>

        <div className="field-row">
          <span className="field-label" id="external-id-label">
            External ID
          </span>
          <code className="code-block" aria-labelledby="external-id-label" data-testid="external-id">
            {account.external_id}
          </code>
          <CopyButton value={account.external_id} label="Copy external ID" />
        </div>

        <CopyBlock id="trust-policy" label="Trust policy (JSON)" value={trust} copyLabel="Copy trust policy" />
        <CopyBlock
          id="permissions-policy"
          label="Permissions policy (JSON)"
          value={permissions}
          copyLabel="Copy permissions policy"
        />
        <CopyBlock
          id="cloudformation-template"
          label="CloudFormation template (YAML)"
          value={setup.cloudformation_yaml}
          copyLabel="Copy CloudFormation template"
        />
      </section>

      <form className="connect-step" onSubmit={verify} noValidate aria-labelledby="verify-step-heading">
        <h3 id="verify-step-heading" className="visually-hidden">
          Role ARN and verify
        </h3>
        <div className="form-field">
          <label htmlFor={arnField}>Role ARN</label>
          <input
            id={arnField}
            autoComplete="off"
            spellCheck={false}
            placeholder={`arn:aws:iam::${account.account_id}:role/${setup.role_name}`}
            value={roleArn}
            onChange={(e) => setRoleArn(e.target.value)}
            aria-invalid={touched && arnError !== null}
            aria-describedby={touched && arnError ? `${arnField}-error` : undefined}
          />
          {touched && arnError && (
            <span id={`${arnField}-error`} className="field-error">
              {arnError}
            </span>
          )}
        </div>
        {error && (
          <p className="alert alert-error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? "Verifying…" : "Verify"}
        </button>
      </form>

      <VerifyResult account={account} />
    </>
  );
}

export function CopyBlock({ id, label, value, copyLabel }: { id: string; label: string; value: string; copyLabel: string }) {
  return (
    <div className="field-row">
      <span className="field-label" id={`${id}-label`}>
        {label}
      </span>
      <pre className="code-block code-scroll" aria-labelledby={`${id}-label`} data-testid={id}>
        <code>{value}</code>
      </pre>
      <CopyButton value={value} label={copyLabel} />
    </div>
  );
}

/** The outcome of the last Verify: status, a plain error and what each permission unlocks. */
export function VerifyResult({ account }: { account: CloudAccountOut }) {
  if (!account.last_verified_at && account.status === "pending") return null;
  const coverage = account.coverage ?? [];
  const denied = coverage.filter((c) => c.status !== "ok");
  return (
    <section className="connect-step" aria-labelledby="verify-result-heading">
      <h3 id="verify-result-heading">Connection check</h3>
      <p>
        <AccountStatusBadge status={account.status} />
        {account.last_verified_at && (
          <span className="muted small">
            {" "}
            Checked <Time iso={account.last_verified_at} relative />
          </span>
        )}
      </p>
      {account.status === "failed" && (
        <p className="alert alert-error" role="alert">
          {account.last_verify_error || "DataShield couldn't use the role. Check the ARN and the trust policy."}
        </p>
      )}
      {account.status === "verified" && denied.length > 0 && (
        <p className="alert alert-warn" role="note">
          The role works, but {denied.length === 1 ? "1 permission is" : `${denied.length} permissions are`} missing.
          The checks next to {denied.length === 1 ? "it" : "them"} are skipped until you add{" "}
          {denied.length === 1 ? "it" : "them"} to the role.
        </p>
      )}
      {coverage.length > 0 && <CoverageTable coverage={coverage} />}
    </section>
  );
}

function CoverageTable({ coverage }: { coverage: CoverageItem[] }) {
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">Permission coverage</caption>
        <thead>
          <tr>
            <th scope="col">Permission</th>
            <th scope="col">Result</th>
            <th scope="col">Used for</th>
          </tr>
        </thead>
        <tbody>
          {coverage.map((c) => (
            <tr key={c.permission}>
              <th scope="row">
                <code>{c.permission}</code>
              </th>
              <td>
                {c.status === "ok" ? (
                  <span className="badge badge-ok">Allowed</span>
                ) : (
                  <span className="badge badge-high">{c.status === "denied" ? "Denied" : c.status}</span>
                )}
              </td>
              <td>{c.feature}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
