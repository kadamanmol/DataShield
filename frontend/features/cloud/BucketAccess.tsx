"use client";

import { useEffect, useRef, useState } from "react";

import { ApiError, getBucketAccess } from "@/lib/api";
import {
  confidenceBadge,
  decisionBadge,
  limitItems,
  principalKind,
  principalKindLabel,
  principalName,
  viaChain,
  viaParts,
} from "@/lib/cloud";
import { pluralize } from "@/lib/exposure";
import type { BucketReachEntry, CloudBucket, ReachLimits, ReachRow } from "@/lib/types";

/** One principal's access to a bucket, from the inventory's summary or the access endpoint. */
interface AccessItem {
  key: string;
  name: string;
  kind: string;
  arn: string | null;
  read: boolean;
  write: boolean;
  via: string[];
  decision: string | null;
  confidence: string | null;
  limits: ReachLimits | null;
  policyKeys: string[];
}

function fromEntry(e: BucketReachEntry): AccessItem {
  return {
    key: e.accessor_id,
    name: e.name,
    kind: principalKind(e),
    arn: null,
    read: e.can_read,
    write: e.can_write,
    via: e.via ?? [],
    decision: e.decision ?? (e.conditional ? "conditional" : null),
    confidence: e.confidence ?? null,
    limits: e.limits ?? null,
    policyKeys: [],
  };
}

function fromRow(r: ReachRow, i: number): AccessItem {
  return {
    key: `${r.principal_arn}|${i}`,
    name: principalName(r.principal_arn, r.principal_kind),
    kind: r.principal_kind,
    arn: r.principal_arn === "*" ? null : r.principal_arn,
    read: r.can_read,
    write: r.can_write,
    via: r.via ?? [],
    decision: r.decision ?? null,
    confidence: r.confidence ?? null,
    limits: r.limits ?? null,
    policyKeys: r.policy_keys ?? [],
  };
}

const IDENTITY_KINDS = new Set(["user", "role"]);

function AccessBadges({ item }: { item: AccessItem }) {
  const decision = item.decision && item.decision !== "allowed" ? decisionBadge(item.decision) : null;
  const confidence = item.confidence ? confidenceBadge(item.confidence) : null;
  return (
    <span className="badge-row">
      {item.read && <span className="badge badge-muted">read</span>}
      {item.write && <span className="badge badge-warn">write</span>}
      {decision && (
        <span className={decision.className} title={decision.title}>
          {decision.label}
        </span>
      )}
      {confidence && (
        <span className={confidence.className} title={confidence.title}>
          {confidence.label}
        </span>
      )}
    </span>
  );
}

/** The "Who can reach it" cell of the bucket table: kind, read/write, decision, confidence, role chain. */
export function ReachCell({ entries, bucket }: { entries: BucketReachEntry[]; bucket: string }) {
  if (entries.length === 0) return <span className="muted">No user or role found</span>;
  const items = entries.map(fromEntry);
  const onlyIdentities = items.every((i) => IDENTITY_KINDS.has(i.kind));
  return (
    <>
      <span>
        {onlyIdentities ? pluralize(items.length, "identity", "identities") : pluralize(items.length, "principal")}
      </span>
      <ul
        className="plain-list access-list"
        aria-label={`${onlyIdentities ? "Identities" : "Principals"} that can reach ${bucket}`}
      >
        {items.map((item) => {
          const chain = viaChain(item.name, item.via);
          return (
            <li key={item.key}>
              {item.name} <span className="muted small">({principalKindLabel(item.kind).toLowerCase()})</span>{" "}
              <AccessBadges item={item} />
              {chain && <div className="muted small">via {chain}</div>}
            </li>
          );
        })}
      </ul>
    </>
  );
}

type State =
  | { kind: "loading" }
  | { kind: "ready"; items: AccessItem[] }
  | { kind: "fallback"; items: AccessItem[]; reason: string };

/**
 * Everyone who can read or write one bucket, from GET /access?bucket_arn=: the role chain, the
 * policies that grant it, the decision, the confidence and each limit that was checked. An older
 * backend has no such endpoint; then the inventory's summary is shown.
 */
export function BucketAccessPanel({
  orgId,
  accountId,
  bucket,
  onClose,
}: {
  orgId: string;
  accountId: string;
  bucket: CloudBucket;
  onClose: () => void;
}) {
  const [result, setResult] = useState<{ arn: string; state: State } | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    headingRef.current?.focus();
  }, [bucket.arn]);

  useEffect(() => {
    const controller = new AbortController();
    getBucketAccess(orgId, accountId, bucket.arn, controller.signal)
      .then((rows) => setResult({ arn: bucket.arn, state: { kind: "ready", items: rows.map(fromRow) } }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        const reason =
          err instanceof ApiError && err.status === 404
            ? "The detailed access view isn't available on this server yet. This is the summary from the last scan."
            : `Couldn't load the detailed access${err instanceof ApiError ? `: ${err.message}` : ""}. This is the summary from the last scan.`;
        setResult({ arn: bucket.arn, state: { kind: "fallback", items: bucket.reachable_by.map(fromEntry), reason } });
      });
    return () => controller.abort();
  }, [orgId, accountId, bucket]);

  const state: State = result?.arn === bucket.arn ? result.state : { kind: "loading" };
  const headingId = `bucket-access-${bucket.id}`;

  return (
    <section className="panel bucket-access" aria-labelledby={headingId}>
      <div className="section-header">
        <h3 id={headingId} ref={headingRef} tabIndex={-1}>
          Who can reach <code className="path">{bucket.name}</code>
        </h3>
        <button type="button" className="button button-small" onClick={onClose}>
          Close
        </button>
      </div>
      {state.kind === "loading" ? (
        <p className="muted small" role="status">
          Loading…
        </p>
      ) : (
        <>
          {state.kind === "fallback" && (
            <p className="muted small" role="note">
              {state.reason}
            </p>
          )}
          <AccessTable items={state.items} bucket={bucket.name} />
        </>
      )}
    </section>
  );
}

function AccessTable({ items, bucket }: { items: AccessItem[]; bucket: string }) {
  if (items.length === 0) return <p className="muted">No user, role or other account was found that can reach this bucket.</p>;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">Access to {bucket}</caption>
        <thead>
          <tr>
            <th scope="col">Who</th>
            <th scope="col">Kind</th>
            <th scope="col">Access</th>
            <th scope="col">How</th>
            <th scope="col">Limits checked</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <AccessRow key={item.key} item={item} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AccessRow({ item }: { item: AccessItem }) {
  const { grants } = viaParts(item.via);
  const chain = viaChain(item.name, item.via);
  const limits = limitItems(item.limits);
  return (
    <tr>
      <th scope="row" className="wrap">
        {item.name}
        {item.arn && item.arn !== item.name && (
          <div>
            <code className="muted small">{item.arn}</code>
          </div>
        )}
      </th>
      <td>{principalKindLabel(item.kind)}</td>
      <td>
        <AccessBadges item={item} />
      </td>
      <td className="wrap">
        {chain && <div>Role chain: {chain}</div>}
        {grants.length > 0 && <div>Granted by the {grants.join(" and the ")}</div>}
        {item.policyKeys.length > 0 && (
          <div className="muted small">
            Policies: {item.policyKeys.map((k, i) => (
              <span key={k}>
                {i > 0 && ", "}
                <code>{k}</code>
              </span>
            ))}
          </div>
        )}
        {!chain && grants.length === 0 && item.policyKeys.length === 0 && <span className="muted">—</span>}
      </td>
      <td className="wrap">
        {limits.length === 0 ? (
          <span className="muted">Not reported</span>
        ) : (
          <ul className="plain-list access-list" aria-label={`Limits checked for ${item.name}`}>
            {limits.map((l) => (
              <li key={l.label} className={l.raw === "not_available" || l.raw === "unknown" ? "limit-gap" : undefined}>
                {l.label}: {l.state}
              </li>
            ))}
          </ul>
        )}
      </td>
    </tr>
  );
}
