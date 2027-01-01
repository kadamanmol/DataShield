// RDS databases, KMS keys and CloudTrail trails of an AWS account (wave 2 inventory).

import { SeverityBreakdown } from "@/features/exposure/badges";
import { backupsLabel, keyManagerLabel, keyPolicyLabel, yesNo } from "@/lib/cloud";
import type { CloudDatabase, CloudKey, CloudTrail } from "@/lib/types";

/** The empty-list line: either nothing found, or the role can't read these yet. */
function Empty({ what, needsUpdate }: { what: string; needsUpdate: boolean }) {
  return (
    <p className="muted">
      {needsUpdate
        ? `The role doesn't have the permissions to read ${what} yet. Update the role (see above) and scan again.`
        : `No ${what} found in this account.`}
    </p>
  );
}

/** A yes/no value as a badge when it matters: `bad` is the value that is a problem. */
function Flag({ value, yes = "Yes", no = "No", bad }: { value: boolean | null | undefined; yes?: string; no?: string; bad: boolean }) {
  const text = yesNo(value, yes, no);
  if (value === null || value === undefined) return <>{text}</>;
  return <span className={value === bad ? "badge badge-warn" : "badge badge-ok"}>{text}</span>;
}

export function DatabaseTable({ databases, needsUpdate }: { databases: CloudDatabase[]; needsUpdate: boolean }) {
  if (databases.length === 0) return <Empty what="RDS databases" needsUpdate={needsUpdate} />;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">RDS databases</caption>
        <thead>
          <tr>
            <th scope="col">Database</th>
            <th scope="col">Region</th>
            <th scope="col">Engine</th>
            <th scope="col">Reachable from the internet</th>
            <th scope="col">Storage encrypted</th>
            <th scope="col">Automatic backups</th>
            <th scope="col">Deletion protection</th>
            <th scope="col">Open findings</th>
          </tr>
        </thead>
        <tbody>
          {databases.map((d) => {
            const a = d.attributes;
            const public_ = a?.publicly_accessible;
            return (
              <tr key={d.id}>
                <th scope="row">
                  <code className="path">{d.name}</code>
                </th>
                <td>{d.region ?? a?.region ?? "—"}</td>
                <td>{a?.engine ?? "—"}</td>
                <td>
                  {public_ === true ? (
                    <span className="badge badge-high">Yes</span>
                  ) : public_ === false ? (
                    <span className="badge badge-ok">No</span>
                  ) : (
                    "Unknown"
                  )}
                </td>
                <td>
                  <Flag value={a?.storage_encrypted} bad={false} />
                </td>
                <td>
                  {a?.backup_retention_days === 0 ? (
                    <span className="badge badge-warn">Off</span>
                  ) : (
                    backupsLabel(a)
                  )}
                </td>
                <td>{yesNo(a?.deletion_protection, "On", "Off")}</td>
                <td>
                  <SeverityBreakdown counts={d.open_findings} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function KeyTable({ keys, needsUpdate }: { keys: CloudKey[]; needsUpdate: boolean }) {
  if (keys.length === 0) return <Empty what="KMS keys" needsUpdate={needsUpdate} />;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">KMS keys</caption>
        <thead>
          <tr>
            <th scope="col">Key</th>
            <th scope="col">Region</th>
            <th scope="col">Managed by</th>
            <th scope="col">State</th>
            <th scope="col">Rotation</th>
            <th scope="col">Who the key policy lets use it</th>
            <th scope="col">Open findings</th>
          </tr>
        </thead>
        <tbody>
          {keys.map((k) => {
            const a = k.attributes;
            const aliases = a?.aliases ?? [];
            const customer = a?.manager === "CUSTOMER";
            const anyone = a?.policy_summary?.principals?.some((p) => p === "*") && !a.policy_summary.has_conditions;
            return (
              <tr key={k.id}>
                <th scope="row">
                  <code className="path">{k.name}</code>
                  {aliases.length > 0 && aliases[0] !== k.name && (
                    <div className="muted small">{aliases.join(", ")}</div>
                  )}
                </th>
                <td>{k.region ?? a?.region ?? "—"}</td>
                <td>{keyManagerLabel(a?.manager)}</td>
                <td>{a?.state ?? "—"}</td>
                <td>{customer ? <Flag value={a?.rotation_enabled} yes="On" no="Off" bad={false} /> : "—"}</td>
                <td>{anyone ? <span className="badge badge-high">{keyPolicyLabel(a)}</span> : keyPolicyLabel(a)}</td>
                <td>
                  <SeverityBreakdown counts={k.open_findings} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function TrailTable({ trails, needsUpdate }: { trails: CloudTrail[]; needsUpdate: boolean }) {
  if (trails.length === 0) {
    return needsUpdate ? (
      <Empty what="CloudTrail trails" needsUpdate />
    ) : (
      <p className="muted">
        No CloudTrail trails in this account, so API activity isn&apos;t recorded beyond the 90-day event history.
      </p>
    );
  }
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">CloudTrail trails</caption>
        <thead>
          <tr>
            <th scope="col">Trail</th>
            <th scope="col">Home region</th>
            <th scope="col">All regions</th>
            <th scope="col">Logging</th>
            <th scope="col">Management events</th>
            <th scope="col">Log file validation</th>
            <th scope="col">Logs go to</th>
            <th scope="col">Open findings</th>
          </tr>
        </thead>
        <tbody>
          {trails.map((t) => {
            const a = t.attributes;
            return (
              <tr key={t.id}>
                <th scope="row">
                  <code className="path">{t.name}</code>
                </th>
                <td>{a?.home_region ?? t.region ?? "—"}</td>
                <td>
                  <Flag value={a?.is_multi_region} bad={false} />
                </td>
                <td>
                  <Flag value={a?.is_logging} yes="On" no="Off" bad={false} />
                </td>
                <td>{yesNo(a?.has_management_events)}</td>
                <td>
                  <Flag value={a?.log_file_validation} yes="On" no="Off" bad={false} />
                </td>
                <td>{a?.s3_bucket_name ? <code className="path">{a.s3_bucket_name}</code> : "—"}</td>
                <td>
                  <SeverityBreakdown counts={t.open_findings} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
