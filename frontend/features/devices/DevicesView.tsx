"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { ConfirmDialog } from "@/components/ConfirmDialog";
import { ApiError, createEnrollmentToken, listDevices, revokeDevice } from "@/lib/api";
import { deviceExposureHref } from "@/lib/exposure";
import { formatDateTime, formatRelative, platformLabel } from "@/lib/format";
import { canManageDevices, type Device, type EnrollmentToken, type Role } from "@/lib/types";

import { EnrollmentTokenPanel } from "./EnrollmentTokenPanel";

interface Props {
  orgId: string;
  role: Role | null;
  /** Control plane URL for the enroll command (defaults to the build-time setting). */
  serverUrl?: string;
}

const FORBIDDEN_ADD =
  "Only organization admins and owners can add devices. Ask an admin for an enrollment token.";
const FORBIDDEN_REVOKE = "Only organization admins and owners can revoke devices.";

function messageFor(err: unknown, forbidden?: string): string {
  if (err instanceof ApiError) {
    if (err.status === 403 && forbidden) return forbidden;
    return err.message;
  }
  return "Something went wrong. Please try again.";
}

export function DevicesView({ orgId, role, serverUrl }: Props) {
  const [devices, setDevices] = useState<Device[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const [token, setToken] = useState<EnrollmentToken | null>(null);
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);

  const [revokeTarget, setRevokeTarget] = useState<Device | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isAdmin = canManageDevices(role);

  useEffect(() => {
    const controller = new AbortController();
    listDevices(orgId, controller.signal)
      .then((list) => {
        setDevices(list);
        setLoadError(null);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        setLoadError(messageFor(err));
      });
    return () => controller.abort();
  }, [orgId, reloadKey]);

  const reload = useCallback(() => {
    setLoadError(null);
    setDevices(null);
    setReloadKey((k) => k + 1);
  }, []);

  async function addDevice() {
    setAdding(true);
    setAddError(null);
    setNotice(null);
    try {
      setToken(await createEnrollmentToken(orgId));
    } catch (err) {
      setAddError(messageFor(err, FORBIDDEN_ADD));
    } finally {
      setAdding(false);
    }
  }

  function hideToken() {
    setToken(null); // gone for good: the server only stores its hash
    reload(); // the new device may have enrolled meanwhile
  }

  async function confirmRevoke() {
    if (!revokeTarget) return;
    setRevoking(true);
    setRevokeError(null);
    try {
      const updated = await revokeDevice(orgId, revokeTarget.id);
      setDevices((list) => list?.map((d) => (d.id === updated.id ? updated : d)) ?? list);
      setNotice(`${updated.name} was revoked. Its agent will stop at its next check-in.`);
      setRevokeTarget(null);
    } catch (err) {
      setRevokeError(messageFor(err, FORBIDDEN_REVOKE));
    } finally {
      setRevoking(false);
    }
  }

  return (
    <div>
      <div className="page-header">
        <h1>Devices</h1>
        {isAdmin && !token && (
          <button type="button" className="button button-primary" onClick={addDevice} disabled={adding}>
            {adding ? "Creating token…" : "Add device"}
          </button>
        )}
      </div>

      {addError && (
        <p className="alert alert-error" role="alert">
          {addError}
        </p>
      )}
      {notice && (
        <p className="alert alert-success" role="status">
          {notice}
        </p>
      )}

      {token && <EnrollmentTokenPanel token={token} serverUrl={serverUrl} onDone={hideToken} />}

      {loadError ? (
        <div className="alert alert-error" role="alert">
          <p>Couldn&apos;t load devices: {loadError}</p>
          <button type="button" className="button button-small" onClick={reload}>
            Try again
          </button>
        </div>
      ) : devices === null ? (
        <p className="muted" role="status">
          Loading devices…
        </p>
      ) : devices.length === 0 ? (
        <EmptyState isAdmin={isAdmin} />
      ) : (
        <DeviceTable orgId={orgId} devices={devices} isAdmin={isAdmin} onRevoke={(d) => {
          setRevokeError(null);
          setRevokeTarget(d);
        }} />
      )}

      <ConfirmDialog
        open={revokeTarget !== null}
        title={`Revoke ${revokeTarget?.name ?? "device"}?`}
        confirmLabel="Revoke device"
        danger
        busy={revoking}
        onConfirm={confirmRevoke}
        onCancel={() => {
          setRevokeTarget(null);
          setRevokeError(null);
        }}
      >
        <p>
          The device&apos;s credentials stop working right away and its agent stops at its next
          check-in. This can&apos;t be undone: to bring the device back, enroll it again with a new
          token.
        </p>
        {revokeError && (
          <p className="alert alert-error" role="alert">
            {revokeError}
          </p>
        )}
      </ConfirmDialog>
    </div>
  );
}

function EmptyState({ isAdmin }: { isAdmin: boolean }) {
  return (
    <section className="panel empty-state" aria-labelledby="empty-devices-heading">
      <h2 id="empty-devices-heading">No devices yet</h2>
      <p>Enroll your first Mac to see which AI tools on it can reach which folders.</p>
      <ol>
        <li>
          Build or download the DataShield agent for macOS (see <code>data-plane/agent/README.md</code>).
        </li>
        <li>
          {isAdmin ? (
            <>
              Click <strong>Add device</strong> to get a one-time enrollment token.
            </>
          ) : (
            <>Ask an organization admin or owner for a one-time enrollment token.</>
          )}
        </li>
        <li>
          On the Mac, run <code>datashield-agent enroll --server &lt;API URL&gt; --token &lt;token&gt;</code>.
          The device shows up here once it has enrolled.
        </li>
      </ol>
    </section>
  );
}

function StatusBadge({ status }: { status: string }) {
  const cls = status === "active" ? "badge badge-ok" : status === "revoked" ? "badge badge-muted" : "badge";
  return <span className={cls}>{status === "active" ? "Active" : status === "revoked" ? "Revoked" : status}</span>;
}

function DeviceTable({
  orgId,
  devices,
  isAdmin,
  onRevoke,
}: {
  orgId: string;
  devices: Device[];
  isAdmin: boolean;
  onRevoke: (d: Device) => void;
}) {
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">Enrolled devices</caption>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Platform</th>
            <th scope="col">OS version</th>
            <th scope="col">Agent version</th>
            <th scope="col">Status</th>
            <th scope="col">Last seen</th>
            <th scope="col">Enrolled</th>
            <th scope="col">AI exposure</th>
            {isAdmin && (
              <th scope="col">
                <span className="visually-hidden">Actions</span>
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => (
            <tr key={d.id}>
              <th scope="row">{d.name}</th>
              <td>{platformLabel(d.platform)}</td>
              <td>{d.os_version ?? "—"}</td>
              <td>{d.agent_version ?? "—"}</td>
              <td>
                <StatusBadge status={d.status} />
              </td>
              <td>
                {d.last_seen_at ? (
                  <time dateTime={d.last_seen_at} title={formatDateTime(d.last_seen_at)}>
                    {formatRelative(d.last_seen_at)}
                  </time>
                ) : (
                  "never"
                )}
              </td>
              <td>
                <time dateTime={d.enrolled_at}>{formatDateTime(d.enrolled_at)}</time>
              </td>
              <td>
                <Link href={deviceExposureHref(orgId, d.id)} aria-label={`What AI can reach on ${d.name}`}>
                  What AI can reach
                </Link>
              </td>
              {isAdmin && (
                <td className="actions">
                  {d.status === "active" && (
                    <button
                      type="button"
                      className="button button-small button-danger-outline"
                      onClick={() => onRevoke(d)}
                      aria-label={`Revoke ${d.name}`}
                    >
                      Revoke
                    </button>
                  )}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
