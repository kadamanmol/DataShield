"use client";

import { useCallback, useState } from "react";

import { Icon, type IconName } from "@/components/Icon";
import { LoadState } from "@/components/LoadState";
import { McpActivitySection } from "@/features/exposure/McpActivitySection";
import { useLoad } from "@/hooks/useLoad";
import { listMcpActivity } from "@/lib/api";
import { formatDateTime, formatRelative } from "@/lib/format";
import type { McpDeviceActivity } from "@/lib/types";

const FIRST = 10;

const ACTIONS: { key: "redacted" | "logged" | "blocked"; label: string; text: string; icon: IconName; tag: string }[] = [
  { key: "redacted", label: "Redacted", text: "The secret was taken out", icon: "done", tag: "tag-done" },
  { key: "logged", label: "Logged", text: "The secret went through", icon: "medium", tag: "tag-medium" },
  { key: "blocked", label: "Blocked", text: "The message was stopped", icon: "blocked", tag: "tag-blocked" },
];

const eventsOf = (d: McpDeviceActivity) => d.events_7d.logged + d.events_7d.redacted + d.events_7d.blocked;

/** What the local MCP proxies saw on every device, then one device in detail. */
export function ActivityView({ orgId }: { orgId: string }) {
  const load = useLoad(useCallback((signal: AbortSignal) => listMcpActivity(orgId, signal), [orgId]));
  const [picked, setPicked] = useState<string | null>(null);
  const [all, setAll] = useState(false);

  const devices = load.data ? [...load.data].sort((a, b) => eventsOf(b) - eventsOf(a) || a.name.localeCompare(b.name)) : null;
  const current = devices?.find((d) => d.device_id === picked) ?? devices?.[0] ?? null;

  return (
    <div className="stack">
      <div className="page-header">
        <h1>AI activity</h1>
      </div>
      <p className="lead">Secrets seen between your AI tools and their MCP servers.</p>
      {devices === null ? (
        <LoadState what="the AI activity" error={load.error} onRetry={load.reload} />
      ) : current === null ? (
        <p className="card">No device is enrolled yet. Add one on the Devices page.</p>
      ) : (
        <>
          <section className="card" aria-labelledby="did-h">
            <h2 id="did-h">Messages with a secret in them, last 7 days</h2>
            <p className="muted small">Messages without a secret aren&apos;t recorded, so they aren&apos;t counted here.</p>
            <div className="cards">
              {ACTIONS.map((a) => (
                <div key={a.key} className="filter">
                  <strong className="stat">{devices.reduce((n, d) => n + d.events_7d[a.key], 0)}</strong>
                  <span>
                    <span className={`tag ${a.tag}`}>
                      <Icon name={a.icon} size={16} />
                      {a.label}
                    </span>
                    <span className="muted small reach-how">{a.text}</span>
                  </span>
                </div>
              ))}
            </div>
          </section>
          <div className="table-wrap">
            <table className="table">
              <caption className="visually-hidden">Devices and what the proxy did in the last 7 days</caption>
              <thead>
                <tr>
                  <th scope="col">Device</th>
                  <th scope="col">Servers checked</th>
                  <th scope="col">Logged</th>
                  <th scope="col">Redacted</th>
                  <th scope="col">Blocked</th>
                  <th scope="col">Last event</th>
                  <th scope="col">
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {(all ? devices : devices.slice(0, FIRST)).map((d) => (
                  <tr key={d.device_id}>
                    <th scope="row">{d.name}</th>
                    <td>{d.wrapped_servers || "None yet"}</td>
                    <td>{d.events_7d.logged}</td>
                    <td>{d.events_7d.redacted}</td>
                    <td>{d.events_7d.blocked}</td>
                    <td title={formatDateTime(d.last_event_at)}>
                      {d.last_event_at ? formatRelative(d.last_event_at) : "none on record"}
                    </td>
                    <td className="actions">
                      <button
                        type="button"
                        className="button button-small"
                        aria-pressed={d.device_id === current.device_id}
                        aria-label={`Show ${d.name}`}
                        onClick={() => setPicked(d.device_id)}
                      >
                        {d.device_id === current.device_id ? "Shown below" : "Show"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!all && devices.length > FIRST && (
            <p>
              <button type="button" className="button button-small" onClick={() => setAll(true)}>
                Show all {devices.length} devices
              </button>
            </p>
          )}
          <McpActivitySection
            key={current.device_id}
            orgId={orgId}
            deviceId={current.device_id}
            tools={[]}
            refreshKey=""
            heading={`In detail: ${current.name}`}
          />
        </>
      )}
    </div>
  );
}
