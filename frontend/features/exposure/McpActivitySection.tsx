"use client";

import { useEffect, useState } from "react";

import { CopyButton } from "@/components/CopyButton";
import { ApiError, getDeviceMcpActivity } from "@/lib/api";
import {
  BUILT_IN_SERVER,
  isMcpActivity,
  mcpActionLabel,
  mcpDirectionLabel,
  mcpInstallCommand,
  ruleName,
  toolName,
  uniqueKeys,
} from "@/lib/exposure";
import { formatDateTime, formatRelative } from "@/lib/format";
import type { ExposureTool, McpActivity, McpEvent, McpServerActivity } from "@/lib/types";

import { EgressBadge } from "./badges";

const KNOWN_TOOLS = ["claude-desktop", "cursor", "claude-code"];

type State = { key: string; data: McpActivity } | { key: string; error: "missing" | "failed" };

function Time({ iso }: { iso: string | null }) {
  if (!iso) return <>none on record</>; // old events are deleted, so never say "never"
  if (Number.isNaN(new Date(iso).getTime())) return <>—</>;
  return (
    <time dateTime={iso} title={formatDateTime(iso)}>
      {formatRelative(iso)}
    </time>
  );
}

const ACTION_CLASS: Record<string, string> = {
  logged: "badge badge-warn",
  redacted: "badge badge-ok",
  blocked: "badge badge-ok",
};

function ActionBadge({ action }: { action: string }) {
  return <span className={ACTION_CLASS[action] ?? "badge"}>{mcpActionLabel(action)}</span>;
}

/** The tools to offer the install command for: those with MCP servers, else every tool found. */
export function installToolIds(tools: ExposureTool[], activity: McpActivity | null): string[] {
  const ids = new Set<string>();
  for (const t of tools) if (t.servers.some((s) => s.name !== BUILT_IN_SERVER)) ids.add(t.tool_id);
  for (const s of activity?.servers ?? []) ids.add(s.tool_id);
  if (ids.size === 0) for (const t of tools) ids.add(t.tool_id);
  return ids.size > 0 ? [...ids] : KNOWN_TOOLS;
}

/** Servers from the 7-day list, plus wrapped servers that had no events (none listed). */
function serverRows(data: McpActivity): McpServerActivity[] {
  const rows = [...data.servers];
  for (const w of data.wrapped_servers) {
    if (!rows.some((r) => r.tool_id === w.tool_id && r.server_name === w.server_name)) {
      rows.push({
        accessor_id: null,
        tool_id: w.tool_id,
        server_name: w.server_name,
        can_send_out: false,
        wrapped: true,
        events_7d: { logged: 0, redacted: 0, blocked: 0 },
        last_event_at: null,
      });
    }
  }
  return rows;
}

/**
 * "AI activity": what DataShield's local MCP proxy saw between the AI tools and their MCP
 * servers. Only rule IDs, counts and names come from the API, never an argument or result text.
 * Loaded on its own; a backend without the proxy (404) shows nothing.
 */
export function McpActivitySection({
  orgId,
  deviceId,
  tools,
  refreshKey,
  heading = "AI activity",
}: {
  orgId: string;
  deviceId: string;
  tools: ExposureTool[];
  refreshKey: string;
  heading?: string;
}) {
  const [state, setState] = useState<State | null>(null);
  const key = `${orgId}|${deviceId}|${refreshKey}`;

  useEffect(() => {
    const controller = new AbortController();
    getDeviceMcpActivity(orgId, deviceId, controller.signal)
      .then((data) => {
        if (controller.signal.aborted) return; // a newer request replaced this one
        setState(isMcpActivity(data) ? { key, data } : { key, error: "failed" });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        setState({ key, error: err instanceof ApiError && err.status === 404 ? "missing" : "failed" });
      });
    return () => controller.abort();
  }, [orgId, deviceId, key]);

  const current = state?.key === key ? state : null;
  if (current && "error" in current && current.error === "missing") return null;

  let body;
  if (!current) {
    body = <p className="muted small">Loading…</p>;
  } else if ("error" in current) {
    body = <p className="muted small">Couldn&apos;t load the AI activity.</p>;
  } else {
    body = <ActivityBody data={current.data} tools={tools} />;
  }

  return (
    <section aria-labelledby="ai-activity-heading" className="section">
      <h2 id="ai-activity-heading">{heading}</h2>
      <p className="muted small">
        DataShield&apos;s MCP proxy checks what AI tools send to their local MCP servers and what comes back. It
        records which kinds of secrets it found and what it did, never the text itself.
      </p>
      {body}
    </section>
  );
}

function ActivityBody({ data, tools }: { data: McpActivity; tools: ExposureTool[] }) {
  const rows = serverRows(data);
  const anyWrapped = data.wrapped_servers.length > 0 || rows.some((r) => r.wrapped);
  return (
    <>
      {!anyWrapped && <InstallHint toolIds={installToolIds(tools, data)} tools={tools} />}
      {rows.length > 0 && <ServerTable rows={rows} tools={tools} />}
      <RecentEvents events={data.recent} tools={tools} anyWrapped={anyWrapped} />
    </>
  );
}

function InstallHint({ toolIds, tools }: { toolIds: string[]; tools: ExposureTool[] }) {
  return (
    <div className="panel">
      <p>
        No MCP server on this device runs through DataShield&apos;s proxy yet, so secrets sent to them aren&apos;t
        checked. On the Mac, run this in Terminal for each AI tool (it keeps a backup of the tool&apos;s settings and
        skips remote servers), then restart the tool:
      </p>
      <ul className="plain-list">
        {toolIds.map((id) => {
          const command = mcpInstallCommand(id);
          return (
            <li key={id} className="field-row mcp-install">
              <span className="field-label">{toolName(id, tools)}</span>
              <code className="code-block" data-testid={`mcp-install-${id}`}>
                {command}
              </code>
              <CopyButton value={command} label={`Copy the command for ${toolName(id, tools)}`} />
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function ServerTable({ rows, tools }: { rows: McpServerActivity[]; tools: ExposureTool[] }) {
  const keys = uniqueKeys(rows, (r) => `${r.tool_id}/${r.server_name}`);
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">MCP servers and what the proxy did in the last 7 days</caption>
        <thead>
          <tr>
            <th scope="col">Server</th>
            <th scope="col">Proxy</th>
            <th scope="col">Logged (7 days)</th>
            <th scope="col">Redacted (7 days)</th>
            <th scope="col">Blocked (7 days)</th>
            <th scope="col">Last event</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={keys[i]}>
              <th scope="row">
                {toolName(r.tool_id, tools)} · {r.server_name}
                {r.can_send_out && (
                  <>
                    {" "}
                    <EgressBadge />
                  </>
                )}
              </th>
              <td>
                {r.wrapped ? (
                  <span className="badge badge-ok">Checked by DataShield</span>
                ) : (
                  <span className="badge badge-warn">Not wrapped</span>
                )}
              </td>
              <td>{r.events_7d.logged}</td>
              <td>{r.events_7d.redacted}</td>
              <td>{r.events_7d.blocked}</td>
              <td>
                <Time iso={r.last_event_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** "AWS access key ID ×2, GitHub token": rule names and counts only. */
function ruleSummary(event: McpEvent): string {
  if (event.rules.length === 0) return event.action === "too_large" ? "Not checked (over 16 MB)" : "—";
  return event.rules.map((r) => (r.count > 1 ? `${ruleName(r.rule_id)} ×${r.count}` : ruleName(r.rule_id))).join(", ");
}

function RecentEvents({ events, tools, anyWrapped }: { events: McpEvent[]; tools: ExposureTool[]; anyWrapped: boolean }) {
  if (events.length === 0) {
    return anyWrapped ? <p className="muted">No secrets on record in MCP traffic.</p> : null;
  }
  const keys = uniqueKeys(events, (e) => e.id);
  return (
    <>
      <h3>Recent events</h3>
      <div className="table-wrap">
        <table className="table">
          <caption className="visually-hidden">Recent MCP proxy events</caption>
          <thead>
            <tr>
              <th scope="col">When</th>
              <th scope="col">AI tool</th>
              <th scope="col">Server</th>
              <th scope="col">MCP tool</th>
              <th scope="col">Found</th>
              <th scope="col">What DataShield did</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e, i) => (
              <tr key={keys[i]}>
                <td>
                  <Time iso={e.at} />
                </td>
                <td>{toolName(e.tool_id, tools)}</td>
                <td>{e.server_name}</td>
                <td>{e.tool_name ? <code>{e.tool_name}</code> : "—"}</td>
                <td className="wrap">
                  {ruleSummary(e)}
                  <div className="muted small">{mcpDirectionLabel(e.direction)}</div>
                </td>
                <td>
                  <ActionBadge action={e.action} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
