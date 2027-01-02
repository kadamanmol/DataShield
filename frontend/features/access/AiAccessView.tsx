"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useCallback, useMemo, useState } from "react";

import { Icon, type IconName } from "@/components/Icon";
import { LoadState } from "@/components/LoadState";
import { OrbStage } from "@/components/OrbStage";
import type { FixTarget } from "@/features/fixes/FixPanel";
import { useFixPanel } from "@/features/fixes/useFixPanel";
import { useLoad } from "@/hooks/useLoad";
import { getOverview, getToolReach } from "@/lib/api";
import { deviceExposureHref, lineLabel, pluralize, ruleName, serverLabel, severityLabel } from "@/lib/exposure";
import { SECRET_FALLBACK_FIX, remediationStateLabel } from "@/lib/fixes";
import { type Box, type Link as StringLink, fromOrb, link, side } from "@/lib/orb";
import { fixOfFile, fixOfFolder, pathInFolder, shortPath, splitEnd } from "@/lib/reach";
import type { OrgTool, ReachFile, ReachFolder } from "@/lib/types";

const FOLDERS = 4; // per page of the map
const FILES = 3; // per folder on the map; the rest are in the folder's details
const TOOLS = 7;

type Mark = { icon: IconName; tag: string; label: string };
const CALM: Mark = { icon: "done", tag: "tag-done", label: "No open findings" };

/** The mark of a folder or file: its fix's state once someone worked on it, else its severity. */
function markOf(severity: string | null, state: string | null): Mark {
  if (severity === null) return CALM;
  if (state === "fixed_pending_verify") return { icon: "waiting", tag: "tag-waiting", label: remediationStateLabel(state) };
  const s = severity === "high" || severity === "medium" ? severity : "low";
  return { icon: s, tag: `tag-${s}`, label: severityLabel(severity) };
}

/** What each AI tool can reach on every device: pick a tool, then a folder or file. */
export function AiAccessView({ orgId, orgName }: { orgId: string; orgName: string }) {
  const asked = useSearchParams()?.get("tool") ?? null;
  const load = useLoad(useCallback((signal: AbortSignal) => getOverview(orgId, signal), [orgId]));
  const [picked, setPicked] = useState<string | null>(asked);
  const [onlyRisks, setOnlyRisks] = useState(false);
  const [toolPage, setToolPage] = useState(0);
  const o = load.data;
  const tool = o?.tools.find((t) => t.tool_id === picked) ?? o?.tools[0] ?? null;

  return (
    <div className="stack">
      <div className="page-header">
        <h1>AI access</h1>
        {tool && (
          <div role="group" aria-label="Filter the map" className="pills">
            <button type="button" className="pill" aria-pressed={!onlyRisks} onClick={() => setOnlyRisks(false)}>
              Everything
            </button>
            <button type="button" className="pill" aria-pressed={onlyRisks} onClick={() => setOnlyRisks(true)}>
              Only with findings
            </button>
          </div>
        )}
      </div>
      {o === null ? (
        <LoadState what="your AI tools" error={load.error} onRetry={load.reload} />
      ) : tool === null ? (
        <p className="card">No AI tools found yet. They show up here once a scan finds one.</p>
      ) : (
        <ToolMap
          key={`${tool.tool_id}|${onlyRisks}`}
          orgId={orgId}
          orgName={orgName}
          openRisks={o.open_risks.high + o.open_risks.medium + o.open_risks.low}
          tools={o.tools}
          toolPage={toolPage}
          onToolPage={setToolPage}
          tool={tool}
          onTool={setPicked}
          onlyRisks={onlyRisks}
        />
      )}
    </div>
  );
}

function ToolMap({
  orgId,
  orgName,
  openRisks,
  tools,
  toolPage,
  onToolPage,
  tool,
  onTool,
  onlyRisks,
}: {
  orgId: string;
  orgName: string;
  openRisks: number;
  tools: OrgTool[];
  toolPage: number;
  onToolPage: (page: number) => void;
  tool: OrgTool;
  onTool: (toolId: string) => void;
  onlyRisks: boolean;
}) {
  const [offset, setOffset] = useState(0);
  const [node, setNode] = useState<string | null>(null);
  const reach = useLoad(
    useCallback(
      (signal: AbortSignal) => getToolReach(orgId, tool.tool_id, { onlyRisks, limit: FOLDERS, offset }, signal),
      [orgId, tool.tool_id, onlyRisks, offset],
    ),
  );
  const { openFix, stateOf, panel } = useFixPanel(orgId);

  const folders = useMemo(() => reach.data?.folders ?? [], [reach.data]);
  const total = reach.data?.folders_total ?? 0;
  const ids = folders.flatMap((f) => [f.asset_id, ...f.files.slice(0, FILES).map((x) => x.asset_id)]);
  const first = folders[0]?.files[0]?.asset_id ?? folders[0]?.asset_id ?? null;
  const selected = node !== null && ids.includes(node) ? node : first;
  const folder = folders.find((f) => f.asset_id === selected || f.files.some((x) => x.asset_id === selected)) ?? null;
  const file = folder?.files.find((x) => x.asset_id === selected) ?? null;

  const connect = useCallback(
    (nodes: Record<string, Box>, radius: number): StringLink[] => {
      const out: StringLink[] = [];
      if (!nodes.orb || nodes.orb.w < 100) return out; // on a phone the list hangs off a plain rail
      Object.keys(nodes)
        .filter((k) => k.startsWith("tool:"))
        .forEach((k, i) => {
          const box = nodes[k];
          const on = k === `tool:${tool.tool_id}`;
          const end = side(box, "l", 3);
          out.push(
            link(fromOrb(nodes.orb, end, radius), end, {
              alpha: on ? 1 : 0.6, width: on ? 1.5 : 1.1, fade: true, seed: i * 1.7 + 0.5, dot: on ? 9 : 7,
            }),
          );
          if (!on) return;
          // Each string leaves from its own point on the block, in row order, so none overlap.
          const rows = Object.keys(nodes).filter((n) => n.startsWith("at:"));
          const gap = Math.min(7, (box.h - 16) / Math.max(1, rows.length - 1));
          rows.forEach((n, j) => {
            const start = side(box, "r", 1);
            start.y += (j - (rows.length - 1) / 2) * gap;
            const chosen = n === `at:${selected}`;
            out.push(
              link(start, side(nodes[n], "l", 1), {
                amp: 2.2, alpha: chosen ? 1 : 0.62, width: chosen ? 1.7 : 1.05, seed: 0.3 + j * 0.06, grow: true, dot: chosen ? 10 : 7,
              }),
            );
          });
        });
      return out;
    },
    [tool.tool_id, selected],
  );

  const pages = Math.ceil(tools.length / TOOLS);
  const shownTools = tools.slice((toolPage % pages) * TOOLS, (toolPage % pages) * TOOLS + TOOLS);

  return (
    <div className="ai-grid">
      <OrbStage connect={connect} version={`${tool.tool_id}|${offset}`} className="ai-map" label="Map of what each AI tool can reach">
        <div className="ai-orb">
          <div className="ai-total">
            <strong>{openRisks}</strong> open risks
          </div>
          <div data-node="orb" className="orb-box" />
          <div className="ai-orb-name">{orgName}</div>
        </div>
        <div className={`ai-tools${shownTools.length > 3 ? " many" : ""}`} role="group" aria-label="AI tools">
          {shownTools.map((t) => {
            const on = t.tool_id === tool.tool_id;
            const facts = `${pluralize(t.devices, "device")}, ${pluralize(t.open_risks, "open risk")}`;
            return (
              <button
                key={t.tool_id}
                type="button"
                className="ai-tool"
                data-node={`tool:${t.tool_id}`}
                aria-pressed={on}
                aria-label={`${t.name}, ${facts}`}
                onClick={() => onTool(t.tool_id)}
              >
                {t.name}
                {on && <span>{facts}</span>}
              </button>
            );
          })}
          {pages > 1 && (
            <button type="button" className="button button-small" onClick={() => onToolPage(toolPage + 1)}>
              Other tools ({tools.length - shownTools.length})
            </button>
          )}
        </div>
        <div className="ai-fan">
          {reach.data === null ? (
            <LoadState what="its folders" error={reach.error} onRetry={reach.reload} />
          ) : folders.length === 0 ? (
            <p className="card">
              {onlyRisks
                ? "Nothing here. Press Everything to see the folders this tool can reach."
                : `The last scans found ${tool.name} but no folders it can reach.`}
            </p>
          ) : (
            <ul aria-label={`Folders ${tool.name} can reach`}>
              {folders.map((f) => (
                <FolderNode key={f.asset_id} folder={f} selected={selected} stateOf={stateOf} onPick={setNode} />
              ))}
            </ul>
          )}
          {total > FOLDERS && (
            <div className="spread small">
              <span>
                Folders {offset + 1} to {Math.min(offset + FOLDERS, total)} of {total}, highest risk first
              </span>
              <span>
                <button type="button" className="button button-small" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - FOLDERS))}>
                  Previous
                </button>{" "}
                <button type="button" className="button button-small" disabled={offset + FOLDERS >= total} onClick={() => setOffset(offset + FOLDERS)}>
                  Next
                </button>
              </span>
            </div>
          )}
        </div>
      </OrbStage>
      <section className="card ai-detail" aria-label="Details" aria-live="polite">
        {folder ? (
          <Details orgId={orgId} tool={tool} folder={folder} file={file} stateOf={stateOf} onFix={openFix} />
        ) : (
          <p className="muted">{reach.loading ? "Loading…" : "Pick a folder or file to see what was found in it."}</p>
        )}
      </section>
      {panel}
    </div>
  );
}

type StateOf = (findingId: string, fromApi: string | null | undefined) => string | null;

function fixState(fix: { id: string; state: string | null } | null, stateOf: StateOf): string | null {
  return fix ? stateOf(fix.id, fix.state) : null;
}

function Name({ text, tail }: { text: string; tail: number }) {
  const [start, end] = splitEnd(text, tail);
  return (
    <span className="ends">
      <span>{start}</span>
      <span>{end}</span>
    </span>
  );
}

function FolderNode({
  folder: f,
  selected,
  stateOf,
  onPick,
}: {
  folder: ReachFolder;
  selected: string | null;
  stateOf: StateOf;
  onPick: (id: string) => void;
}) {
  const mark = markOf(f.severity, fixState(fixOfFolder(f), stateOf));
  const access = f.write ? "Can change" : "Read-only";
  return (
    <li>
      <button
        type="button"
        className="node node-folder"
        data-node={`at:${f.asset_id}`}
        title={`${f.path} on ${f.device_name}`}
        aria-pressed={selected === f.asset_id}
        aria-label={`Folder ${f.path} on ${f.device_name}, ${access}, ${mark.label}`}
        onClick={() => onPick(f.asset_id)}
      >
        <Name text={shortPath(f.path)} tail={9} />
        <span className="node-side">{f.device_name}</span>
        <span className={`tag ${mark.tag}`}>
          <Icon name={mark.icon} size={15} />
        </span>
      </button>
      {f.files.length > 0 && (
        <ul>
          {f.files.slice(0, FILES).map((x) => {
            const m = markOf(x.severity, fixState(fixOfFile(x), stateOf));
            return (
              <li key={x.asset_id}>
                <button
                  type="button"
                  className="node"
                  data-node={`at:${x.asset_id}`}
                  title={x.path}
                  aria-pressed={selected === x.asset_id}
                  aria-label={`File ${x.path} on ${f.device_name}, ${m.label}`}
                  onClick={() => onPick(x.asset_id)}
                >
                  <Name text={pathInFolder(x.path, f.path)} tail={14} />
                  <span className={`tag ${m.tag}`}>
                    <Icon name={m.icon} size={15} />
                  </span>
                </button>
              </li>
            );
          })}
          {f.files_total > FILES && <li className="muted small">and {pluralize(f.files_total - FILES, "more file")}</li>}
        </ul>
      )}
    </li>
  );
}

function Details({
  orgId,
  tool,
  folder: f,
  file,
  stateOf,
  onFix,
}: {
  orgId: string;
  tool: OrgTool;
  folder: ReachFolder;
  file: ReachFile | null;
  stateOf: StateOf;
  onFix: (target: FixTarget) => void;
}) {
  const fix = file ? fixOfFile(file) : fixOfFolder(f);
  const mark = markOf(file ? file.severity : f.severity, fixState(fix, stateOf));
  const path = file ? file.path : f.path;
  return (
    <>
      <div>
        <span className={`tag ${mark.tag}`}>
          <Icon name={mark.icon} size={17} />
          {mark.label}
        </span>
        <h2>{file ? pathInFolder(file.path, f.path) : shortPath(f.path)}</h2>
        <p className="small">{fix ? fix.title : f.files_total > 0 ? "This folder holds files with findings" : `Reached by ${tool.name}`}</p>
      </div>
      <dl className="tiles">
        <div>
          <dt>{tool.name}</dt>
          <dd>{f.write ? "Can change files" : "Read-only"}</dd>
        </div>
        <div>
          <dt>Device</dt>
          <dd>
            <Link href={deviceExposureHref(orgId, f.device_id)}>{f.device_name}</Link>
          </dd>
        </div>
        <div>
          <dt>Can send data out</dt>
          <dd>{f.egress ? "Yes" : "No"}</dd>
        </div>
        <div>
          <dt>Through</dt>
          <dd>{f.servers.map(serverLabel).join(", ")}</dd>
        </div>
      </dl>
      {file ? (
        <div>
          <h3>Found in this file</h3>
          <ul className="row-list small">
            {file.secrets.map((s) => {
              const line = lineLabel({ rule_id: s.rule_id, path: file.path, line: s.line });
              return (
                <li key={s.finding_id} className="spread">
                  <span>{ruleName(s.rule_id)}</span>
                  <span className="muted">{/^\d+$/.test(line) ? `line ${line}` : line}</span>
                </li>
              );
            })}
          </ul>
          <p className="muted small">Secret values stay on the device.</p>
        </div>
      ) : f.files.length > 0 ? (
        <div>
          <h3>Files with findings</h3>
          <ul className="row-list small">
            {f.files.map((x) => (
              <li key={x.asset_id} className="spread">
                <span className="path">{pathInFolder(x.path, f.path)}</span>
                <span className="muted">{pluralize(x.secrets.length, "secret")}</span>
              </li>
            ))}
            {f.files_total > f.files.length && <li className="muted">and {pluralize(f.files_total - f.files.length, "more file")}</li>}
          </ul>
        </div>
      ) : (
        <p className="small">No open findings in this folder.</p>
      )}
      {fix && (
        <button
          type="button"
          className="button button-primary"
          aria-haspopup="dialog"
          onClick={() =>
            onFix({ findingId: fix.id, title: fix.title, where: path, fallbackFix: [SECRET_FALLBACK_FIX], source: "device" })
          }
        >
          See how to fix it
        </button>
      )}
    </>
  );
}
