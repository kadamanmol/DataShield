# Device MCP events upload, version 1

`POST /v1/devices/mcp-events`, sent by the DataShield device agent (`datashield-agent mcp
upload`, and after every scan upload). It reports what the local MCP proxy saw: which server
and MCP tool a `tools/call` went to, which secret rules matched how often, and what the proxy
did. **No argument or result text, and no secret value, ever leaves the device.** The binding
interface is [wave-2-contract.md](../product/features/wave-2-contract.md), track 3; this page
adds the server's exact limits.

Server code: `backend/app/devices/mcp_events_router.py`, `mcp_events_schemas.py`,
`mcp_events_service.py`, rules `backend/app/rules/ai_mcp.py` and `ai_mcp_engine.py`.
Migrations: `0007_mcp_events.py`, `0011_mcp_events_retention.py`.

## Authentication and limits

Exactly as the findings upload ([device-findings-v1.md](device-findings-v1.md)): a fresh
Ed25519 device token per request (each `jti` works once), tenant from the credential only,
body at most 2 MiB (413), at most 30 uploads per device per minute (429), strict JSON (422,
input never echoed back).

## Request

```json
{
  "schema_version": 1,
  "device_time": "<RFC 3339 with offset>",
  "wrapped_servers": [{"tool_id": "claude-desktop", "server_name": "fetch"}],
  "events": [{
    "id": "<UUID from the agent>",
    "at": "<RFC 3339 with offset>",
    "tool_id": "claude-desktop",
    "server_name": "fetch",
    "direction": "to_server",
    "method": "tools/call",
    "tool_name": "fetch",
    "action": "logged",
    "rules": [{"rule_id": "aws-access-key-id", "severity": "high", "count": 1}]
  }]
}
```

Unknown keys anywhere are refused (422), so nothing outside this schema is ever stored.

| Field | Rule |
|---|---|
| `events` | at most 1,000 per batch; may be empty |
| `wrapped_servers` | at most 1,000; the latest batch decides every server's `wrapped` flag |
| `id` | UUID; a resent id is ignored (also within one batch) while the event is kept, see [Retention](#retention) |
| `at` | RFC 3339 with offset; a time ahead of the server's clock is stored as the upload time |
| `tool_id` | `^[a-z0-9][a-z0-9-]{0,63}$` (same as the findings upload) |
| `server_name` | 1 to 100 characters, no control characters (same as the findings upload) |
| `direction` | `to_server` or `from_server` |
| `method` | `^([a-z][A-Za-z0-9_/]{0,63})?$`, e.g. `tools/call`; empty when unknown |
| `tool_name` | `^[A-Za-z0-9_.-]{0,128}$` (the MCP spec's characters); empty when unknown. **The agent must send `""` for any other name**, or the whole batch is refused |
| `action` | `logged`, `redacted`, `blocked` (only with `to_server`) or `too_large` |
| `rules` | at most 50; at least one unless `too_large`; a repeated `rule_id` is merged |
| `rule_id` | `^[a-z0-9][a-z0-9-]{0,63}$` |
| `severity` | `high`, `medium` or `low` |
| `count` | integer 1 to 1,000,000 |

Response: `200 {"accepted": n}`, n = events newly stored.

Servers are matched to the scan's MCP servers by (tool id, server name), exactly as the
findings upload names them. An event for a server no scan has reported is stored without an
accessor and raises no risk until a scan reports the server.

A findings upload may also report `"wrapped": true|false` on a server (optional); it sets the
same flag.

## Risks

| Rule | From | Severity |
|---|---|---|
| AI-005 Secret sent to an AI tool that can send data out | `to_server`, action `logged`/`redacted`, server with `can_send_out` | the secret rule's (worst seen) |
| AI-006 Secret blocked before reaching an AI tool | `to_server`, action `blocked`, any known server | low |

One risk per (server, secret rule) and rule, in the device exposure response's `risks` with
`subject.kind = "server"`, `subject.path = "<tool id>/<server name>"` and evidence
`{tool_id, server, secret_rule_id, secret_severity, events, matches, by_action,
first_event_at, last_event_at, tool_name, action, tool_names, window_days}` over the last 30
days. A risk with no such event for 30 days is resolved at the next events or findings upload,
and reopens when one comes back.

## Retention

Events are deleted `MCP_EVENTS_RETENTION_DAYS` (default 180, at least 45, 0 = keep for ever)
after the server received them. Agents need not do anything:

- An event of any age is accepted, also one that waited a long time on an offline device; it is
  kept for the full time from its upload.
- An event resent after it was deleted is stored again under its own `at`. That is older than
  the 30-day and 7-day windows, so no risk or count changes, and it is deleted again later. The
  one exception is an `at` that was ahead of the server's clock: it is stored as the new upload
  time, like any first upload. An agent resends only what the server never confirmed.

## Read API

- `GET /v1/organizations/{org}/devices/{device_id}/mcp-activity` ->
  `{wrapped_servers: [{accessor_id, tool_id, server_name}], servers: [{accessor_id, tool_id,
  server_name, can_send_out, wrapped, events_7d: {logged, redacted, blocked},
  last_event_at}], recent: [{id, at, tool_id, server_name, accessor_id, direction, method,
  tool_name, action, rules: [{rule_id, severity, count}]}]}` (recent: 50 newest first;
  servers: the current scan's servers plus wrapped ones and any with events, including ones
  no scan reported, with `accessor_id: null`).
- `GET /v1/organizations/{org}/mcp-activity` -> a list, one row per device:
  `{device_id, name, platform, wrapped_servers, events_7d: {logged, redacted, blocked},
  last_event_at}`, most logged + redacted events first.

`last_event_at` and `recent` cover the events still kept: `last_event_at` is `null` when none
is, and a server known only from deleted events is no longer listed.
