# Wave 2 build contract: cloud operations, effective access, local MCP proxy

Status: building (January 2027). Three tracks are built at the same time by separate agents.
This file fixes every interface between them, so the parts connect. Where it differs from an
earlier spec, this file wins. Earlier contract: [aws-scanner-v1.md](aws-scanner-v1.md).

How the tracks connect:

```
  AWS scanner (C1) --inventory v2--> effective access engine (E1) --reach rows--> ingest (C2)
        |                                   cloud rules v2 (E1) --findings------> ingest (C2)
        v                                                                          |
  scheduler + history (C2) ------------------------------------------------> API --+--> dashboard (D1)
                                                                                   |
  Mac agent MCP proxy (P1) --events (no values)--> events API + AI-005 rule (P2) --+
        uses the agent's secret rules; events name the same tool_id/server_name
        as discovery, so they land on the same accessors as the reach map
```

Branches (all from develop): `claude/w2-cloud-collectors` (C1), `claude/w2-access-engine`
(E1), `claude/w2-cloud-backend` (C2), `claude/w2-mcp-proxy-agent` (P1),
`claude/w2-mcp-proxy-backend` (P2), `claude/w2-dashboard` (D1).

Migration numbers are fixed: **0006_cloud_operations** (C2, down_revision = the current head
0005) and **0007_mcp_events** (P2, down_revision = 0006). P2 must write its migration with
down_revision "0006" even though 0006 is not on its branch; its DB tests run after merge.

---

## Track 1: cloud operations (C1 collectors, C2 backend)

### Inventory schema_version 2 (C1 produces, E1 and C2 consume)

Version 2 is version 1 plus these fields. Every v1 field keeps its meaning. `reach` is no
longer produced by the scanner (the engine computes it); v1 inventories still ingest.

```json
{
  "schema_version": 2,
  "regions": ["ap-south-1", "us-east-1"],
  "buckets": [{ "...v1 fields...": "",
    "policy": {"Version": "2012-10-17", "Statement": []},
    "kms_key_arn": "arn:aws:kms:ap-south-1:123456789012:key/...."}],
  "users": [{ "...v1 fields...": "", "permissions_boundary_arn": null }],
  "roles": [{ "...v1 fields...": "", "permissions_boundary_arn": "arn:aws:iam::...:policy/pb" }],
  "policies": { "arn:...:policy/pb": {"name": "pb", "aws_managed": false, "document": {}} },
  "organization": null,
  "rds_instances": [{
    "id": "db1", "arn": "arn:aws:rds:ap-south-1:123456789012:db:db1", "region": "ap-south-1",
    "engine": "postgres", "publicly_accessible": false, "storage_encrypted": true,
    "kms_key_arn": null, "backup_retention_days": 7, "deletion_protection": false,
    "iam_auth_enabled": false, "tags": {}, "errors": []}],
  "kms_keys": [{
    "arn": "...", "id": "...", "region": "...", "manager": "CUSTOMER", "state": "Enabled",
    "rotation_enabled": true, "aliases": ["alias/app"], "policy": {"Statement": []},
    "errors": []}],
  "trails": [{
    "name": "main", "arn": "...", "home_region": "us-east-1", "is_multi_region": true,
    "is_logging": true, "log_file_validation": true, "kms_key_arn": null,
    "s3_bucket_name": "trail-logs", "has_management_events": true}]
}
```

- `bucket.policy`: the bucket policy document, `null` when none exists, and absent key
  only if it could not be read (then listed in `errors`). Store it only in the inventory
  and asset attributes; it holds no secrets.
- `kms_keys`: customer-managed keys only (AWS-managed keys are listed with
  `manager: "AWS"` and `policy: null`, no rotation check).
- `organization`: `null` when the role cannot read AWS Organizations (the usual case). When
  it can (management account or delegated admin):
  `{"id": "o-...", "is_management_account": true, "scps": [{"id","name","document",
  "attached_to": ["r-...", "ou-...", "123456789012"]}], "account_path": ["r-...",
  "ou-...", "123456789012"]}` where account_path is the root, OUs and the account itself.
- `regions`: the regions scanned for regional services: the account's configured regions,
  or when empty, the opted-in regions from `ec2:DescribeRegions`.
- New permissions in policy_v1 become **policy_v2.json / role_v2.yaml** (keep v1 files):
  rds:DescribeDBInstances, kms:ListKeys, kms:DescribeKey, kms:GetKeyRotationStatus,
  kms:GetKeyPolicy, kms:ListAliases, cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus,
  cloudtrail:GetEventSelectors, ec2:DescribeRegions, organizations:DescribeOrganization,
  organizations:ListPolicies, organizations:DescribePolicy, organizations:ListTargetsForPolicy,
  organizations:ListParents, iam:GetUser, iam:GetRole (boundary). Templates module gets a
  `version` argument defaulting to 2.
- Synthetic account v2 (`synthetic-environment/aws/`): add an RDS instance that is public
  and unencrypted, a customer KMS key with rotation off and a key policy with
  `"Principal": "*"` and no condition, a single-region trail with validation off, a bucket
  policy granting another account read, a bucket policy with an explicit Deny on one user, a
  role with a permissions boundary that removes s3, a role assumable by a user (role chain),
  and an SSE-KMS bucket whose key policy does not allow the reading role. Answer sheet v2
  lists expected findings (all rules) and expected effective reach rows. Moto may not
  support Organizations SCP evaluation or some KMS calls; fill gaps with a patch function as
  in v1 and say so in the README.

### Cloud rules v2 (E1 writes, in `backend/app/rules/cloud_aws.py` and `cloud_aws_v2.json`)

Keep all v1 rules. Add:

| Rule | Fires when | Severity |
|---|---|---|
| AWS-RDS-001 Database reachable from the internet | publicly_accessible true | high |
| AWS-RDS-002 Database storage not encrypted | storage_encrypted false | medium |
| AWS-RDS-003 Database has no automatic backups | backup_retention_days == 0 | medium |
| AWS-KMS-001 Key rotation off | customer key, Enabled, rotation_enabled false | low |
| AWS-KMS-002 Key usable by anyone | key policy Allow with Principal `*`/`{"AWS":"*"}` and no condition | high |
| AWS-CT-001 No trail records all regions | no trail with is_multi_region and is_logging and has_management_events | high (account subject) |
| AWS-CT-002 Trail log validation off | a logging trail with log_file_validation false | low |
| AWS-ACCESS-001 Bucket readable by anyone | effective reach has principal `*` with read, allowed (not conditional) | high |
| AWS-ACCESS-002 Bucket readable by another AWS account | effective reach has an external account principal with read | medium |

AWS-ACCESS-001 replaces AWS-S3-001 for the same bucket (one finding, the stronger proof).
Null means unknown: never fire. `evaluate(inventory, *, now, reach=None)`: when `reach` is
given (from the engine), the ACCESS rules use it; otherwise they are skipped.

### Effective access engine (E1, pure, `backend/app/cloud/access/`)

`effective_reach(inventory: dict) -> list[ReachRow]` and `ReachRow.to_dict()`:

```json
{"principal_arn": "arn:aws:iam::123456789012:role/app",
 "principal_kind": "user|role|anyone|external_account|aws_service",
 "bucket_arn": "arn:aws:s3:::acme-data",
 "can_read": true, "can_write": false,
 "decision": "allowed|conditional",
 "via": ["identity_policy", "bucket_policy", "assumed_role:arn:aws:iam::...:role/x"],
 "policy_keys": ["role/app/read"],
 "limits": {"boundary": "checked|none|unknown", "scp": "checked|not_available",
            "kms": "checked|not_needed|unknown", "bucket_policy_deny": "checked"},
 "confidence": "effective|inferred"}
```

Evaluation for S3 read (`s3:GetObject`) and write (`s3:PutObject`), per principal and bucket:

1. An explicit Deny that matches (action, resource, principal) in the identity policies,
   the boundary, the bucket policy or an SCP on the account path denies. Deny statements with
   a Condition count as "may deny": the row becomes `conditional`.
2. Otherwise allowed if (identity policy allows, and the boundary, when present, also
   allows) or the bucket policy allows this principal (same account: either side is enough;
   cross-account and anyone: bucket policy only). Every SCP on the path must allow the
   action for identities in the account (SCPs never limit the bucket policy grant to
   external principals or service-linked roles).
3. SSE-KMS bucket with a customer key: read also needs `kms:Decrypt` on the key from the
   key policy or (when the key policy delegates to the account with `arn:aws:iam::<acct>:root`)
   the identity policy; if not granted the row is dropped for read; if the key policy is
   unknown, `limits.kms = "unknown"` and the row is `conditional`.
4. Role chains: a user or role that may `sts:AssumeRole` a role (identity policy allows
   it and the role's trust allows the principal or the account root) also reaches what that
   role reaches, with `via` recording each hop. Depth at most 3, no cycles.
5. Principals from bucket policies: `*` becomes principal_arn `*` (kind anyone); another
   account becomes `arn:aws:iam::<id>:root` (kind external_account); service principals
   kind aws_service (reported, never a finding).
6. Supported condition evaluation: none in v2. Any Condition on a deciding statement makes
   the row `conditional`. NotAction/NotResource/NotPrincipal are evaluated correctly.
7. `confidence` is `effective` when decision is allowed and no limit is `unknown`,
   otherwise `inferred`. `limits.scp = "not_available"` when `organization` is null.

Wildcards: `*` and `?` in actions (case-insensitive) and resources (case-sensitive).
Bucket resource match: `arn:aws:s3:::bucket` for ListBucket, `arn:aws:s3:::bucket/*` for
object actions; a resource `*` matches both. Keep v1's `reach.py` for schema_version 1.

### Backend (C2)

- Migration 0006_cloud_operations: `cloud_accounts.scan_schedule` ('off','daily','weekly',
  default 'daily'), `cloud_accounts.next_scan_at`; `scan_jobs.trigger` ('manual','schedule'),
  `scan_jobs.diff` jsonb `{new_findings, resolved_findings, new_assets, missing_assets}`;
  asset types `rds_instance`, `kms_key`, `cloudtrail_trail` (asset_type is a free string;
  add to any CHECK if one exists). Update test_migrations counts.
- Scheduler: inside the worker loop (and `python -m app.cloud.worker --schedule-once` for
  tests): verified, non-disabled accounts whose `next_scan_at <= now` and that have no
  queued/running job get a `schedule` job, and `next_scan_at` moves forward by the
  schedule. Setting a schedule sets `next_scan_at` to now + interval. Runs through a
  SECURITY DEFINER function like `claim_scan_job()` since the worker has no tenant context.
- Ingest v2: for schema_version 2 call `effective_reach(inventory)` and pass the rows to
  `evaluate(..., reach=rows)`; access edges from reach rows with
  `evidence_kind = 'aws_effective_access'`, confidence from the row, evidence = via, limits,
  decision, policy_keys. Principals `*` and external accounts become accessors of type
  `aws_anyone` and `aws_external_account` (external_key `*@<cloud_account_id>` and the root
  ARN). New assets for RDS, KMS keys and trails with attributes = scanner fields (key
  policy stored only as a summary: principals and whether it has conditions). v1 inventories
  keep using the v1 path. Diff written on the job.
- API (same org-scoped router): PATCH cloud account accepts `scan_schedule`; `ScanJobOut`
  adds `trigger` and `diff`; `CloudAccountOut` adds `scan_schedule`, `next_scan_at`,
  `policy_version` (1 or 2, from the verify coverage) and `setup` now returns v2 templates;
  inventory adds `databases`, `keys`, `trails` lists ({id, name, arn, region, attributes,
  open_findings}) and each bucket's `reachable_by` items add `via`, `decision`,
  `confidence`, `limits`, `principal_kind`. New `GET /cloud-accounts/{id}/access?bucket_arn=`
  returns the reach rows for one bucket.

---

## Track 3: local MCP proxy (P1 agent, P2 backend)

### What it does

The proxy sits between an AI tool (Claude Desktop, Cursor, Claude Code) and a local
stdio MCP server. It passes every JSON-RPC message through unchanged, except that it checks
`tools/call` requests (tool to server) and their results (server to tool) with the agent's
existing secret rules. Per policy it logs, redacts or blocks. It never stores or uploads
argument or result text, only rule IDs, counts and which server and tool.

### Agent (P1, Go, `data-plane/agent`)

- `internal/mcpproxy`: a stdio proxy. `datashield-agent mcp run --tool <tool_id> --server
  <name> -- <command> [args...]` starts the real server as a child, pumps stdin/stdout
  line-delimited JSON-RPC both ways (Content-Length framing is not used by stdio MCP),
  passes stderr through, forwards signals, exits with the child's code. Non-JSON lines and
  messages other than `tools/call` and its response pass through untouched. Max message
  size 16 MB; larger messages pass through unchecked and are logged as `too_large`.
- Checks use `internal/secrets` rules on the text of the params (requests) or the content
  text items (results). Policy from agent.json `"mcp_proxy": {"mode": "log"|"redact"|
  "block", "block_min_severity": "high"}`, default mode `log`.
  - log: forward unchanged, record an event.
  - redact: replace each matched value with `[REDACTED:<rule_id>]` before forwarding.
  - block: for a request to a server with egress that contains a finding at or above
    block_min_severity, do not forward; answer the tool with a JSON-RPC error
    `{"code": -32001, "message": "Blocked by DataShield: <rule titles> found in the
    request"}`; results are never blocked, only redacted or logged.
  The proxy must add no more than 5 ms per message for messages under 64 KB (benchmark test).
- Events go to a local queue file `mcp-events.jsonl` in the agent's data folder (0600,
  rotated at 5 MB) and are uploaded by `datashield-agent mcp upload` and after every
  `scan` upload. An event:
  ```json
  {"id": "uuid", "at": "RFC3339", "tool_id": "claude-desktop", "server_name": "fetch",
   "direction": "to_server|from_server", "method": "tools/call", "tool_name": "fetch",
   "action": "logged|redacted|blocked|too_large",
   "rules": [{"rule_id": "aws-access-key-id", "severity": "high", "count": 1}]}
  ```
  Only messages with at least one rule hit, plus `too_large`, become events.
- `datashield-agent mcp install --tool <id> [--server <name> | --all]` rewrites the tool's
  MCP config so each chosen stdio server runs through `mcp run` (absolute path of the agent
  binary). It writes a backup next to the config (`.datashield-backup-<timestamp>`) first,
  keeps every other field byte-identical where JSON allows, skips remote (url) servers and
  servers already wrapped, and prints what changed. `mcp uninstall` restores the original
  command/args from the wrapper's own args (not from the backup, so later edits survive).
  `mcp status` lists servers and whether each is wrapped. Discovery must see through a
  wrapped server (report the real server command and reaches, and `wrapped: true`).
- Upload: `POST /v1/devices/mcp-events` with the device token, same signing/auth as the
  findings upload:
  `{"schema_version": 1, "device_time": "...", "wrapped_servers": [{"tool_id","server_name"}],
  "events": [...]}` at most 1,000 events per batch; 200 with `{"accepted": n}`; replayed
  event ids are ignored.

### Backend (P2)

- Migration 0007_mcp_events: `mcp_events` (id uuid from the agent, organization_id,
  device_id, accessor_id nullable, tool_id, server_name, direction, method, tool_name,
  action, rules jsonb, at, received_at) with forced RLS and a unique (organization_id, id);
  `accessors.attributes` gets `wrapped` true/false for MCP servers from the latest batch
  (reuse the attributes column from 0005).
- Endpoint in the device agent router, same auth and body-size limit as findings upload.
  Resolves accessor by `server_key(device_id, tool_id, server_name)`; unknown servers keep
  accessor_id null.
- Rule **AI-005 Secret sent to an AI tool that can send data out**: from `to_server`
  events with action logged or redacted to an accessor with `can_send_out` true; one finding
  per accessor and secret rule; severity = the secret rule's severity; details = counts,
  first and last event time, tool_name, action; resolved when no such event for 30 days.
  **AI-006 Secret blocked before reaching an AI tool**: low, informational, same grouping.
  Add both to ai_device_v1.json (or a v2 file) and the catalog; they run at events ingest.
- API: `GET /organizations/{org}/devices/{device_id}/mcp-activity` ->
  `{wrapped_servers: [...], servers: [{accessor_id, tool_id, server_name, can_send_out,
  wrapped, events_7d: {logged, redacted, blocked}, last_event_at}], recent: [last 50
  events]}` and `GET /organizations/{org}/mcp-activity` (per device counts). The device
  exposure response's risks include AI-005/AI-006 like the other AI rules.

### Dashboard (D1)

- Cloud account page: schedule selector (off/daily/weekly) and next scan time; scan
  history list with trigger and diff (+3 new, 2 resolved); Databases, Keys and Trails tabs;
  bucket reach shows principal kind (Anyone, Another account, User, Role), via chain
  (role chain as A → B), decision and confidence badges, and which limits were checked (SCP
  "not available" shown plainly); the v1 note about attached policies is replaced by a note
  generated from the limits. Setup panel shows the v2 template when the account still uses
  policy v1 ("Update the role to scan databases, keys and trails").
- Device page: an "AI activity" section: wrapped servers, events per server in the last 7
  days (logged/redacted/blocked), recent events (time, tool, server, rule titles, action),
  never any values, and the `datashield-agent mcp install` command to copy when no server is
  wrapped. AI-005/AI-006 appear in the Risks list like the other AI rules.

---

## Quality bar for every part

- Tests for every rule and path named here; moto for AWS, stand-in child processes for the
  proxy, fixtures shared through the synthetic environments.
- No secret values, argument text, result text, full key IDs or condition values stored or
  uploaded anywhere.
- Lint, format, type checks and bandit as in CI; existing tests keep passing.
