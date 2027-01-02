# Security model

## Database roles
| Role | Used by | Privileges |
|---|---|---|
| `datashield` (owner/superuser in dev) | Alembic migrations, seed script, tests | everything. **Never used by request handlers** |
| `datashield_app` | the API | `NOSUPERUSER NOBYPASSRLS`; only the grants listed in migration `0001`. No DELETE on `users`/`organizations`; no UPDATE/DELETE/TRUNCATE on `audit_logs` |

`GET /v1/health` reports `degraded` if the API's role could bypass RLS.

## Request flow
1. `get_current_user`: verify JWT (pinned algorithm, `iss`/`aud`/`exp` required), load user, reject
   inactive users, set `app.current_user_id`.
2. `get_tenant`: org id from path `{org_id}` and/or `X-Organization-ID` (must agree). Look up the
   caller's membership; none -> **404**. Set `app.current_org_id`.
3. `require_role(min)`: owner > admin > analyst > viewer.
4. Mutating handlers call `db.commit()` explicitly; uncommitted work rolls back on close. Settings are
   transaction-local, so they cannot leak across pooled connections (tested).

## Sign-in and registration
- **Registration** is open by default only when `ENVIRONMENT` is `development` or `test`. Anywhere
  else `POST /v1/auth/register` answers 403 unless `ALLOW_SELF_REGISTRATION=true` is set on purpose;
  production then logs a warning at every start. Each client address gets 20 attempts a minute.
- **Sign-in** allows 10 failures per email in 5 minutes, then answers 429 with `Retry-After` until
  the window ends, even for the right password. A success clears the count. The limit is checked
  before the lookup and the password hash and treats unknown emails like known ones, so it does not
  reveal which accounts exist. The Redis key holds a keyed hash, never the email.
- A loose second ceiling (300 failures a minute) applies per client address. Dashboard users all
  arrive from the Next.js server's address, so a tight one would lock everybody out. The app does not
  read `X-Forwarded-For`. Uvicorn does, from the peers in `FORWARDED_ALLOW_IPS` (default: localhost):
  list only proxies you run.
- If Redis is missing or down, a bounded in-process table takes over: no crash, and still a limit.
  Settings: `.env.example`.

## Policies
- `organizations`: visible if active tenant or the user is a member; insert only for the active tenant
  (the server mints the id on create); no DELETE policy.
- `memberships`: select = active tenant **or** own rows; insert/update/delete = active tenant.
- `audit_logs`: select/insert = active tenant; immutable via trigger (also blocks the owner role;
  a superuser can still drop the trigger, so ship audit events to external write-once storage later).
- `users` is global identity data (no RLS). The API never exposes cross-tenant user listings.

## Adding a tenant-owned table (checklist)
1. `organization_id UUID NOT NULL REFERENCES organizations(id)` + index. References to other tenant
   tables use `(organization_id, id)` pairs (tenant-scoped foreign keys).
2. In the migration: explicit minimal `GRANT`s to `datashield_app`; `ENABLE` **and** `FORCE` RLS;
   policies using `app_current_org()`.
3. Add cross-tenant cases to `tests/test_rls.py`. `test_every_tenant_owned_table_has_forced_rls`
   fails CI automatically if step 2 is forgotten.

## Devices (M1 backend, M2 agent)
Devices are machines, not users, so they never use the 15-minute user tokens.
1. An admin creates a one-time enrollment token (`POST /v1/organizations/{org_id}/device-enrollment-tokens`).
   It is shown once; only its SHA-256 is stored. Default lifetime: 60 minutes.
2. The agent creates an Ed25519 key pair; the private key never leaves the device. It calls
   `POST /v1/devices/enroll` with the token and its public key. The server claims the token atomically
   (`UPDATE ... WHERE used_at IS NULL`), so it works exactly once. Wrong, used and expired tokens all get
   the same 401. The endpoint is rate-limited per client IP in Redis (fails open if Redis is down).
3. Every later call carries a JWT the device signs itself: `alg` pinned to EdDSA, `kid` = credential id,
   `sub` = device id, device-only audience, `iat`/`exp`/`jti` required, lifetime at most 300 seconds.
   The server stores only public keys, so a database leak does not leak device logins.
4. The tenant comes only from the credential row, never from the request body.
5. Revoking a device marks it and all its credentials revoked; its next call gets 401.

**Pre-tenant lookups.** Enrollment and device login must find one row before the tenant is known, while
forced RLS hides every tenant row. Two read-only policies allow exactly that and nothing more:
`device_enrollment_tokens_lookup` (row whose `token_hash` equals the transaction-local
`app.lookup_token_hash`) and `device_credentials_lookup` (row whose `id` equals
`app.lookup_credential_id`). The server sets the value, reads one row, clears it, then sets
`app.current_org_id` as usual. No table loses forced RLS and no role bypasses it.

**Tenant-scoped foreign keys.** New tables reference each other through `(organization_id, id)`
pairs, so a row can never point at another tenant's device, asset or accessor.

**On the device (M2 agent).** The private key's seed is stored only in the user's login Keychain
(item `dev.datashield.agent`; only `/usr/bin/security`, which the agent uses to read it, is trusted
without a prompt, so this guards the key at rest and from other users, not from malware running as the
same user) and is saved only after the server
accepts the enrollment. The settings file holds ids and the server URL, never secrets, with mode 0600.
The agent signs a fresh token for every call (2-minute lifetime, random `jti`) and talks only https,
except to localhost. A Go/Python test vector proves both sides agree on the token format.

**Token replay.** Every device call records its token's `jti` in `device_token_uses` (forced RLS,
keyed by credential and `jti`) after the signature is checked; a reused `jti` gets 401, so each
token works once. Expired rows are cleaned up as requests come in.

**Findings upload (M5).** `POST /v1/devices/findings` takes signed, idempotent batches (a resent
`batch_id` changes nothing). Findings carry a keyed fingerprint, never the secret value. Contract:
`docs/contracts/device-findings-v1.md`.

## Data retention
| Data | Kept |
|---|---|
| `mcp_events` (what the MCP proxy logged) | `MCP_EVENTS_RETENTION_DAYS` after the server received it: default 180, 0 = for ever, otherwise at least 45 |
| `device_token_uses` | a few minutes, until the token has expired; swept as requests come in |
| `device_upload_batches`, `scan_jobs` | not deleted (small receipts; the latest batches decide which findings are current) |
| audit logs, findings, remediations, assets, accessors | never deleted by a retention job |

- **Who deletes.** The API's role has no DELETE on `mcp_events`. It may only call
  `delete_old_mcp_events(days, limit)` (migration `0011`), a `SECURITY DEFINER` function that
  deletes the oldest events of every tenant, at most 10,000 per call, and returns only a count.
- **The floor is in the database.** The function treats anything from 1 to 44 days as 45. The
  AI-005 / AI-006 risks read the last 30 days and the activity counts the last 7, so a cleanup
  can't change them. The dashboard's "Last event" and "Recent events" have no fixed window: they
  cover the events still kept. The API and worker also refuse to start with a value from 1 to 44.
- **Server time.** Age is `received_at`, not the device's `at`, so a wrong or manipulated device
  clock can't make events vanish early or stay for ever. An event uploaded late is kept for the
  full time from its upload.
- **When.** The worker (`python -m app.cloud.worker`, the `cloud-worker` service) cleans up at
  start and every 10 minutes, in batches of 5,000. Run it in device-only installs too, or run
  `python -m app.cloud.worker --cleanup-once` from cron. Without either, nothing is deleted.

## Known gaps (deliberate, tracked)
- No refresh tokens / OIDC yet (access token only, 15 min).
- Sign-in limits are per email and short, so someone can keep a known address locked out by
  failing on purpose, and slow guessing across many addresses is only held back by the loose
  per-address ceiling. MFA/SSO is the real answer. While Redis is down each API process counts
  on its own. Other user endpoints are not rate-limited (device enrollment and uploads are).
- Registration, where it is open, answers 409 for an email that already has an account.
- Auth events (login/failed login) are logged, not audited (audit is org-scoped for now).
- Dependency versions are lower-bounded, not locked; add a lock file before any release.
- Email verification, password reset and invitations are not implemented (members are added by
  existing-user email).
