# Security model (Sprint 1)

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

## Policies
- `organizations`: visible if active tenant or the user is a member; insert only for the active tenant
  (the server mints the id on create); no DELETE policy.
- `memberships`: select = active tenant **or** own rows; insert/update/delete = active tenant.
- `audit_logs`: select/insert = active tenant; immutable via trigger (also blocks the owner role;
  a superuser can still drop the trigger, so ship audit events to external write-once storage later).
- `users` is global identity data (no RLS). The API never exposes cross-tenant user listings.

## Adding a tenant-owned table (checklist)
1. `organization_id UUID NOT NULL REFERENCES organizations(id)` + index.
2. In the migration: explicit minimal `GRANT`s to `datashield_app`; `ENABLE` **and** `FORCE` RLS;
   policies using `app_current_org()`.
3. Add cross-tenant cases to `tests/test_rls.py`. `test_every_tenant_owned_table_has_forced_rls`
   fails CI automatically if step 2 is forgotten.

## Collectors (planned, phase 3)
Device agents and, later, cloud scanners are machines, not users, so they do not use 15-minute
user tokens. Planned design (see `docs/product/architecture-two-tracks.md`):
- Registration with a one-time token issued from the dashboard; each collector then gets its own
  credential, which can be rotated and revoked.
- Every event is signed, versioned and idempotent. The tenant is derived from the collector's
  registration, never from `organization_id` in the event body.
- Secret values never leave the device; only type and fingerprint are sent. Paths can be hashed.
- New tables (devices, assets, accessors, access edges, findings) follow the tenant-owned table
  checklist above.

## Known gaps (deliberate, tracked)
- No refresh tokens / OIDC yet (access token only, 15 min). No rate limiting or lockout yet.
- Auth events (login/failed login) are logged, not audited (audit is org-scoped for now).
- Dependency versions are lower-bounded, not locked; add a lock file before any release.
- Email verification, password reset and invitations are not implemented (members are added by
  existing-user email).
