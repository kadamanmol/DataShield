# DataShield dashboard

Next.js (App Router, TypeScript) dashboard for the DataShield control plane API. No UI
framework: React, plain components and one global stylesheet (`app/globals.css`).

## Run it

Needs Node.js 22 and the backend running (see the repository README).

```sh
cd frontend
npm install
BACKEND_URL=http://localhost:8000 npm run dev     # http://localhost:3000
```

The browser only talks to the dashboard's own origin. Next.js rewrites `/api/*` to
`${BACKEND_URL}/*`, so the backend needs no CORS change.

| Variable | Default | What it does |
| --- | --- | --- |
| `BACKEND_URL` | `http://localhost:8000` | Where `/api/*` is forwarded. Read by `next dev` and `next build` (rewrites are fixed at build time, so for `next start` set it when you build). |
| `NEXT_PUBLIC_AGENT_SERVER_URL` | `BACKEND_URL` | Control plane URL shown in the enroll command (`--server`). Set it when devices reach the API at another address, for example the public `https://` URL. Build time. |

## Pages

| Route | What it shows |
| --- | --- |
| `/login` | Email and password sign-in (`POST /v1/auth/login`). |
| `/orgs` | Your organizations (`GET /v1/organizations`) with your role in each. With exactly one, it goes straight to its overview. |
| `/orgs/[orgId]/overview` | **Overview**, the first page (`GET .../overview`): open AI risks, secrets and cloud findings by severity, devices, **Fix these first** (up to five open high risks and cloud findings not yet marked as fixed: secrets already sent out first), the AI tools with their devices and open risks around the orb, devices with the most risks, fixes by state, AWS accounts and the MCP proxy's last 7 days. |
| `/orgs/[orgId]/findings` | **Findings** (`GET .../findings?kind=risk\|secret\|cloud&status=open\|resolved\|dismissed&device_id=`): every AI risk, secret and cloud finding of the organization, the worst first, then the newest, with where it is, which tools reach it and its fix. Paged. |
| `/orgs/[orgId]/activity` | **AI activity** (`GET .../mcp-activity`, then the chosen device's `.../mcp-activity`): what the MCP proxies redacted, logged and blocked, per device and in detail. |
| `/orgs/[orgId]/devices` | Organization switcher, then the devices table (`GET /v1/organizations/{org_id}/devices`): name, platform, OS version, agent version, status, last seen, enrolled. Admins and owners also get **Add device** (one-time enrollment token, its expiry and the exact `datashield-agent enroll --server <API URL> --token <token>` command, with copy buttons) and **Revoke** for each active device, behind a confirm dialog. An empty state explains how to enroll the first device. |
| `/orgs/[orgId]/exposure` | **AI access**: pick an AI tool, then a folder or file (`GET .../ai-tools/{tool_id}/reach?only_risks=&limit=&offset=`): the folders it reaches on every device, those with the worst findings first, what was found and the fix. `?tool=<id>` opens a tool. Below it, **Device by device** (`GET /v1/organizations/{org_id}/exposure/devices`): each device with its status, AI tools, folders reached, open **risks** by severity (AI rules AI-001 to AI-004), open findings by severity and last upload, in the API's order (most open high risks first), linking to the device view. Until a device uploads a scan, an empty state explains `datashield-agent scan`. |
| `/orgs/[orgId]/devices/[deviceId]/exposure` | One device (`GET /v1/organizations/{org_id}/devices/{device_id}/exposure?status=open\|resolved\|all`): a plain-language explanation, summary cards (with open risks by severity), then **Risks** (the AI rules' findings: severity, the rule's title with its ID, the file or the tool · server · folder it is about, why it fired, which tools can send data out, and the fix; "No risks found in the last scan" when there are none), each AI tool with its servers ("can send data out" badge when the server has egress) and the folders they reach (read only or can change files, open findings), and **Secrets AI can reach**: severity, the secret type as a readable name (unknown rule IDs shown as they are), file, line, which tools and servers reach it, first and last seen, with one Open / Resolved / All filter for risks and secrets. **Fix these first** lists the open AI-004 risks (a secret an AI tool can read and send off the device), high first, and marks their files in the table; with an older backend that sends no `risks`, it falls back to high findings a server able to send data out can reach, and the Risks section and risk counts are hidden. **AI activity** (`GET .../devices/{device_id}/mcp-activity`, wave 2) shows what DataShield's local MCP proxy saw: each MCP server with whether it runs through the proxy and its logged / redacted / blocked counts for the last 7 days, and the recent events (time, AI tool, server, MCP tool, the kinds of secrets found and what the proxy did, never any text); when no server is wrapped it gives the `datashield-agent mcp install --tool <id> --all` command to copy. The section is hidden on a backend without the proxy (404). AI-005 (secret sent to an AI tool that can send data out) and AI-006 (secret blocked) are listed in Risks with the tool and server, counts and first and last event. A device outside the organization shows "Device not found". |
| `/orgs/[orgId]/cloud` | **Cloud**: connected AWS accounts (`GET .../cloud-accounts`) with name, account ID, status, last scan and its open findings by severity. Admins and owners get **Connect AWS account**: 1 account ID (12 digits, dashes allowed) and a name (`POST`); 2 the external ID, trust policy, permissions policy and CloudFormation template with copy buttons, a role ARN field (must be a role in the same account; `PATCH`) and **Verify** (`POST .../verify`: status, a plain error, and the permission coverage list); 3 **Scan now** (`POST .../scans`), then `GET /scans/{id}` every 3 seconds while queued or running. Accounts whose setup isn't finished have **Finish setup**. |
| `/orgs/[orgId]/cloud/[accountId]` | One AWS account (`GET .../cloud-accounts/{id}` and `.../inventory`): the last scan (followed live while it runs, with **Scan now** for admins), **Fix these first** (open high then medium findings: title, bucket or identity, evidence, fix), then **Buckets** (region, public access, encryption, versioning, logging, open findings, which users and roles can read or write it, marked conditional when the policy has conditions) and **Identities** (user or role, MFA, full admin, access keys by their last 4 characters with age and last use, last used, buckets it can reach) tabs, with a note that reach comes from attached IAM policies only. Empty states before the first scan and when nothing is found. Wave 2 (`docs/product/features/wave-2-contract.md`), each part shown only when the backend sends it: **Automatic scans** off / daily / weekly (`PATCH scan_schedule`, admins and owners) with the next scan time; **Scan history** (`GET .../scans`: when, result, manual or scheduled, and what changed since the scan before, e.g. "+3 new, 2 resolved"); **Databases**, **Keys** and **Trails** tabs (RDS, KMS, CloudTrail); bucket reach from the effective access engine with the principal kind (Anyone, Another account, User, Role, AWS service), role chains as A → B, conditional and inferred badges, **Access details** per bucket (`GET .../access?bucket_arn=`: granting policies, policy keys and each limit checked, with SCPs "not available" said plainly; falls back to the inventory summary on a 404), and the reach note written from those limits instead of the v1 note; an account whose role has policy v1 gets **Update the role to scan databases, keys and trails** with the v2 policy and template to copy. |
| `/orgs/[orgId]/fixes` | **Fix queue** (wave 3, `docs/product/features/wave-3-contract.md` F3; `GET .../remediations?state=&assignee=me&source=device\|cloud`): counts by state at the top (press one to filter), filters by state, devices or cloud, and assigned to me, and a row per fix (state, severity, finding linking to its row, where, assignee, last change). A backend without the queue (404) gets a plain note. |

Every organization page has a sidebar (Overview, AI access, Findings, Fix queue, Devices, Cloud, AI activity; icons only on narrow windows), and each row of the
devices table links to that device's exposure view. Secret values and fingerprints are never sent
to the dashboard; the pages show only where secrets are.

**Fix** (wave 3): every open risk and secret on a device page and every open cloud finding has a **Fix** button (dismissed ones too, to reopen them). It opens a panel from `GET .../findings/{id}/fix`: the steps, the `datashield-agent fix ...` command with a copy button (device), the AWS CLI commands each with a copy button and the note "DataShield never changes your AWS account; run these yourself." (cloud), then the state (Open, In progress, Waiting for next scan, Dismissed; Verified is set by the next scan), the assignee (org members from `GET .../members`), a note of up to 2,000 characters, a required reason to dismiss, saved with `PUT .../findings/{id}/remediation`, and the history (`GET .../remediations/{id}/events`). Owners, admins and the assignee may change a fix; others see it read-only. Rows show In progress, Waiting for next scan, Verified or Dismissed from `remediation_state`. With no guided fix (404 or an empty fix) the panel says "No guided fix yet." and shows the finding's own fix text. Low and dismissed cloud findings are listed under **Other findings you can fix**.

**Long lists**: the devices, exposure and cloud accounts pages load 100 rows at a time and show **Load more** while there are more. `GET .../devices`, `.../members`, `.../exposure/devices` and `.../cloud-accounts` return a plain list and take `limit` (1 to 200, default 100) and `cursor`; when more rows exist, the `X-Next-Cursor` response header holds the next `cursor`, and it is absent on the last page. **A script that reads only the first answer gets at most 100 rows.** A bad cursor is a 422. The exposure order is live: a device whose high counts change while you page can move to a page you already have, so reload for a fresh order. The assignee picker reads every page, up to 2,000 members, and says when it can't list everyone. Not paged: one device's exposure and one cloud account's inventory.

Synthetic (test) organizations carry a "Synthetic" badge.

## Look

The Glass console design: colours, sizes and layout are in `app/globals.css` (variables in `:root`). The font, Urbanist, comes from the `@fontsource-variable/urbanist` package, so nothing is loaded from another site. The orb and its strings (`lib/orb.ts`, used through `components/OrbStage.tsx`) are decoration on a canvas behind real elements: a string is tied to an element by its `data-node`, everything they show is also text, they pause when out of sight and stand still when the system asks for reduced motion.

## Sign-in and tokens

- The access token is kept in memory and mirrored to `sessionStorage` (this tab only, cleared when
  the tab closes) so a reload keeps you signed in. Never `localStorage`, never a cookie set from
  JavaScript.
- Any `401` from the API clears the token and sends you back to `/login`. After signing in you
  return to the page you were on (same-site paths only).
- An enrollment token is shown once. After **Done, hide the token** it is gone from the page; the
  server keeps only its hash. Make a new one if it was lost.
- A `403` (for example a viewer trying to add a device) shows a plain message instead of an error.

## Checks

```sh
npm run lint        # ESLint (eslint-config-next)
npm run typecheck   # tsc --noEmit
npm test            # Vitest + Testing Library (API client, Devices, exposure, Cloud and Fix pages, org navigation)
npm run build       # production build
```

CI runs the same four in the `frontend` job of `.github/workflows/ci.yml`.

## Layout

| Path | What it holds |
| --- | --- |
| `app/` | Routes and layouts |
| `components/` | Shared UI: confirm dialog, overlay, copy button, auth guard, sign-out, icons, the orb stage, load states |
| `features/` | Page-level pieces: `auth/` (login form), `orgs/` (list, sidebar and account menu), `overview/`, `access/` (the AI access map), `findings/`, `activity/`, `devices/` (table, enrollment token panel), `exposure/` (organization overview, device view, AI activity from the MCP proxy, badges, test fixtures in the API's shape), `fixes/` (fix panel, Fix queue, row badges, test fixtures), `cloud/` (AWS account list, connect panel, account view, schedule, scan history, bucket access details, database/key/trail tables, scan polling hook, test fixtures) |
| `hooks/` | `useOrganizations`, `useLoad` (one thing), `usePagedList` (a paged list) |
| `lib/` | API client and error parsing (`api.ts`), token storage (`auth.ts`), types, formatting, plain-language exposure labels (`exposure.ts`: rule, tool, server and access names), cloud checks and labels (`cloud.ts`: account ID and role ARN checks, status and bucket labels, schedule and diff, effective access labels and the reach note), fix labels (`fixes.ts`: states, badges, dismiss reasons, links to a finding's row) |
