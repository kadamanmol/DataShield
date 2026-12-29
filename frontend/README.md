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
| `/orgs` | Your organizations (`GET /v1/organizations`) with your role in each. With exactly one, it goes straight to its devices. |
| `/orgs/[orgId]/devices` | Organization switcher, then the devices table (`GET /v1/organizations/{org_id}/devices`): name, platform, OS version, agent version, status, last seen, enrolled. Admins and owners also get **Add device** (one-time enrollment token, its expiry and the exact `datashield-agent enroll --server <API URL> --token <token>` command, with copy buttons) and **Revoke** for each active device, behind a confirm dialog. An empty state explains how to enroll the first device. |
| `/orgs/[orgId]/exposure` | **What your AI can reach**, for the whole organization (`GET /v1/organizations/{org_id}/exposure/devices`): each device with its status, AI tools, folders reached, open findings by severity and last upload, linking to the device view. Until a device uploads a scan, an empty state explains `datashield-agent scan`. |
| `/orgs/[orgId]/devices/[deviceId]/exposure` | One device (`GET /v1/organizations/{org_id}/devices/{device_id}/exposure?status=open\|resolved\|all`): a plain-language explanation, summary cards, each AI tool with its servers ("can send data out" badge when the server has egress) and the folders they reach (read only or can change files, open findings), and **Secrets AI can reach**: severity, the secret type as a readable name (unknown rule IDs shown as they are), file, line, which tools and servers reach it, first and last seen, with an Open / Resolved / All filter. A high finding that a server able to send data out can reach is listed first under **Fix these first** and marked in the table. A device outside the organization shows "Device not found". |

Every organization page has a section bar (Devices, What your AI can reach), and each row of the
devices table links to that device's exposure view. Secret values and fingerprints are never sent
to the dashboard; the pages show only where secrets are.

Synthetic (test) organizations carry a "Synthetic" badge.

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
npm test            # Vitest + Testing Library (API client, Devices and exposure pages, org navigation)
npm run build       # production build
```

CI runs the same four in the `frontend` job of `.github/workflows/ci.yml`.

## Layout

| Path | What it holds |
| --- | --- |
| `app/` | Routes and layouts |
| `components/` | Shared UI: confirm dialog, copy button, auth guard, sign-out |
| `features/` | Page-level pieces: `auth/` (login form), `orgs/` (list, switcher, section bar), `devices/` (table, enrollment token panel), `exposure/` (organization overview, device view, badges, test fixtures in the API's shape) |
| `hooks/` | `useOrganizations` |
| `lib/` | API client and error parsing (`api.ts`), token storage (`auth.ts`), types, formatting, plain-language exposure labels (`exposure.ts`: rule, tool, server and access names) |
