# DataShield

> Discover Everything. Understand Every Risk. Protect Every Data Asset.

Hybrid enterprise data & AI security platform, built in two tracks on one architecture:

1. **AI exposure on devices (first):** which AI tools and MCP servers on a laptop can reach which
   folders, and which credentials and confidential files sit in them.
2. **Company data (next):** sensitive data in clouds and data stores (AWS S3 and IAM first) and who
   or what can reach it, including AI agents with cloud roles.

SaaS control plane + collectors (a device agent first, cloud scanners next). See
[`docs/product/architecture-two-tracks.md`](docs/product/architecture-two-tracks.md); this repo is
built milestone by milestone.

## Status: Sprint 1, Milestone 1 (backend foundation)

| Sprint 1 item | State |
|---|---|
| Monorepo structure | done |
| FastAPI backend + `/health`, `/v1/health` | done, tested |
| PostgreSQL + Alembic (clean-DB upgrade/downgrade/upgrade verified) | done, tested |
| Org / user / membership / audit models | done |
| Auth foundation (Argon2id + short-lived JWT) | done, tested |
| Org-scoped authorization + roles + **PostgreSQL RLS** | done, tested |
| Synthetic seed data (`is_synthetic` flag in the data layer) | done |
| CI (ruff, bandit, pytest on real Postgres) | done; passing on GitHub |
| Docker Compose / Dockerfile | written; **not yet run** (authored where Docker was unavailable) |
| Device enrollment, device login, shared exposure tables (M1 backend) | done, tested |
| macOS device agent: enroll, Keychain key, heartbeats, LaunchAgent (M2, `data-plane/agent`) | done, tested; builds unsigned |
| Dashboard: login, organization switcher, Devices page (`frontend/`) | done, tested |
| AI tool discovery for Claude Desktop, Cursor, Claude Code, including Cursor's opened folders (M3) | done, tested |
| Secret scanner, 10 rule types, fingerprints only (M4) | done, tested |
| Findings upload API and token replay protection (M5 backend) | done, tested |
| Fake Mac home folder with planted fake secrets (M6 fixtures, `synthetic-environment/device`) | done, tested |
| Agent `discover` and `scan` commands, scan every 6 hours, findings uploader (M5 agent) | done, tested |
| "What your AI can reach" pages and their read API (M5) | done, tested |
| AI risk rules AI-001 to AI-004, run after each upload, shown as Risks on the device page | done, tested |
| End-to-end run on the fake home folder | 17 of 17 secrets, 7 of 7 folders, no false alarms; 13 AI-004 and 7 AI-003 risks |
| Validation on a real test Mac (M6) | **next** |

## Quick start

```bash
cp .env.example .env          # dev-only placeholder values
make up                       # postgres + redis + backend (runs migrations)
make seed                     # labeled SYNTHETIC org + 3 demo users
open http://localhost:8000/v1/docs
```

Without Docker (needs local PostgreSQL 16 with a superuser matching `.env`, and optionally Redis):

```bash
cd backend && pip install -e ".[dev]"
cd ..
make backend-dev              # migrate + run API with autoreload
make test                     # 141 backend tests, real PostgreSQL
cd data-plane/agent && make test   # Go agent tests
cd frontend && npm ci && npm test  # dashboard tests
make lint
```

Demo logins (synthetic, dev-only): `owner@` / `analyst@` / `viewer@synthetic.example`,
password `synthetic-demo-password`.

## How tenant isolation works (read `docs/security-model.md`)

1. The API connects as `datashield_app`: not a superuser, **no BYPASSRLS**.
2. Each request is one transaction. After verifying the JWT and the caller's **membership**, the
   server sets `app.current_user_id` / `app.current_org_id` with `set_config(..., is_local => true)`.
3. RLS policies on every tenant table filter on those settings. A client-supplied org id is only a
   *request*; non-members get `404`.
4. `audit_logs` is append-only (trigger + no UPDATE/DELETE grants).

## Documentation

- [System design and bottlenecks: the full design doc, with M1/M2 designs and diagrams](docs/product/system-design-and-bottlenecks.md)
- [Run DataShield on your Mac (backend, dashboard, agent) and the M6 check](docs/product/system-design-and-bottlenecks.md#run-datashield-on-your-mac-m6-check)
- [Two-track architecture (current direction)](docs/product/architecture-two-tracks.md)
- [AI device exposure feature specification (MVP)](docs/product/features/ai-device-exposure.md)
- [Technical implementation blueprint](docs/product/technical-blueprint.md)
- [Cloud discovery feature specification](docs/product/features/cloud-discovery.md)
- [Product decisions and chat summary](docs/product/chat-summary.md)
- [Security model](docs/security-model.md)
- [Development roadmap](docs/roadmap.md)

## Layout

`backend/` control-plane API · `frontend/` (dashboard) · `data-plane/` (device agent in `data-plane/agent`) · `workers/`, `ml/` (later phases) ·
`infrastructure/` · `synthetic-environment/` · `docs/` · `.github/workflows/`
